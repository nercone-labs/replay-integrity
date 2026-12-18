//! The engine: every operation on the device's attestation configuration, one file per concern.
//!
//! - `keybox`: reading, checking, installing and repairing the keybox (`KeyboxPolicy`).
//! - `fingerprint`: installing the fingerprint and writing the spoof flags and the patch.
//! - `targets`: building `target.txt` from the installed packages and the settings.
//! - `keys`: judging the persisted keys and removing the outdated ones the settings allow.
//! - `apply`: `apply`, the boot hook's `boot`, and the restart of the keystore daemon.
//! - `hook`: installing and removing the boot hook, and the package watcher.
//! - `modules`: installing modules and disabling the conflicting ones.
//! - `status`: the whole state of the device, for the application.
//!
//! Every operation that writes the configuration holds `Store::APPLY_LOCK`. A command takes it,
//! and the parts it runs take the `ApplyLock` as a parameter instead of taking it again.

mod apply;
mod fingerprint;
mod hook;
mod keybox;
mod keys;
mod migrate;
mod modules;
mod operations;
mod status;
mod targets;
mod uninstall;

pub use apply::{ApplyMode, ApplyReport, BootReport};
pub use keybox::{Declined, KeyboxCandidate, KeyboxPolicy};
pub use migrate::{LegacySettings, MigrationReport};
pub use operations::{ChosenFile, RefreshReport, RepairReport, ScheduledRefresh};
pub use status::StatusReport;
pub use uninstall::UninstallReport;

use android::{Capability, ProcessCapabilities};
use attestation::StatusList;
use serde::Serialize;

use crate::{ApplyLock, Clock, FingerprintReport, KeyboxVerdict, KeystoreConfig, Layout, Log, ReplayError, State, Store};

/// The result of installing a keybox or fingerprint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InstallReport {
    /// The SHA-256 of the file as it was written, or of the installed file when it was kept.
    pub sha256: String,
    /// Whether the file changed what was on disk.
    pub changed: bool,
    /// The verdict of the keybox that was offered, with every key it held; of several offered
    /// together, the one chosen (`Engine::install_keyboxes`).
    pub verdict: Option<KeyboxVerdict>,
    /// Where the keybox of `verdict` came from, as it was offered.
    pub source: Option<String>,
    /// The keys of the offered keybox that were not written, because others are usable.
    pub dropped_keys: usize,
    /// Why the offered file was not installed, when the policy kept the installed one.
    pub declined: Option<Declined>,
    pub fingerprint: Option<FingerprintReport>,
}

/// The engine: every operation on the device's attestation configuration.
pub struct Engine {
    pub layout: Layout,
    pub store: Store,
    pub config: KeystoreConfig,
    pub log: Log,
    /// How many keys under the alias of a stale key the keystore deletes at most
    /// (`Engine::DEFAULT_STALE_KEY_DELETIONS`).
    pub stale_key_deletions: usize,
    /// The application the engine belongs to (`Engine::DEFAULT_PACKAGE`): the boot hook removes
    /// the engine once it is uninstalled.
    pub package: String,
}

impl Engine {
    /// The capabilities the engine uses. Running as uid 0 does not imply them: a root manager
    /// can drop them (the "Restrict" policy of Magisk drops every one).
    pub const CAPABILITIES: [Capability; 3] = [
        // The files the user chose, and the settings document of an earlier version, are read
        // from the private directory of the application.
        Capability::DAC_READ_SEARCH,
        // The Play processes and the keystore daemon of other users are ended.
        Capability::KILL,
        // `/proc` may be mounted with `hidepid`; the processes of other users are found with it.
        Capability::SYS_PTRACE,
    ];

    /// How many keys under the alias of a stale key the keystore deletes at most, before it
    /// finds none. The key of TEESimulator-RS and a key of the device's keystore make two; the
    /// rest allows for an application that makes its key again in the meantime.
    pub const DEFAULT_STALE_KEY_DELETIONS: usize = 4;

    /// The property that holds the API level the device launched with, set by the device maker
    /// and never updated (`Build.VERSION.DEVICE_INITIAL_SDK_INT` reads it). The `ro.board.*`
    /// levels are not read in its place: they are the vendor API level of the chipset, which on
    /// a device with a frozen vendor image can be older than the device itself.
    pub const FIRST_API_LEVEL_PROPERTY: &'static str = "ro.product.first_api_level";
    /// The package of the application.
    pub const DEFAULT_PACKAGE: &'static str = "dev.nercone.replayintegrity";

    pub fn new(layout: Layout) -> Engine {
        let store = Store::new(&layout);
        let log = store.log();
        Engine {
            config: KeystoreConfig::new(&layout),
            store,
            log,
            layout,
            stale_key_deletions: Engine::DEFAULT_STALE_KEY_DELETIONS,
            package: Engine::DEFAULT_PACKAGE.to_string(),
        }
    }

    /// The clock of the system, with a warning when it is before the Unix epoch: the validity of
    /// certificates is then not judged (`Verifier::judge`, `PersistedKey::is_unusable`), and only
    /// the key match, the revocation and the root count. A command reads it once and judges
    /// everything at that time.
    pub fn clock(&mut self) -> Clock {
        let clock = Clock::system();
        if clock.before_epoch {
            self.log.warning("the device clock is before the Unix epoch, so the validity of the certificates is not judged; the key match, the revocation and the root still are");
        }
        clock
    }

    /// `bytes` as text; `what` names the input in the error.
    pub fn text(bytes: &[u8], what: &str) -> Result<String, ReplayError> {
        String::from_utf8(bytes.to_vec()).map_err(|_| ReplayError::Rejected(vec![format!("the {what} is not UTF-8 text")]))
    }

    /// The certificate status list of `json`; `None` without one, or with a warning when it is
    /// not a valid list.
    pub fn parse_status_list(&mut self, json: Option<&str>) -> Option<StatusList> {
        json.and_then(|json| match StatusList::parse(json) {
            Ok(list) => Some(list),
            Err(error) => {
                self.log.warning(format!("the certificate status list is invalid and is ignored: {error}"));
                None
            }
        })
    }

    /// The certificate status list that keyboxes and persisted keys are judged with: `json`, or
    /// else the copy `apply` saved (`Store::status_list`). A download may fail, and the boot
    /// hook and the commands that download nothing are given none; a keybox must not then look
    /// unrevoked when the engine knows better. A copy may miss later revocations, which only
    /// keeps keys. An invalid `json` falls back to the copy as well. Without either, revocation is not checked, and the verdicts say so.
    pub fn status_list(&mut self, json: Option<&str>) -> Option<StatusList> {
        self.parse_status_list(json).or_else(|| {
            let saved = self.store.status_list();
            self.parse_status_list(saved.as_deref())
        })
    }

    /// The API level of the device.
    pub fn sdk() -> Option<u32> {
        android::SystemProperty::sdk()
    }

    /// The API level the device launched with (`FIRST_API_LEVEL_PROPERTY`), or `None` when the
    /// device does not say: guessing it from another level would report a wrong one.
    pub fn first_api_level() -> Option<u32> {
        android::SystemProperty::get(Engine::FIRST_API_LEVEL_PROPERTY)?.trim().parse().ok().filter(|level| *level > 0)
    }

    /// Changes the remembered state, under the lock of `apply`, so that two commands never
    /// write one state over the other's change.
    pub fn update_state(&mut self, _lock: &ApplyLock, change: impl FnOnce(&mut State)) -> Result<(), ReplayError> {
        let mut state = self.store.state(&mut self.log);
        change(&mut state);
        self.store.save(&state)
    }

    /// The effective user of the engine.
    pub fn uid() -> u32 {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        return rustix::process::geteuid().as_raw();
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        return u32::MAX;
    }

    /// The capabilities of `Engine::CAPABILITIES` that the engine lacks.
    pub fn missing_capabilities() -> Result<Vec<Capability>, ReplayError> {
        let capabilities = ProcessCapabilities::current().map_err(|error| ReplayError::io("read the capabilities of the engine", error))?;
        Ok(Engine::CAPABILITIES.into_iter().filter(|capability| !capabilities.effective.contains(*capability)).collect())
    }

    /// Requires running as root (uid 0) with every capability in `Engine::CAPABILITIES`, which
    /// every operation that changes the system needs.
    pub fn require_root() -> Result<(), ReplayError> {
        let uid = Engine::uid();
        if uid != 0 {
            return Err(ReplayError::refused(format!("the engine must run as root (uid 0), not uid {uid}")));
        }
        let missing = Engine::missing_capabilities()?;
        if missing.is_empty() { Ok(()) } else { Err(ReplayError::Restricted(missing)) }
    }
}

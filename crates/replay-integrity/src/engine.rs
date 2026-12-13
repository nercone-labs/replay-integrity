use std::ffi::OsStr;
use std::path::Path;

use android::{ActivityManager, Capability, DeviceKeystore, KeyDeletion, PackageList, PackageManager, ProcessCapabilities};
use attestation::{StatusList, TrustAnchors};
use der::Time;
use keybox::{KeyAlgorithm, KeyboxDocument};
use serde::Serialize;

use crate::{
    BootHook, Component, ComponentState, Conflicts, DaemonState, Files, Fingerprint, FingerprintReport, KeyCategory, KeyRemovalSettings, KeystoreConfig,
    KeystoreDaemon, Layout, Log, Module, OutdatedKey, OutdatedReason, PackageWatcher, PatchDate, PersistedKey, ReplayError, RootManager, Settings, Store,
    TargetList, Verifier, WatchReport, Zygisk, store::InstalledFile, store::State, verify::KeyboxVerdict,
};

/// The packages whose Play Integrity state must be refreshed for a new keybox or fingerprint to
/// take effect: the DroidGuard process of Play services and the Play Store.
pub const REFRESH_PROCESSES: [&str; 2] = ["com.google.android.gms.unstable", "com.android.vending"];

/// How `apply` runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApplyMode {
    /// Rebuild the target list, re-apply the configuration, then restart the keystore daemon
    /// and end the Play processes so that the change takes effect at once.
    Restart,
    /// Like `Restart`, without restarting anything: the change takes effect when the daemon
    /// and the Play processes next start.
    NoRestart,
    /// At boot, before the framework starts: the package manager does not run yet, so the
    /// target list is kept as it is, and nothing is restarted, because nothing runs yet.
    EarlyBoot,
}

/// When `install_keybox` replaces the installed keybox.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyboxPolicy {
    /// Always, when the keybox is installable: the user chose this file.
    Replace,
    /// Only when the keybox ranks at least as high as the installed one
    /// (`KeyboxVerdict::may_replace`), so that an automatic refresh from a mirror that serves a
    /// revoked or broken keybox never replaces a working one. A mirror's newer keybox replaces
    /// a working one of the same rank, before that one can leak and be revoked; every change of
    /// the keybox outdates the keys attested with the old one.
    NoDowngrade,
    /// Like `NoDowngrade`, and only when the installed keybox will not have a usable EC key
    /// `margin_seconds` from now: it is missing, revoked, untrusted, or expires within the
    /// margin. A working keybox is kept, so the keys attested with it stay current. A revocation
    /// is seen only with the certificate status list.
    WhenNeeded { margin_seconds: i64 },
}

impl KeyboxPolicy {
    /// Why this policy keeps the installed keybox instead of the offered one, whose verdict is
    /// `offered`; `None` when the offered one is installed. `installed` is the verdict of the
    /// installed keybox now, and `installed_later` its verdict at the end of the margin of
    /// `WhenNeeded` (`None` without an installed keybox that can be read).
    pub fn declines(&self, offered: &KeyboxVerdict, installed: Option<&KeyboxVerdict>, installed_later: Option<&KeyboxVerdict>) -> Option<Declined> {
        match self {
            KeyboxPolicy::Replace => None,
            KeyboxPolicy::WhenNeeded { .. } if installed_later.is_some_and(|later| later.has_usable(KeyAlgorithm::ECDSA)) => Some(Declined::NotNeeded),
            KeyboxPolicy::NoDowngrade | KeyboxPolicy::WhenNeeded { .. } if !offered.may_replace(installed) => Some(Declined::Worse),
            KeyboxPolicy::NoDowngrade | KeyboxPolicy::WhenNeeded { .. } => None,
        }
    }
}

/// Why `install_keybox` kept the installed keybox instead of the offered one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Declined {
    /// The installed keybox ranks higher than the offered one (`KeyboxPolicy::NoDowngrade`).
    Worse,
    /// The installed keybox stays usable beyond the margin (`KeyboxPolicy::WhenNeeded`).
    NotNeeded,
}

/// What an `apply` did.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApplyReport {
    /// The number of packages in `target.txt` afterwards.
    pub targets: usize,
    /// Whether `target.txt` was rebuilt; it is kept when the package manager cannot list packages.
    pub targets_rebuilt: bool,
    pub security_patch: Option<String>,
    pub spoof: Vec<(String, bool)>,
    /// The stale persisted keys removed (`Engine::stale_keys`).
    pub stale_keys_removed: usize,
    /// The stale persisted keys kept because the keystore could not delete their alias; the
    /// next `apply` tries again (`Engine::remove_stale_keys`).
    pub stale_keys_kept: usize,
    /// The outdated persisted keys that the settings keep (`OutdatedKey::removed_by_repair`).
    pub outdated_keys_kept: usize,
    /// Whether the installed keybox was not well-formed and was written again (`Engine::repair_keybox`).
    pub keybox_repaired: bool,
    pub daemon_restarted: bool,
}

/// What a `boot` did.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "outcome", rename_all = "camelCase")]
pub enum BootReport {
    /// The configuration was applied.
    Applied { report: ApplyReport },
    /// The application is uninstalled: the boot hook removed itself and nothing was applied.
    Uninstalled,
}

/// The result of installing a keybox or fingerprint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InstallReport {
    /// The SHA-256 of the file as it was written, or of the installed file when it was kept.
    pub sha256: String,
    /// Whether the file changed what was on disk.
    pub changed: bool,
    /// The verdict of the keybox that was offered, with every key it held.
    pub verdict: Option<KeyboxVerdict>,
    /// The keys of the offered keybox that were not written, because others are usable.
    pub dropped_keys: usize,
    /// Why the offered file was not installed, when the policy kept the installed one.
    pub declined: Option<Declined>,
    pub fingerprint: Option<FingerprintReport>,
}

/// The whole state of the device, for the application.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusReport {
    pub engine_version: String,
    /// The API level the device launched with: Google cross-checks it against the spoofed
    /// build, so it decides whether a spoofed Pixel identity can reach STRONG.
    pub first_api_level: Option<u32>,
    /// Every installed root manager; leftovers of an earlier one may make several appear.
    pub root_managers: Vec<RootManager>,
    pub zygisk: Option<Zygisk>,
    pub components: Vec<ComponentState>,
    pub conflicts: Vec<Module>,
    pub keybox: Option<KeyboxVerdict>,
    pub keybox_installed: Option<InstalledFile>,
    /// The fingerprint the engine installed, as it was downloaded or imported.
    pub fingerprint: Option<FingerprintReport>,
    pub fingerprint_installed: Option<InstalledFile>,
    /// The `custom.pif.prop` PlayIntegrityFork reads now, with the spoof flags it has. It
    /// differs from the applied flags when a script of the module rewrote it.
    pub integrity: Option<FingerprintReport>,
    /// The spoof flags `apply` writes with the saved settings, for comparison with `integrity`.
    pub spoof: Vec<(String, bool)>,
    /// The contents of `security_patch.txt`.
    pub security_patch: Option<String>,
    /// The packages of `target.txt`.
    pub targets: Option<TargetList>,
    /// The number of keys TEESimulator-RS persisted for applications.
    pub persisted_keys: usize,
    /// The outdated persisted keys (`Engine::outdated_keys`), judged by the saved settings: the
    /// next repair removes those with `removed_by_repair`.
    pub outdated_keys: Vec<OutdatedKey>,
    pub daemon: DaemonState,
    pub boot_hook: BootHook,
    pub applied_at: Option<u64>,
    pub booted_at: Option<u64>,
    /// The settings `apply` saved, which the boot hook applies.
    pub settings: Settings,
    /// The capabilities in `Engine::CAPABILITIES` that the engine lacks: when not empty, the
    /// root manager restricts root, and commands that change the system refuse to run.
    pub missing_capabilities: Vec<String>,
    /// Whether every piece needed for STRONG is present: both components, a strong-capable
    /// keybox (a usable EC key, in a file the daemon can read), a sound fingerprint, no
    /// conflicts, and Zygisk for the integrity module.
    pub strong_ready: bool,
}

/// The engine: every operation on the device's attestation configuration.
pub struct Engine {
    pub layout: Layout,
    pub store: Store,
    pub config: KeystoreConfig,
    pub log: Log,
}

impl Engine {
    /// The capabilities the engine uses. Running as uid 0 does not imply them: a root manager
    /// can drop them (the "Restrict" policy of Magisk drops every one).
    pub const CAPABILITIES: [Capability; 3] = [
        // Downloaded files are read from the private directory of the application.
        Capability::DAC_READ_SEARCH,
        // The Play processes and the keystore daemon of other users are ended.
        Capability::KILL,
        // `/proc` may be mounted with `hidepid`; the processes of other users are found with it.
        Capability::SYS_PTRACE,
    ];

    /// How many keys under the alias of a stale key the keystore deletes at most, before it
    /// finds none. The key of TEESimulator-RS and a key of the device's keystore make two; the
    /// rest allows for an application that makes its key again in the meantime.
    pub const STALE_KEY_DELETIONS: usize = 4;

    /// The property that holds the API level the device launched with, set by the device maker
    /// and never updated (`Build.VERSION.DEVICE_INITIAL_SDK_INT` reads it). The `ro.board.*`
    /// levels are not read in its place: they are the vendor API level of the chipset, which on
    /// a device with a frozen vendor image can be older than the device itself.
    pub const FIRST_API_LEVEL_PROPERTY: &'static str = "ro.product.first_api_level";

    pub fn new(layout: Layout) -> Engine {
        let store = Store::new(&layout);
        let log = store.log();
        Engine { config: KeystoreConfig::new(&layout), store, log, layout }
    }

    fn now() -> Time {
        Time { seconds: i64::try_from(Log::now()).unwrap_or(0) }
    }

    /// Whether the device clock is before the Unix epoch, and so certainly wrong: no certificate
    /// can be valid at such a time, and every time-based judgement — a validity period, an expiry
    /// margin — then tells nothing. `Log::now` saturates at zero for such a clock, so the verdicts
    /// are checked with the validity problems set aside (`KeyboxVerdict::without_validity`), as
    /// the persisted keys are when their chains read as not valid yet (`PersistedKey::is_unusable`),
    /// and only the key match, the revocation and the root count. A clock that is merely behind is
    /// not told apart from certificates that are genuinely not valid yet, and is not set aside
    /// for: an offered keybox would then replace a working one by claiming the clock is wrong.
    fn warn_wrong_clock(&mut self) -> bool {
        let wrong = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).is_err();
        if wrong {
            self.log.warning("the device clock is before the Unix epoch, so the validity of the certificates is not judged; the key match, the revocation and the root still are");
        }
        wrong
    }

    /// The verdict of `document` at `now`, with the validity problems set aside when the device
    /// clock is before the Unix epoch (`wrong_clock`, `Engine::warn_wrong_clock`).
    fn verdict(verifier: &Verifier, document: &KeyboxDocument, now: Time, wrong_clock: bool) -> KeyboxVerdict {
        let verdict = verifier.check(document, now);
        if wrong_clock { verdict.without_validity() } else { verdict }
    }

    fn text(bytes: &[u8], what: &str) -> Result<String, ReplayError> {
        String::from_utf8(bytes.to_vec()).map_err(|_| ReplayError::Rejected(vec![format!("the {what} is not UTF-8 text")]))
    }

    /// The verifier of keyboxes, with the certificate status list of `status_json` or else the
    /// copy `apply` saved (`key_status_list`): the application may have none to give when the
    /// list cannot be downloaded, and a keybox must not then look unrevoked when the engine knows
    /// better. Without either, revocation is not checked and the engine says so.
    fn verifier(&mut self, status_json: Option<&str>) -> Verifier {
        Verifier::new(self.key_status_list(status_json))
    }

    /// The certificate status list of `status_json`; `None` without one, or with a warning
    /// when it is invalid.
    fn status_list(&mut self, status_json: Option<&str>) -> Option<StatusList> {
        status_json.and_then(|json| match StatusList::parse(json) {
            Ok(list) => Some(list),
            Err(error) => {
                self.log.warning(format!("the certificate status list is invalid and is ignored: {error}"));
                None
            }
        })
    }

    /// The certificate status list that persisted keys are judged with: `status_json`, or else
    /// the copy `apply` saved (`Store::status_list`), so that the boot hook, which is given none,
    /// judges as the application does. A copy may miss later revocations, which only keeps keys.
    /// An invalid `status_json` falls back to the copy as well.
    fn key_status_list(&mut self, status_json: Option<&str>) -> Option<StatusList> {
        self.status_list(status_json).or_else(|| {
            let saved = self.store.status_list();
            self.status_list(saved.as_deref())
        })
    }

    /// Reads a keybox. With `lenient`, the keys of one that is not well-formed XML are recovered
    /// from its PEM blocks (`KeyboxDocument::read`); otherwise it must be a well-formed keybox
    /// (`KeyboxDocument::parse`), and a damaged document is an error.
    ///
    /// Recovery is a concession to one known mirror that serves broken markup, not a general
    /// one. A keybox offered by any other source is read strictly, so a source that serves a
    /// damaged document is declined and the next source tried, rather than silently salvaged.
    /// The keybox the engine itself installed is read leniently (it writes a well-formed
    /// document, but another tool may have overwritten it with a broken one that `repair_keybox`
    /// then rewrites).
    pub fn read_keybox(bytes: &[u8], lenient: bool) -> Result<KeyboxDocument, ReplayError> {
        let text = Engine::text(bytes, "keybox")?;
        Ok(if lenient { KeyboxDocument::read(&text)? } else { KeyboxDocument::parse(&text)? })
    }

    /// Checks a keybox without installing it. `lenient` is passed to `read_keybox`: it is set
    /// only for the installed keybox and the one mirror known to serve broken markup.
    pub fn inspect_keybox(&mut self, bytes: &[u8], status_json: Option<&str>, lenient: bool) -> Result<KeyboxVerdict, ReplayError> {
        let document = Engine::read_keybox(bytes, lenient)?;
        let wrong_clock = self.warn_wrong_clock();
        Ok(Engine::verdict(&self.verifier(status_json), &document, Engine::now(), wrong_clock))
    }

    pub fn inspect_fingerprint(&mut self, bytes: &[u8]) -> Result<FingerprintReport, ReplayError> {
        Ok(Fingerprint::read(&Engine::text(bytes, "fingerprint")?)?.report(Engine::now().seconds))
    }

    /// Installs a keybox after checking it: it must be read (`KeyboxDocument::read`) and have at
    /// least one key whose private key matches its certificate (`KeyboxVerdict::is_installable`). With
    /// `KeyboxPolicy::NoDowngrade`, a keybox that ranks below the installed one is declined and
    /// the installed one kept; with `KeyboxPolicy::WhenNeeded`, also while the installed one
    /// stays usable beyond the margin.
    ///
    /// What is written is never the offered text itself but its keys written again as a
    /// well-formed keybox (`KeyboxDocument::render`), with only the usable keys when there are
    /// any (`KeyboxVerdict::keys_to_write`). The keystore daemon then reads exactly the keys
    /// that were checked: none hidden by broken markup, and no revoked or untrusted key that it
    /// might prefer to a usable one. The keybox on disk is replaced atomically, and the one
    /// replaced is kept in the store.
    pub fn install_keybox(
        &mut self,
        bytes: &[u8],
        source: Option<String>,
        status_json: Option<&str>,
        policy: KeyboxPolicy,
        lenient: bool,
    ) -> Result<InstallReport, ReplayError> {
        // Held against a concurrent `apply`, whose repair of a malformed keybox would otherwise
        // write the old keys over the one installed here.
        let _lock = self.store.lock_apply()?;
        let document = Engine::read_keybox(bytes, lenient)?;
        let verifier = self.verifier(status_json);
        let now = Engine::now();
        let wrong_clock = self.warn_wrong_clock();
        let verdict = Engine::verdict(&verifier, &document, now, wrong_clock);
        if !verdict.is_installable() {
            return Err(ReplayError::Rejected(vec!["the keybox has no key whose private key matches its certificate".to_string()]));
        }
        if let Some(defect) = &verdict.defect {
            self.log.warning(format!("the keybox is not well-formed ({defect}); its keys were recovered and are written as a well-formed keybox"));
        }
        let path = self.config.keybox();
        let current = Files::read_optional(&path)?;
        if policy != KeyboxPolicy::Replace {
            let installed_document = current.as_deref().and_then(|bytes| Engine::read_keybox(bytes, true).ok());
            let installed = installed_document.as_ref().map(|document| Engine::verdict(&verifier, document, now, wrong_clock));
            let installed_later = match policy {
                KeyboxPolicy::WhenNeeded { margin_seconds } => installed_document
                    .as_ref()
                    .map(|document| Engine::verdict(&verifier, document, Time { seconds: now.seconds.saturating_add(margin_seconds) }, wrong_clock)),
                KeyboxPolicy::Replace | KeyboxPolicy::NoDowngrade => None,
            };
            let declined = policy.declines(&verdict, installed.as_ref(), installed_later.as_ref());
            match declined {
                Some(Declined::NotNeeded) => self.log.info("the installed keybox stays usable beyond the expiry margin, so it is kept"),
                Some(Declined::Worse) => self.log.warning(format!(
                    "the installed keybox is better than the offered one, which is kept out: {} of {} offered key(s) are usable",
                    verdict.usable_keys(),
                    verdict.keys.len()
                )),
                None => {}
            }
            if declined.is_some() {
                let sha256 = current.as_deref().map(Files::sha256).unwrap_or_default();
                return Ok(InstallReport { sha256, changed: false, verdict: Some(verdict), dropped_keys: 0, declined, fingerprint: None });
            }
        }
        let indices = verdict.keys_to_write();
        let mut index = 0;
        let written = document.retain_keys(|_| {
            let keep = indices.contains(&index);
            index += 1;
            keep
        });
        let dropped_keys = verdict.keys.len() - indices.len();
        let rendered = written.render();
        Files::create_directory(&self.layout.tricky_store(), KeystoreConfig::DIRECTORY_MODE)?;
        let sha256 = Files::sha256(rendered.as_bytes());
        let changed = current.as_deref() != Some(rendered.as_bytes());
        if changed {
            self.store.create()?;
            if let Some(previous) = &current {
                Files::write_atomic(&self.store.previous_keybox(), previous, Store::FILE_MODE)?;
            }
            Files::write_atomic(&path, rendered.as_bytes(), KeystoreConfig::KEYBOX_MODE)?;
            self.log.info(format!("installed a keybox: {} of {} key(s) usable now, {dropped_keys} left out", verdict.usable_keys(), verdict.keys.len()));
        }
        self.update_state(|state| {
            // The record describes the file as installed: the same bytes again leave the record
            // of the install that put them there, as `repair_keybox` changes only the hash of a
            // keybox it writes again. A missing record, or one of another file, is written.
            let kept = !changed && state.keybox.as_ref().is_some_and(|installed| installed.sha256 == sha256);
            if !kept {
                state.keybox = Some(InstalledFile { sha256: sha256.clone(), source, installed_at: Log::now() });
            }
        })?;
        Ok(InstallReport { sha256, changed, verdict: Some(verdict), dropped_keys, declined: None, fingerprint: None })
    }

    /// Writes the installed keybox again as a well-formed keybox when it is not well-formed XML
    /// (another tool put it there), so that the keystore daemon can read its keys. The daemon
    /// reads no key from such a file, so writing the recovered keys cannot leave it worse off;
    /// every recovered key is written, because without the status list no key is judged here.
    /// The original is kept in the store as the previous keybox. Returns whether the file was
    /// written.
    pub fn repair_keybox(&mut self) -> Result<bool, ReplayError> {
        let path = self.config.keybox();
        let Some(bytes) = Files::read_optional(&path)? else { return Ok(false) };
        let document = Engine::read_keybox(&bytes, true)?;
        let Some(defect) = &document.defect else { return Ok(false) };
        self.log.warning(format!("the installed keybox is not well-formed ({defect}); it is written again with the keys recovered from it"));
        let rendered = document.render();
        self.store.create()?;
        Files::write_atomic(&self.store.previous_keybox(), &bytes, Store::FILE_MODE)?;
        Files::write_atomic(&path, rendered.as_bytes(), KeystoreConfig::KEYBOX_MODE)?;
        let sha256 = Files::sha256(rendered.as_bytes());
        self.update_state(|state| {
            if let Some(installed) = &mut state.keybox {
                installed.sha256 = sha256;
            }
        })?;
        Ok(true)
    }

    /// Installs a fingerprint (`custom.pif.prop`, or `custom.pif.json` converted to it) after
    /// checking it has no problems. It is kept in the store in the prop format, and written with the spoof flags of `settings` and its security patch where
    /// PlayIntegrityFork and TEESimulator-RS read them.
    pub fn install_fingerprint(&mut self, bytes: &[u8], source: Option<String>, settings: &Settings) -> Result<InstallReport, ReplayError> {
        // Held against a concurrent `apply`, which would otherwise write the files of the
        // previous fingerprint over those written here.
        let _lock = self.store.lock_apply()?;
        let fingerprint = Fingerprint::read(&Engine::text(bytes, "fingerprint")?)?;
        let report = fingerprint.report(Engine::now().seconds);
        if !report.problems.is_empty() {
            return Err(ReplayError::Rejected(vec!["the fingerprint has problems (see the report)".to_string()]));
        }
        let rendered = fingerprint.file.render();
        let path = self.store.fingerprint();
        let changed = Files::read_optional(&path)?.as_deref() != Some(rendered.as_bytes());
        self.store.create()?;
        if changed {
            Files::write_atomic(&path, rendered.as_bytes(), Store::FILE_MODE)?;
        }
        self.write_integrity_fingerprint(&fingerprint.with_settings(&settings.spoof_flags(Engine::sdk()))?)?;
        if let Some(patch) = fingerprint.security_patch() {
            self.write_security_patch(patch)?;
        }
        let sha256 = Files::sha256(rendered.as_bytes());
        self.update_state(|state| {
            // As in `install_keybox`: the record describes the file as installed, and the same
            // bytes again leave the record of the install that put them there.
            let kept = !changed && state.fingerprint.as_ref().is_some_and(|installed| installed.sha256 == sha256);
            if !kept {
                state.fingerprint = Some(InstalledFile { sha256: sha256.clone(), source, installed_at: Log::now() });
            }
        })?;
        if changed {
            self.log.info(format!("installed a fingerprint of {}", report.fingerprint.as_deref().unwrap_or("an unknown build")));
        }
        Ok(InstallReport { sha256, changed, verdict: None, dropped_keys: 0, declined: None, fingerprint: Some(report) })
    }

    /// The installed fingerprint, if any.
    fn installed_fingerprint(&self) -> Result<Option<Fingerprint>, ReplayError> {
        Ok(Files::read_optional(&self.store.fingerprint())?.map(|bytes| Fingerprint::parse(&String::from_utf8_lossy(&bytes))))
    }

    /// Writes the fingerprint to the `custom.pif.prop` of the PlayIntegrityFork module, if it
    /// is installed and the file differs. Returns whether the module is installed.
    /// Writes `custom.pif.prop` into the installed PlayIntegrityFork module and into its update
    /// that waits for the next boot, if any. The update replaces the installed directory at that
    /// boot, and Magisk runs the early boot hook before it does so: a file written only into the
    /// installed directory would be lost with it, and the module would start with the fingerprint
    /// of its installation until the next repair.
    fn write_integrity_fingerprint(&mut self, fingerprint: &Fingerprint) -> Result<bool, ReplayError> {
        let Some(module) = Module::read(&self.layout, Component::Integrity.module_id()) else {
            self.log.warning("PlayIntegrityFork is not installed; its custom.pif.prop is not written");
            return Ok(false);
        };
        let contents = fingerprint.file.render();
        let mut directories = Vec::new();
        if module.installed {
            directories.push(self.config.custom_pif());
        }
        if module.update_pending {
            directories.push(module.next_directory(&self.layout).join(KeystoreConfig::CUSTOM_PIF));
        }
        for path in directories {
            Files::write_if_changed(&path, contents.as_bytes(), KeystoreConfig::CONFIG_MODE)?;
        }
        Ok(true)
    }

    fn write_security_patch(&mut self, patch: PatchDate) -> Result<(), ReplayError> {
        Files::create_directory(&self.layout.tricky_store(), KeystoreConfig::DIRECTORY_MODE)?;
        let contents = KeystoreConfig::security_patch_contents(patch);
        Files::write_if_changed(&self.config.security_patch(), contents.as_bytes(), KeystoreConfig::CONFIG_MODE).map(|_| ())
    }

    /// Builds `target.txt` from the installed packages and `settings`, and writes it when it
    /// differs from the file on disk. It needs a working package manager: a failure leaves
    /// `target.txt` as it is, rather than replacing it with a list that lacks the installed
    /// applications.
    pub fn build_targets(&mut self, settings: &Settings) -> Result<TargetList, ReplayError> {
        let (installed, third_party) = self.installed_packages()?;
        let list = TargetList::build(&installed, &third_party, settings);
        Files::create_directory(&self.layout.tricky_store(), KeystoreConfig::DIRECTORY_MODE)?;
        if Files::write_if_changed(&self.config.target(), list.render().as_bytes(), KeystoreConfig::CONFIG_MODE)? {
            self.log.info(format!("target.txt now lists {} package(s)", list.targets.len()));
        }
        Ok(list)
    }

    /// The installed packages and the third-party ones among them, of every user. Those of the
    /// system user must be listed (`PackageManager::installed`); each other user's are added when
    /// they can be listed, and a user that cannot be listed is skipped with a warning, so that
    /// another user or profile never makes the list shorter than that of the system user.
    fn installed_packages(&mut self) -> Result<(Vec<String>, Vec<String>), ReplayError> {
        let mut installed = PackageManager::installed()?;
        let mut third_party = PackageManager::third_party()?;
        let users = match PackageManager::users() {
            Ok(users) => users,
            Err(error) => {
                self.log.warning(format!("the users cannot be listed; only the packages of the system user are targets: {error}"));
                Vec::new()
            }
        };
        for user in users.into_iter().filter(|user| *user != 0) {
            match (PackageManager::installed_for(user), PackageManager::third_party_for(user)) {
                (Ok(packages), Ok(third)) => {
                    for (list, added) in [(&mut installed, packages), (&mut third_party, third)] {
                        for package in added {
                            if !list.contains(&package) {
                                list.push(package);
                            }
                        }
                    }
                }
                (Err(error), _) | (_, Err(error)) => self.log.warning(format!("the packages of user {user} cannot be listed and are left out: {error}")),
            }
        }
        Ok((installed, third_party))
    }

    /// The packages of `target.txt`, if it exists.
    pub fn targets(&self) -> Result<Option<TargetList>, ReplayError> {
        Ok(Files::read_optional(&self.config.target())?.map(|bytes| TargetList::parse(&String::from_utf8_lossy(&bytes))))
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

    /// The installed keybox, if any, read and checked.
    pub fn keybox_verdict(&mut self, status_json: Option<&str>) -> Result<Option<KeyboxVerdict>, ReplayError> {
        match Files::read_optional(&self.config.keybox())? {
            Some(bytes) => Ok(Some(self.inspect_keybox(&bytes, status_json, true)?)),
            None => Ok(None),
        }
    }

    /// The certificates that sign the first-level certificate of each key of the installed
    /// keybox: the signers that a persisted key's chain must match to be current.
    ///
    /// A keybox that cannot be read even leniently (not UTF-8, no key recoverable) gives no
    /// signers, as a missing one does: no key can be judged against it. It must not fail the
    /// caller, because `apply` and the boot hook would then stop half-way on every run, with
    /// the target list and the spoof flags written but nothing restarted and nothing recorded,
    /// for as long as such a file stays. `apply` and `status` warn of the unreadable keybox.
    fn keybox_signers(&self) -> Result<Vec<Vec<u8>>, ReplayError> {
        let Some(bytes) = Files::read_optional(&self.config.keybox())? else { return Ok(Vec::new()) };
        let Ok(document) = Engine::read_keybox(&bytes, true) else { return Ok(Vec::new()) };
        Ok(document.keys().filter_map(|key| key.certificates.first().map(|certificate| certificate.der.clone())).collect())
    }

    fn persisted_keys(&mut self) -> Result<Vec<PersistedKey>, ReplayError> {
        PersistedKey::list(&self.layout.tricky_store().join(PersistedKey::DIRECTORY), &mut self.log)
    }

    /// The patch that `security_patch.txt` sets for every application, when the file is in the
    /// form this engine writes (`KeystoreConfig::security_patch_of`). `None` when the file is
    /// missing or cannot be read: the patch is then not compared, and the keys are still
    /// compared by their signers.
    fn configured_patch(&self) -> Option<PatchDate> {
        let bytes = Files::read_optional(&self.config.security_patch()).ok()??;
        std::str::from_utf8(&bytes).ok().and_then(KeystoreConfig::security_patch_of)
    }

    /// The persisted keys that were attested with what is no longer configured, each with the
    /// reasons (`OutdatedReason`), its category (`KeyCategory`), and whether `removal` removes
    /// it in a repair:
    ///
    /// - every key whose chain was signed by a key that is not in the current keybox: its
    ///   attestation fails once the old keybox is revoked or expires. Whether that chain is
    ///   already unusable is judged at now, with `status` for revocation;
    /// - the key of the Play Integrity API (`KeyCategory::Integrity`) when it attests a security
    ///   patch other than the configured one (`configured_patch`): it contradicts the patch of the
    ///   spoofed build.
    ///
    /// The patch is compared for the integrity key only. Another key may hold what the user
    /// enrolled with it (a card for tap-and-pay, a passkey, a banking application's enrolment),
    /// which deleting it on every monthly patch would lose; and a genuine device keeps the patch
    /// of a key's generation in its certificate too, so an older patch alone is no fault.
    ///
    /// Without a keybox, no key is outdated: there is nothing to compare with, and a key made
    /// again would not be attested either.
    pub fn outdated_keys(&mut self, removal: &KeyRemovalSettings, status: Option<&StatusList>) -> Result<Vec<OutdatedKey>, ReplayError> {
        let signers = self.keybox_signers()?;
        if signers.is_empty() {
            return Ok(Vec::new());
        }
        let signers: Vec<&[u8]> = signers.iter().map(Vec::as_slice).collect();
        let patch = self.configured_patch();
        // Without the package list, the packages of a key come from its attestation alone.
        let packages = PackageList::read_from(&self.layout.packages_list()).unwrap_or_default();
        let anchors = TrustAnchors::google();
        let now = Engine::now();
        let mut outdated = Vec::new();
        for key in self.persisted_keys()? {
            let key_packages = key.packages(&packages);
            let category = KeyCategory::of(&key, &key_packages);
            let mut reasons = Vec::new();
            if key.is_signed_by_other(&signers) {
                let unusable = key.signer_problems(now, status, &anchors).is_some_and(|problems| PersistedKey::is_unusable(&problems));
                reasons.push(OutdatedReason::OldKeybox { unusable });
            }
            if category == KeyCategory::Integrity
                && let (Some(patch), Some(description)) = (patch, key.key_description())
                && patch.differs_from_attested(&description)
            {
                reasons.push(OutdatedReason::OldPatch);
            }
            if reasons.is_empty() {
                continue;
            }
            let removed_by_repair = OutdatedKey::is_removed_by(category, &reasons, removal);
            outdated.push(OutdatedKey { key, category, packages: key_packages, reasons, removed_by_repair });
        }
        Ok(outdated)
    }

    /// The outdated persisted keys judged by `settings`, with `status_json` or the copy of the
    /// certificate status list that `apply` saved.
    pub fn outdated_keys_of(&mut self, settings: &Settings, status_json: Option<&str>) -> Result<Vec<OutdatedKey>, ReplayError> {
        let status = self.key_status_list(status_json);
        self.outdated_keys(&settings.key_removal, status.as_ref())
    }

    /// The outdated persisted keys that a repair with `removal` removes: the stale keys.
    pub fn stale_keys(&mut self, removal: &KeyRemovalSettings, status: Option<&StatusList>) -> Result<Vec<OutdatedKey>, ReplayError> {
        Ok(self.outdated_keys(removal, status)?.into_iter().filter(|key| key.removed_by_repair).collect())
    }

    /// The target list that the removal of a stale key judges with, or `None` when `target.txt`
    /// cannot be read. A list that cannot be read is not a list without targets: the removal goes
    /// on — a key whose application cannot be told a target has its file removed alone, as the
    /// only repair possible — but the warning says so, because the key of the device under the
    /// alias is then kept, and the next `apply` tries again.
    fn stale_key_targets(&mut self) -> Option<TargetList> {
        match self.targets() {
            Ok(targets) => targets,
            Err(error) => {
                self.log.warning(format!(
                    "target.txt cannot be read, so no package counts as a target and the keys of the device under the aliases are kept: {error}"
                ));
                None
            }
        }
    }

    /// Removes the stale persisted keys (`stale_keys`), so that each application makes its key
    /// again, attested with the current keybox and patch. Returns how many were removed, how
    /// many were kept because the keystore could not delete them, and how many outdated keys
    /// `removal` keeps.
    ///
    /// A key is deleted through the keystore, as the application that owns it, until the
    /// keystore has no key under its alias: TEESimulator-RS answers for its own key, and the
    /// device's keystore for a key of its own under the same alias. Such a device key is left
    /// over from a time when TEESimulator-RS did not generate the application's keys (it was not
    /// a target, or not in `Generate` mode). Removing only the persisted file would make it the
    /// application's key again, and TEESimulator-RS serves it unpatched to a `Generate` target,
    /// with the device's own root of trust: an unlocked or self-signed boot fails attestation
    /// until the application happens to make a new key.
    ///
    /// Only a key that TEESimulator-RS hides is deleted: while its module is not active, or the
    /// application is not a target, a device key under the alias is the application's own key,
    /// in use, and the persisted file is inert, so the file alone is removed. When the keystore cannot delete the alias (the
    /// client fails, keystore2 cannot be reached, the engine cannot run the client as the
    /// application), the key is kept for the next `apply`, and the status keeps reporting it as
    /// stale. When the device has no keystore client, or the alias cannot be given to it exactly,
    /// the file alone is removed, as the only repair possible, and a warning says so.
    pub fn remove_stale_keys(&mut self, removal: &KeyRemovalSettings, status: Option<&StatusList>) -> Result<(usize, usize, usize), ReplayError> {
        let keystore = DeviceKeystore::new(self.layout.keystore_client());
        let targets = self.stale_key_targets();
        let (mut removed, mut kept, mut left) = (0, 0, 0);
        for outdated in self.outdated_keys(removal, status)? {
            if !outdated.removed_by_repair {
                left += 1;
            } else if self.remove_stale_key(&keystore, &outdated, targets.as_ref())? {
                removed += 1;
            } else {
                kept += 1;
            }
        }
        if left > 0 {
            self.log.info(format!("kept {left} outdated persisted key(s), as the settings say; they can be removed one by one"));
        }
        Ok((removed, kept, left))
    }

    /// Removes the outdated persisted keys of the user `uid` under `alias`, whatever the settings
    /// keep, as `remove_stale_keys` removes a key: the user chose to lose what was enrolled with
    /// them. A key that is not outdated is never removed: it is current, and removing it would
    /// lose its enrolment for nothing. `alias` is compared with the alias as it is reported, so
    /// a key whose alias is not read exactly can be removed too; its file alone is removed, as a
    /// repair does. Returns how many were removed and how many were kept because the keystore
    /// could not delete them; no such key is an error. It holds the lock of `apply`, so that the
    /// two never delete under one alias at once.
    pub fn remove_key(&mut self, uid: u32, alias: &str, status_json: Option<&str>) -> Result<(usize, usize), ReplayError> {
        let _lock = self.store.lock_apply()?;
        let status = self.key_status_list(status_json);
        let matching: Vec<OutdatedKey> = self
            .outdated_keys(&KeyRemovalSettings::default(), status.as_ref())?
            .into_iter()
            .filter(|outdated| outdated.key.uid == uid && outdated.key.alias == alias)
            .collect();
        if matching.is_empty() {
            return Err(ReplayError::Rejected(vec![format!("uid {uid} has no outdated persisted key under the alias \"{alias}\"")]));
        }
        let keystore = DeviceKeystore::new(self.layout.keystore_client());
        let targets = self.stale_key_targets();
        let (mut removed, mut kept) = (0, 0);
        for outdated in matching {
            if self.remove_stale_key(&keystore, &outdated, targets.as_ref())? {
                removed += 1;
            } else {
                kept += 1;
            }
        }
        Ok((removed, kept))
    }

    /// Removes one stale persisted key (see `Engine::remove_stale_keys`). Returns whether it was
    /// removed.
    ///
    /// The device's key under the alias is deleted only while TEESimulator-RS hides it: the
    /// module is active and a package of the key is a target of `targets` (`target.txt`). For a
    /// package that is not a target, TEESimulator-RS passes the deletion to keystore2, and the
    /// device's key under the alias is the application's own key, in use; so the file alone is
    /// removed. Without a target list, no package is a target.
    fn remove_stale_key(&mut self, keystore: &DeviceKeystore, outdated: &OutdatedKey, targets: Option<&TargetList>) -> Result<bool, ReplayError> {
        let key = &outdated.key;
        let name = format!("uid {} ({})", key.uid, key.alias);
        // A module that waits for the next boot in `modules_update` does not run yet.
        let active = Module::read(&self.layout, Component::Keystore.module_id()).is_some_and(|module| module.installed && module.is_active());
        if !active {
            if !self.remove_key_file(&key.path, &name) {
                return Ok(false);
            }
            self.log.info(format!(
                "removed a stale persisted key of {name}; {} is not active, so a key of the device's keystore under that alias is the application's own and is left alone",
                Component::Keystore.module_name()
            ));
            return Ok(true);
        }
        let target = targets.is_some_and(|list| list.packages().any(|package| outdated.packages.iter().any(|name| name == package)));
        if !target {
            if !self.remove_key_file(&key.path, &name) {
                return Ok(false);
            }
            self.log.info(format!(
                "removed a stale persisted key of {name}; its application is not a target, so a key of the device's keystore under that alias is the application's own and is left alone"
            ));
            return Ok(true);
        }
        let unreachable = if !keystore.is_available() {
            Some(format!("{} does not exist", self.layout.device_path(&keystore.client).display()))
        } else if !key.alias_exact {
            Some("its alias cannot be read exactly".to_string())
        } else if !key.alias.is_ascii() {
            // The client reads the alias with `GetSwitchValueASCII`, which gives an empty
            // string for any other text.
            Some("the keystore client takes only ASCII aliases".to_string())
        } else {
            None
        };
        if let Some(reason) = unreachable {
            if !self.remove_key_file(&key.path, &name) {
                return Ok(false);
            }
            self.log.warning(format!(
                "removed a stale persisted key of {name}; {reason}, so a key of the device's keystore under that alias, if there is one, is not deleted and becomes the application's key"
            ));
            return Ok(true);
        }
        let mut deleted = 0;
        let mut cleared = false;
        while deleted < Engine::STALE_KEY_DELETIONS {
            // An application's group is its user: Android gives each one a group of the same
            // number.
            match keystore.delete(key.uid, key.uid, &key.alias) {
                Ok(KeyDeletion::Deleted) => deleted += 1,
                Ok(KeyDeletion::NotFound) => {
                    cleared = true;
                    break;
                }
                Err(error) if deleted == 0 => {
                    self.log.warning(format!("kept a stale persisted key of {name} for a later repair: the keystore cannot delete it: {error}"));
                    return Ok(false);
                }
                // TEESimulator-RS has already deleted its key and the file with it: there is no
                // stale key left to keep, only a device key that may now be the application's.
                Err(error) => {
                    if !self.remove_key_file(&key.path, &name) {
                        return Ok(false);
                    }
                    self.log.warning(format!(
                        "removed a stale persisted key of {name}, but the keystore failed after deleting {deleted} key(s) under that alias, so a key of the device's keystore under it may remain and become the application's key: {error}"
                    ));
                    return Ok(true);
                }
            }
        }
        if !self.remove_key_file(&key.path, &name) {
            return Ok(false);
        }
        if cleared {
            self.log.info(format!("removed a stale persisted key of {name}: the keystore deleted {deleted} key(s) under that alias"));
        } else {
            self.log.warning(format!(
                "removed a stale persisted key of {name}: the keystore deleted {deleted} key(s) under that alias without running out of them; the application seems to make its key again"
            ));
        }
        Ok(true)
    }

    /// Removes the file of a stale persisted key (`name` for the log). A file that cannot be
    /// removed is warned about and the key counts as kept, so that one file (immutable, on a file
    /// system that turned read-only) does not stop the repair of the others, nor the rest of
    /// `apply`; the next `apply` tries again.
    fn remove_key_file(&mut self, path: &Path, name: &str) -> bool {
        match Files::remove(path) {
            Ok(_) => true,
            Err(error) => {
                self.log.warning(format!("kept a stale persisted key of {name} for a later repair: its file cannot be removed: {error}"));
                false
            }
        }
    }

    /// Restarts the keystore daemon so it reloads the keybox and the persisted keys, then asks
    /// Play services and the Play Store to re-evaluate by ending their processes; with
    /// `end_background`, every background application as well (`refresh_play`).
    pub fn restart(&mut self, end_background: bool) -> Result<bool, ReplayError> {
        let daemon = KeystoreDaemon::new(&self.layout);
        let restarted = if daemon.state()?.is_running() {
            daemon.restart(&mut self.log)?;
            true
        } else {
            self.log.warning("the keystore daemon is not running; not restarting it");
            false
        };
        self.refresh_play(end_background);
        Ok(restarted)
    }

    /// Ends the DroidGuard and Play Store processes so they re-evaluate Play Integrity, and
    /// with `end_background` every background application, so that the other targets ask for
    /// their keys again. The system restarts them; a failure to end one is logged, not fatal.
    pub fn refresh_play(&mut self, end_background: bool) {
        // A process table that cannot be listed is reported, not taken for an empty one: with an
        // empty table nothing would be ended, and the refresh would silently do nothing.
        match android::ProcessTable::list() {
            Ok(processes) => {
                for name in REFRESH_PROCESSES {
                    for process in processes.iter().filter(|process| process.name == name) {
                        if let Err(error) = process.kill() {
                            self.log.warning(format!("cannot end {name} ({}): {error}", process.pid));
                        }
                    }
                }
            }
            Err(error) => self.log.warning(format!("the processes cannot be listed, so the Play processes are not ended: {error}")),
        }
        if end_background && let Err(error) = ActivityManager::kill_background() {
            self.log.warning(format!("cannot end the background processes: {error}"));
        }
    }

    /// Re-applies the configuration without fetching anything: saves `settings` for the boot
    /// hook (except at boot, which applies the saved ones), rebuilds `target.txt`, re-applies the
    /// spoof flags and the security patch from the installed fingerprint, writes the installed
    /// keybox again when it is not well-formed (`repair_keybox`), removes the stale persisted
    /// keys that the settings allow (`remove_stale_keys`, judged with `status_json` or the copy
    /// saved last), and restarts as `mode` says. This is what keeps the verdict from drifting
    /// after the modules' own scripts run. A valid `status_json` is saved for the boot hook.
    pub fn apply(&mut self, settings: &Settings, mode: ApplyMode, status_json: Option<&str>) -> Result<ApplyReport, ReplayError> {
        let _lock = self.store.lock_apply()?;
        if mode != ApplyMode::EarlyBoot {
            self.store.save_settings(settings)?;
        }
        let status = self.key_status_list(status_json);
        if let Some(json) = status_json
            && StatusList::parse(json).is_ok()
        {
            self.store.save_status_list(json)?;
        }
        let rebuilt = if mode == ApplyMode::EarlyBoot {
            None
        } else {
            match self.build_targets(settings) {
                Ok(list) => Some(list),
                Err(error) => {
                    self.log.warning(format!("target.txt is kept as it is: {error}"));
                    None
                }
            }
        };
        let targets_rebuilt = rebuilt.is_some();
        let targets = match rebuilt {
            Some(list) => list.targets.len(),
            // The count is only reported: a list that cannot be read must not stop the repair.
            None => match self.targets() {
                Ok(list) => list.map_or(0, |list| list.targets.len()),
                Err(error) => {
                    self.log.warning(format!("target.txt cannot be read: {error}"));
                    0
                }
            },
        };
        let spoof = settings.spoof_flags(Engine::sdk());
        let mut security_patch = None;
        if let Some(fingerprint) = self.installed_fingerprint()? {
            self.write_integrity_fingerprint(&fingerprint.with_settings(&spoof)?)?;
            if let Some(patch) = fingerprint.security_patch() {
                self.write_security_patch(patch)?;
                security_patch = Some(patch.to_string());
            }
        } else {
            self.log.warning("no fingerprint is installed; the spoof flags are not written");
        }
        let keybox_repaired = match self.repair_keybox() {
            Ok(repaired) => repaired,
            Err(error) => {
                self.log.warning(format!("the installed keybox cannot be read and is kept as it is: {error}"));
                false
            }
        };
        // Persisted keys that cannot be listed (the directory cannot be read) are not judged, as an
        // unreadable keybox is not: the configuration above is in place, and the next `apply`
        // tries again.
        let (stale_keys_removed, stale_keys_kept, outdated_keys_kept) = match self.remove_stale_keys(&settings.key_removal, status.as_ref()) {
            Ok(counts) => counts,
            Err(error) => {
                self.log.warning(format!("the persisted keys cannot be judged and are kept as they are: {error}"));
                (0, 0, 0)
            }
        };
        let daemon_restarted = if mode == ApplyMode::Restart { self.restart(settings.end_background_applications)? } else { false };
        self.update_state(|state| state.applied_at = Some(Log::now()))?;
        Ok(ApplyReport {
            targets,
            targets_rebuilt,
            security_patch,
            spoof: spoof.values.iter().map(|(flag, value)| (flag.key().to_string(), *value)).collect(),
            stale_keys_removed,
            stale_keys_kept,
            outdated_keys_kept,
            keybox_repaired,
            daemon_restarted,
        })
    }

    /// Runs at boot from the boot hook: applies the saved settings in `ApplyMode::EarlyBoot`.
    /// When `package` (the application) is uninstalled, the hook removes itself instead, so
    /// that nothing of the application keeps running at boot.
    pub fn boot(&mut self, package: &str) -> Result<BootReport, ReplayError> {
        Engine::require_root()?;
        if !Engine::is_package_present(&self.layout, package) {
            self.log.warning(format!("{package} seems to be uninstalled; the boot hook removes itself"));
            BootHook::remove(&self.layout)?;
            return Ok(BootReport::Uninstalled);
        }
        let settings = self.store.settings()?;
        let report = self.apply(&settings, ApplyMode::EarlyBoot, None)?;
        self.update_state(|state| state.booted_at = Some(Log::now()))?;
        Ok(BootReport::Applied { report })
    }

    /// Whether `package` is installed, as the package list of the previous boot
    /// (`/data/system/packages.list`) shows before the framework starts. The package manager
    /// rewrites the list as soon as a package is installed or removed, and it covers adopted
    /// storage, which is not mounted yet at boot. A list that cannot be read counts as holding
    /// the package, so that the hook never removes itself only because it cannot look.
    pub fn is_package_present(layout: &Layout, package: &str) -> bool {
        match PackageList::read_from(&layout.packages_list()) {
            Ok(packages) => PackageList::app_id_of(&packages, package).is_some(),
            Err(_) => true,
        }
    }

    /// Installs a module zip of `component` with the root manager. The module takes effect at
    /// the next boot.
    pub fn install_module(&mut self, component: Component, zip: &OsStr) -> Result<String, ReplayError> {
        let manager = RootManager::single(&self.layout)?;
        self.log.info(format!("installing {} with {manager:?}", component.module_name()));
        manager.install_module(&self.layout, zip)
    }

    /// Disables the active conflicting modules (`Conflicts::disable`); they stop running at the
    /// next boot. Returns them as they are afterwards.
    pub fn disable_conflicts(&mut self) -> Result<Vec<Module>, ReplayError> {
        let disabled = Conflicts::disable(&self.layout)?;
        for module in &disabled {
            self.log.info(format!("disabled the conflicting module {} from the next boot", module.id));
        }
        Ok(disabled)
    }

    /// Installs the boot hook for `package`, with a copy of the running engine. With `watch`,
    /// the hook also starts the package watcher at every boot, and the watcher is started now
    /// when it does not run, so that it works without a reboot.
    pub fn install_hook(&mut self, package: &str, watch: bool) -> Result<BootHook, ReplayError> {
        let executable = std::env::current_exe().map_err(|error| ReplayError::io("find the engine executable", error))?;
        let hook = BootHook::install(&self.layout, &executable, package, watch)?;
        if watch && hook.is_installed() && PackageWatcher::new(&self.layout).start(package)? {
            self.log.info("started the package watcher");
            return Ok(BootHook::current(&self.layout));
        }
        Ok(hook)
    }

    /// Runs the package watcher (`PackageWatcher`) for the application `package` until the
    /// application is uninstalled or the boot hook is removed: once the system has booted, it
    /// rebuilds `target.txt` with the saved settings, then again after every change of the
    /// package list. A round that fails — a rebuild, the watch of the package list, or the
    /// removal of the hook — is logged and the watcher goes on; when the watch ends, because
    /// its directory was removed or moved, the watcher starts it again. The next change, or the
    /// next refresh of the application, tries again.
    pub fn watch(&mut self, package: &str, watcher: &PackageWatcher) -> Result<WatchReport, ReplayError> {
        Engine::require_root()?;
        let Some(_lock) = watcher.lock()? else {
            return Ok(WatchReport::AlreadyRunning { pid: watcher.running() });
        };
        watcher.detach();
        while !android::SystemProperty::is_boot_completed() {
            std::thread::sleep(watcher.boot_poll);
        }
        let list = self.layout.packages_list();
        loop {
            // The watch is started again after it ended, because without one no change of the
            // package list is seen at all and `target.txt` would stay as it is until the next
            // boot. The pause keeps the watcher from trying without end while it stays broken.
            let mut watch = loop {
                match android::FileWatch::new(&list) {
                    Ok(watch) => break watch,
                    Err(error) => {
                        self.log.warning(format!(
                            "cannot watch {} for installed and removed applications; the watcher goes on and tries again: {error}",
                            self.layout.device_path(&list).display()
                        ));
                        // The lines were written to the log file; keeping them would grow without bound.
                        self.log.lines.clear();
                        std::thread::sleep(watcher.settle);
                    }
                }
            };
            self.log.info(format!("watching {} for installed and removed applications", self.layout.device_path(&list).display()));
            loop {
                match self.watch_step(package) {
                    Ok(Some(report)) => return Ok(report),
                    Ok(None) => {}
                    Err(error) => self.log.warning(format!("one round of the package watcher failed; the watcher goes on: {error}")),
                }
                // The lines were written to the log file; keeping them would grow without bound.
                self.log.lines.clear();
                if let Err(error) = watch.wait() {
                    self.log
                        .warning(format!("the watch of {} ended; the watcher goes on and watches it again: {error}", self.layout.device_path(&list).display()));
                    std::thread::sleep(watcher.settle);
                    break;
                }
                std::thread::sleep(watcher.settle);
                if let Err(error) = watch.take_pending() {
                    self.log
                        .warning(format!("the pending events of {} cannot be read and count as no change: {error}", self.layout.device_path(&list).display()));
                }
            }
        }
    }

    /// One round of the package watcher: ends it when the application was uninstalled (removing
    /// the boot hook) or the boot hook removed, and rebuilds `target.txt` otherwise.
    ///
    /// While the system runs, `packages.list` also leaves out applications whose storage is
    /// unmounted (an ejected adopted card), so an absence there is confirmed with the package
    /// manager before the hook is removed; when the package manager cannot answer, nothing is
    /// removed.
    fn watch_step(&mut self, package: &str) -> Result<Option<WatchReport>, ReplayError> {
        if !Engine::is_package_present(&self.layout, package)
            && PackageManager::installed().is_ok_and(|installed| !installed.iter().any(|name| name == package))
        {
            self.log.warning(format!("{package} is uninstalled; the boot hook removes itself"));
            BootHook::remove(&self.layout)?;
            return Ok(Some(WatchReport::Uninstalled));
        }
        if !BootHook::current(&self.layout).watches {
            self.log.info("the service script of the boot hook was removed; the package watcher ends");
            return Ok(Some(WatchReport::Stopped));
        }
        let _lock = self.store.lock_apply()?;
        match self.store.settings() {
            Ok(settings) => {
                if let Err(error) = self.build_targets(&settings) {
                    self.log.warning(format!("target.txt is kept as it is: {error}"));
                }
            }
            Err(error) => self.log.warning(format!("the saved settings cannot be read; target.txt is kept as it is: {error}")),
        }
        Ok(None)
    }

    pub fn remove_hook(&mut self) -> Result<BootHook, ReplayError> {
        BootHook::remove(&self.layout)
    }

    /// Reads the whole state of the device. Parts that cannot be read are logged and left
    /// empty, so that one broken file does not hide everything else.
    pub fn status(&mut self, status_json: Option<&str>) -> Result<StatusReport, ReplayError> {
        let root_managers = RootManager::installed(&self.layout);
        let zygisk = root_managers.first().map(|manager| manager.zygisk(&self.layout));
        let components: Vec<ComponentState> = Component::ALL.iter().map(|component| component.state(&self.layout)).collect();
        let conflicts = Conflicts::active(&self.layout);
        let keybox = self.keybox_verdict(status_json).unwrap_or_else(|error| {
            self.log.warning(format!("the installed keybox cannot be read: {error}"));
            None
        });
        let now = Engine::now().seconds;
        let fingerprint = self.readable(self.installed_fingerprint(), "the installed fingerprint").map(|fingerprint| fingerprint.report(now));
        let integrity = self
            .readable(Files::read_optional(&self.config.custom_pif()), "custom.pif.prop")
            .map(|bytes| Fingerprint::parse(&String::from_utf8_lossy(&bytes)).report(now));
        let security_patch = self
            .readable(Files::read_optional(&self.config.security_patch()), "security_patch.txt")
            .map(|bytes| String::from_utf8_lossy(&bytes).trim().to_string());
        let targets = self.readable(self.targets(), "target.txt");
        let persisted_keys = match self.persisted_keys() {
            Ok(keys) => keys.len(),
            Err(error) => {
                self.log.warning(format!("the persisted keys cannot be listed: {error}"));
                0
            }
        };
        let daemon = match KeystoreDaemon::new(&self.layout).state() {
            Ok(daemon) => daemon,
            Err(error) => {
                self.log.warning(format!("the keystore daemon cannot be checked: {error}"));
                DaemonState::default()
            }
        };
        let boot_hook = BootHook::current(&self.layout);
        let state = self.store.state(&mut self.log);
        let settings = self.store.settings().unwrap_or_else(|error| {
            self.log.warning(format!("the saved settings cannot be read: {error}"));
            Settings::default()
        });
        let key_status = self.key_status_list(status_json);
        let outdated_keys = match self.outdated_keys(&settings.key_removal, key_status.as_ref()) {
            Ok(keys) => keys,
            Err(error) => {
                self.log.warning(format!("the outdated persisted keys cannot be judged: {error}"));
                Vec::new()
            }
        };
        let spoof = settings.spoof_flags(Engine::sdk()).values.iter().map(|(flag, value)| (flag.key().to_string(), *value)).collect();
        let missing_capabilities = Engine::missing_capabilities().unwrap_or_default().iter().map(Capability::to_string).collect();
        let strong_ready = components.iter().all(ComponentState::is_ready)
            && conflicts.is_empty()
            && keybox.as_ref().is_some_and(KeyboxVerdict::is_strong_capable)
            && fingerprint.as_ref().is_some_and(|report| report.problems.is_empty())
            && zygisk.as_ref().is_some_and(Zygisk::available);
        Ok(StatusReport {
            engine_version: env!("CARGO_PKG_VERSION").to_string(),
            first_api_level: Engine::first_api_level(),
            root_managers,
            zygisk,
            components,
            conflicts,
            keybox,
            keybox_installed: state.keybox,
            fingerprint,
            fingerprint_installed: state.fingerprint,
            integrity,
            spoof,
            security_patch,
            targets,
            persisted_keys,
            outdated_keys,
            daemon,
            boot_hook,
            applied_at: state.applied_at,
            booted_at: state.booted_at,
            settings,
            missing_capabilities,
            strong_ready,
        })
    }

    /// The value of `result`, or `None` with a warning naming `what` when it could not be read.
    fn readable<T>(&mut self, result: Result<Option<T>, ReplayError>, what: &str) -> Option<T> {
        result.unwrap_or_else(|error| {
            self.log.warning(format!("{what} cannot be read: {error}"));
            None
        })
    }

    fn update_state(&mut self, change: impl FnOnce(&mut State)) -> Result<(), ReplayError> {
        let mut state = self.store.state(&mut self.log);
        change(&mut state);
        self.store.save(&state)
    }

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

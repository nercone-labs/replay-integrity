use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::{Files, Layout, Log, ReplayError, Settings};

/// A file the engine installed: what it was, where it came from and when. The record describes
/// the file as installed: an install of the bytes that are already there keeps the record of the
/// install that put them there, so the source and the time name the install that produced the
/// file, not a later run over the same bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstalledFile {
    pub sha256: String,
    /// What the application said the file came from, such as a URL.
    pub source: Option<String>,
    /// Seconds since the Unix epoch.
    pub installed_at: u64,
}

/// What the engine remembers between commands.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct State {
    pub keybox: Option<InstalledFile>,
    pub fingerprint: Option<InstalledFile>,
    /// When `apply` last ran, in seconds since the Unix epoch.
    pub applied_at: Option<u64>,
    /// When the boot hook last ran `boot`, in seconds since the Unix epoch.
    pub booted_at: Option<u64>,
}

/// `Store::APPLY_LOCK`, held until it is dropped: the proof, for the operations that take one,
/// that their caller holds the lock while they read the settings and write the configuration.
#[derive(Debug)]
pub struct ApplyLock {
    file: std::fs::File,
}

impl ApplyLock {
    /// The open lock file.
    pub fn file(&self) -> &std::fs::File {
        &self.file
    }
}

/// The directory of the engine, `/data/adb/replay-integrity`, readable by root only:
/// `state.json`, the settings applied last (`settings.json`), the installed fingerprint
/// (`fingerprint.prop`), the keybox replaced last (`previous-keybox.xml`), the certificate
/// status list applied last (`status.json`), the log, the copy
/// of the engine that the boot hook runs (`replay-integrity`), and the lock of the package watcher
/// (`watch.lock`).
pub struct Store {
    pub directory: PathBuf,
}

impl Store {
    pub const DIRECTORY_MODE: u32 = 0o700;
    pub const FILE_MODE: u32 = 0o600;
    pub const STATE: &'static str = "state.json";
    pub const PREVIOUS_KEYBOX: &'static str = "previous-keybox.xml";
    pub const LOG: &'static str = "replay.log";
    pub const SETTINGS: &'static str = "settings.json";
    /// The certificate status list `apply` was given last (`Store::status_list`).
    pub const STATUS_LIST: &'static str = "status.json";
    /// The file the engine keeps the installed fingerprint in (`Store::fingerprint`).
    pub const FINGERPRINT: &'static str = "fingerprint.prop";
    pub const EXECUTABLE: &'static str = "replay-integrity";
    /// The names earlier versions gave the copy of the engine, removed once the boot hook runs
    /// the copy named `EXECUTABLE`.
    pub const LEGACY_EXECUTABLES: [&'static str; 1] = ["replay"];
    pub const EXECUTABLE_MODE: u32 = 0o700;
    /// The lock that `apply` and the package watcher hold while they read the settings and
    /// write the configuration, so that neither writes from settings the other replaced.
    pub const APPLY_LOCK: &'static str = "apply.lock";

    pub fn new(layout: &Layout) -> Store {
        Store { directory: layout.store() }
    }

    pub fn create(&self) -> Result<(), ReplayError> {
        Files::create_directory(&self.directory, Store::DIRECTORY_MODE)
    }

    pub fn log(&self) -> Log {
        Log::new(self.directory.is_dir().then(|| self.directory.join(Store::LOG)))
    }

    /// The remembered state. A missing or unreadable state is the empty state: it only
    /// describes earlier installations, and losing it loses no configuration.
    pub fn state(&self, log: &mut Log) -> State {
        let path = self.directory.join(Store::STATE);
        match Files::read_optional(&path) {
            Ok(Some(bytes)) => serde_json::from_slice(&bytes).unwrap_or_else(|error| {
                log.warning(format!("{} is invalid and is ignored: {error}", path.display()));
                State::default()
            }),
            Ok(None) => State::default(),
            Err(error) => {
                log.warning(format!("{error}; the state is ignored"));
                State::default()
            }
        }
    }

    pub fn save(&self, state: &State) -> Result<(), ReplayError> {
        self.create()?;
        let json = serde_json::to_vec_pretty(state).map_err(|error| ReplayError::io("serialize the state", std::io::Error::other(error)))?;
        Files::write_atomic(&self.directory.join(Store::STATE), &json, Store::FILE_MODE)
    }

    /// The settings `apply` saved, or the defaults when none were saved. Saved settings that
    /// cannot be read are an error: applying the defaults instead would silently undo the
    /// user's choices.
    pub fn settings(&self) -> Result<Settings, ReplayError> {
        match Files::read_optional(&self.directory.join(Store::SETTINGS))? {
            Some(bytes) => Settings::parse(&bytes),
            None => Ok(Settings::default()),
        }
    }

    pub fn save_settings(&self, settings: &Settings) -> Result<(), ReplayError> {
        self.create()?;
        let json = serde_json::to_vec_pretty(settings).map_err(|error| ReplayError::io("serialize the settings", std::io::Error::other(error)))?;
        Files::write_atomic(&self.directory.join(Store::SETTINGS), &json, Store::FILE_MODE)
    }

    /// The copy of the engine that the boot hook runs. The engine of the application lives in
    /// its native library directory, whose path changes with every update of the application,
    /// so the hook runs a copy at a fixed path instead.
    pub fn executable(&self) -> PathBuf {
        self.directory.join(Store::EXECUTABLE)
    }

    /// The copies of the engine that earlier versions installed under other names
    /// (`LEGACY_EXECUTABLES`).
    pub fn legacy_executables(&self) -> Vec<PathBuf> {
        Store::LEGACY_EXECUTABLES.iter().map(|name| self.directory.join(name)).collect()
    }

    /// Removes `legacy_executables`. Called once no boot script runs them any more.
    pub fn remove_legacy_executables(&self) -> Result<(), ReplayError> {
        self.legacy_executables().iter().try_for_each(|path| Files::remove(path).map(|_| ()))
    }

    /// Copies `source` (the running engine) to `executable`, replacing an earlier copy
    /// atomically when it differs. Returns whether the copy changed: processes that run the
    /// earlier copy (the package watcher) still run the old engine.
    pub fn install_executable(&self, source: &std::path::Path) -> Result<bool, ReplayError> {
        let target = self.executable();
        if source == target {
            return Ok(false);
        }
        self.create()?;
        let bytes = Files::read(source)?;
        Files::write_if_changed(&target, &bytes, Store::EXECUTABLE_MODE)
    }

    /// Takes `APPLY_LOCK`, waiting for another holder.
    ///
    /// The lock is one of the file description that this call opens, so a process that called
    /// it once and calls it again waits for itself for ever. The work that must run under the
    /// lock therefore takes the `ApplyLock` it is given, rather than taking the lock itself.
    pub fn lock_apply(&self) -> Result<ApplyLock, ReplayError> {
        self.create()?;
        Ok(ApplyLock { file: Files::lock(&self.directory.join(Store::APPLY_LOCK), Store::FILE_MODE)? })
    }

    pub fn previous_keybox(&self) -> PathBuf {
        self.directory.join(Store::PREVIOUS_KEYBOX)
    }

    /// The installed fingerprint (`Store::FINGERPRINT`): the engine's own record of what
    /// `Engine::install_fingerprint` wrote, which `apply` re-applies as the spoof flags and the
    /// security patch. PlayIntegrityFork reads the `custom.pif.prop` the engine writes for it in
    /// the module directory, not this file.
    pub fn fingerprint(&self) -> PathBuf {
        self.directory.join(Store::FINGERPRINT)
    }

    /// The copy of the certificate status list that `apply` was given last, as JSON, for the
    /// runs that are given none (the boot hook). `None` when there is none or it cannot be
    /// read: revocation is then not known, which only keeps keys.
    pub fn status_list(&self) -> Option<String> {
        let bytes = Files::read_optional(&self.directory.join(Store::STATUS_LIST)).ok()??;
        String::from_utf8(bytes).ok()
    }

    pub fn save_status_list(&self, json: &str) -> Result<(), ReplayError> {
        self.create()?;
        Files::write_if_changed(&self.directory.join(Store::STATUS_LIST), json.as_bytes(), Store::FILE_MODE).map(|_| ())
    }
}

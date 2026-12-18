use android::{ActivityManager, PackageList, ProcessTable};
use serde::Serialize;

use crate::{ApplyLock, Daemon, Engine, KeystoreDaemon, Layout, Log, ReplayError, Settings, Target};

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
    /// The stale persisted keys kept because they could not be removed; the next `apply` tries
    /// again (`Engine::remove_stale_keys`).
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
    /// The application seems to be uninstalled: nothing was applied, and `cleanup` (the process
    /// ID of `replay-integrity cleanup`) restores the device once the system has started and the
    /// package manager confirms it.
    Uninstalled { cleanup: u32 },
}

impl Engine {
    /// The packages whose Play Integrity state must be refreshed for a new keybox or fingerprint
    /// to take effect: the DroidGuard process of Play services and the Play Store.
    pub const REFRESH_PROCESSES: [&'static str; 2] = ["com.google.android.gms.unstable", "com.android.vending"];

    /// Re-applies the configuration without fetching anything, under the lock of `apply`
    /// (`apply_locked`).
    pub fn apply(&mut self, settings: &Settings, mode: ApplyMode, status_json: Option<&str>) -> Result<ApplyReport, ReplayError> {
        let lock = self.store.lock_apply()?;
        self.apply_locked(&lock, settings, mode, status_json)
    }

    /// Re-applies the configuration without fetching anything: saves `settings` for the boot
    /// hook (except at boot, which applies the saved ones), rebuilds `target.txt`, re-applies the
    /// spoof flags and the security patch from the installed fingerprint, writes the installed
    /// keybox again when it is not well-formed (`repair_keybox`), removes the stale persisted
    /// keys that the settings allow (`remove_stale_keys`, judged with `status_json` or the copy
    /// saved last), and restarts as `mode` says. This is what keeps the verdict from drifting
    /// after the modules' own scripts run. A valid `status_json` is saved for the boot hook.
    ///
    /// A part that cannot be read (the package list, the keybox, the persisted keys) is warned
    /// about and left as it is, so that one broken file does not stop the rest of the repair at
    /// every boot.
    pub fn apply_locked(&mut self, lock: &ApplyLock, settings: &Settings, mode: ApplyMode, status_json: Option<&str>) -> Result<ApplyReport, ReplayError> {
        if mode != ApplyMode::EarlyBoot {
            self.store.save_settings(settings)?;
        }
        let given = self.parse_status_list(status_json);
        let status = match (given, status_json) {
            (Some(list), Some(json)) => {
                self.store.save_status_list(json)?;
                Some(list)
            }
            _ => {
                let saved = self.store.status_list();
                self.parse_status_list(saved.as_deref())
            }
        };
        let rebuilt = if mode == ApplyMode::EarlyBoot {
            None
        } else {
            match self.write_targets(lock, settings) {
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
        let security_patch = match self.installed_fingerprint()? {
            Some(fingerprint) => self.apply_fingerprint(lock, &fingerprint, &spoof)?.map(|patch| patch.to_string()),
            None => {
                self.log.warning("no fingerprint is installed; the spoof flags are not written");
                None
            }
        };
        let keybox_repaired = match self.repair_keybox(lock) {
            Ok(repaired) => repaired,
            Err(error) => {
                self.log.warning(format!("the installed keybox cannot be read and is kept as it is: {error}"));
                false
            }
        };
        // Persisted keys that cannot be listed (the directory cannot be read) are not judged, as an
        // unreadable keybox is not: the configuration above is in place, and the next `apply`
        // tries again.
        let (stale_keys_removed, stale_keys_kept, outdated_keys_kept) = match self.remove_stale_keys(lock, &settings.key_removal, status.as_ref()) {
            Ok(counts) => counts,
            Err(error) => {
                self.log.warning(format!("the persisted keys cannot be judged and are kept as they are: {error}"));
                (0, 0, 0)
            }
        };
        let daemon_restarted = if mode == ApplyMode::Restart { self.restart(settings.end_background_applications)? } else { false };
        self.update_state(lock, |state| state.applied_at = Some(Log::now()))?;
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

    /// Runs at boot from the boot hook: applies the saved settings in `ApplyMode::EarlyBoot`, and
    /// records the boot under the same lock, so that a command that runs meanwhile never loses
    /// its change of the state. When `package` (the application) seems to be uninstalled,
    /// nothing is applied, and a process of its own (`cleanup`) restores the device once the
    /// package manager can confirm it. `package` must be a package name
    /// (`Engine::require_package_name`).
    pub fn boot(&mut self, package: &str) -> Result<BootReport, ReplayError> {
        Engine::require_package_name(package)?;
        Engine::require_root()?;
        if !Engine::is_package_present(&self.layout, package) {
            self.log.warning(format!("{package} seems to be uninstalled; nothing is applied"));
            let root = self.layout.root.to_string_lossy().into_owned();
            let arguments = [Engine::CLEANUP_COMMAND, "--package", package, "--root", &root].map(str::to_string);
            return Ok(BootReport::Uninstalled { cleanup: Daemon::spawn(&arguments)? });
        }
        let lock = self.store.lock_apply()?;
        let settings = self.store.settings()?;
        let report = self.apply_locked(&lock, &settings, ApplyMode::EarlyBoot, None)?;
        self.update_state(&lock, |state| state.booted_at = Some(Log::now()))?;
        Ok(BootReport::Applied { report })
    }

    /// Requires `package` to be a package name (`Target::is_package_name`). The boot hook and
    /// the package watcher remove themselves when their application is not installed, and a
    /// value that cannot name a package is never installed: taking it for an application that is
    /// gone would remove the hook for a mistyped argument.
    pub fn require_package_name(package: &str) -> Result<(), ReplayError> {
        if Target::is_package_name(package) { Ok(()) } else { Err(ReplayError::refused(format!("\"{package}\" is not a package name"))) }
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

    /// Ends the DroidGuard and Play Store processes (`REFRESH_PROCESSES`) so they re-evaluate
    /// Play Integrity, and with `end_background` every background application, so that the other
    /// targets ask for their keys again. The system restarts them; a failure to end one is
    /// logged, not fatal.
    pub fn refresh_play(&mut self, end_background: bool) {
        // A process table that cannot be listed is reported, not taken for an empty one: with an
        // empty table nothing would be ended, and the refresh would silently do nothing.
        match ProcessTable::list() {
            Ok(processes) => {
                for name in Engine::REFRESH_PROCESSES {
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
}

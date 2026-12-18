use std::fs::File;

use serde::Serialize;

use crate::{
    ApplyMode, ApplyReport, BootHook, Download, Downloader, Engine, Files, InstallReport, KeyboxCandidate, KeyboxPolicy, KeyboxReplacement, Log, Preferences,
    RefreshRecord, ReplayError, State, Store,
};

/// What a refresh did: each part, or why it failed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RefreshReport {
    pub keybox: Option<InstallReport>,
    pub fingerprint: Option<InstallReport>,
    pub apply: ApplyReport,
    pub hook: Option<BootHook>,
    /// What went wrong without failing the refresh: a download, an installation, the hook.
    pub problems: Vec<String>,
}

/// What `refresh --if-due` did.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "outcome", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum ScheduledRefresh {
    Refreshed {
        report: Box<RefreshReport>,
    },
    /// No refresh is due: the device is not set up, scheduled refreshes are off, or the last one
    /// is recent. `due_at` is when the next one is (seconds since the Unix epoch).
    NotDue {
        due_at: Option<u64>,
    },
    /// Another operation runs; the next scheduled run tries again.
    Busy,
}

/// What a repair, or the installation of a file the user chose, did.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RepairReport {
    pub install: Option<InstallReport>,
    pub apply: ApplyReport,
    /// Whether the keystore daemon was restarted.
    pub restarted: bool,
}

/// What the user chose to install by hand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChosenFile {
    Keybox,
    Fingerprint,
}

impl Engine {
    /// The lock every operation of the user holds (`operation.lock` of the store), so that a
    /// refresh of the user and a scheduled one never run at once. The lock of `apply` is held
    /// only while the configuration is written; this one spans downloads as well.
    pub const OPERATION_LOCK: &'static str = "operation.lock";
    /// How long after a refresh with problems a scheduled refresh tries again, in seconds, when
    /// that is sooner than the interval.
    pub const RETRY_AFTER_PROBLEMS: u64 = 60 * 60;

    /// Takes the lock of the operations, waiting for another holder.
    pub fn lock_operations(&self) -> Result<File, ReplayError> {
        self.store.create()?;
        Files::lock(&self.store.directory.join(Engine::OPERATION_LOCK), Store::FILE_MODE)
    }

    /// When the next scheduled refresh is due (seconds since the Unix epoch), or `None` when none
    /// is scheduled: the device is not set up, or refreshes are off. A refresh is due an eighth of
    /// the interval early, so that WorkManager, which may run a periodic job anywhere in its last
    /// interval, never misses one by a few minutes and waits a whole interval more. After a
    /// refresh with problems, the next is due within `RETRY_AFTER_PROBLEMS`.
    pub fn refresh_due_at(preferences: &Preferences, state: &State) -> Option<u64> {
        if !state.set_up || preferences.refresh.hours == 0 {
            return None;
        }
        let interval = u64::from(preferences.refresh.hours) * 3600;
        let Some(last) = &state.last_refresh else { return Some(0) };
        let wait = interval - interval / 8;
        let wait = if last.problems.is_empty() { wait } else { wait.min(Engine::RETRY_AFTER_PROBLEMS) };
        Some(last.at.saturating_add(wait))
    }

    /// Refreshes when one is due (`refresh_due_at`); without the device set up, with refreshes
    /// off, or while another operation runs, nothing is done. Both the application's scheduled
    /// work and the package watcher run it, and whichever comes first refreshes.
    pub fn refresh_if_due(&mut self, downloader: &Downloader) -> Result<ScheduledRefresh, ReplayError> {
        // Without a store the device is not set up, and none is made for it: a scheduled run that
        // comes right after uninstalling must leave nothing behind.
        if !self.store.directory.is_dir() {
            return Ok(ScheduledRefresh::NotDue { due_at: None });
        }
        let Some(_operation) = Files::try_lock(&self.store.directory.join(Engine::OPERATION_LOCK), Store::FILE_MODE)? else {
            return Ok(ScheduledRefresh::Busy);
        };
        let preferences = self.store.preferences()?;
        let state = self.store.state(&mut self.log);
        match Engine::refresh_due_at(&preferences, &state) {
            Some(due_at) if due_at <= Log::now() => Ok(ScheduledRefresh::Refreshed { report: Box::new(self.refresh_locked(downloader, &preferences)?) }),
            due_at => Ok(ScheduledRefresh::NotDue { due_at }),
        }
    }

    /// Downloads the keyboxes and the fingerprint (each unless the user keeps their own),
    /// installs what was fetched, applies the preferences, sets the device up, and installs or
    /// removes the boot hook. A download or installation failure is a problem, not an error: the
    /// installed files stay and the apply still runs, so a bad network or a bad mirror never
    /// leaves the device worse off. A failed apply fails the refresh, which is recorded as such.
    pub fn refresh(&mut self, downloader: &Downloader) -> Result<RefreshReport, ReplayError> {
        let _operation = self.lock_operations()?;
        let preferences = self.store.preferences()?;
        self.refresh_locked(downloader, &preferences)
    }

    fn refresh_locked(&mut self, downloader: &Downloader, preferences: &Preferences) -> Result<RefreshReport, ReplayError> {
        let before = self.store.state(&mut self.log);
        let mut problems = Vec::new();
        let status = self.fresh_status_list(downloader);
        // Recorded before anything is installed: a refresh stopped after an install, or one whose
        // apply fails, leaves the restart to the next run, which is offered the same files and
        // would otherwise see no change.
        if preferences.keybox.automatic || preferences.fingerprint.automatic {
            self.change_state(|state| state.restart_pending = true)?;
        }
        let keybox = if preferences.keybox.automatic { self.offer_keyboxes(downloader, preferences, status.as_deref(), &mut problems) } else { None };
        let fingerprint = if preferences.fingerprint.automatic {
            match downloader
                .fingerprint(&preferences.fingerprint.url)
                .and_then(|Download { bytes, source }| self.install_fingerprint(&bytes, Some(source), &preferences.settings))
            {
                Ok(report) => Some(report),
                Err(error) => {
                    problems.push(format!("fingerprint: {error}"));
                    None
                }
            }
        } else {
            None
        };
        let changed = keybox.as_ref().is_some_and(|report| report.changed) || fingerprint.as_ref().is_some_and(|report| report.changed);
        let restart = Engine::restarts_after_install(preferences, &before, changed);
        let apply = match self.apply_preferences(preferences, &before, restart, status.as_deref()) {
            Ok(apply) => apply,
            Err(error) => {
                let mut recorded = problems.clone();
                recorded.push(format!("apply: {error}"));
                self.change_state(|state| state.last_refresh = Some(RefreshRecord { at: Log::now(), problems: recorded }))?;
                return Err(error);
            }
        };
        self.change_state(|state| state.set_up = true)?;
        let hook = match self.synchronize_hook(preferences) {
            Ok(hook) => Some(hook),
            Err(error) => {
                problems.push(format!("boot hook: {error}"));
                None
            }
        };
        let recorded = problems.clone();
        self.change_state(|state| state.last_refresh = Some(RefreshRecord { at: Log::now(), problems: recorded }))?;
        Ok(RefreshReport { keybox, fingerprint, apply, hook, problems })
    }

    /// The certificate status list to judge with: the copy in the store, downloaded again first
    /// when it is older than `Downloader::STATUS_LIST_MAX_AGE`. When it cannot be downloaded, the
    /// copy is used, with a warning; it may miss later revocations, which only keeps keys.
    pub fn fresh_status_list(&mut self, downloader: &Downloader) -> Option<String> {
        let now = Log::now();
        let state = self.store.state(&mut self.log);
        // A time in the future (the clock stepped back) counts as fresh, not as none.
        let fresh = state.status_list_fetched_at.is_some_and(|at| now.saturating_sub(at) < Downloader::STATUS_LIST_MAX_AGE);
        if !fresh {
            match downloader.status_list(now) {
                Ok(list) => {
                    let saved = self.store.save_status_list(&list).and_then(|()| self.change_state(|state| state.status_list_fetched_at = Some(now)));
                    if let Err(error) = saved {
                        self.log.warning(format!("the downloaded certificate status list cannot be kept: {error}"));
                        return Some(list);
                    }
                }
                Err(error) => self.log.warning(format!("the certificate status list is not downloaded; the copy kept is used: {error}")),
            }
        }
        self.store.status_list()
    }

    /// Downloads the keyboxes of every source, in order, and offers all of them at once: the
    /// engine judges each and installs the best, when the policy lets it replace the installed
    /// one. A source, or a keybox of a list, that cannot be downloaded is a problem only when
    /// nothing was offered or the installation failed, because then nothing was learned at all;
    /// so is having no source.
    fn offer_keyboxes(
        &mut self,
        downloader: &Downloader,
        preferences: &Preferences,
        status: Option<&str>,
        problems: &mut Vec<String>,
    ) -> Option<InstallReport> {
        let sources = preferences.keybox.ordered_sources();
        if sources.is_empty() {
            problems.push("keybox: no keybox source is set".to_string());
            return None;
        }
        let now = Log::now() as i64;
        let mut failures = Vec::new();
        let mut candidates = Vec::new();
        for source in sources {
            match downloader.keyboxes(source, now) {
                Ok(offered) => {
                    failures.extend(offered.problems);
                    candidates.extend(offered.keyboxes.into_iter().map(|download| KeyboxCandidate {
                        bytes: download.bytes,
                        source: Some(download.source),
                        lenient: source.lenient,
                    }));
                }
                Err(error) => failures.push(format!("{}: {error}", source.url)),
            }
        }
        if candidates.is_empty() {
            problems.extend(failures.into_iter().map(|failure| format!("keybox: {failure}")));
            return None;
        }
        match self.install_keyboxes(candidates, status, Engine::keybox_policy(preferences)) {
            Ok(report) => Some(report),
            Err(error) => {
                failures.push(format!("engine: {error}"));
                problems.extend(failures.into_iter().map(|failure| format!("keybox: {failure}")));
                None
            }
        }
    }

    /// When a downloaded keybox is installed (`KeyboxPreferences::replacement`).
    pub fn keybox_policy(preferences: &Preferences) -> KeyboxPolicy {
        match preferences.keybox.replacement {
            KeyboxReplacement::WhenNeeded => KeyboxPolicy::WhenNeeded { margin_seconds: i64::from(preferences.keybox.expiry_margin_hours) * 3600 },
            KeyboxReplacement::NoDowngrade => KeyboxPolicy::NoDowngrade,
        }
    }

    /// Whether an apply that follows the installation of a file restarts the keystore daemon and
    /// the Play processes: only when the user allows restarts, and then when the file `changed`,
    /// when an earlier operation installed a file and stopped before its apply, or when the device
    /// was never set up. A scheduled run on an unchanged device then re-applies quietly.
    pub fn restarts_after_install(preferences: &Preferences, before: &State, changed: bool) -> bool {
        preferences.restart_on_change && (changed || before.restart_pending || !before.set_up)
    }

    /// Applies the settings of `preferences`, restarting when `restart`, and records whether a
    /// restart is still pending: one pending from before the operation (`before`) that this apply
    /// did not do stays, unless the user allows no restarts, when no apply would ever do it.
    fn apply_preferences(&mut self, preferences: &Preferences, before: &State, restart: bool, status: Option<&str>) -> Result<ApplyReport, ReplayError> {
        let report = self.apply(&preferences.settings, if restart { ApplyMode::Restart } else { ApplyMode::NoRestart }, status)?;
        let pending = before.restart_pending && preferences.restart_on_change && !restart;
        self.change_state(|state| state.restart_pending = pending)?;
        Ok(report)
    }

    /// Changes the state under the lock of `apply`.
    pub fn change_state(&mut self, change: impl FnOnce(&mut State)) -> Result<(), ReplayError> {
        let lock = self.store.lock_apply()?;
        self.update_state(&lock, change)
    }

    /// Re-applies the preferences without downloading anything, with the copy of the status list
    /// in the store. With `restart`, the keystore daemon and the Play processes are restarted;
    /// otherwise only when stale keys were removed, which the running daemon may still hold, and
    /// the preferences allow restarts.
    pub fn repair(&mut self, restart: bool) -> Result<RepairReport, ReplayError> {
        let _operation = self.lock_operations()?;
        let preferences = self.store.preferences()?;
        let before = self.store.state(&mut self.log);
        let status = self.store.status_list();
        let apply = self.apply_preferences(&preferences, &before, restart, status.as_deref())?;
        let late = !restart && preferences.restart_on_change && apply.stale_keys_removed > 0;
        let restarted = apply.daemon_restarted || (late && self.restart_now(&preferences)?);
        Ok(RepairReport { install: None, apply, restarted })
    }

    /// Restarts the keystore daemon and the Play processes; afterwards no restart is pending.
    /// Returns whether the daemon ran and was restarted.
    pub fn restart_now(&mut self, preferences: &Preferences) -> Result<bool, ReplayError> {
        let restarted = self.restart(preferences.settings.end_background_applications)?;
        self.change_state(|state| state.restart_pending = false)?;
        Ok(restarted)
    }

    /// Removes an outdated key that the preferences keep, because the user chose to lose what was
    /// enrolled with it, then restarts when the preferences allow restarts. The file of the key is
    /// kept in the store and put back when the engine is removed; the key of the device's keystore
    /// under the same alias cannot be.
    pub fn remove_key_now(&mut self, uid: u32, alias: &str) -> Result<(usize, usize), ReplayError> {
        let _operation = self.lock_operations()?;
        let preferences = self.store.preferences()?;
        let status = self.store.status_list();
        let (removed, kept) = self.remove_key(uid, alias, status.as_deref())?;
        if preferences.restart_on_change && removed > 0 {
            self.restart_now(&preferences)?;
        }
        Ok((removed, kept))
    }

    /// Installs a keybox or a fingerprint the user chose, turns its automatic refresh off (the next
    /// refresh would replace it), even if the apply that follows fails, and applies.
    pub fn install_chosen(&mut self, kind: ChosenFile, bytes: &[u8], name: &str) -> Result<RepairReport, ReplayError> {
        let _operation = self.lock_operations()?;
        let mut preferences = self.store.preferences()?;
        let before = self.store.state(&mut self.log);
        let status = self.store.status_list();
        let source = Some(format!("file:{name}"));
        self.change_state(|state| state.restart_pending = true)?;
        let install = match kind {
            ChosenFile::Keybox => self.install_keybox(bytes, source, status.as_deref(), KeyboxPolicy::Replace, false)?,
            ChosenFile::Fingerprint => self.install_fingerprint(bytes, source, &preferences.settings)?,
        };
        match kind {
            ChosenFile::Keybox => preferences.keybox.automatic = false,
            ChosenFile::Fingerprint => preferences.fingerprint.automatic = false,
        }
        self.store.save_preferences(&preferences)?;
        let restart = Engine::restarts_after_install(&preferences, &before, install.changed);
        let apply = self.apply_preferences(&preferences, &before, restart, status.as_deref())?;
        Ok(RepairReport { restarted: apply.daemon_restarted, install: Some(install), apply })
    }

    /// Installs or removes the boot hook, with or without the package watcher, as `preferences`
    /// say, and records whether it is left installed.
    pub fn synchronize_hook(&mut self, preferences: &Preferences) -> Result<BootHook, ReplayError> {
        let package = self.package.clone();
        let hook = if preferences.boot_hook { self.install_hook(&package, preferences.watch_packages)? } else { self.remove_hook()? };
        let installed = hook.is_installed();
        self.change_state(|state| state.hook_installed = installed)?;
        Ok(hook)
    }

    /// Changes the preferences with `change` and stores them when the result is acceptable
    /// (`Store::save_preferences`). When the boot hook or the package watcher was turned on or
    /// off, the hook follows at once on a device that is set up or has the hook; elsewhere the
    /// first refresh installs it. The settings take effect at the next apply.
    pub fn change_preferences(
        &mut self,
        change: impl FnOnce(&mut Preferences) -> Result<(), ReplayError>,
    ) -> Result<(Preferences, Option<BootHook>), ReplayError> {
        let _operation = self.lock_operations()?;
        let before = self.store.preferences()?;
        let mut preferences = before.clone();
        change(&mut preferences)?;
        self.store.save_preferences(&preferences)?;
        let state = self.store.state(&mut self.log);
        let hook_changed = before.boot_hook != preferences.boot_hook || before.watch_packages != preferences.watch_packages;
        let hook = if hook_changed && (state.set_up || state.hook_installed) { Some(self.synchronize_hook(&preferences)?) } else { None };
        Ok((preferences, hook))
    }

    /// Replaces the preferences with `preferences` (`preferences reset` and `import`), as
    /// `change_preferences` changes them. Preferences that cannot be read are replaced too, as
    /// this is the way out of them; the unreadable file is kept beside them
    /// (`preferences.json.unreadable`) rather than lost.
    pub fn replace_preferences(&mut self, preferences: Preferences) -> Result<(Preferences, Option<BootHook>), ReplayError> {
        let _operation = self.lock_operations()?;
        let before = match self.store.preferences() {
            Ok(before) => Some(before),
            Err(error) => {
                let path = self.store.preferences_path();
                let kept = path.with_extension("json.unreadable");
                std::fs::copy(&path, &kept).map_err(|copy| ReplayError::io_at("keep a copy of", &path, copy))?;
                self.log.warning(format!("the preferences could not be read ({error}); they are replaced, and kept as {}", kept.display()));
                None
            }
        };
        self.store.save_preferences(&preferences)?;
        let state = self.store.state(&mut self.log);
        let hook_changed = before.is_none_or(|before| before.boot_hook != preferences.boot_hook || before.watch_packages != preferences.watch_packages);
        let hook = if hook_changed && (state.set_up || state.hook_installed) { Some(self.synchronize_hook(&preferences)?) } else { None };
        Ok((preferences, hook))
    }

    /// Applies the settings of the preferences, without downloading anything; with `restart`,
    /// the keystore daemon and the Play processes are restarted.
    pub fn apply_saved(&mut self, restart: bool) -> Result<ApplyReport, ReplayError> {
        let _operation = self.lock_operations()?;
        let preferences = self.store.preferences()?;
        let before = self.store.state(&mut self.log);
        let status = self.store.status_list();
        self.apply_preferences(&preferences, &before, restart, status.as_deref())
    }

    /// Whether the settings of `preferences` differ from those applied last, so that applying them
    /// would change the device. Nothing is pending before the device is set up: the first refresh
    /// applies everything, and before it nothing was applied to differ from.
    pub fn is_pending(&mut self, preferences: &Preferences) -> bool {
        if !self.store.state(&mut self.log).set_up {
            return false;
        }
        self.store.settings().map_or(true, |applied| applied != preferences.settings)
    }
}

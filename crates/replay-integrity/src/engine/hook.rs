use android::{FileWatch, PackageManager, SystemProperty};

use std::os::unix::fs::MetadataExt;
use std::time::{Duration, Instant};

use crate::{BootHook, Downloader, Engine, Files, Log, PackageWatcher, ReplayError, ScheduledRefresh, Store, WatchReport};

impl Engine {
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

    /// Installs the cleanup script (`BootHook::install_cleanup`) when the engine keeps a store and
    /// nothing else restores the device after the application is uninstalled: the early script of
    /// the boot hook is not installed, and the cleanup script of this version is not either (one
    /// of an earlier version is replaced, with the copy of the engine). Run after every command, as
    /// many of them may make the store. While another operation runs, nothing is done: that
    /// operation ends with this too. Returns the hook when the script was installed.
    pub fn ensure_cleanup(&mut self) -> Result<Option<BootHook>, ReplayError> {
        let needed = |engine: &Engine| -> Result<bool, ReplayError> {
            if !engine.store.directory.is_dir() {
                return Ok(false);
            }
            let hook = BootHook::current(&engine.layout);
            Ok(!hook.has_early_script(&engine.layout) && !hook.managers.is_empty() && !BootHook::has_current_cleanup(&engine.layout, &engine.package)?)
        };
        if !needed(self)? {
            return Ok(None);
        }
        let Some(operation) = Files::try_lock(&self.store.directory.join(Engine::OPERATION_LOCK), Store::FILE_MODE)? else {
            return Ok(None);
        };
        // An uninstall may have removed the store, with the file just locked, while this waited
        // for the lock: installing now would make the store again after it.
        let linked = operation.metadata().map_err(|error| ReplayError::io("read the lock of the operations", error))?.nlink() > 0;
        if !linked || !needed(self)? {
            return Ok(None);
        }
        let executable = std::env::current_exe().map_err(|error| ReplayError::io("find the engine executable", error))?;
        let package = self.package.clone();
        let hook = BootHook::install_cleanup(&self.layout, &executable, &package)?;
        self.log.info("installed the cleanup script, which restores the device once the application is uninstalled");
        Ok(Some(hook))
    }

    /// Removes the boot hook, ends the package watcher, and removes the copy of the engine.
    pub fn remove_hook(&mut self) -> Result<BootHook, ReplayError> {
        BootHook::remove(&self.layout)
    }

    /// Runs the package watcher (`PackageWatcher`) for the application `package` until the
    /// application is uninstalled or the boot hook is removed: once the system has booted, it
    /// rebuilds `target.txt` with the saved settings, then again after every change of the
    /// package list. A round that fails — a rebuild, the watch of the package list, or the
    /// removal of the hook — is logged and the watcher goes on; when the watch ends, because
    /// its directory was removed or moved, the watcher starts it again. The next change, or the
    /// next refresh of the application, tries again. `package` must be a package name
    /// (`Engine::require_package_name`).
    pub fn watch(&mut self, package: &str, watcher: &PackageWatcher) -> Result<WatchReport, ReplayError> {
        Engine::require_package_name(package)?;
        Engine::require_root()?;
        let Some(_lock) = watcher.lock()? else {
            return Ok(WatchReport::AlreadyRunning { pid: watcher.running() });
        };
        watcher.detach();
        while !SystemProperty::is_boot_completed() {
            std::thread::sleep(watcher.boot_poll);
        }
        let list = self.layout.packages_list();
        let shown = self.layout.device_path(&list);
        let mut last_attempt: Option<Instant> = None;
        loop {
            // The watch is started again after it ended, because without one no change of the
            // package list is seen at all and `target.txt` would stay as it is until the next
            // boot. The pause keeps the watcher from trying without end while it stays broken.
            let mut watch = loop {
                match FileWatch::new(&list) {
                    Ok(watch) => break watch,
                    Err(error) => {
                        self.log.warning(format!(
                            "cannot watch {} for installed and removed applications; the watcher goes on and tries again: {error}",
                            shown.display()
                        ));
                        // The lines were written to the log file; keeping them would grow without bound.
                        self.log.lines.clear();
                        std::thread::sleep(watcher.settle);
                    }
                }
            };
            self.log.info(format!("watching {} for installed and removed applications", shown.display()));
            loop {
                match self.watch_step(package) {
                    Ok(Some(report)) => return Ok(report),
                    Ok(None) => {}
                    Err(error) => self.log.warning(format!("one round of the package watcher failed; the watcher goes on: {error}")),
                }
                // The lines were written to the log file; keeping them would grow without bound.
                self.log.lines.clear();
                // A refresh that is still due after it was tried (another operation held the lock,
                // or it failed before it could be recorded) is tried again only after a pause.
                let pause = last_attempt.map_or(Duration::ZERO, |at: Instant| Engine::SCHEDULE_RETRY.saturating_sub(at.elapsed()));
                match watch.wait_for(self.until_scheduled_refresh().max(pause)) {
                    Ok(true) => {}
                    Ok(false) => {
                        if self.until_scheduled_refresh().is_zero() {
                            last_attempt = Some(Instant::now());
                            self.scheduled_refresh();
                        }
                        continue;
                    }
                    Err(error) => {
                        self.log.warning(format!("the watch of {} ended; the watcher goes on and watches it again: {error}", shown.display()));
                        std::thread::sleep(watcher.settle);
                        break;
                    }
                }
                std::thread::sleep(watcher.settle);
                if let Err(error) = watch.take_pending() {
                    self.log.warning(format!("the pending events of {} cannot be read and count as no change: {error}", shown.display()));
                }
            }
        }
    }

    /// One round of the package watcher: ends it when the application was uninstalled (restoring
    /// the device, `uninstall`) or the boot hook removed, and rebuilds `target.txt` otherwise, under the
    /// lock of `apply`, with the settings it saved.
    ///
    /// While the system runs, `packages.list` also leaves out applications whose storage is
    /// unmounted (an ejected adopted card), so an absence there is confirmed with the package
    /// manager before the hook is removed; when the package manager cannot answer, nothing is
    /// removed.
    pub fn watch_step(&mut self, package: &str) -> Result<Option<WatchReport>, ReplayError> {
        if !Engine::is_package_present(&self.layout, package) && PackageManager::is_installed(package).is_ok_and(|installed| !installed) {
            self.log.warning(format!("{package} is uninstalled; the device is restored"));
            if let Err(error) = self.uninstall() {
                self.log.error(format!("the device could not be restored; the next boot tries again: {error}"));
            }
            return Ok(Some(WatchReport::Uninstalled));
        }
        if !BootHook::current(&self.layout).watches {
            self.log.info("the service script of the boot hook was removed; the package watcher ends");
            return Ok(Some(WatchReport::Stopped));
        }
        let lock = self.store.lock_apply()?;
        match self.store.settings() {
            Ok(settings) => {
                if let Err(error) = self.write_targets(&lock, &settings) {
                    self.log.warning(format!("target.txt is kept as it is: {error}"));
                }
            }
            Err(error) => self.log.warning(format!("the saved settings cannot be read; target.txt is kept as it is: {error}")),
        }
        Ok(None)
    }

    /// The longest the package watcher waits for a change before it looks whether a scheduled
    /// refresh is due, so that a change of the preferences is seen within this time.
    pub const SCHEDULE_CHECK: Duration = Duration::from_secs(60 * 60);
    /// How long the package watcher waits before it tries a scheduled refresh that is still due
    /// after it tried it.
    pub const SCHEDULE_RETRY: Duration = Duration::from_secs(10 * 60);

    /// How long the package watcher may wait before a scheduled refresh is due: until it is due,
    /// at most `SCHEDULE_CHECK`. The watcher refreshes only when the user allows refreshes on any
    /// network, because it cannot tell a metered network from another; with
    /// `RefreshPreferences::unmetered`, the application's scheduled work refreshes alone.
    pub fn until_scheduled_refresh(&mut self) -> Duration {
        let Ok(preferences) = self.store.preferences() else { return Engine::SCHEDULE_CHECK };
        if preferences.refresh.unmetered {
            return Engine::SCHEDULE_CHECK;
        }
        let state = self.store.state(&mut self.log);
        match Engine::refresh_due_at(&preferences, &state) {
            Some(due_at) => Duration::from_secs(due_at.saturating_sub(Log::now())).min(Engine::SCHEDULE_CHECK),
            None => Engine::SCHEDULE_CHECK,
        }
    }

    /// Refreshes, from the package watcher, when a refresh is due and the preferences let the
    /// watcher do it (`until_scheduled_refresh`). A failure is logged; the watcher goes on.
    pub fn scheduled_refresh(&mut self) {
        let result = Downloader::android(Downloader::options()).and_then(|downloader| self.refresh_if_due(&downloader));
        match result {
            Ok(ScheduledRefresh::Refreshed { report }) if report.problems.is_empty() => self.log.info("refreshed on schedule"),
            Ok(ScheduledRefresh::Refreshed { report }) => self.log.warning(format!("refreshed on schedule, with problems: {}", report.problems.join("; "))),
            Ok(_) => {}
            Err(error) => self.log.warning(format!("the scheduled refresh failed: {error}")),
        }
        self.log.lines.clear();
    }
}

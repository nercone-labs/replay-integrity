use android::{FileWatch, PackageManager, SystemProperty};

use crate::{BootHook, Engine, PackageWatcher, ReplayError, WatchReport};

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
                if let Err(error) = watch.wait() {
                    self.log.warning(format!("the watch of {} ended; the watcher goes on and watches it again: {error}", shown.display()));
                    std::thread::sleep(watcher.settle);
                    break;
                }
                std::thread::sleep(watcher.settle);
                if let Err(error) = watch.take_pending() {
                    self.log.warning(format!("the pending events of {} cannot be read and count as no change: {error}", shown.display()));
                }
            }
        }
    }

    /// One round of the package watcher: ends it when the application was uninstalled (removing
    /// the boot hook) or the boot hook removed, and rebuilds `target.txt` otherwise, under the
    /// lock of `apply`, with the settings it saved.
    ///
    /// While the system runs, `packages.list` also leaves out applications whose storage is
    /// unmounted (an ejected adopted card), so an absence there is confirmed with the package
    /// manager before the hook is removed; when the package manager cannot answer, nothing is
    /// removed.
    pub fn watch_step(&mut self, package: &str) -> Result<Option<WatchReport>, ReplayError> {
        if !Engine::is_package_present(&self.layout, package) && PackageManager::is_installed(package).is_ok_and(|installed| !installed) {
            self.log.warning(format!("{package} is uninstalled; the boot hook removes itself"));
            BootHook::remove(&self.layout)?;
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
}

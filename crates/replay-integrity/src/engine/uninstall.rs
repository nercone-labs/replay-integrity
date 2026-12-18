use std::fs;
use std::io;
use std::thread;
use std::time::{Duration, Instant};

use android::SystemProperty;
use serde::Serialize;

use crate::{BootHook, Engine, Journal, PackageWatcher, ReplayError};

/// What `uninstall` did.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UninstallReport {
    /// Whether the keystore daemon was restarted, so that it reads the files as they were.
    pub restarted: bool,
}

impl Engine {
    /// Leaves the device as it was before Replay Integrity was used, and removes everything the
    /// engine keeps: the boot hook, the package watcher, and the store.
    ///
    /// Everything the journal records is restored (`Journal::restore_files`): the configuration files of
    /// the modules get their earlier content back (or are removed, where there was none), the
    /// persisted keys the engine removed are put back, the markers it wrote are removed, modules it
    /// installed are removed by the root manager at the next boot and modules it replaced get their
    /// earlier files, and directories it created are removed while empty. A file someone else
    /// changed since is left as it is. When something cannot be restored, the store, with the
    /// journal and its copies, and the boot hook are kept and the command fails, so that it can be
    /// run again, by the user or by the next boot (`cleanup`). Keys that the device's keystore
    /// deleted cannot be restored.
    ///
    /// Once the system runs, the keystore daemon is restarted, so that it reads the restored files.
    pub fn uninstall(&mut self) -> Result<UninstallReport, ReplayError> {
        Engine::require_root()?;
        if !self.store.directory.is_dir() {
            // Removed already; only what lies outside the store may be left. Removing a script
            // records it in a journal first, which makes the store again: it goes with them. The
            // lock of the operations keeps `ensure_cleanup` from installing the cleanup script
            // in between; one it installed before is removed here.
            self.store.create()?;
            let _operation = self.lock_operations()?;
            BootHook::remove(&self.layout)?;
            self.log.detach_file();
            return match fs::remove_dir_all(&self.store.directory) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => Err(ReplayError::io_at("remove", &self.store.directory, error)),
                _ => Ok(UninstallReport { restarted: false }),
            };
        }
        let _operation = self.lock_operations()?;
        let _lock = self.store.lock_apply()?;
        let journal = Journal::load(&self.store)?;
        if let Err(error) = PackageWatcher::new(&self.layout).stop() {
            self.log.warning(format!("the package watcher did not end: {error}; it ends by itself without its script"));
        }
        // The scripts of the boot hook go last, once everything else is restored: when something
        // cannot be, the hook stays, and the next boot, finding the application gone, tries again.
        let hook = BootHook::candidates(&self.layout);
        let mut problems = journal.restore_files(&self.store, &self.layout, &hook, &mut self.log);
        // The modules only once every file is back: their restoring takes effect at the next boot
        // whatever happens after, and must not then pull them from under an installation that
        // stays because uninstalling failed.
        if problems.is_empty() {
            problems.extend(journal.restore_modules(&self.store, &self.layout, &mut self.log));
        }
        if !problems.is_empty() {
            // The hook stays, and so does its package watcher, which was ended above.
            if SystemProperty::is_boot_completed()
                && BootHook::current(&self.layout).watches
                && let Err(error) = PackageWatcher::new(&self.layout).start(&self.package)
            {
                self.log.warning(format!("the package watcher was not started again: {error}; the next boot starts it"));
            }
            return Err(ReplayError::Rejected(
                problems
                    .into_iter()
                    .chain(std::iter::once("the store and the boot hook are kept, so that uninstalling can be tried again".to_string()))
                    .collect(),
            ));
        }
        BootHook::remove(&self.layout)?;
        journal.remove_directories(&mut self.log);
        let restarted = SystemProperty::is_boot_completed()
            && self.restart(false).unwrap_or_else(|error| {
                self.log.warning(format!("the keystore daemon was not restarted; it reads the restored files at the next boot: {error}"));
                false
            });
        self.log.info("removed the boot hook and the store");
        // The log file lies in the store, which goes now; the lines stay, for the caller to show.
        self.log.detach_file();
        match fs::remove_dir_all(&self.store.directory) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(ReplayError::io_at("remove", &self.store.directory, error)),
            _ => Ok(UninstallReport { restarted }),
        }
    }

    /// Leaves the device as it was before Replay Integrity was used once its application is
    /// uninstalled: waits until the system has started, confirms with the package manager that
    /// the application is gone (`is_uninstalled`), and uninstalls (`uninstall`). Started by the
    /// boot hook when the application seems to be gone (`boot`). Returns whether it uninstalled.
    pub fn cleanup(&mut self) -> Result<bool, ReplayError> {
        Engine::require_root()?;
        let started = Instant::now();
        while !SystemProperty::is_boot_completed() {
            if started.elapsed() > Engine::CLEANUP_TIMEOUT {
                return Err(ReplayError::refused("the system did not finish starting"));
            }
            thread::sleep(Engine::CLEANUP_POLL);
        }
        if !self.is_uninstalled() {
            self.log.info(format!("{} is installed; nothing to clean up", self.package));
            return Ok(false);
        }
        self.log.warning(format!("{} is uninstalled; the device is restored", self.package));
        self.uninstall()?;
        Ok(true)
    }

    /// How long `cleanup` waits for the system to start.
    pub const CLEANUP_TIMEOUT: Duration = Duration::from_secs(60 * 60);
    /// How often `cleanup` looks whether the system has started.
    pub const CLEANUP_POLL: Duration = Duration::from_secs(2);
    /// The engine command that runs `cleanup`.
    pub const CLEANUP_COMMAND: &'static str = "cleanup";

    /// Whether the application is gone, as the package manager confirms: `packages.list` also
    /// leaves out applications whose storage is unmounted (an ejected adopted card), so an absence
    /// there is confirmed before anything is removed; when the package manager cannot answer,
    /// nothing is.
    pub fn is_uninstalled(&self) -> bool {
        !Engine::is_package_present(&self.layout, &self.package) && android::PackageManager::is_installed(&self.package).is_ok_and(|installed| !installed)
    }
}

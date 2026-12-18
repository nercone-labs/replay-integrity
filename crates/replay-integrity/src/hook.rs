use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::{Engine, Files, Journal, Layout, PackageWatcher, ReplayError, RootManager, Store, Target};

/// The boot scripts of a root manager that run the engine at every boot.
///
/// The early script runs the engine's `boot` before the Android framework starts: it removes
/// stale persisted keys and re-applies the spoof flags and the security patch with the saved
/// settings, before the keystore daemon starts and before any application attests. Magisk runs
/// it from `post-fs-data.d`, before it mounts its modules; KernelSU and APatch from
/// `post-mount.d`, after they mount theirs. Both are before the `service` stage, at which
/// TEESimulator-RS starts its daemon.
///
/// The service script, which is optional, starts the package watcher (`PackageWatcher`) at the
/// `service` stage, which every root manager runs from `service.d`.
///
/// The cleanup script (`BootHook::CLEANUP_FILE_NAME`) is not part of the hook: it is installed
/// while the engine keeps anything on the device and the early script is not installed
/// (`Engine::ensure_cleanup`), so that the device is restored after the application is
/// uninstalled also without the hook. At the `service` stage it runs `cleanup`, which waits until
/// the system has started and restores the device only when the application is gone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BootHook {
    /// The installed root managers, for which a script would be installed.
    pub managers: Vec<RootManager>,
    /// The installed scripts.
    pub scripts: Vec<PathBuf>,
    /// Whether the service script, which starts the package watcher, is installed.
    pub watches: bool,
    /// Whether the cleanup script is installed (not one of `scripts`).
    pub cleanup: bool,
    /// The process ID of the running package watcher.
    pub watcher: Option<u32>,
}

impl RootManager {
    /// The directory of the early boot scripts of the root manager.
    pub fn hook_directory(&self, layout: &Layout) -> PathBuf {
        layout.path(match self {
            RootManager::Magisk => "/data/adb/post-fs-data.d",
            RootManager::KernelSU | RootManager::APatch => "/data/adb/post-mount.d",
        })
    }

    /// The directory of the scripts the root manager runs at the `service` stage; Magisk,
    /// KernelSU and APatch use the same one.
    pub fn service_directory(&self, layout: &Layout) -> PathBuf {
        layout.path("/data/adb/service.d")
    }
}

impl BootHook {
    pub const FILE_NAME: &'static str = "replay-integrity.sh";
    /// The file name of the cleanup script, in the directory of the service scripts.
    pub const CLEANUP_FILE_NAME: &'static str = "replay-integrity-cleanup.sh";
    pub const SCRIPT_MODE: u32 = 0o755;
    pub const DIRECTORY_MODE: u32 = 0o755;

    /// The hook as it is installed now.
    pub fn current(layout: &Layout) -> BootHook {
        let mut scripts = BootHook::early_candidates(layout);
        scripts.extend(BootHook::service_candidates(layout));
        scripts.retain(|path| path.is_file());
        let services = BootHook::service_candidates(layout);
        BootHook {
            managers: RootManager::installed(layout),
            watches: scripts.iter().any(|script| services.contains(script)),
            cleanup: BootHook::cleanup_candidates(layout).iter().any(|path| path.is_file()),
            scripts,
            watcher: PackageWatcher::new(layout).running(),
        }
    }

    /// Every path at which an early script of this engine may have been installed.
    pub fn early_candidates(layout: &Layout) -> Vec<PathBuf> {
        BootHook::paths(RootManager::ALL.iter().map(|manager| manager.hook_directory(layout)))
    }

    /// Every path at which a service script of this engine may have been installed.
    pub fn service_candidates(layout: &Layout) -> Vec<PathBuf> {
        BootHook::paths(RootManager::ALL.iter().map(|manager| manager.service_directory(layout)))
    }

    /// Every path at which the cleanup script may have been installed.
    pub fn cleanup_candidates(layout: &Layout) -> Vec<PathBuf> {
        let mut paths: Vec<PathBuf> = RootManager::ALL.iter().map(|manager| manager.service_directory(layout).join(BootHook::CLEANUP_FILE_NAME)).collect();
        paths.sort();
        paths.dedup();
        paths
    }

    /// Every path at which a script of this engine may have been installed, the cleanup script
    /// included.
    pub fn candidates(layout: &Layout) -> Vec<PathBuf> {
        let mut paths = BootHook::early_candidates(layout);
        paths.extend(BootHook::service_candidates(layout));
        paths.extend(BootHook::cleanup_candidates(layout));
        paths
    }

    /// Whether the early script, which restores the device at the boot after the application was
    /// uninstalled (`Engine::boot`), is installed.
    pub fn has_early_script(&self, layout: &Layout) -> bool {
        let early = BootHook::early_candidates(layout);
        self.scripts.iter().any(|script| early.contains(script))
    }

    /// The script of this engine in each of `directories`, sorted and without duplicates.
    fn paths(directories: impl Iterator<Item = PathBuf>) -> Vec<PathBuf> {
        let mut paths: Vec<PathBuf> = directories.map(|directory| directory.join(BootHook::FILE_NAME)).collect();
        paths.sort();
        paths.dedup();
        paths
    }

    /// The command that runs the store's copy of the engine with `arguments`, each quoted for
    /// the shell. `package` must be a package name, so that a script cannot carry anything else.
    fn command(layout: &Layout, package: &str, arguments: &[String]) -> Result<String, ReplayError> {
        if !Target::is_package_name(package) {
            return Err(ReplayError::refused(format!("\"{package}\" is not a package name")));
        }
        let quote = |text: &str| format!("'{}'", text.replace('\'', "'\\''"));
        let mut words = vec![quote(&Store::new(layout).executable().to_string_lossy())];
        words.extend(arguments.iter().map(|argument| quote(argument)));
        Ok(words.join(" "))
    }

    /// The early script. It runs the copy of the engine in the store (`Store::executable`) with
    /// the `boot` command; `package` is the application, so that the engine can tell when the
    /// application was uninstalled and remove the hook.
    pub fn script(layout: &Layout, package: &str) -> Result<String, ReplayError> {
        let arguments = ["boot".to_string(), "--package".to_string(), package.to_string(), "--root".to_string(), layout.root.to_string_lossy().into_owned()];
        Ok(format!(
            "#!/system/bin/sh\n\
             # Replay Integrity removes stale attestation keys and re-applies its configuration here,\n\
             # before the keystore daemon and the Android framework start. When Replay Integrity is\n\
             # uninstalled, it restores what Replay Integrity changed and removes itself; deleting\n\
             # this file disables it.\n\
             {} >/dev/null 2>&1\n",
            BootHook::command(layout, package, &arguments)?,
        ))
    }

    /// The service script. It starts the package watcher in the background, so that the root
    /// manager never waits for it.
    pub fn service_script(layout: &Layout, package: &str) -> Result<String, ReplayError> {
        Ok(format!(
            "#!/system/bin/sh\n\
             # Replay Integrity adds applications installed while the system runs to the attestation\n\
             # targets from here. When Replay Integrity is uninstalled, it restores what Replay\n\
             # Integrity changed and removes itself; deleting this file disables it.\n\
             {} </dev/null >/dev/null 2>&1 &\n",
            BootHook::command(layout, package, &PackageWatcher::new(layout).arguments(package))?,
        ))
    }

    /// The cleanup script. It runs `cleanup` in the background, so that the root manager never
    /// waits for it while `cleanup` waits for the system to start.
    pub fn cleanup_script(layout: &Layout, package: &str) -> Result<String, ReplayError> {
        let arguments = [
            Engine::CLEANUP_COMMAND.to_string(),
            "--package".to_string(),
            package.to_string(),
            "--root".to_string(),
            layout.root.to_string_lossy().into_owned(),
        ];
        Ok(format!(
            "#!/system/bin/sh\n\
             # Replay Integrity keeps files on this device. When Replay Integrity is uninstalled, this\n\
             # script restores what it changed and removes them and itself at the next boot. It is put\n\
             # back while they are kept; to remove everything now, use Uninstall in the application.\n\
             # Engine version {}.\n\
             {} </dev/null >/dev/null 2>&1 &\n",
            env!("CARGO_PKG_VERSION"),
            BootHook::command(layout, package, &arguments)?,
        ))
    }

    /// Whether the cleanup script of this version is installed for every installed root manager.
    /// The script names the version of the engine, so that after an update it is installed again
    /// with the copy of the new engine, which reads what the new version wrote.
    pub fn has_current_cleanup(layout: &Layout, package: &str) -> Result<bool, ReplayError> {
        let script = BootHook::cleanup_script(layout, package)?;
        Ok(RootManager::installed(layout)
            .iter()
            .all(|manager| fs::read(manager.service_directory(layout).join(BootHook::CLEANUP_FILE_NAME)).is_ok_and(|text| text == script.as_bytes())))
    }

    /// Copies the running engine (`executable`) into the store and installs the cleanup script
    /// for every installed root manager. Without a root manager that runs boot scripts, nothing
    /// is installed.
    pub fn install_cleanup(layout: &Layout, executable: &Path, package: &str) -> Result<BootHook, ReplayError> {
        let managers = RootManager::installed(layout);
        let script = BootHook::cleanup_script(layout, package)?;
        if managers.is_empty() {
            return Ok(BootHook::current(layout));
        }
        let store = Store::new(layout);
        store.install_executable(executable)?;
        for manager in &managers {
            let directory = manager.service_directory(layout);
            Journal::create_directory(&store, &directory, BootHook::DIRECTORY_MODE)?;
            Journal::write(&store, &directory.join(BootHook::CLEANUP_FILE_NAME), script.as_bytes(), BootHook::SCRIPT_MODE)?;
        }
        Ok(BootHook::current(layout))
    }

    /// Copies the running engine (`executable`) into the store and installs, for every
    /// installed root manager, the early script and, when `watch` is set, the service script
    /// (which is removed otherwise). A watcher that runs an earlier copy of the engine, or that
    /// `watch` turns off, is ended; starting the current one is the caller's choice. Without a
    /// root manager that runs boot scripts, nothing is installed and the hook has no scripts.
    pub fn install(layout: &Layout, executable: &Path, package: &str, watch: bool) -> Result<BootHook, ReplayError> {
        let managers = RootManager::installed(layout);
        let script = BootHook::script(layout, package)?;
        let service_script = BootHook::service_script(layout, package)?;
        if managers.is_empty() {
            return Ok(BootHook::current(layout));
        }
        let replaced = Store::new(layout).install_executable(executable)?;
        // A watcher that runs an earlier copy is ended, also when the copy was replaced by an
        // earlier attempt whose stop of the watcher failed.
        let watcher = PackageWatcher::new(layout);
        let outdated = watcher.running().is_some_and(|pid| watcher.is_outdated(pid));
        if replaced || outdated || !watch {
            watcher.stop()?;
        }
        let store = Store::new(layout);
        for manager in &managers {
            let directory = manager.hook_directory(layout);
            Journal::create_directory(&store, &directory, BootHook::DIRECTORY_MODE)?;
            Journal::write(&store, &directory.join(BootHook::FILE_NAME), script.as_bytes(), BootHook::SCRIPT_MODE)?;
            let services = manager.service_directory(layout);
            if watch {
                Journal::create_directory(&store, &services, BootHook::DIRECTORY_MODE)?;
                Journal::write(&store, &services.join(BootHook::FILE_NAME), service_script.as_bytes(), BootHook::SCRIPT_MODE)?;
            } else if services.join(BootHook::FILE_NAME).exists() {
                Journal::remove(&store, &services.join(BootHook::FILE_NAME))?;
            }
        }
        // The early script restores the device after the application is uninstalled; the cleanup
        // script would only do it again.
        for path in BootHook::cleanup_candidates(layout) {
            if path.exists() {
                Journal::remove(&store, &path)?;
            }
        }
        // Every script now runs the copy of this version; the copies of earlier versions are no longer run.
        Store::new(layout).remove_legacy_executables()?;
        Ok(BootHook::current(layout))
    }

    /// Removes every script of this engine, with the temporary copies that interrupted installs
    /// left beside them, ends the package watcher, and removes the copy of the engine the
    /// scripts run.
    pub fn remove(layout: &Layout) -> Result<BootHook, ReplayError> {
        let store = Store::new(layout);
        for path in BootHook::candidates(layout) {
            if path.exists() {
                Journal::remove(&store, &path)?;
            }
            Files::remove_orphans(&path);
        }
        PackageWatcher::new(layout).stop()?;
        Files::remove(&store.executable())?;
        store.remove_legacy_executables()?;
        Ok(BootHook::current(layout))
    }

    /// Whether a script of the hook is installed.
    pub fn is_installed(&self) -> bool {
        !self.scripts.is_empty()
    }
}

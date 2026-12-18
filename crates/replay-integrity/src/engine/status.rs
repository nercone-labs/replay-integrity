use android::Capability;
use serde::Serialize;

use crate::{
    BootHook, Component, ComponentState, Conflicts, DaemonState, Engine, Files, Fingerprint, FingerprintReport, InstalledFile, KeyboxVerdict, KeystoreDaemon,
    Module, OutdatedKey, Preferences, Protection, RefreshRecord, ReplayError, RootManager, Settings, TargetList, Zygisk,
};

/// The whole state of the device, for the application.
#[derive(Clone, Debug, PartialEq, Serialize)]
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
    /// What the user chose (`Preferences`); its settings take effect at the next apply.
    pub preferences: Preferences,
    /// The protection the settings of `preferences` match, if any.
    pub protection: Option<Protection>,
    /// Whether the settings of `preferences` differ from the applied `settings`; never before
    /// the device is set up (`Engine::is_pending`).
    pub pending: bool,
    /// Whether a refresh or a repair has set the device up.
    pub set_up: bool,
    /// Whether a file was installed and the keystore daemon not restarted since.
    pub restart_pending: bool,
    pub last_refresh: Option<RefreshRecord>,
    /// When the next scheduled refresh is due (`Engine::refresh_due_at`).
    pub refresh_due_at: Option<u64>,
    /// The capabilities in `Engine::CAPABILITIES` that the engine lacks: when not empty, the
    /// root manager restricts root, and commands that change the system refuse to run.
    pub missing_capabilities: Vec<String>,
    /// Whether every piece needed for STRONG is present: both components, a strong-capable
    /// keybox (a usable EC key, in a file the daemon can read), a sound fingerprint, no
    /// conflicts, and Zygisk for the integrity module.
    pub strong_ready: bool,
}

impl Engine {
    /// Reads the whole state of the device, judging the keybox and the persisted keys with the
    /// certificate status list of `status_json` or the saved copy. Parts that cannot be read are
    /// logged and left empty, so that one broken file does not hide everything else.
    pub fn status(&mut self, status_json: Option<&str>) -> Result<StatusReport, ReplayError> {
        let root_managers = RootManager::installed(&self.layout);
        let zygisk = root_managers.first().map(|manager| manager.zygisk(&self.layout));
        let components: Vec<ComponentState> = Component::ALL.iter().map(|component| component.state(&self.layout)).collect();
        let conflicts = Conflicts::active(&self.layout);
        let status = self.status_list(status_json);
        let clock = self.clock();
        let keybox = self.readable(self.keybox_verdict(status.as_ref(), clock), "the installed keybox");
        let now = clock.now.seconds;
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
        let preferences = self.store.preferences().unwrap_or_else(|error| {
            self.log.warning(format!("the preferences cannot be read: {error}"));
            Preferences::default()
        });
        let outdated_keys = match self.outdated_keys(&settings.key_removal, status.as_ref()) {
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
        let refresh_due_at = Engine::refresh_due_at(&preferences, &state);
        let pending = state.set_up && preferences.settings != settings;
        Ok(StatusReport {
            refresh_due_at,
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
            protection: preferences.protection(),
            pending,
            set_up: state.set_up,
            restart_pending: state.restart_pending,
            last_refresh: state.last_refresh.clone(),
            settings,
            preferences,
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
}

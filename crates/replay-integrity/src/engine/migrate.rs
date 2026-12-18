use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::{
    Engine, Files, FingerprintPreferences, KeyRemovalSettings, KeyboxFormat, KeyboxPreferences, KeyboxReplacement, KeyboxSource, Preferences,
    RefreshPreferences, RefreshRecord, ReplayError, Settings, SpoofFlag, Target, TargetMode, TargetScope,
};

/// What `migrate` did.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MigrationReport {
    /// Whether the settings were taken over; `false` when the engine already keeps preferences,
    /// which are newer than the file.
    pub migrated: bool,
    /// Entries of the file that could not be taken over, each left out.
    pub left_out: Vec<String>,
}

/// The settings document of the application of version 3.1 and earlier (`Settings.Values`), as it
/// stored them in its shared preferences. Every field has the default that version gave it.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct LegacySettings {
    pub auto_keybox: bool,
    pub keybox_replacement: KeyboxReplacement,
    pub keybox_expiry_margin_hours: u32,
    pub auto_fingerprint: bool,
    pub keybox_sources: Option<Vec<KeyboxSource>>,
    /// The single source of versions before the list of sources, and the further ones.
    pub keybox_url: Option<String>,
    pub extra_keybox_urls: Vec<String>,
    /// The version of the default sources the document was migrated to; missing in documents of
    /// the versions before the mirror's list of keyboxes was a default.
    pub keybox_defaults: Option<u32>,
    pub fingerprint_url: String,
    pub refresh_hours: u32,
    pub refresh_unmetered: bool,
    pub restart_on_change: bool,
    pub end_background_applications: bool,
    pub boot_hook: bool,
    pub watch_packages: bool,
    pub hook_installed: bool,
    pub repair_after_boot: bool,
    pub notify_failures: bool,
    pub applied: bool,
    pub restart_pending: bool,
    pub extra_packages: Vec<String>,
    pub excluded_packages: Vec<String>,
    pub licensed_packages: Vec<String>,
    pub target_scope: TargetScope,
    pub target_mode: TargetMode,
    pub play_target_mode: Option<TargetMode>,
    pub spoof_overrides: BTreeMap<String, bool>,
    pub key_removal: KeyRemovalSettings,
    /// Milliseconds since the Unix epoch.
    pub last_refresh_at: Option<u64>,
    pub last_refresh_problems: Vec<String>,
}

impl Default for LegacySettings {
    fn default() -> LegacySettings {
        LegacySettings {
            auto_keybox: true,
            keybox_replacement: KeyboxReplacement::WhenNeeded,
            keybox_expiry_margin_hours: KeyboxPreferences::DEFAULT_EXPIRY_MARGIN_HOURS,
            auto_fingerprint: true,
            keybox_sources: None,
            keybox_url: None,
            extra_keybox_urls: Vec::new(),
            keybox_defaults: None,
            fingerprint_url: FingerprintPreferences::DEFAULT_URL.to_string(),
            refresh_hours: RefreshPreferences::DEFAULT_HOURS,
            refresh_unmetered: false,
            restart_on_change: true,
            end_background_applications: false,
            boot_hook: true,
            watch_packages: true,
            hook_installed: false,
            repair_after_boot: true,
            notify_failures: true,
            applied: false,
            restart_pending: false,
            extra_packages: Vec::new(),
            excluded_packages: Vec::new(),
            licensed_packages: Vec::new(),
            target_scope: TargetScope::AllApplications,
            target_mode: TargetMode::Auto,
            play_target_mode: None,
            spoof_overrides: BTreeMap::new(),
            key_removal: KeyRemovalSettings::default(),
            last_refresh_at: None,
            last_refresh_problems: Vec::new(),
        }
    }
}

impl LegacySettings {
    /// The settings of `json`, read as leniently as the earlier version read them (it replaced a
    /// value it could not read with its default): a field that cannot be read keeps its default,
    /// and a document that is no JSON object gives the defaults. A document that cannot be read
    /// must never stop the application, which takes nothing else over until it is handed over.
    /// Returns the settings and the names of the fields left out.
    pub fn read(json: &[u8]) -> (LegacySettings, Vec<String>) {
        let Ok(serde_json::Value::Object(fields)) = serde_json::from_slice::<serde_json::Value>(json) else {
            return (LegacySettings::default(), vec!["the settings document".to_string()]);
        };
        let mut readable = serde_json::Map::new();
        let mut left_out = Vec::new();
        for (name, value) in fields {
            let alone = serde_json::Value::Object(serde_json::Map::from_iter([(name.clone(), value.clone())]));
            if serde_json::from_value::<LegacySettings>(alone).is_ok() {
                readable.insert(name, value);
            } else {
                left_out.push(name);
            }
        }
        // Every field reads alone, so they read together.
        let settings = serde_json::from_value(serde_json::Value::Object(readable)).unwrap_or_default();
        (settings, left_out)
    }

    /// The default sources of the versions before the mirror's list was added: settings that still
    /// hold exactly these were never changed by the user, and get the current defaults.
    pub fn legacy_default_sources() -> Vec<KeyboxSource> {
        vec![KeyboxSource { url: KeyboxPreferences::DEFAULT_KEYBOX_URL.to_string(), lenient: true, format: KeyboxFormat::Auto }]
    }

    /// The keybox sources, as that version read them: a document without the list held URLs only,
    /// each read strictly except the default mirror, which kept its leniency; a document without
    /// any source has the defaults; sources left exactly as the defaults of the versions before the
    /// list of keyboxes become the current defaults, once.
    pub fn sources(&self) -> Vec<KeyboxSource> {
        let sources = match &self.keybox_sources {
            Some(sources) => sources.clone(),
            None => {
                let mut urls: Vec<&String> = self.keybox_url.iter().chain(&self.extra_keybox_urls).collect();
                urls.dedup();
                if urls.is_empty() {
                    return KeyboxPreferences::default_sources();
                }
                urls.into_iter()
                    .map(|url| KeyboxSource { url: url.clone(), lenient: url == KeyboxPreferences::DEFAULT_KEYBOX_URL, format: KeyboxFormat::Auto })
                    .collect()
            }
        };
        if self.keybox_defaults.is_none() && sources == LegacySettings::legacy_default_sources() { KeyboxPreferences::default_sources() } else { sources }
    }

    /// The preferences of these settings, and what was left out of them: entries the engine would
    /// refuse (a package that is not a package name, an override of a flag this version does not
    /// know, a source that is not HTTPS, a choice that is not one of the choices), each of which
    /// would otherwise fail every apply and every boot.
    pub fn preferences(&self) -> (Preferences, Vec<String>) {
        let mut left_out = Vec::new();
        let mut packages = |list: &[String]| -> Vec<String> {
            list.iter()
                .filter(|package| {
                    let valid = Target::is_package_name(package);
                    if !valid {
                        left_out.push(format!("the package {package}"));
                    }
                    valid
                })
                .cloned()
                .collect()
        };
        let extra_packages = packages(&self.extra_packages);
        let excluded_packages = packages(&self.excluded_packages);
        let licensed_packages = packages(&self.licensed_packages);
        let spoof_overrides = self
            .spoof_overrides
            .iter()
            .filter(|(key, _)| {
                let known = SpoofFlag::from_key(key).is_some();
                if !known {
                    left_out.push(format!("the override of the spoof flag {key}"));
                }
                known
            })
            .map(|(key, value)| (key.clone(), *value))
            .collect();
        // Settings written before `playTargetMode` gave the Play stack `targetMode`; a mode other
        // than automatic was the user's choice, so the Play stack keeps it.
        let play_target_mode = self.play_target_mode.unwrap_or(if self.target_mode == TargetMode::Auto { TargetMode::Generate } else { self.target_mode });
        let settings = Settings {
            extra_packages,
            excluded_packages,
            target_scope: self.target_scope,
            target_mode: self.target_mode,
            play_target_mode,
            spoof_overrides,
            key_removal: self.key_removal.clone(),
            end_background_applications: self.end_background_applications,
        };
        let sources: Vec<KeyboxSource> = self
            .sources()
            .into_iter()
            .filter(|source| {
                let https = Preferences::is_https(&source.url);
                if !https {
                    left_out.push(format!("the keybox source {}", source.url));
                }
                https
            })
            .collect();
        let mut preferences = Preferences {
            settings,
            keybox: KeyboxPreferences {
                automatic: self.auto_keybox,
                replacement: self.keybox_replacement,
                expiry_margin_hours: self.keybox_expiry_margin_hours,
                sources,
            },
            fingerprint: FingerprintPreferences { automatic: self.auto_fingerprint, url: self.fingerprint_url.clone() },
            refresh: RefreshPreferences { hours: self.refresh_hours, unmetered: self.refresh_unmetered },
            restart_on_change: self.restart_on_change,
            boot_hook: self.boot_hook,
            watch_packages: self.watch_packages,
            repair_after_boot: self.repair_after_boot,
            notify_failures: self.notify_failures,
            licensed_packages,
            ..Preferences::default()
        };
        let defaults = Preferences::default();
        if !Preferences::is_https(&preferences.fingerprint.url) {
            left_out.push(format!("the fingerprint source {}", preferences.fingerprint.url));
            preferences.fingerprint.url = defaults.fingerprint.url;
        }
        if !RefreshPreferences::CHOICES.contains(&preferences.refresh.hours) {
            left_out.push(format!("a refresh every {} hours", preferences.refresh.hours));
            preferences.refresh.hours = defaults.refresh.hours;
        }
        if preferences.keybox.expiry_margin_hours < Preferences::MIN_EXPIRY_MARGIN_HOURS {
            left_out.push(format!("an expiry margin of {} hours", preferences.keybox.expiry_margin_hours));
            preferences.keybox.expiry_margin_hours = defaults.keybox.expiry_margin_hours;
        }
        (preferences, left_out)
    }
}

impl Engine {
    /// Takes over the settings of the application of version 3.1 and earlier, from `file`, a copy
    /// of its settings document (`LegacySettings`): the preferences, whether the device was set
    /// up, a pending restart, whether the hook was installed and the last refresh. Nothing is
    /// taken over when the engine keeps preferences already: they are newer than the file, which
    /// the application deletes once this succeeded.
    pub fn migrate(&mut self, file: &Path) -> Result<MigrationReport, ReplayError> {
        let _operation = self.lock_operations()?;
        if self.store.preferences_path().exists() {
            return Ok(MigrationReport { migrated: false, left_out: Vec::new() });
        }
        let (legacy, mut left_out) = LegacySettings::read(&Files::read(file)?);
        let (preferences, refused) = legacy.preferences();
        left_out.extend(refused);
        for entry in &left_out {
            self.log.warning(format!("{entry} is not taken over: this version does not accept it"));
        }
        // The state first: the preferences mark the migration as done.
        self.change_state(|state| {
            state.set_up |= legacy.applied;
            state.restart_pending |= legacy.restart_pending;
            state.hook_installed |= legacy.hook_installed;
            if state.last_refresh.is_none() {
                state.last_refresh = legacy.last_refresh_at.map(|millis| RefreshRecord { at: millis / 1000, problems: legacy.last_refresh_problems.clone() });
            }
        })?;
        self.store.save_preferences(&preferences)?;
        self.log.info("took over the settings of the earlier version");
        Ok(MigrationReport { migrated: true, left_out })
    }
}

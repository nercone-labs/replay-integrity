use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::{Files, KeyRemoval, KeyRemovalSettings, ReplayError, Settings, SpoofFlags, TargetMode, TargetScope};

/// The container a keybox source serves its keybox in (`Container::unwrap`). `Auto` tells it from
/// the download; the others declare the outer container, inside which any further container is
/// still told on its own. `Index` is not a container but a list of keyboxes (`KeyboxIndex`).
///
/// The names of earlier versions of the application (`AUTO`, `XML`, …) are read as well.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum KeyboxFormat {
    #[default]
    #[serde(alias = "AUTO")]
    Auto,
    #[serde(rename = "xml", alias = "XML")]
    XML,
    #[serde(alias = "BASE64")]
    Base64,
    #[serde(alias = "GZIP")]
    Gzip,
    #[serde(alias = "ZIP")]
    Zip,
    #[serde(alias = "INDEX")]
    Index,
}

impl KeyboxFormat {
    pub const NAMES: [(&'static str, KeyboxFormat); 6] = [
        ("auto", KeyboxFormat::Auto),
        ("xml", KeyboxFormat::XML),
        ("base64", KeyboxFormat::Base64),
        ("gzip", KeyboxFormat::Gzip),
        ("zip", KeyboxFormat::Zip),
        ("index", KeyboxFormat::Index),
    ];

    /// The format of its name in `NAMES`.
    pub fn named(name: &str) -> Option<KeyboxFormat> {
        KeyboxFormat::NAMES.iter().find(|(known, _)| *known == name).map(|(_, format)| *format)
    }
}

/// Where keyboxes are downloaded from, with how they are read.
///
/// `lenient` recovers a keybox from broken XML markup (`KeyboxDocument::recover`); it is off
/// unless the user, or the default for the one mirror known to need it, turns it on, so that a
/// damaged keybox of a strict source is declined rather than silently salvaged.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyboxSource {
    pub url: String,
    #[serde(default)]
    pub lenient: bool,
    #[serde(default)]
    pub format: KeyboxFormat,
}

/// When a downloaded keybox replaces the installed one (`KeyboxPolicy`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum KeyboxReplacement {
    /// Only when the installed keybox is missing, revoked, untrusted or about to expire, and not
    /// with a worse one: the keys attested with a working keybox stay current.
    #[default]
    #[serde(alias = "WHEN_NEEDED")]
    WhenNeeded,
    /// Whenever the downloaded keybox is not worse.
    #[serde(alias = "NO_DOWNGRADE")]
    NoDowngrade,
}

/// What a refresh downloads for the keybox.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct KeyboxPreferences {
    /// Whether a refresh downloads the keyboxes of `sources` and installs the best as
    /// `replacement` says. Installing a keybox by hand turns it off, so that the next refresh
    /// does not replace it.
    pub automatic: bool,
    pub replacement: KeyboxReplacement,
    /// How many hours before the installed keybox expires `WhenNeeded` replaces it: longer than
    /// the longest interval of the scheduled refresh, so that a refresh comes in time.
    pub expiry_margin_hours: u32,
    /// The sources; the keyboxes of all of them are offered together and the best is installed.
    pub sources: Vec<KeyboxSource>,
}

impl Default for KeyboxPreferences {
    fn default() -> KeyboxPreferences {
        KeyboxPreferences {
            automatic: true,
            replacement: KeyboxReplacement::WhenNeeded,
            expiry_margin_hours: KeyboxPreferences::DEFAULT_EXPIRY_MARGIN_HOURS,
            sources: KeyboxPreferences::default_sources(),
        }
    }
}

impl KeyboxPreferences {
    pub const DEFAULT_EXPIRY_MARGIN_HOURS: u32 = 48;
    /// The list of every keybox the mirror AlwaysStrong uses published, with its judgement of each.
    pub const DEFAULT_INDEX_URL: &'static str = "https://evoker.qzz.io/keys.json";
    /// The current keybox of the same mirror, served as base64 of the keybox XML.
    pub const DEFAULT_KEYBOX_URL: &'static str = "https://evoker.qzz.io/key";

    /// The sources a fresh installation starts with: the list and the current keybox of the
    /// default mirror, both lenient, because the mirror serves broken markup. They are ordinary
    /// sources after that; nothing is special-cased by URL.
    pub fn default_sources() -> Vec<KeyboxSource> {
        vec![
            KeyboxSource { url: KeyboxPreferences::DEFAULT_INDEX_URL.to_string(), lenient: true, format: KeyboxFormat::Index },
            KeyboxSource { url: KeyboxPreferences::DEFAULT_KEYBOX_URL.to_string(), lenient: true, format: KeyboxFormat::Auto },
        ]
    }

    /// The sources in the order their keyboxes are offered, without a URL repeated.
    pub fn ordered_sources(&self) -> Vec<&KeyboxSource> {
        let mut seen = std::collections::BTreeSet::new();
        self.sources.iter().filter(|source| seen.insert(source.url.as_str())).collect()
    }
}

/// What a refresh downloads for the fingerprint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FingerprintPreferences {
    /// Whether a refresh downloads the fingerprint of `url` and installs it. Installing one by
    /// hand turns it off.
    pub automatic: bool,
    pub url: String,
}

impl Default for FingerprintPreferences {
    fn default() -> FingerprintPreferences {
        FingerprintPreferences { automatic: true, url: FingerprintPreferences::DEFAULT_URL.to_string() }
    }
}

impl FingerprintPreferences {
    /// The Pixel 6a (`bluejay`) canary build of the public canary repository: only devices that
    /// launched on Android 12 still earn STRONG, because Google cross-checks the claimed first
    /// API level against the real launch release.
    pub const DEFAULT_URL: &'static str = "https://raw.githubusercontent.com/Vagelis1608/get_the_canary_miner/main/devices/bluejay.pif.prop";
}

/// When the device is refreshed without the user.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RefreshPreferences {
    /// Hours between scheduled refreshes; 0 turns them off.
    pub hours: u32,
    /// Whether scheduled refreshes wait for an unmetered network. Only the application can tell
    /// whether a network is metered, so the package watcher refreshes on its own only without it.
    pub unmetered: bool,
}

impl Default for RefreshPreferences {
    fn default() -> RefreshPreferences {
        RefreshPreferences { hours: RefreshPreferences::DEFAULT_HOURS, unmetered: false }
    }
}

impl RefreshPreferences {
    pub const DEFAULT_HOURS: u32 = 6;
    pub const CHOICES: [u32; 5] = [0, 3, 6, 12, 24];
}

/// Every choice of the user (`preferences.json` of the store): the settings `apply` applies
/// (`settings`, whose copy applied last is `settings.json`), what a refresh downloads, when the
/// device is refreshed, the boot hook and the restarts.
///
/// Fields this version does not know (written by a newer version) are kept in `other` and
/// written back as they were, so that an older engine never drops a newer choice.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Preferences {
    #[serde(default)]
    pub version: u32,
    #[serde(default)]
    pub settings: Settings,
    #[serde(default)]
    pub keybox: KeyboxPreferences,
    #[serde(default)]
    pub fingerprint: FingerprintPreferences,
    #[serde(default)]
    pub refresh: RefreshPreferences,
    /// Whether a change restarts the keystore daemon and ends the Play processes, so that it takes
    /// effect at once; otherwise at the next reboot.
    #[serde(default = "Preferences::yes")]
    pub restart_on_change: bool,
    /// Whether the root manager runs the engine at every boot, before the framework starts.
    #[serde(default = "Preferences::yes")]
    pub boot_hook: bool,
    /// Whether the boot hook also runs the package watcher, which rebuilds the target list as soon
    /// as an application is installed or removed, and refreshes when one is due.
    #[serde(default = "Preferences::yes")]
    pub watch_packages: bool,
    /// Whether the application repairs after every boot, once the system has started.
    #[serde(default = "Preferences::yes")]
    pub repair_after_boot: bool,
    /// Whether the application notifies a failure of a run without the user.
    #[serde(default = "Preferences::yes")]
    pub notify_failures: bool,
    /// Packages the user confirmed as licensed although Google Play did not install them.
    #[serde(default)]
    pub licensed_packages: Vec<String>,
    #[serde(flatten)]
    pub other: Map<String, Value>,
}

impl Default for Preferences {
    fn default() -> Preferences {
        Preferences {
            version: Preferences::VERSION,
            settings: Settings::default(),
            keybox: KeyboxPreferences::default(),
            fingerprint: FingerprintPreferences::default(),
            refresh: RefreshPreferences::default(),
            restart_on_change: true,
            boot_hook: true,
            watch_packages: true,
            repair_after_boot: true,
            notify_failures: true,
            licensed_packages: Vec::new(),
            other: Map::new(),
        }
    }
}

impl Preferences {
    pub const VERSION: u32 = 1;
    pub const FILE_MODE: u32 = 0o600;

    fn yes() -> bool {
        true
    }

    /// The preferences stored at `path`; `None` when there are none. A file that cannot be
    /// decoded, or whose settings are not acceptable, is an error rather than the defaults:
    /// replacing it would lose the user's choices, and the defaults may restart processes or
    /// remove keys that the user chose to keep.
    pub fn load(path: &Path) -> Result<Option<Preferences>, ReplayError> {
        let Some(bytes) = Files::read_optional(path)? else { return Ok(None) };
        let preferences: Preferences = serde_json::from_slice(&bytes)
            .map_err(|error| ReplayError::Rejected(vec![format!("the preferences in {} cannot be read: {error}", path.display())]))?;
        let problems = preferences.problems();
        if problems.is_empty() { Ok(Some(preferences)) } else { Err(ReplayError::Rejected(problems)) }
    }

    /// Stores the preferences durably.
    pub fn save(&self, path: &Path) -> Result<(), ReplayError> {
        let json = serde_json::to_vec_pretty(self).map_err(|error| ReplayError::io("serialize the preferences", std::io::Error::other(error)))?;
        Files::write_atomic(path, &json, Preferences::FILE_MODE)
    }

    /// Every reason why the preferences are not acceptable: those of the settings, a keybox source
    /// or a fingerprint URL that is not HTTPS, a refresh interval or expiry margin that is not
    /// one of the choices, a licensed package that is not a package name.
    pub fn problems(&self) -> Vec<String> {
        let mut problems = self.settings.problems();
        for source in &self.keybox.sources {
            if !Preferences::is_https(&source.url) {
                problems.push(format!("the keybox source {} is not an HTTPS URL", source.url));
            }
        }
        if !Preferences::is_https(&self.fingerprint.url) {
            problems.push(format!("the fingerprint source {} is not an HTTPS URL", self.fingerprint.url));
        }
        if !RefreshPreferences::CHOICES.contains(&self.refresh.hours) {
            problems.push(format!("a refresh every {} hours is not one of {:?}", self.refresh.hours, RefreshPreferences::CHOICES));
        }
        if self.keybox.expiry_margin_hours < Preferences::MIN_EXPIRY_MARGIN_HOURS {
            problems.push(format!("an expiry margin of {} hours is shorter than the longest refresh interval", self.keybox.expiry_margin_hours));
        }
        for package in &self.licensed_packages {
            if !crate::Target::is_package_name(package) {
                problems.push(format!("{package} is not a package name"));
            }
        }
        problems
    }

    /// Changes the preference at `path` — the names of its fields as `Preferences` is written in
    /// JSON, joined by dots (`keybox.automatic`, `settings.targetScope`) — with `change`, which
    /// gets its JSON value. A path that names no preference, or a value of the wrong type, is an
    /// error, and the preferences stay as they were. The result is not checked here
    /// (`problems`); `Store::save_preferences` refuses preferences that are not acceptable.
    pub fn change(&mut self, path: &str, change: impl FnOnce(&mut Value) -> Result<(), String>) -> Result<(), ReplayError> {
        let refused = |reason: String| ReplayError::Rejected(vec![reason]);
        let mut document = serde_json::to_value(&*self).map_err(|error| refused(error.to_string()))?;
        let mut value = &mut document;
        for name in path.split('.') {
            value = value.as_object_mut().and_then(|object| object.get_mut(name)).ok_or_else(|| refused(format!("there is no preference {path}")))?;
        }
        change(value).map_err(|reason| refused(format!("{path}: {reason}")))?;
        *self = serde_json::from_value(document).map_err(|error| refused(format!("{path}: {error}")))?;
        Ok(())
    }

    /// Changes the preferences by the JSON merge patch `patch` (RFC 7396): an object member
    /// replaces the member of that name, recursively for objects, and `null` removes it, which
    /// returns a preference to its default. A patch that does not give acceptable types is an
    /// error, and the preferences stay as they were.
    pub fn merge(&mut self, patch: &Value) -> Result<(), ReplayError> {
        let refused = |reason: String| ReplayError::Rejected(vec![reason]);
        let mut document = serde_json::to_value(&*self).map_err(|error| refused(error.to_string()))?;
        Preferences::merge_patch(&mut document, patch);
        *self = serde_json::from_value(document).map_err(|error| refused(format!("the patch of the preferences does not fit: {error}")))?;
        Ok(())
    }

    /// Applies the JSON merge patch `patch` to `target` (RFC 7396, section 2).
    pub fn merge_patch(target: &mut Value, patch: &Value) {
        let Value::Object(members) = patch else {
            *target = patch.clone();
            return;
        };
        if !target.is_object() {
            *target = Value::Object(Map::new());
        }
        let Value::Object(object) = target else { return };
        for (name, value) in members {
            if value.is_null() {
                object.remove(name);
            } else {
                Preferences::merge_patch(object.entry(name.clone()).or_insert(Value::Null), value);
            }
        }
    }

    /// Sets the preference at `path` (`change`) to `value`.
    pub fn set(&mut self, path: &str, value: Value) -> Result<(), ReplayError> {
        self.change(path, |current| {
            *current = value;
            Ok(())
        })
    }

    /// Adds `value` to the end of the list at `path` (`change`), unless the list holds it already.
    pub fn add(&mut self, path: &str, value: Value) -> Result<(), ReplayError> {
        self.change(path, |current| {
            let list = current.as_array_mut().ok_or("it is not a list")?;
            if !list.contains(&value) {
                list.push(value);
            }
            Ok(())
        })
    }

    /// Removes every element equal to `value` from the list at `path` (`change`); it is an error
    /// when there is none.
    pub fn remove(&mut self, path: &str, value: &Value) -> Result<(), ReplayError> {
        self.change(path, |current| {
            let list = current.as_array_mut().ok_or("it is not a list")?;
            let before = list.len();
            list.retain(|element| element != value);
            if list.len() == before { Err(format!("the list does not hold {value}")) } else { Ok(()) }
        })
    }

    /// The shortest expiry margin: the longest refresh interval, so that a refresh always comes in
    /// time to replace a keybox before it expires.
    pub const MIN_EXPIRY_MARGIN_HOURS: u32 = 24;

    /// Whether `url` is an absolute `https` URL with a host, as the downloader accepts it.
    pub fn is_https(url: &str) -> bool {
        https::URL::parse(url).is_ok()
    }

    /// The protection the preferences match, or `None` when the user adjusted them.
    pub fn protection(&self) -> Option<Protection> {
        Protection::ALL.into_iter().find(|protection| {
            let mut copy = self.clone();
            protection.apply_to(&mut copy);
            copy == *self
        })
    }

    /// The spoof flags these preferences give, for the API level `sdk`.
    pub fn spoof_flags(&self, sdk: Option<u32>) -> SpoofFlags {
        self.settings.spoof_flags(sdk)
    }
}

/// A set of choices for every preference that trades the safety of the user's data and the quiet
/// of the device against how surely and how quickly STRONG is reached. Choosing one sets them all;
/// the user can then change each, and the preferences match none (`Preferences::protection`).
/// It is not stored, so it can never disagree with the preferences.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Protection {
    /// As little as possible is changed: only the Play stack and wallets are targets, the keys
    /// of the Play stack stay in the device's keystore while it works, no key that may hold what
    /// the user enrolled is removed, and changes wait for the next reboot.
    Safety,
    /// The defaults: the safest set that still reaches STRONG almost surely.
    Balanced,
    /// Every outdated key is removed as soon as its keybox is replaced, a mirror's newer keybox is
    /// taken whenever it is not worse, and background applications are ended on a restart.
    Integrity,
}

impl Protection {
    pub const ALL: [Protection; 3] = [Protection::Safety, Protection::Balanced, Protection::Integrity];

    /// Sets every preference of this protection in `preferences`.
    pub fn apply_to(&self, preferences: &mut Preferences) {
        let settings = &mut preferences.settings;
        settings.target_mode = TargetMode::Auto;
        match self {
            Protection::Safety => {
                preferences.keybox.replacement = KeyboxReplacement::WhenNeeded;
                settings.target_scope = TargetScope::PlayAndWallets;
                settings.play_target_mode = TargetMode::Auto;
                settings.key_removal = KeyRemovalSettings::default();
                preferences.restart_on_change = false;
                settings.end_background_applications = false;
            }
            Protection::Balanced => {
                preferences.keybox.replacement = KeyboxReplacement::WhenNeeded;
                settings.target_scope = TargetScope::AllApplications;
                settings.play_target_mode = TargetMode::Generate;
                settings.key_removal = KeyRemovalSettings::default();
                preferences.restart_on_change = true;
                settings.end_background_applications = false;
            }
            Protection::Integrity => {
                preferences.keybox.replacement = KeyboxReplacement::NoDowngrade;
                settings.target_scope = TargetScope::AllApplications;
                settings.play_target_mode = TargetMode::Generate;
                settings.key_removal = KeyRemovalSettings {
                    integrity: KeyRemoval::WhenReplaced,
                    play: KeyRemoval::WhenReplaced,
                    applications: KeyRemoval::WhenReplaced,
                    integrity_patch: true,
                };
                preferences.restart_on_change = true;
                settings.end_background_applications = true;
            }
        }
    }
}

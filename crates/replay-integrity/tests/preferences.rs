//! Tests of what the engine keeps for the user: the preferences and their changes, the schedule
//! of refreshes, the settings of earlier versions, and the journal that lets the engine leave the
//! device as it found it.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use replay_integrity::{
    Engine, Journal, KeyboxFormat, KeyboxPreferences, KeyboxReplacement, KeyboxSource, Layout, LegacySettings, Log, Preferences, Protection, RefreshRecord,
    State, Store, TargetMode,
};
use serde_json::json;

fn temporary_root() -> PathBuf {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let count = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let base = std::env::temp_dir().join(format!("replay-preferences-{}-{count}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(base.join("data/adb")).unwrap();
    base
}

#[test]
fn a_preference_is_changed_by_its_path() {
    let mut preferences = Preferences::default();
    preferences.set("keybox.automatic", json!(false)).unwrap();
    preferences.set("settings.targetMode", json!("generate")).unwrap();
    preferences.set("refresh.hours", json!(12)).unwrap();
    assert!(!preferences.keybox.automatic);
    assert_eq!(preferences.settings.target_mode, TargetMode::Generate);
    assert_eq!(preferences.refresh.hours, 12);
    preferences.add("licensedPackages", json!("com.example.app")).unwrap();
    preferences.add("licensedPackages", json!("com.example.app")).unwrap();
    assert_eq!(preferences.licensed_packages, ["com.example.app"], "a list holds a value once");
    preferences.remove("licensedPackages", &json!("com.example.app")).unwrap();
    assert!(preferences.licensed_packages.is_empty());
}

#[test]
fn a_change_that_does_not_fit_leaves_the_preferences_as_they_were() {
    let mut preferences = Preferences::default();
    let before = preferences.clone();
    assert!(preferences.set("keybox.nothing", json!(true)).is_err());
    assert!(preferences.set("keybox.automatic.deeper", json!(true)).is_err());
    assert!(preferences.set("keybox.automatic", json!("yes")).is_err());
    assert!(preferences.set("settings.targetMode", json!("sometimes")).is_err());
    assert!(preferences.add("keybox.automatic", json!(true)).is_err());
    assert!(preferences.remove("licensedPackages", &json!("absent.package")).is_err());
    assert_eq!(preferences, before);
}

#[test]
fn preferences_the_engine_would_refuse_are_never_stored() {
    let root = temporary_root();
    let store = Store::new(&Layout::new(&root));
    let mut preferences = Preferences::default();
    preferences.fingerprint.url = "http://plain.example/fingerprint.prop".to_string();
    assert!(store.save_preferences(&preferences).is_err());
    preferences = Preferences::default();
    preferences.refresh.hours = 5;
    assert!(store.save_preferences(&preferences).is_err());
    preferences = Preferences::default();
    preferences.keybox.expiry_margin_hours = Preferences::MIN_EXPIRY_MARGIN_HOURS - 1;
    assert!(store.save_preferences(&preferences).is_err());
    preferences = Preferences::default();
    preferences.licensed_packages.push("not a package".to_string());
    assert!(store.save_preferences(&preferences).is_err());
    assert!(!store.preferences_path().exists());
    store.save_preferences(&Preferences::default()).unwrap();
    assert_eq!(store.preferences().unwrap(), Preferences::default());
    assert_eq!(fs::metadata(store.preferences_path()).unwrap().permissions().mode() & 0o777, 0o600);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn unreadable_preferences_are_an_error_not_the_defaults() {
    let root = temporary_root();
    let store = Store::new(&Layout::new(&root));
    store.create().unwrap();
    fs::write(store.preferences_path(), b"{ broken").unwrap();
    assert!(store.preferences().is_err());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn fields_of_a_later_version_are_kept() {
    let text = json!({ "version": 1, "laterChoice": { "a": 1 } }).to_string();
    let preferences: Preferences = serde_json::from_str(&text).unwrap();
    let written = serde_json::to_value(&preferences).unwrap();
    assert_eq!(written["laterChoice"], json!({ "a": 1 }));
}

#[test]
fn each_protection_is_recognized_and_a_change_leaves_it() {
    for protection in Protection::ALL {
        let mut preferences = Preferences::default();
        protection.apply_to(&mut preferences);
        assert_eq!(preferences.protection(), Some(protection));
        preferences.restart_on_change = !preferences.restart_on_change;
        assert_eq!(preferences.protection(), None);
    }
    assert_eq!(Preferences::default().protection(), Some(Protection::Balanced), "the defaults are Balanced");
}

fn refreshed(at: u64, problems: &[&str]) -> State {
    State { set_up: true, last_refresh: Some(RefreshRecord { at, problems: problems.iter().map(|problem| problem.to_string()).collect() }), ..State::default() }
}

#[test]
fn a_refresh_is_due_an_eighth_of_the_interval_early() {
    let mut preferences = Preferences::default();
    preferences.refresh.hours = 8;
    let interval = 8 * 3600;
    assert_eq!(Engine::refresh_due_at(&preferences, &refreshed(1000, &[])), Some(1000 + interval - interval / 8));
    // Never refreshed: due at once.
    assert_eq!(Engine::refresh_due_at(&preferences, &State { set_up: true, ..State::default() }), Some(0));
}

#[test]
fn a_refresh_with_problems_is_tried_again_sooner() {
    let mut preferences = Preferences::default();
    preferences.refresh.hours = 24;
    assert_eq!(Engine::refresh_due_at(&preferences, &refreshed(1000, &["keybox: down"])), Some(1000 + Engine::RETRY_AFTER_PROBLEMS));
    // A short interval is not made longer.
    preferences.refresh.hours = 3;
    let interval = 3 * 3600;
    assert_eq!(Engine::refresh_due_at(&preferences, &refreshed(1000, &["x"])), Some(1000 + (interval - interval / 8).min(Engine::RETRY_AFTER_PROBLEMS)));
}

#[test]
fn nothing_is_scheduled_before_set_up_or_with_refreshes_off() {
    let mut preferences = Preferences::default();
    assert_eq!(Engine::refresh_due_at(&preferences, &State::default()), None);
    preferences.refresh.hours = 0;
    assert_eq!(Engine::refresh_due_at(&preferences, &refreshed(1000, &[])), None);
}

fn legacy(value: serde_json::Value) -> LegacySettings {
    serde_json::from_value(value).unwrap()
}

#[test]
fn settings_of_an_earlier_version_become_preferences() {
    let (preferences, left_out) = legacy(json!({
        "autoKeybox": false,
        "keyboxReplacement": "NO_DOWNGRADE",
        "keyboxExpiryMarginHours": 72,
        "keyboxSources": [{ "url": "https://mine.example/key", "lenient": false, "format": "GZIP" }],
        "keyboxDefaults": 2,
        "refreshHours": 12,
        "restartOnChange": false,
        "endBackgroundApplications": true,
        "extraPackages": ["com.example.bank", "not a package"],
        "targetMode": "patch",
        "spoofOverrides": { "spoofProvider": false, "noSuchFlag": true },
        "licensedPackages": ["com.example.store"],
    }))
    .preferences();
    assert!(!preferences.keybox.automatic);
    assert_eq!(preferences.keybox.replacement, KeyboxReplacement::NoDowngrade);
    assert_eq!(preferences.keybox.expiry_margin_hours, 72);
    assert_eq!(preferences.keybox.sources, [KeyboxSource { url: "https://mine.example/key".to_string(), lenient: false, format: KeyboxFormat::Gzip }]);
    assert_eq!(preferences.refresh.hours, 12);
    assert!(!preferences.restart_on_change);
    assert!(preferences.settings.end_background_applications);
    assert_eq!(preferences.settings.extra_packages, ["com.example.bank"]);
    assert_eq!(preferences.settings.play_target_mode, TargetMode::Patch, "a chosen mode, from before the Play stack had its own, stays the Play stack's");
    assert_eq!(preferences.settings.spoof_overrides, [("spoofProvider".to_string(), false)]);
    assert_eq!(preferences.licensed_packages, ["com.example.store"]);
    assert_eq!(left_out.len(), 2, "{left_out:?}");
    assert!(preferences.problems().is_empty(), "{:?}", preferences.problems());
}

#[test]
fn sources_of_an_earlier_version_are_read_as_it_read_them() {
    // Only URLs, before the list of sources: the default mirror stays lenient, others are strict.
    let (preferences, _) =
        legacy(json!({ "keyboxUrl": "https://other.example/key", "extraKeyboxUrls": [KeyboxPreferences::DEFAULT_KEYBOX_URL] })).preferences();
    assert_eq!(
        preferences.keybox.sources,
        [
            KeyboxSource { url: "https://other.example/key".to_string(), lenient: false, format: KeyboxFormat::Auto },
            KeyboxSource { url: KeyboxPreferences::DEFAULT_KEYBOX_URL.to_string(), lenient: true, format: KeyboxFormat::Auto },
        ]
    );
    // The defaults of the versions before the mirror's list, never changed: the current defaults.
    let (preferences, _) = legacy(json!({ "keyboxUrl": KeyboxPreferences::DEFAULT_KEYBOX_URL })).preferences();
    assert_eq!(preferences.keybox.sources, KeyboxPreferences::default_sources());
    // No source at all: the defaults.
    let (preferences, _) = legacy(json!({})).preferences();
    assert_eq!(preferences.keybox.sources, KeyboxPreferences::default_sources());
    // A source that is not HTTPS is left out; a choice that is not one of the choices is the default.
    let (preferences, left_out) =
        legacy(json!({ "keyboxSources": [{ "url": "http://plain.example/key" }], "keyboxDefaults": 2, "refreshHours": 5, "fingerprintUrl": "ftp://x" }))
            .preferences();
    assert!(preferences.keybox.sources.is_empty());
    assert_eq!(preferences.refresh.hours, Preferences::default().refresh.hours);
    assert_eq!(preferences.fingerprint.url, Preferences::default().fingerprint.url);
    assert_eq!(left_out.len(), 3, "{left_out:?}");
}

#[test]
fn migrating_takes_over_the_state_once() {
    let root = temporary_root();
    let file = root.join("legacy.json");
    fs::write(
        &file,
        json!({ "applied": true, "restartPending": true, "hookInstalled": true, "lastRefreshAt": 1_700_000_000_123u64, "lastRefreshProblems": ["x"], "refreshHours": 24 })
            .to_string(),
    )
    .unwrap();
    let mut engine = Engine::new(Layout::new(&root));
    let report = engine.migrate(&file).unwrap();
    assert!(report.migrated);
    let state = engine.store.state(&mut Log::new(None));
    assert!(state.set_up && state.restart_pending && state.hook_installed);
    assert_eq!(state.last_refresh, Some(RefreshRecord { at: 1_700_000_000, problems: vec!["x".to_string()] }));
    assert_eq!(engine.store.preferences().unwrap().refresh.hours, 24);
    // The preferences are newer than any file of the earlier version.
    fs::write(&file, json!({ "refreshHours": 3 }).to_string()).unwrap();
    assert!(!engine.migrate(&file).unwrap().migrated);
    assert_eq!(engine.store.preferences().unwrap().refresh.hours, 24);
    fs::remove_dir_all(root).unwrap();
}

/// The application hands its earlier settings over before every command: a document that cannot
/// be read must not stop it for good. Nothing of it is taken over, and the report says so.
#[test]
fn settings_that_cannot_be_read_are_reported_and_the_defaults_taken() {
    let root = temporary_root();
    let file = root.join("legacy.json");
    fs::write(&file, b"not json").unwrap();
    let mut engine = Engine::new(Layout::new(&root));
    let report = engine.migrate(&file).unwrap();
    assert!(report.migrated);
    assert_eq!(report.left_out.len(), 1);
    assert_eq!(engine.store.preferences().unwrap(), Preferences::default());
    assert!(!engine.store.state(&mut Log::new(None)).set_up);
    fs::remove_dir_all(root).unwrap();
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o7777
}

#[test]
fn the_journal_restores_files_as_they_were() {
    let root = temporary_root();
    let layout = Layout::new(&root);
    let store = Store::new(&layout);
    let directory = root.join("data/adb/tricky_store");
    let existing = root.join("data/adb/existing.txt");
    fs::write(&existing, b"before").unwrap();
    fs::set_permissions(&existing, fs::Permissions::from_mode(0o640)).unwrap();
    let removed = root.join("data/adb/removed.txt");
    fs::write(&removed, b"key").unwrap();

    Journal::create_directory(&store, &directory, 0o700).unwrap();
    Journal::write(&store, &directory.join("keybox.xml"), b"new", 0o600).unwrap();
    Journal::write(&store, &existing, b"first", 0o644).unwrap();
    Journal::write(&store, &existing, b"second", 0o644).unwrap();
    Journal::remove(&store, &removed).unwrap();
    assert!(!removed.exists());

    let problems = Journal::load(&store).unwrap().restore(&store, &layout, &mut Log::new(None));
    assert!(problems.is_empty(), "{problems:?}");
    assert_eq!(fs::read(&existing).unwrap(), b"before", "the first original, not an intermediate state");
    assert_eq!(mode(&existing), 0o640);
    assert_eq!(fs::read(&removed).unwrap(), b"key");
    assert!(!directory.exists(), "a directory the engine created and emptied is removed");
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn files_kept_back_are_restored_only_when_asked() {
    let root = temporary_root();
    let layout = Layout::new(&root);
    let store = Store::new(&layout);
    let hook = root.join("data/adb/post-fs-data.d/replay-integrity.sh");
    let other = root.join("data/adb/other.txt");
    fs::create_dir_all(hook.parent().unwrap()).unwrap();
    Journal::write(&store, &hook, b"script", 0o700).unwrap();
    Journal::write(&store, &other, b"engine", 0o600).unwrap();
    let journal = Journal::load(&store).unwrap();
    let problems = journal.restore_files(&store, &layout, std::slice::from_ref(&hook), &mut Log::new(None));
    assert!(problems.is_empty(), "{problems:?}");
    assert!(!other.exists(), "a file the engine created is removed");
    assert_eq!(fs::read(&hook).unwrap(), b"script", "a file kept back stays as it is");
    let problems = journal.restore_files(&store, &layout, &[], &mut Log::new(None));
    assert!(problems.is_empty(), "{problems:?}");
    assert!(!hook.exists());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn the_journal_leaves_what_someone_else_changed_since() {
    let root = temporary_root();
    let layout = Layout::new(&root);
    let store = Store::new(&layout);
    let directory = root.join("data/adb/tricky_store");
    let file = directory.join("target.txt");
    Journal::create_directory(&store, &directory, 0o700).unwrap();
    Journal::write(&store, &file, b"engine", 0o600).unwrap();
    fs::write(&file, b"user").unwrap();
    let problems = Journal::load(&store).unwrap().restore(&store, &layout, &mut Log::new(None));
    assert!(problems.is_empty(), "{problems:?}");
    assert_eq!(fs::read(&file).unwrap(), b"user");
    assert!(directory.exists(), "a directory that holds other files stays");
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_file_the_keystore_deletes_is_put_back() {
    // The keystore deletes the file of a key it deletes; the engine records it before.
    let root = temporary_root();
    let layout = Layout::new(&root);
    let store = Store::new(&layout);
    let key = root.join("data/adb/key.bin");
    fs::write(&key, b"key material").unwrap();
    Journal::before_removal(&store, &key).unwrap();
    fs::remove_file(&key).unwrap();
    let problems = Journal::load(&store).unwrap().restore(&store, &layout, &mut Log::new(None));
    assert!(problems.is_empty(), "{problems:?}");
    assert_eq!(fs::read(&key).unwrap(), b"key material");
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_module_the_engine_installed_is_removed_and_one_it_replaced_restored() {
    let root = temporary_root();
    let layout = Layout::new(&root);
    let store = Store::new(&layout);
    let earlier = layout.modules().join("playintegrityfix");
    fs::create_dir_all(&earlier).unwrap();
    fs::write(earlier.join("module.prop"), b"version=old").unwrap();
    Journal::before_module(&store, &layout, "playintegrityfix").unwrap();
    Journal::before_module(&store, &layout, "tricky_store").unwrap();
    // The root manager installs both.
    fs::write(earlier.join("module.prop"), b"version=new").unwrap();
    let fresh = layout.modules().join("tricky_store");
    fs::create_dir_all(&fresh).unwrap();
    // A second installation does not replace the original of the first.
    Journal::before_module(&store, &layout, "playintegrityfix").unwrap();

    let problems = Journal::load(&store).unwrap().restore(&store, &layout, &mut Log::new(None));
    assert!(problems.is_empty(), "{problems:?}");
    // The earlier version replaces the module at the next boot, as a root manager installs one:
    // from `modules_update`, with the `update` marker; the running module is left whole.
    assert_eq!(fs::read(layout.modules_update().join("playintegrityfix").join("module.prop")).unwrap(), b"version=old");
    assert!(earlier.join("update").exists(), "the module is marked as waiting for its update");
    assert_eq!(fs::read(earlier.join("module.prop")).unwrap(), b"version=new");
    assert!(fresh.join("remove").exists(), "the root manager removes it at the next boot");
    assert!(!layout.modules_update().join("tricky_store").exists());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_merge_patch_follows_the_examples_of_rfc_7396() {
    // Appendix A of RFC 7396: original, patch, result.
    let examples = [
        (json!({"a": "b"}), json!({"a": "c"}), json!({"a": "c"})),
        (json!({"a": "b"}), json!({"b": "c"}), json!({"a": "b", "b": "c"})),
        (json!({"a": "b"}), json!({"a": null}), json!({})),
        (json!({"a": "b", "b": "c"}), json!({"a": null}), json!({"b": "c"})),
        (json!({"a": ["b"]}), json!({"a": "c"}), json!({"a": "c"})),
        (json!({"a": "c"}), json!({"a": ["b"]}), json!({"a": ["b"]})),
        (json!({"a": {"b": "c"}}), json!({"a": {"b": "d", "c": null}}), json!({"a": {"b": "d"}})),
        (json!({"a": [{"b": "c"}]}), json!({"a": [1]}), json!({"a": [1]})),
        (json!(["a", "b"]), json!(["c", "d"]), json!(["c", "d"])),
        (json!({"a": "b"}), json!(["c"]), json!(["c"])),
        (json!({"a": "foo"}), json!(null), json!(null)),
        (json!({"a": "foo"}), json!("bar"), json!("bar")),
        (json!({"e": null}), json!({"a": 1}), json!({"e": null, "a": 1})),
        (json!([1, 2]), json!({"a": "b", "c": null}), json!({"a": "b"})),
        (json!({}), json!({"a": {"bb": {"ccc": null}}}), json!({"a": {"bb": {}}})),
    ];
    for (original, patch, result) in examples {
        let mut target = original.clone();
        Preferences::merge_patch(&mut target, &patch);
        assert_eq!(target, result, "{original} with {patch}");
    }
}

#[test]
fn a_merge_patch_changes_only_what_it_names() {
    let mut preferences = Preferences::default();
    preferences.licensed_packages.push("com.example.store".to_string());
    preferences.merge(&json!({ "keybox": { "automatic": false }, "settings": { "targetScope": "playAndWallets" } })).unwrap();
    assert!(!preferences.keybox.automatic);
    assert_eq!(preferences.keybox.sources, KeyboxPreferences::default_sources(), "the rest of the object stays");
    assert_eq!(preferences.licensed_packages, ["com.example.store"]);
    // `null` returns a preference to its default.
    preferences.merge(&json!({ "keybox": { "automatic": null } })).unwrap();
    assert!(preferences.keybox.automatic);
    // A patch of the wrong types changes nothing.
    let before = preferences.clone();
    assert!(preferences.merge(&json!({ "refresh": { "hours": "often" } })).is_err());
    assert_eq!(preferences, before);
}

/// A change the engine records but cannot make (a full disk, a write cut off) leaves the file as
/// the engine had it: uninstalling still puts the original back.
#[test]
fn a_change_that_was_not_made_does_not_keep_the_original_from_being_restored() {
    let root = temporary_root();
    let layout = Layout::new(&root);
    let store = Store::new(&layout);
    let directory = root.join("module");
    fs::create_dir_all(&directory).unwrap();
    let path = directory.join("target.txt");
    fs::write(&path, b"original").unwrap();
    Journal::write(&store, &path, b"first", 0o644).unwrap();
    // Writing is refused (as a full disk refuses it): the second change is recorded, not made.
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o555)).unwrap();
    let refused = Journal::write(&store, &path, b"second", 0o644);
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(refused.is_err(), "the write is refused");
    assert_eq!(fs::read(&path).unwrap(), b"first");

    let problems = Journal::load(&store).unwrap().restore(&store, &layout, &mut Log::new(None));
    assert!(problems.is_empty(), "{problems:?}");
    assert_eq!(fs::read(&path).unwrap(), b"original");
    fs::remove_dir_all(root).unwrap();
}

/// The root manager moves a module waiting in `modules_update` into `modules` at the next boot,
/// with what the engine wrote into it: uninstalling finds those files where they are now.
#[test]
fn a_file_written_into_a_pending_module_update_is_restored_after_the_update_took_effect() {
    let root = temporary_root();
    let layout = Layout::new(&root);
    let store = Store::new(&layout);
    let pending = layout.modules_update().join("conflicting");
    fs::create_dir_all(&pending).unwrap();
    fs::write(pending.join("module.prop"), b"id=conflicting").unwrap();
    Journal::write(&store, &pending.join("disable"), b"", 0o644).unwrap();
    // The next boot: the update becomes the module.
    fs::create_dir_all(layout.modules()).unwrap();
    fs::rename(&pending, layout.modules().join("conflicting")).unwrap();

    let problems = Journal::load(&store).unwrap().restore(&store, &layout, &mut Log::new(None));
    assert!(problems.is_empty(), "{problems:?}");
    assert!(!layout.modules().join("conflicting").join("disable").exists(), "the module is enabled again");
    assert!(layout.modules().join("conflicting").join("module.prop").exists());
    fs::remove_dir_all(root).unwrap();
}

/// The earlier version read its document leniently, putting its default in place of a value it
/// could not read; a document it accepted must never stop the hand-over, and with it every
/// operation of the application.
#[test]
fn a_legacy_document_with_values_this_version_cannot_read_is_taken_over_without_them() {
    let document = json!({
        "autoKeybox": false,
        "refreshHours": 12,
        "targetScope": "aScopeOfALaterVersion",
        "bootHook": null,
        "applied": true,
    });
    let (settings, left_out) = LegacySettings::read(&serde_json::to_vec(&document).unwrap());
    assert!(!settings.auto_keybox);
    assert_eq!(settings.refresh_hours, 12);
    assert!(settings.applied);
    assert_eq!(settings.boot_hook, LegacySettings::default().boot_hook);
    let mut left_out = left_out;
    left_out.sort();
    assert_eq!(left_out, ["bootHook", "targetScope"]);

    let (settings, left_out) = LegacySettings::read(b"not json");
    assert_eq!(settings.refresh_hours, LegacySettings::default().refresh_hours);
    assert_eq!(left_out.len(), 1);
}

//! The engine of Replay Integrity: it keeps the pieces that make Play Integrity report STRONG on
//! a rooted device consistent and valid, without a reboot.
//!
//! Replay Integrity drives two modules rather than replacing them:
//!
//! - TEESimulator-RS (module `tricky_store`) simulates hardware key attestation from a keybox.
//! - PlayIntegrityFork (module `playintegrityfix`) spoofs the build of Google Play services.
//!
//! The engine installs and updates these modules through the root manager, writes their
//! configuration (`keybox.xml`, `target.txt`, `security_patch.txt`, `custom.pif.prop`), and
//! checks the keybox against the Google trust anchors and the certificate status list.
//!
//! The verdict of such a setup decays over days for reasons the modules do not handle on their
//! own: the keybox is revoked or expires, the fingerprint's build stops being accepted, the
//! spoof flags are reset by the modules' own refresh scripts, and — the subtlest — TEESimulator
//! keeps per-application keys it generated with an older keybox, so those applications keep
//! receiving a chain built from a keybox that is no longer valid. `Engine::apply` re-applies the
//! configuration and removes those of the outdated keys that the settings allow it to remove
//! (`KeyRemovalSettings`), keeping by default the keys that may hold what the user enrolled; run at boot (through the boot hook, `Engine::boot`) and
//! periodically (by the application), it is what keeps the verdict from decaying. The package
//! watcher (`Engine::watch`) keeps the target list current between those runs, so that an
//! application installed in the meantime is attested at once.
//!
//! The engine also downloads what it installs (`Downloader`), over HTTPS with BoringSSL: the
//! keyboxes of the sources the user chose, the fingerprint and the certificate status list. The
//! application only shows the state and passes on what the user does, so every operation of the
//! application is also a command of the engine.
//!
//! Every file the engine writes outside its store is recorded first, with a copy of what it
//! replaced (`Journal`), so that `Engine::uninstall` leaves the device as it found it.

mod components;
mod config;
mod container;
mod daemon;
mod data_input;
mod download;
mod engine;
mod error;
mod files;
mod fingerprint;
mod hook;
mod journal;
mod keybox_index;
mod keystore_daemon;
mod layout;
mod log;
mod module;
mod patch_date;
mod persistent_keys;
mod preferences;
mod root_manager;
mod store;
mod targets;
mod verify;
mod watcher;

pub use components::{Component, ComponentState, Conflicts, Flavor};
pub use config::{KeyRemoval, KeyRemovalSettings, KeystoreConfig, Settings, TargetScope};
pub use container::Container;
pub use daemon::Daemon;
pub use data_input::DataInput;
pub use download::{Download, Downloader, SourceKeyboxes};
pub use engine::{
    ApplyMode, ApplyReport, BootReport, ChosenFile, Declined, Engine, InstallReport, KeyboxCandidate, KeyboxPolicy, LegacySettings, MigrationReport,
    RefreshReport, RepairReport, ScheduledRefresh, StatusReport, UninstallReport,
};
pub use error::ReplayError;
pub use files::Files;
pub use fingerprint::{Fingerprint, FingerprintProblem, FingerprintReport, SpoofFlag, SpoofFlags};
pub use hook::BootHook;
pub use journal::{Journal, JournaledFile, JournaledModule, Original};
pub use keybox_index::{IndexEntry, KeyboxIndex, RFC3339};
pub use keystore_daemon::{DaemonState, KeystoreDaemon};
pub use layout::Layout;
pub use log::{Log, LogLevel, LogLine};
pub use module::Module;
pub use patch_date::PatchDate;
pub use persistent_keys::{KeyCategory, OutdatedKey, OutdatedReason, PersistedKey};
pub use preferences::{FingerprintPreferences, KeyboxFormat, KeyboxPreferences, KeyboxReplacement, KeyboxSource, Preferences, Protection, RefreshPreferences};
pub use root_manager::{RootManager, Zygisk};
pub use store::{ApplyLock, InstalledFile, RefreshRecord, State, Store};
pub use targets::{Target, TargetList, TargetMode};
pub use verify::{Approval, Clock, KeyProblem, KeyVerdict, KeyboxRank, KeyboxVerdict, ProvisioningRank, Verifier};
pub use watcher::{PackageWatcher, WatchReport};

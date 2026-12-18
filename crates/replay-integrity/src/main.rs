use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use android::ControlGroup;
use clap::{Parser, Subcommand, ValueEnum};
use replay_integrity::{
    BootHook, ChosenFile, Component, Downloader, Engine, Layout, LogLine, PackageWatcher, Preferences, Protection, ReplayError, TargetList,
};
use serde::Serialize;
use serde_json::{Value, json};

/// Replay Integrity: keeps the keybox, the fingerprint and the configuration of TEESimulator-RS
/// and PlayIntegrityFork valid. Every operation of the application can be run from here.
///
/// Every command prints one JSON object to standard output, `{"ok": true, "result": ...,
/// "log": [...]}` or `{"ok": false, "error": {"kind": ..., "message": ...}, "log": [...]}`, and
/// exits with status 0 or 1 accordingly. A command line that cannot be parsed prints the usage to
/// standard error and the error object (of kind `usage`) to standard output, and exits with 2.
#[derive(Parser)]
#[command(name = "replay-integrity", version, disable_version_flag = true)]
struct CommandLine {
    #[command(subcommand)]
    command: Command,
    /// The base directory, an absolute path: `/` on a device.
    #[arg(long, global = true, default_value = "/")]
    root: PathBuf,
    /// The application the engine belongs to: the boot hook removes the engine once it is
    /// uninstalled.
    #[arg(long, global = true, default_value = Engine::DEFAULT_PACKAGE)]
    package: String,
}

#[derive(Subcommand)]
enum Command {
    /// Everything the application shows: the components, the keybox, the fingerprint, the
    /// targets, the persisted keys, the boot hook, the preferences and the last refresh.
    #[command(alias = "status")]
    State {
        /// A copy of Google's certificate status list to judge with; the copy the last refresh
        /// downloaded by default.
        #[arg(long)]
        status: Option<PathBuf>,
    },
    /// Downloads the keybox and the fingerprint (each unless the user keeps their own), installs
    /// them, applies the preferences and installs or removes the boot hook.
    Refresh {
        /// Only when a scheduled refresh is due, and not while another operation runs.
        #[arg(long)]
        if_due: bool,
    },
    /// Applies the preferences again without downloading anything.
    Repair {
        /// Restart the keystore daemon and the Play processes afterwards.
        #[arg(long)]
        restart: bool,
    },
    /// Applies the settings of the preferences.
    Apply {
        /// Leave the keystore daemon and the Play processes running: the change takes effect
        /// when they next start.
        #[arg(long)]
        no_restart: bool,
    },
    /// Restarts the keystore daemon and the Play processes.
    Restart,
    /// Installs a keybox or a fingerprint file and turns its automatic refresh off.
    Install { kind: FileKind, file: PathBuf },
    /// Describes a keybox or a fingerprint file without installing it.
    Inspect {
        kind: FileKind,
        file: PathBuf,
        /// Read a keybox with broken markup as far as it can be.
        #[arg(long)]
        lenient: bool,
        /// A copy of Google's certificate status list to judge a keybox with.
        #[arg(long)]
        status: Option<PathBuf>,
    },
    /// The persisted keys of TEESimulator-RS that are outdated.
    #[command(subcommand)]
    Keys(KeysCommand),
    /// The packages `target.txt` would hold with the preferences; it changes nothing (`apply`
    /// writes it).
    Targets,
    /// The modules Replay Integrity drives, and those that conflict with them.
    #[command(subcommand)]
    Module(ModuleCommand),
    /// What the user chose.
    #[command(subcommand)]
    Preferences(PreferencesCommand),
    /// The boot hook (normally installed and removed by `refresh` as the preferences say).
    #[command(subcommand)]
    Hook(HookCommand),
    /// Takes over the settings of the application of an earlier version, from a copy of its
    /// settings document.
    Migrate { file: PathBuf },
    /// Leaves the device as it was before Replay Integrity was used, and removes everything the
    /// engine keeps: the store, the boot hook and the package watcher. Keys that the device's
    /// keystore deleted cannot be restored.
    Uninstall,
    /// The version of the engine.
    Version,
    /// Applies the saved settings before the framework starts (run by the boot hook).
    #[command(hide = true)]
    Boot,
    /// The package watcher (started by the service script of the boot hook).
    #[command(hide = true)]
    Watch,
    /// Restores the device once the application is uninstalled (started by `boot`).
    #[command(hide = true)]
    Cleanup,
}

#[derive(Clone, Copy, ValueEnum)]
enum FileKind {
    Keybox,
    Fingerprint,
}

#[derive(Subcommand)]
enum KeysCommand {
    /// Lists the outdated persisted keys, with whether the next repair removes each.
    List,
    /// Removes the persisted key of an application, losing what was enrolled with it.
    Remove {
        #[arg(long)]
        uid: u32,
        #[arg(long)]
        alias: String,
    },
}

#[derive(Subcommand)]
enum ModuleCommand {
    /// Installs TEESimulator-RS (keystore) or PlayIntegrityFork (integrity) from a module zip
    /// through the root manager.
    Install { component: ComponentName, zip: PathBuf },
    /// Disables the modules that conflict with them.
    DisableConflicts,
}

#[derive(Clone, Copy, ValueEnum)]
enum ComponentName {
    Keystore,
    Integrity,
}

#[derive(Subcommand)]
enum PreferencesCommand {
    /// Prints the preferences.
    Show,
    /// Sets a preference. PATH is the names of its fields in `preferences show`, joined by dots
    /// (`keybox.automatic`, `settings.targetScope`); VALUE is JSON, or a word that is taken as
    /// a JSON string.
    Set { path: String, value: String },
    /// Adds VALUE to the list at PATH, as `set` takes them.
    Add { path: String, value: String },
    /// Removes VALUE from the list at PATH, as `set` takes them.
    Remove { path: String, value: String },
    /// Changes the preferences by a JSON merge patch (RFC 7396), given as text: one change of
    /// several preferences at once, which keeps the preferences it does not name.
    Merge { patch: String },
    /// Sets every preference of a protection.
    Protection { protection: ProtectionName },
    /// Replaces the preferences with those of a file.
    Import { file: PathBuf },
    /// Returns to the default preferences.
    Reset,
}

#[derive(Clone, Copy, ValueEnum)]
enum ProtectionName {
    Safety,
    Balanced,
    Integrity,
}

#[derive(Subcommand)]
enum HookCommand {
    /// Installs the boot hook, with the package watcher unless --no-watch.
    Install {
        #[arg(long)]
        no_watch: bool,
    },
    /// Removes the boot hook and ends the package watcher.
    Remove,
    /// Installs or removes the boot hook as the preferences say.
    Sync,
}

impl CommandLine {
    fn json<T: Serialize>(value: &T) -> Result<Value, ReplayError> {
        serde_json::to_value(value).map_err(|error| ReplayError::io("serialize the result", std::io::Error::other(error)))
    }

    fn read(path: &Path) -> Result<Vec<u8>, ReplayError> {
        fs::read(path).map_err(|error| ReplayError::io_at("read", path, error))
    }

    /// The certificate status list of `path`, as text.
    fn status_list(path: Option<&Path>) -> Result<Option<String>, ReplayError> {
        let Some(path) = path else { return Ok(None) };
        String::from_utf8(CommandLine::read(path)?).map(Some).map_err(|_| ReplayError::Rejected(vec!["the status list is not UTF-8 text".to_string()]))
    }

    /// The value of a preference as the command line gives it: JSON, or a word taken as a string.
    fn value(text: &str) -> Value {
        serde_json::from_str(text).unwrap_or_else(|_| Value::String(text.to_string()))
    }

    /// The name of `path`, for messages.
    fn file_name(path: &Path) -> String {
        path.file_name().map_or_else(|| path.display().to_string(), |name| name.to_string_lossy().into_owned())
    }

    fn preferences_report(engine: &mut Engine, change: impl FnOnce(&mut Preferences) -> Result<(), ReplayError>) -> Result<Value, ReplayError> {
        let changed = engine.change_preferences(change)?;
        CommandLine::preferences_result(engine, changed)
    }

    fn preferences_result(engine: &mut Engine, (preferences, hook): (Preferences, Option<BootHook>)) -> Result<Value, ReplayError> {
        let pending = engine.is_pending(&preferences);
        Ok(json!({
            "preferences": CommandLine::json(&preferences)?,
            "protection": preferences.protection(),
            "pending": pending,
            "hook": CommandLine::json(&hook)?,
        }))
    }

    fn run(self) -> (Result<Value, ReplayError>, Vec<LogLine>) {
        if !self.root.is_absolute() {
            return (Err(ReplayError::refused("--root must be an absolute path")), Vec::new());
        }
        let mut engine = Engine::new(Layout::new(&self.root));
        engine.package = self.package.clone();
        let result = Engine::require_package_name(&self.package).and_then(|()| self.execute(&mut engine));
        // Whatever the command did, a store it made must not stay after the application is
        // uninstalled; a failure here does not fail the command, whose work is done.
        // Under a restricted root nothing can be installed, and every command would say so.
        if Engine::require_root().is_ok()
            && let Err(error) = engine.ensure_cleanup()
        {
            engine.log.warning(format!("the cleanup script was not installed; the next command tries again: {error}"));
        }
        (result, engine.log.lines)
    }

    /// Runs the command. Commands that change the system check first that the engine runs as
    /// unrestricted root, so that a restricted root reports that, not a failure to read a file.
    fn execute(&self, engine: &mut Engine) -> Result<Value, ReplayError> {
        let changes_system = !matches!(
            &self.command,
            Command::State { .. }
                | Command::Inspect { .. }
                | Command::Version
                | Command::Preferences(PreferencesCommand::Show)
                | Command::Keys(KeysCommand::List)
        );
        if changes_system {
            Engine::require_root()?;
        }
        match &self.command {
            Command::State { status } => CommandLine::json(&engine.status(CommandLine::status_list(status.as_deref())?.as_deref())?),
            Command::Refresh { if_due } => {
                let downloader = Downloader::android(Downloader::options())?;
                if *if_due { CommandLine::json(&engine.refresh_if_due(&downloader)?) } else { CommandLine::json(&engine.refresh(&downloader)?) }
            }
            Command::Repair { restart } => CommandLine::json(&engine.repair(*restart)?),
            Command::Apply { no_restart } => CommandLine::json(&engine.apply_saved(!no_restart)?),
            Command::Restart => {
                let preferences = engine.store.preferences()?;
                let _operation = engine.lock_operations()?;
                Ok(json!({ "restarted": engine.restart_now(&preferences)? }))
            }
            Command::Install { kind, file } => {
                let kind = match kind {
                    FileKind::Keybox => ChosenFile::Keybox,
                    FileKind::Fingerprint => ChosenFile::Fingerprint,
                };
                CommandLine::json(&engine.install_chosen(kind, &CommandLine::read(file)?, &CommandLine::file_name(file))?)
            }
            Command::Inspect { kind: FileKind::Keybox, file, lenient, status } => {
                let status = match CommandLine::status_list(status.as_deref())? {
                    Some(status) => Some(status),
                    None => engine.store.status_list(),
                };
                CommandLine::json(&engine.inspect_keybox(&CommandLine::read(file)?, status.as_deref(), *lenient)?)
            }
            Command::Inspect { kind: FileKind::Fingerprint, file, .. } => CommandLine::json(&engine.inspect_fingerprint(&CommandLine::read(file)?)?),
            Command::Keys(KeysCommand::List) => {
                let preferences = engine.store.preferences()?;
                let status = engine.store.status_list();
                CommandLine::json(&engine.outdated_keys_of(&preferences.settings, status.as_deref())?)
            }
            Command::Keys(KeysCommand::Remove { uid, alias }) => {
                let (removed, kept) = engine.remove_key_now(*uid, alias)?;
                Ok(json!({ "removed": removed, "kept": kept }))
            }
            Command::Targets => {
                let preferences = engine.store.preferences()?;
                let (installed, third_party) = engine.installed_packages()?;
                CommandLine::json(&TargetList::build(&installed, &third_party, &preferences.settings))
            }
            Command::Module(ModuleCommand::Install { component, zip }) => {
                let component = match component {
                    ComponentName::Keystore => Component::Keystore,
                    ComponentName::Integrity => Component::Integrity,
                };
                let _operation = engine.lock_operations()?;
                Ok(json!({ "output": engine.install_module(component, zip.as_os_str())? }))
            }
            Command::Module(ModuleCommand::DisableConflicts) => {
                let _operation = engine.lock_operations()?;
                CommandLine::json(&engine.disable_conflicts()?)
            }
            Command::Preferences(command) => self.preferences(engine, command),
            Command::Hook(HookCommand::Install { no_watch }) => {
                let _operation = engine.lock_operations()?;
                let package = engine.package.clone();
                CommandLine::json(&engine.install_hook(&package, !no_watch)?)
            }
            Command::Hook(HookCommand::Remove) => {
                let _operation = engine.lock_operations()?;
                CommandLine::json(&engine.remove_hook()?)
            }
            Command::Hook(HookCommand::Sync) => {
                let _operation = engine.lock_operations()?;
                let preferences = engine.store.preferences()?;
                CommandLine::json(&engine.synchronize_hook(&preferences)?)
            }
            Command::Migrate { file } => CommandLine::json(&engine.migrate(file)?),
            Command::Uninstall => CommandLine::json(&engine.uninstall()?),
            Command::Version => Ok(json!({ "version": env!("CARGO_PKG_VERSION") })),
            Command::Boot => {
                let package = engine.package.clone();
                CommandLine::json(&engine.boot(&package)?)
            }
            Command::Cleanup => engine.cleanup().map(|cleaned| json!({ "cleaned": cleaned })),
            Command::Watch => {
                let package = engine.package.clone();
                let watcher = PackageWatcher::new(&engine.layout);
                CommandLine::json(&engine.watch(&package, &watcher)?)
            }
        }
    }

    fn preferences(&self, engine: &mut Engine, command: &PreferencesCommand) -> Result<Value, ReplayError> {
        match command {
            PreferencesCommand::Show => {
                let preferences = engine.store.preferences()?;
                Ok(json!({ "preferences": CommandLine::json(&preferences)?, "protection": preferences.protection() }))
            }
            PreferencesCommand::Set { path, value } => CommandLine::preferences_report(engine, |preferences| preferences.set(path, CommandLine::value(value))),
            PreferencesCommand::Add { path, value } => CommandLine::preferences_report(engine, |preferences| preferences.add(path, CommandLine::value(value))),
            PreferencesCommand::Remove { path, value } => {
                CommandLine::preferences_report(engine, |preferences| preferences.remove(path, &CommandLine::value(value)))
            }
            PreferencesCommand::Merge { patch } => {
                let patch: Value = serde_json::from_str(patch).map_err(|error| ReplayError::Rejected(vec![format!("the patch is not JSON: {error}")]))?;
                CommandLine::preferences_report(engine, |preferences| preferences.merge(&patch))
            }
            PreferencesCommand::Protection { protection } => {
                let protection = match protection {
                    ProtectionName::Safety => Protection::Safety,
                    ProtectionName::Balanced => Protection::Balanced,
                    ProtectionName::Integrity => Protection::Integrity,
                };
                CommandLine::preferences_report(engine, |preferences| {
                    protection.apply_to(preferences);
                    Ok(())
                })
            }
            PreferencesCommand::Import { file } => {
                let imported: Preferences = serde_json::from_slice(&CommandLine::read(file)?)
                    .map_err(|error| ReplayError::Rejected(vec![format!("the preferences of {} cannot be read: {error}", file.display())]))?;
                let replaced = engine.replace_preferences(imported)?;
                CommandLine::preferences_result(engine, replaced)
            }
            PreferencesCommand::Reset => {
                let replaced = engine.replace_preferences(Preferences::default())?;
                CommandLine::preferences_result(engine, replaced)
            }
        }
    }
}

/// Prints the result object. A reader that has gone (a closed pipe) is not an error of the
/// command, whose work is done: `println!` would panic, and the engine abort, instead.
fn print(output: &Value) {
    use std::io::Write;
    let _ = writeln!(std::io::stdout().lock(), "{output}");
}

fn main() -> ExitCode {
    let command_line = match CommandLine::try_parse() {
        Ok(command_line) => command_line,
        Err(error) => {
            use clap::error::ErrorKind;
            if matches!(error.kind(), ErrorKind::DisplayHelp | ErrorKind::DisplayVersion) {
                let _ = error.print();
                return ExitCode::SUCCESS;
            }
            eprintln!("{}", error.render());
            let message = error.kind().as_str().map_or_else(|| error.to_string(), str::to_string);
            print(&json!({ "ok": false, "error": { "kind": "usage", "message": message }, "log": [] }));
            return ExitCode::from(2);
        }
    };
    // An engine the application started through an `su` that raises the calling process itself
    // (KernelSU, APatch) is in the group of the application process, which the system freezes
    // while the application is cached and ends whole with it. It leaves that group before
    // anything else, and the processes it starts are outside it too. Run as the application, it
    // has nothing to leave the system for, and could not.
    if Engine::uid() == 0 {
        ControlGroup::leave_application(Path::new("/"));
    }
    let (result, log) = command_line.run();
    let (output, status) = match result {
        Ok(result) => (json!({ "ok": true, "result": result, "log": log }), ExitCode::SUCCESS),
        Err(error) => (json!({ "ok": false, "error": { "kind": error.kind(), "message": error.to_string() }, "log": log }), ExitCode::FAILURE),
    };
    print(&output);
    status
}

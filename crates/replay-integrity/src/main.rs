use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use android::ControlGroup;

use replay_integrity::{ApplyMode, Component, Engine, KeyboxCandidate, KeyboxPolicy, Layout, LogLine, PackageWatcher, ReplayError, Settings};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// A subcommand of the command line.
enum Command {
    Status,
    InspectKeybox { file: PathBuf, lenient: bool },
    InspectFingerprint { file: PathBuf },
    InstallKeybox { file: PathBuf, source: Option<String>, policy: KeyboxPolicy, lenient: bool },
    InstallKeyboxes { candidates: PathBuf, policy: KeyboxPolicy },
    InstallFingerprint { file: PathBuf, source: Option<String> },
    Targets,
    Apply { mode: ApplyMode },
    Boot { package: String },
    Watch { package: String },
    Restart,
    OutdatedKeys,
    RemoveKey { uid: u32, alias: String },
    DisableConflicts,
    InstallModule { component: Component, zip: PathBuf },
    InstallHook { package: String, watch: bool },
    RemoveHook,
    Version,
}

/// One keybox of the list that `install-keybox --candidates` reads: its file, where it came from
/// (as `--source`) and whether it is read leniently (as `--lenient`).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CandidateFile {
    file: PathBuf,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    lenient: bool,
}

impl CandidateFile {
    /// The keyboxes of the JSON list at `path`, read from their files.
    fn read_all(path: &PathBuf) -> Result<Vec<KeyboxCandidate>, ReplayError> {
        let list: Vec<CandidateFile> = serde_json::from_slice(&CommandLine::read(path)?)
            .map_err(|error| ReplayError::Rejected(vec![format!("the list of keyboxes is not valid: {error}")]))?;
        list.into_iter().map(|entry| Ok(KeyboxCandidate { bytes: CommandLine::read(&entry.file)?, source: entry.source, lenient: entry.lenient })).collect()
    }
}

/// The parsed command line: `replay-integrity <command> [arguments] [--root DIR] [--status FILE] [--settings FILE]`.
///
/// Every command prints one JSON object to standard output:
/// `{"ok": true, "result": ..., "log": [...]}` or
/// `{"ok": false, "error": {"kind": ..., "message": ...}, "log": [...]}`, and exits with status
/// 0 or 1. A command line that cannot be parsed prints the usage to standard error and the
/// error object to standard output, and exits with status 2.
///
/// `--status FILE` is a JSON copy of Google's certificate status list, which the application
/// fetches; without it, revocation is not checked and the result says so. `--settings FILE` is
/// the settings of the user (`Settings`); without it, the settings `apply` saved are used, or
/// the defaults when none were saved, so that a command never overwrites what the user chose
/// with defaults behind their back. `--source` records where an
/// installed file came from. `--policy` says when `install-keybox` replaces the installed
/// keybox (`KeyboxPolicy`): `replace` (the default, for a file the user chose), `no-downgrade`
/// or `when-needed`, with `--expiry-margin HOURS` (default `CommandLine::DEFAULT_EXPIRY_MARGIN_HOURS`).
/// `install-keybox --candidates LIST.json` offers several keyboxes at once and installs the best
/// (`Engine::install_keyboxes`): the list is a JSON array of `{"file": PATH, "source": TEXT,
/// "lenient": BOOL}`, of which only `file` is required.
/// `apply`, `status`, `outdated-keys` and `remove-key` judge persisted keys with `--status`, or
/// the copy of it that `apply` saved last. `--root` is the base directory, `/` on a device.
struct CommandLine {
    command: Command,
    root: PathBuf,
    status: Option<PathBuf>,
    settings: Option<PathBuf>,
}

impl CommandLine {
    /// How long before it expires a keybox is replaced with `--policy when-needed`: longer than
    /// the longest interval of the application's scheduled refresh (24 hours), so that a
    /// refresh comes in time.
    const DEFAULT_EXPIRY_MARGIN_HOURS: i64 = 48;

    const USAGE: &'static str = "usage: replay-integrity status [--status STATUS.json]
       replay-integrity inspect-keybox <keybox.xml> [--status STATUS.json] [--lenient]
       replay-integrity inspect-fingerprint <fingerprint.prop|fingerprint.json>
       replay-integrity install-keybox <keybox.xml> [--source TEXT] [--status STATUS.json] [--lenient]
                                       [--policy replace|no-downgrade|when-needed] [--expiry-margin HOURS]
       replay-integrity install-keybox --candidates LIST.json [--status STATUS.json]
                                       [--policy replace|no-downgrade|when-needed] [--expiry-margin HOURS]
       replay-integrity install-fingerprint <fingerprint.prop|fingerprint.json> [--source TEXT] [--settings SETTINGS.json]
       replay-integrity targets [--settings SETTINGS.json]
       replay-integrity apply [--no-restart] [--settings SETTINGS.json] [--status STATUS.json]
       replay-integrity boot --package PACKAGE | replay-integrity watch --package PACKAGE
       replay-integrity restart [--settings SETTINGS.json]
       replay-integrity outdated-keys [--settings SETTINGS.json] [--status STATUS.json]
       replay-integrity remove-key --uid UID --alias ALIAS [--status STATUS.json]
       replay-integrity disable-conflicts | version
       replay-integrity install-module <keystore|integrity> <module.zip>
       replay-integrity hook install --package PACKAGE [--no-watch] | replay-integrity hook remove
options: --root DIR   the base directory, an absolute path (default /)";

    fn parse() -> Result<CommandLine, lexopt::Error> {
        use lexopt::prelude::*;
        let mut parser = lexopt::Parser::from_env();
        let mut name: Option<OsString> = None;
        let mut positional: Vec<OsString> = Vec::new();
        let mut root = PathBuf::from("/");
        let mut status: Option<PathBuf> = None;
        let mut settings: Option<PathBuf> = None;
        let mut source: Option<String> = None;
        let mut package: Option<String> = None;
        let mut no_restart = false;
        let mut no_watch = false;
        let mut lenient = false;
        let mut candidates: Option<PathBuf> = None;
        let mut policy: Option<String> = None;
        let mut expiry_margin = CommandLine::DEFAULT_EXPIRY_MARGIN_HOURS;
        let mut uid: Option<u32> = None;
        let mut alias: Option<String> = None;
        while let Some(argument) = parser.next()? {
            match argument {
                Long("root") => root = parser.value()?.parse()?,
                Long("status") => status = Some(parser.value()?.parse()?),
                Long("settings") => settings = Some(parser.value()?.parse()?),
                Long("source") => source = Some(parser.value()?.string()?),
                Long("package") => package = Some(parser.value()?.string()?),
                Long("no-restart") => no_restart = true,
                Long("no-watch") => no_watch = true,
                Long("lenient") => lenient = true,
                Long("candidates") => candidates = Some(parser.value()?.parse()?),
                Long("policy") => policy = Some(parser.value()?.string()?),
                Long("expiry-margin") => expiry_margin = parser.value()?.parse()?,
                Long("uid") => uid = Some(parser.value()?.parse()?),
                Long("alias") => alias = Some(parser.value()?.string()?),
                Value(value) if name.is_none() => name = Some(value),
                Value(value) => positional.push(value),
                _ => return Err(argument.unexpected()),
            }
        }
        let first = |positional: &[OsString]| positional.first().cloned().ok_or_else(|| lexopt::Error::from("a file argument is missing"));
        let required = |package: Option<String>, command: &str| package.ok_or_else(|| lexopt::Error::from(format!("{command} needs --package")));
        let command = match name.as_deref() {
            Some(name) if name == "status" => Command::Status,
            Some(name) if name == "inspect-keybox" => Command::InspectKeybox { file: first(&positional)?.into(), lenient },
            Some(name) if name == "inspect-fingerprint" => Command::InspectFingerprint { file: first(&positional)?.into() },
            Some(name) if name == "install-keybox" => {
                if !(0..=i64::MAX / 3600).contains(&expiry_margin) {
                    return Err(lexopt::Error::from("--expiry-margin must be a number of hours, 0 or more"));
                }
                let policy = match policy.as_deref() {
                    None | Some("replace") => KeyboxPolicy::Replace,
                    Some("no-downgrade") => KeyboxPolicy::NoDowngrade,
                    Some("when-needed") => KeyboxPolicy::WhenNeeded { margin_seconds: expiry_margin * 3600 },
                    Some(other) => return Err(lexopt::Error::from(format!("unknown keybox policy {other}"))),
                };
                match candidates {
                    // The list says the source and the leniency of each keybox, and is the only file.
                    Some(_) if !positional.is_empty() || source.is_some() || lenient => {
                        return Err(lexopt::Error::from("--candidates takes no keybox file, --source or --lenient"));
                    }
                    Some(candidates) => Command::InstallKeyboxes { candidates, policy },
                    None => Command::InstallKeybox { file: first(&positional)?.into(), source, policy, lenient },
                }
            }
            Some(name) if name == "install-fingerprint" => Command::InstallFingerprint { file: first(&positional)?.into(), source },
            Some(name) if name == "targets" => Command::Targets,
            Some(name) if name == "apply" => Command::Apply { mode: if no_restart { ApplyMode::NoRestart } else { ApplyMode::Restart } },
            Some(name) if name == "boot" => Command::Boot { package: required(package, "boot")? },
            Some(name) if name == "watch" => Command::Watch { package: required(package, "watch")? },
            Some(name) if name == "restart" => Command::Restart,
            Some(name) if name == "outdated-keys" => Command::OutdatedKeys,
            Some(name) if name == "remove-key" => Command::RemoveKey {
                uid: uid.ok_or_else(|| lexopt::Error::from("remove-key needs --uid"))?,
                alias: alias.ok_or_else(|| lexopt::Error::from("remove-key needs --alias"))?,
            },
            Some(name) if name == "disable-conflicts" => Command::DisableConflicts,
            Some(name) if name == "install-module" => {
                let component = match positional.first() {
                    Some(component) if component == "keystore" => Component::Keystore,
                    Some(component) if component == "integrity" => Component::Integrity,
                    _ => return Err(lexopt::Error::from("install-module needs keystore or integrity, then a zip")),
                };
                let zip = positional.get(1).ok_or_else(|| lexopt::Error::from("install-module needs a module zip"))?;
                Command::InstallModule { component, zip: zip.into() }
            }
            Some(name) if name == "hook" => match positional.first() {
                Some(sub) if sub == "install" => Command::InstallHook { package: required(package, "hook install")?, watch: !no_watch },
                Some(sub) if sub == "remove" => Command::RemoveHook,
                _ => return Err(lexopt::Error::from("hook needs install or remove")),
            },
            Some(name) if name == "version" => Command::Version,
            Some(other) => return Err(lexopt::Error::from(format!("unknown command {}", other.to_string_lossy()))),
            None => return Err(lexopt::Error::from("a command is missing")),
        };
        if !root.is_absolute() {
            return Err(lexopt::Error::from("--root must be an absolute path"));
        }
        Ok(CommandLine { command, root, status, settings })
    }

    /// Prints the result object. A reader that has gone (a closed pipe) is not an error of the
    /// command, whose work is done: `println!` would panic, and the engine abort, instead.
    fn print(output: &Value) {
        use std::io::Write;
        let _ = writeln!(std::io::stdout().lock(), "{output}");
    }

    fn json<T: Serialize>(value: &T) -> Result<Value, ReplayError> {
        serde_json::to_value(value).map_err(|error| ReplayError::io("serialize the result", std::io::Error::other(error)))
    }

    fn read(path: &PathBuf) -> Result<Vec<u8>, ReplayError> {
        fs::read(path).map_err(|error| ReplayError::io_at("read", path, error))
    }

    /// The settings of `--settings`, or those `apply` saved.
    fn settings_or_saved(&self, engine: &Engine) -> Result<Settings, ReplayError> {
        match &self.settings {
            None => engine.store.settings(),
            Some(path) => Settings::parse(&CommandLine::read(path)?),
        }
    }

    /// The certificate status list of `--status`, as text.
    fn status_list(&self) -> Result<Option<String>, ReplayError> {
        match &self.status {
            None => Ok(None),
            Some(path) => {
                String::from_utf8(CommandLine::read(path)?).map(Some).map_err(|_| ReplayError::Rejected(vec!["the status list is not UTF-8 text".to_string()]))
            }
        }
    }

    fn run(self) -> (Result<Value, ReplayError>, Vec<LogLine>) {
        let mut engine = Engine::new(Layout::new(&self.root));
        let result = self.execute(&mut engine);
        (result, engine.log.lines)
    }

    /// Runs the command. Commands that change the system check first that the engine runs as
    /// unrestricted root, so that a restricted root reports that, not a failure to read a file
    /// of the application.
    fn execute(&self, engine: &mut Engine) -> Result<Value, ReplayError> {
        let status = self.status_list()?;
        let status = status.as_deref();
        match &self.command {
            Command::Status => CommandLine::json(&engine.status(status)?),
            Command::InspectKeybox { file, lenient } => CommandLine::json(&engine.inspect_keybox(&CommandLine::read(file)?, status, *lenient)?),
            Command::InspectFingerprint { file } => CommandLine::json(&engine.inspect_fingerprint(&CommandLine::read(file)?)?),
            Command::InstallKeybox { file, source, policy, lenient } => {
                Engine::require_root()?;
                CommandLine::json(&engine.install_keybox(&CommandLine::read(file)?, source.clone(), status, *policy, *lenient)?)
            }
            Command::InstallKeyboxes { candidates, policy } => {
                Engine::require_root()?;
                CommandLine::json(&engine.install_keyboxes(CandidateFile::read_all(candidates)?, status, *policy)?)
            }
            Command::InstallFingerprint { file, source } => {
                Engine::require_root()?;
                let settings = self.settings_or_saved(engine)?;
                CommandLine::json(&engine.install_fingerprint(&CommandLine::read(file)?, source.clone(), &settings)?)
            }
            Command::Targets => {
                Engine::require_root()?;
                CommandLine::json(&engine.build_targets(&self.settings_or_saved(engine)?)?)
            }
            Command::Apply { mode } => {
                Engine::require_root()?;
                CommandLine::json(&engine.apply(&self.settings_or_saved(engine)?, *mode, status)?)
            }
            Command::Boot { package } => CommandLine::json(&engine.boot(package)?),
            Command::Watch { package } => CommandLine::json(&engine.watch(package, &PackageWatcher::new(&engine.layout))?),
            Command::Restart => {
                Engine::require_root()?;
                let settings = self.settings_or_saved(engine)?;
                Ok(json!({ "restarted": engine.restart(settings.end_background_applications)? }))
            }
            Command::OutdatedKeys => {
                let settings = self.settings_or_saved(engine)?;
                CommandLine::json(&engine.outdated_keys_of(&settings, status)?)
            }
            Command::RemoveKey { uid, alias } => {
                Engine::require_root()?;
                let (removed, kept) = engine.remove_key(*uid, alias, status)?;
                Ok(json!({ "removed": removed, "kept": kept }))
            }
            Command::DisableConflicts => {
                Engine::require_root()?;
                CommandLine::json(&engine.disable_conflicts()?)
            }
            Command::InstallModule { component, zip } => {
                Engine::require_root()?;
                Ok(json!({ "output": engine.install_module(*component, zip.as_os_str())? }))
            }
            Command::InstallHook { package, watch } => {
                Engine::require_root()?;
                CommandLine::json(&engine.install_hook(package, *watch)?)
            }
            Command::RemoveHook => {
                Engine::require_root()?;
                CommandLine::json(&engine.remove_hook()?)
            }
            Command::Version => Ok(json!({ "version": env!("CARGO_PKG_VERSION") })),
        }
    }
}

fn main() -> ExitCode {
    let command_line = match CommandLine::parse() {
        Ok(command_line) => command_line,
        Err(error) => {
            eprintln!("replay-integrity: {error}\n{}", CommandLine::USAGE);
            CommandLine::print(&json!({ "ok": false, "error": { "kind": "usage", "message": error.to_string() }, "log": [] }));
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
    CommandLine::print(&output);
    status
}

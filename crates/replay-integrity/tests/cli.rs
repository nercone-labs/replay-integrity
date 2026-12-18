//! Tests of the command line as the application, the boot hook and users call it: every command
//! prints one JSON object, and the forms that hooks of earlier versions run keep working.

use std::ffi::OsString;
use std::fs;
use std::os::unix::ffi::OsStringExt;
use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;

struct Run {
    status: i32,
    output: Value,
    stderr: String,
}

fn run(arguments: &[&str]) -> Run {
    let mut command = Command::new(env!("CARGO_BIN_EXE_replay-integrity"));
    command.args(arguments);
    run_command(command)
}

fn run_command(mut command: Command) -> Run {
    let output = command.output().unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(stdout.lines().count(), 1, "one line of JSON: {stdout}");
    Run { status: output.status.code().unwrap(), output: serde_json::from_str(&stdout).unwrap(), stderr: String::from_utf8(output.stderr).unwrap() }
}

fn usage(arguments: &[&str]) {
    let run = run(arguments);
    assert_eq!(run.status, 2, "{arguments:?}: {}", run.output);
    assert_eq!(run.output["ok"], false);
    assert_eq!(run.output["error"]["kind"], "usage");
    assert!(!run.stderr.is_empty(), "the usage is told on standard error");
}

fn temporary(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("replay-cli-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).unwrap();
    path
}

#[test]
fn the_version_is_the_crate_version() {
    let run = run(&["version"]);
    assert_eq!(run.status, 0);
    assert_eq!(run.output, serde_json::json!({ "ok": true, "result": { "version": env!("CARGO_PKG_VERSION") }, "log": [] }));
}

#[test]
fn a_command_line_that_cannot_be_parsed_is_a_usage_error() {
    usage(&[]);
    usage(&["no-such-command"]);
    usage(&["install", "certificate", "/file"]);
    usage(&["keys", "remove", "--uid", "x", "--alias", "a"]);
    usage(&["preferences", "protection", "none"]);
    usage(&["refresh", "--unknown"]);
}

#[test]
fn help_is_not_an_error() {
    let output = Command::new(env!("CARGO_BIN_EXE_replay-integrity")).arg("--help").output().unwrap();
    assert_eq!(output.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&output.stdout).contains("refresh"));
}

#[test]
fn the_preferences_are_shown_without_root() {
    let root = temporary("show");
    let run = run(&["preferences", "show", "--root", root.to_str().unwrap()]);
    assert_eq!(run.status, 0, "{}", run.output);
    assert_eq!(run.output["result"]["protection"], "balanced");
    assert_eq!(run.output["result"]["preferences"]["keybox"]["automatic"], true);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn the_forms_the_boot_hook_runs_are_parsed() {
    // The scripts of the boot hook, also those of earlier versions, run these forms. They fail
    // here as a command, because the tests do not run as root, never at parsing.
    let root = temporary("hook");
    for command in ["boot", "watch"] {
        let run = run(&[command, "--package", "dev.nercone.replayintegrity", "--root", root.to_str().unwrap()]);
        assert_eq!(run.status, 1, "{command}: {}", run.output);
        assert_eq!(run.output["ok"], false);
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn what_cannot_be_a_package_or_a_root_is_refused() {
    for arguments in [&["version", "--package", "not a package"][..], &["version", "--root", "relative/path"]] {
        let refused = run(arguments);
        assert_eq!(refused.status, 1, "{arguments:?}: {}", refused.output);
    }
}

#[test]
fn commands_that_change_the_system_need_root() {
    let root = temporary("root");
    for arguments in [&["refresh"][..], &["repair"], &["preferences", "set", "refresh.hours", "3"], &["uninstall"], &["hook", "sync"]] {
        let run = run(&[arguments, &["--root", root.to_str().unwrap()]].concat());
        assert_eq!(run.status, 1, "{arguments:?}: {}", run.output);
        assert_eq!(run.output["ok"], false);
    }
    assert!(!root.join("data/adb/replay-integrity/preferences.json").exists(), "nothing was written");
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_file_argument_that_is_not_utf8_is_not_refused_at_parsing() {
    // A module zip under a name with the byte 0xFF, which is not valid UTF-8. The command line
    // takes the name as it is; the command then fails as a command, not at parsing.
    let zip = OsString::from_vec(vec![b'/', b'm', b'o', b'd', b'u', b'l', b'e', 0xFF, b'.', b'z', b'i', b'p']);
    let mut command = Command::new(env!("CARGO_BIN_EXE_replay-integrity"));
    command.args(["module", "install", "keystore"]).arg(&zip);
    let run = run_command(command);
    assert_eq!(run.status, 1, "{}", run.output);
}

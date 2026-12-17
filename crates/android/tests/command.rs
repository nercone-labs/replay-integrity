//! Tests of `SystemCommand` against the contract it states and POSIX `sh(1)`: a program runs
//! without a shell in between, with its standard input at its end, both outputs collected
//! whatever its exit status, and is killed when it runs past its timeout. A POSIX shell
//! (`/bin/sh`) stands in for the programs of the system.

use std::io::{Read, Seek, SeekFrom, Write};
use std::process::Command;
use std::time::{Duration, Instant};

use android::{CommandError, SystemCommand};

#[test]
fn both_outputs_and_the_status_are_collected() {
    let output = SystemCommand::output("/bin/sh", &["-c", "printf out; printf err >&2; exit 3"]).unwrap();
    assert_eq!(output.status, Some(3));
    assert_eq!(output.stdout, "out");
    assert_eq!(output.stderr, "err");
    assert!(!output.success());
}

#[test]
fn arguments_reach_the_program_as_they_are() {
    // No shell reads the arguments: quotes, variables and separators stay text.
    let argument = "a 'b' \"c\" $HOME; `true` | d";
    let output = SystemCommand::output("/bin/sh", &["-c", "printf %s \"$1\"", "sh", argument]).unwrap();
    assert_eq!(output.stdout, argument);
}

#[test]
fn the_standard_input_is_at_its_end() {
    let output = SystemCommand::output("/bin/sh", &["-c", "cat; echo done"]).unwrap();
    assert_eq!(output.status, Some(0));
    assert_eq!(output.stdout, "done\n");
}

#[test]
fn run_gives_the_output_of_a_success_and_fails_otherwise() {
    assert_eq!(SystemCommand::run("/bin/sh", &["-c", "echo fine"]).unwrap(), "fine\n");
    match SystemCommand::run("/bin/sh", &["-c", "echo why; exit 4"]) {
        Err(CommandError::Failed { status, output, .. }) => {
            assert_eq!(status, Some(4));
            assert!(output.contains("why"), "{output}");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_missing_program_cannot_be_started() {
    assert!(matches!(SystemCommand::output("/nonexistent/program", &[] as &[&str]), Err(CommandError::Spawn { .. })));
}

#[test]
fn a_program_past_its_timeout_is_killed() {
    let mut command = Command::new("/bin/sh");
    command.args(["-c", "exec sleep 30"]);
    let started = Instant::now();
    match SystemCommand::output_within(command, Duration::from_millis(200)) {
        Err(CommandError::Failed { status, .. }) => assert_eq!(status, None),
        other => panic!("{other:?}"),
    }
    assert!(started.elapsed() < Duration::from_secs(10), "waited {:?}", started.elapsed());
}

#[test]
fn a_child_left_with_the_outputs_open_does_not_hold_the_caller() {
    // The outputs are files, not pipes: a child that keeps them open is not waited for.
    let mut command = Command::new("/bin/sh");
    command.args(["-c", "sleep 30 & echo started"]);
    let started = Instant::now();
    let output = SystemCommand::output_within(command, Duration::from_secs(20)).unwrap();
    assert_eq!(output.stdout, "started\n");
    assert!(started.elapsed() < Duration::from_secs(10), "waited {:?}", started.elapsed());
}

#[test]
fn a_scratch_file_is_empty_readable_and_writable() {
    let mut file = SystemCommand::scratch_file().unwrap();
    assert_eq!(file.metadata().unwrap().len(), 0);
    file.write_all(b"text").unwrap();
    file.seek(SeekFrom::Start(0)).unwrap();
    let mut text = String::new();
    file.read_to_string(&mut text).unwrap();
    assert_eq!(text, "text");
}

#[test]
fn a_scratch_file_has_no_name_and_only_its_user_may_open_it() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let file = SystemCommand::scratch_file().unwrap();
    let metadata = file.metadata().unwrap();
    // A file without a name has no link left (O_TMPFILE, or unlinked at once).
    assert_eq!(metadata.nlink(), 0);
    assert_eq!(metadata.permissions().mode() & 0o077, 0);
}

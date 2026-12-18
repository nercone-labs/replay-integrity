//! Tests of the command line. A file argument is a file name, not text: the parser takes it as
//! the operating system gives it, also when the name is not UTF-8, and passes it on as it is.

use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;
use std::process::Command;

#[test]
fn a_file_argument_that_is_not_utf8_is_not_refused_at_parsing() {
    // A module zip under a name with the byte 0xFF, which is not valid UTF-8. The command line
    // takes the name as it is; the command then fails as any command that the engine cannot run
    // fails — the machine running the tests is not a device with a root manager — and not with
    // the usage error of a command line that cannot be parsed (exit status 2).
    let zip = OsString::from_vec(vec![b'/', b'm', b'o', b'd', b'u', b'l', b'e', 0xFF, b'.', b'z', b'i', b'p']);
    let output = Command::new(env!("CARGO_BIN_EXE_replay-integrity")).args(["install-module", "keystore"]).arg(&zip).output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_ne!(output.status.code(), Some(2), "the command line was refused at parsing: {stdout}");
    assert!(stdout.contains("\"ok\":false"), "{stdout}");
}

#[test]
fn a_list_of_keyboxes_takes_no_file_source_or_leniency_of_its_own() {
    // `--candidates` says the file, the source and the leniency of every keybox, so the options
    // of a single keybox beside it are a usage error, not an ambiguity resolved one way or other.
    for extra in [&["keybox.xml"][..], &["--source", "x"][..], &["--lenient"][..]] {
        let output = Command::new(env!("CARGO_BIN_EXE_replay-integrity")).args(["install-keybox", "--candidates", "/list.json"]).args(extra).output().unwrap();
        assert_eq!(output.status.code(), Some(2), "{extra:?}: {}", String::from_utf8_lossy(&output.stdout));
    }
    // Alone it parses, and fails as a command (not root, no such list).
    let output = Command::new(env!("CARGO_BIN_EXE_replay-integrity")).args(["install-keybox", "--candidates", "/list.json"]).output().unwrap();
    assert_eq!(output.status.code(), Some(1), "{}", String::from_utf8_lossy(&output.stdout));
}

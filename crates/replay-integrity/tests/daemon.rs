//! A daemon outlives the command that started it, and may outlive the application: it must not
//! keep the temporary directory its caller was given, which can disappear with the application.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use replay_integrity::Daemon;

fn wait_for(path: &Path) -> String {
    let started = Instant::now();
    loop {
        if let Ok(text) = std::fs::read_to_string(path)
            && text.ends_with("end\n")
        {
            return text;
        }
        assert!(started.elapsed() < Duration::from_secs(10), "the daemon wrote nothing to {}", path.display());
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn a_daemon_does_not_inherit_the_temporary_directory_of_its_caller() {
    let output: PathBuf = std::env::temp_dir().join(format!("daemon-environment-{}", std::process::id()));
    let _ = std::fs::remove_file(&output);
    // SAFETY: this test is the only one of its binary, so no other thread reads the environment.
    unsafe { std::env::set_var("TMPDIR", "/data/user/0/an.uninstalled.application/cache") };
    let script = format!("env > '{}'; echo end >> '{}'", output.display(), output.display());
    Daemon::spawn_from(Path::new("/bin/sh"), &["-c".to_string(), script]).expect("the daemon starts");
    let environment = wait_for(&output);
    let _ = std::fs::remove_file(&output);
    assert!(!environment.lines().any(|line| line.starts_with("TMPDIR=")), "the daemon kept TMPDIR:\n{environment}");
}

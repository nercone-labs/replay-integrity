use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};

use crate::ReplayError;

/// A detached process that runs this engine executable with other arguments.
///
/// It runs in a session of its own (and so in a process group of its own), with no standard
/// streams, so that neither the end of the session that started the engine nor a closed pipe
/// ends it.
pub struct Daemon;

impl Daemon {
    /// Starts the engine with `arguments` and returns its process ID.
    pub fn spawn(arguments: &[String]) -> Result<u32, ReplayError> {
        let executable = std::env::current_exe().map_err(|error| ReplayError::io("find the engine executable", error))?;
        Daemon::spawn_from(&executable, arguments)
    }

    /// Starts `executable` (a copy of the engine) with `arguments` and returns its process ID.
    pub fn spawn_from(executable: &std::path::Path, arguments: &[String]) -> Result<u32, ReplayError> {
        let mut command = Command::new(executable);
        command.current_dir("/");
        // The daemon outlives its caller, and may outlive the application: a temporary directory
        // the caller was given (the application's cache, through `su`) disappears with the
        // application, and every system command would then fail. Without `TMPDIR` the daemon
        // uses the temporary directory of the system (`std::env::temp_dir`).
        command.env_remove("TMPDIR");
        command.args(arguments).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        Daemon::detach(&mut command);
        let child = command.spawn().map_err(|error| ReplayError::io(format!("start {}", arguments.first().map_or("the engine", String::as_str)), error))?;
        Ok(child.id())
    }

    /// Makes the child the leader of a new session. `setsid` refuses a process that already
    /// leads a process group, so the child must not be made one first (`process_group(0)`): it
    /// calls `setsid` itself, between `fork` and `exec`, when it is a member of the parent's group.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn detach(command: &mut Command) {
        // SAFETY: the closure runs in the child between fork and exec; it only makes the setsid
        // system call, which is async-signal-safe, and allocates nothing.
        unsafe {
            command.pre_exec(|| rustix::process::setsid().map(|_| ()).map_err(std::io::Error::from));
        }
    }

    /// On other systems (where the engine is only built and tested), a process group of its own.
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn detach(command: &mut Command) {
        command.process_group(0);
    }
}

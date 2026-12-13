use std::ffi::OsStr;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// A failed system command.
#[derive(Debug)]
pub enum CommandError {
    /// The program could not be started.
    Spawn { program: String, source: io::Error },
    /// The program ran but reported a failure.
    Failed { command: String, status: Option<i32>, output: String },
}

impl fmt::Display for CommandError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CommandError::Spawn { program, source } => write!(formatter, "cannot run {program}: {source}"),
            CommandError::Failed { command, status, output } => {
                let status = status.map_or_else(|| "no status".to_string(), |code| format!("status {code}"));
                write!(formatter, "{command} exited with {status}: {}", output.trim())
            }
        }
    }
}

impl std::error::Error for CommandError {}

/// The result of a finished command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandOutput {
    pub status: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl CommandOutput {
    pub fn success(&self) -> bool {
        self.status == Some(0)
    }
}

/// Runs Android system programs with no shell in between, so arguments are never reinterpreted.
pub struct SystemCommand;

impl SystemCommand {
    pub const CMD: &'static str = "/system/bin/cmd";
    pub const DUMPSYS: &'static str = "/system/bin/dumpsys";

    /// How long a system program may run. Binder calls can hang, for example while the system
    /// is starting; the engine must not hang with them.
    pub const TIMEOUT: Duration = Duration::from_secs(120);
    pub const POLL_INTERVAL: Duration = Duration::from_millis(20);
    /// How long a killed program is waited for.
    pub const KILL_WAIT: Duration = Duration::from_secs(5);

    /// Runs `program` and returns its output, whatever its exit status. A program that runs
    /// longer than `SystemCommand::TIMEOUT` is killed, and reported as failed.
    ///
    /// The output goes to unlinked temporary files rather than pipes, so that no thread is
    /// needed to drain them: callers may change their mount namespace afterwards, which the
    /// kernel only allows in a single-threaded process.
    pub fn output<P: AsRef<OsStr>, A: AsRef<OsStr>>(program: P, arguments: &[A]) -> Result<CommandOutput, CommandError> {
        let program = program.as_ref();
        SystemCommand::output_of(Command::new(program), program, arguments)
    }

    /// Runs `program` like `SystemCommand::output`, as the user `uid` and the group `gid`.
    /// Only root may run a program as another user; when root does, the standard library also
    /// clears the supplementary groups, so the program has the rights of that user alone.
    pub fn output_as<P: AsRef<OsStr>, A: AsRef<OsStr>>(uid: u32, gid: u32, program: P, arguments: &[A]) -> Result<CommandOutput, CommandError> {
        let program = program.as_ref();
        let mut command = Command::new(program);
        command.uid(uid).gid(gid);
        SystemCommand::output_of(command, program, arguments)
    }

    fn output_of<A: AsRef<OsStr>>(mut command: Command, program: &OsStr, arguments: &[A]) -> Result<CommandOutput, CommandError> {
        let spawn = |source| CommandError::Spawn { program: program.to_string_lossy().into_owned(), source };
        let mut stdout = SystemCommand::scratch_file().map_err(spawn)?;
        let mut stderr = SystemCommand::scratch_file().map_err(spawn)?;
        let mut child = command
            .args(arguments)
            .stdin(Stdio::null())
            .stdout(stdout.try_clone().map_err(spawn)?)
            .stderr(stderr.try_clone().map_err(spawn)?)
            .spawn()
            .map_err(spawn)?;
        let started = Instant::now();
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) => {}
                Err(error) => {
                    SystemCommand::end(&mut child);
                    return Err(spawn(error));
                }
            }
            if started.elapsed() > SystemCommand::TIMEOUT {
                SystemCommand::end(&mut child);
                break None;
            }
            thread::sleep(SystemCommand::POLL_INTERVAL);
        };
        let read = |file: &mut File| -> io::Result<String> {
            let mut bytes = Vec::new();
            file.seek(SeekFrom::Start(0))?;
            file.read_to_end(&mut bytes)?;
            Ok(String::from_utf8_lossy(&bytes).into_owned())
        };
        let stdout = read(&mut stdout).map_err(spawn)?;
        let stderr = read(&mut stderr).map_err(spawn)?;
        match status {
            Some(status) => Ok(CommandOutput { status: status.code(), stdout, stderr }),
            None => Err(CommandError::Failed {
                command: SystemCommand::command_line(program, arguments),
                status: None,
                output: format!("did not finish within {} seconds", SystemCommand::TIMEOUT.as_secs()),
            }),
        }
    }

    /// Kills `child` and waits up to `SystemCommand::KILL_WAIT` for it to end. A child in an
    /// uninterruptible sleep does not end on `SIGKILL` until the sleep ends; it is left then,
    /// rather than waited for without end, and the system reaps it when this process ends.
    fn end(child: &mut Child) {
        let _ = child.kill();
        let started = Instant::now();
        while matches!(child.try_wait(), Ok(None)) && started.elapsed() < SystemCommand::KILL_WAIT {
            thread::sleep(SystemCommand::POLL_INTERVAL);
        }
    }

    /// The command as one line of text, for error messages. An argument that is not UTF-8
    /// stands as its lossy form: the user must see something of what was tried.
    fn command_line<A: AsRef<OsStr>>(program: &OsStr, arguments: &[A]) -> String {
        let mut line = program.to_string_lossy().into_owned();
        for argument in arguments {
            line.push(' ');
            line.push_str(&argument.as_ref().to_string_lossy());
        }
        line
    }

    /// A new, empty file that no longer has a name: it disappears when it is closed. Only the
    /// user of this process may open it while it is created (mode 0600): the temporary directory
    /// of a root process is often `/data/local/tmp`, which the shell user owns. Where the kernel
    /// and the file system can, the file never has a name at all (`O_TMPFILE`), so that no other
    /// process can take the names it would use and make every command fail.
    pub fn scratch_file() -> io::Result<File> {
        use std::os::unix::fs::OpenOptionsExt;
        let directory = std::env::temp_dir();
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            use rustix::fs::{Mode, OFlags};
            let flags = OFlags::TMPFILE | OFlags::RDWR | OFlags::CLOEXEC;
            if let Ok(descriptor) = rustix::fs::open(&directory, flags, Mode::from_raw_mode(0o600)) {
                return Ok(File::from(descriptor));
            }
        }
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |duration| duration.subsec_nanos());
        for attempt in 0..100u32 {
            let path = directory.join(format!(".android-command-{}-{nanos}-{attempt}", std::process::id()));
            match OpenOptions::new().read(true).write(true).create_new(true).mode(0o600).open(&path) {
                Ok(file) => {
                    fs::remove_file(&path)?;
                    return Ok(file);
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        }
        Err(io::Error::new(io::ErrorKind::AlreadyExists, "no free temporary file name"))
    }

    /// Runs `program` and returns its standard output, failing unless it exits with status 0.
    pub fn run<P: AsRef<OsStr>, A: AsRef<OsStr>>(program: P, arguments: &[A]) -> Result<String, CommandError> {
        let output = SystemCommand::output(&program, arguments)?;
        if output.success() {
            Ok(output.stdout)
        } else {
            Err(CommandError::Failed {
                command: SystemCommand::command_line(program.as_ref(), arguments),
                status: output.status,
                output: format!("{}{}", output.stdout, output.stderr),
            })
        }
    }
}

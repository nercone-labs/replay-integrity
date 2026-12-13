use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

/// The severity of a log line.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum LogLevel {
    Info,
    Warning,
    Error,
}

impl LogLevel {
    pub fn name(&self) -> &'static str {
        match self {
            LogLevel::Info => "INFO",
            LogLevel::Warning => "WARN",
            LogLevel::Error => "ERROR",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LogLine {
    /// Seconds since the Unix epoch.
    pub time: u64,
    pub level: LogLevel,
    pub message: String,
}

/// The engine log: lines are kept for the command's report and appended to a file,
/// which is rotated to `<file>.old` when it exceeds `Log::MAX_FILE_SIZE`. The size is checked
/// before every line, so that a command that runs for a long time cannot grow the file without
/// bound; a move that fails is warned about once and tried again before every next line.
/// Several processes may write one file (the package watcher and a command of the application):
/// the move is made under a lock of the file, and only while the path still names the file that
/// was measured, so that two of them never move one generation over the other.
pub struct Log {
    file: Option<PathBuf>,
    pub lines: Vec<LogLine>,
    /// Whether the log already warned that it cannot rotate; a warning before every line would
    /// bury every other line.
    rotation_warned: bool,
}

impl Log {
    pub const MAX_FILE_SIZE: u64 = 64 * 1024;

    pub fn new(file: Option<PathBuf>) -> Log {
        Log { file, lines: Vec::new(), rotation_warned: false }
    }

    /// Moves the file to `<file>.old` when it exceeds `Log::MAX_FILE_SIZE`.
    fn rotate(path: &Path) -> io::Result<()> {
        let file = match File::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        };
        if file.metadata()?.len() <= Log::MAX_FILE_SIZE {
            return Ok(());
        }
        // The lock is released when `file` is closed.
        file.lock()?;
        // Another writer may have moved the file while this one waited for the lock: the path
        // then names a new file, which must not be moved over the generation just moved.
        let held = file.metadata()?;
        match fs::metadata(path) {
            Ok(current) if current.dev() == held.dev() && current.ino() == held.ino() => fs::rename(path, path.with_extension("log.old")),
            Ok(_) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }

    pub fn now() -> u64 {
        SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |duration| duration.as_secs())
    }

    pub fn write(&mut self, level: LogLevel, message: impl Into<String>) {
        let line = LogLine { time: Log::now(), level, message: message.into() };
        // A move that fails leaves the file over its size, and it then grows with every line
        // until a move succeeds; the warning says so once, because the file cannot hold them all.
        let failed_move = match &self.file {
            Some(path) => match Log::rotate(path) {
                Ok(()) => {
                    self.rotation_warned = false;
                    None
                }
                Err(_) if self.rotation_warned => None,
                Err(error) => Some(format!("the log cannot be moved to {} and grows until it can be: {error}", path.with_extension("log.old").display())),
            },
            None => None,
        };
        if let Some(warning) = failed_move {
            self.rotation_warned = true;
            self.write(LogLevel::Warning, warning);
        }
        if let Some(path) = &self.file {
            // The log is diagnostic only; failing to write it must not fail the operation.
            if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
                let _ = writeln!(file, "{} {} {}", line.time, line.level.name(), line.message);
            }
        }
        self.lines.push(line);
    }

    pub fn info(&mut self, message: impl Into<String>) {
        self.write(LogLevel::Info, message);
    }

    pub fn warning(&mut self, message: impl Into<String>) {
        self.write(LogLevel::Warning, message);
    }

    pub fn error(&mut self, message: impl Into<String>) {
        self.write(LogLevel::Error, message);
    }
}

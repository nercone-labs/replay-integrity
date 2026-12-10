use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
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
/// bound; a move that fails is warned about once and tried again before the next line.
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
    fn rotate(path: &std::path::Path) -> std::io::Result<()> {
        if fs::metadata(path).is_ok_and(|metadata| metadata.len() > Log::MAX_FILE_SIZE) { fs::rename(path, path.with_extension("log.old")) } else { Ok(()) }
    }

    pub fn now() -> u64 {
        SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |duration| duration.as_secs())
    }

    pub fn write(&mut self, level: LogLevel, message: impl Into<String>) {
        let line = LogLine { time: Log::now(), level, message: message.into() };
        // A move that fails leaves the file over its size, and it then grows with every line;
        // the warning says so once, because the file cannot hold them all.
        let failed_move = match (&self.file, self.rotation_warned) {
            (Some(path), false) => Log::rotate(path)
                .err()
                .map(|error| format!("the log cannot be moved to {} and grows without bound: {error}", path.with_extension("log.old").display())),
            _ => None,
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

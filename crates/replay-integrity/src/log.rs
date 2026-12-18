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
    pub const FILE_MODE: u32 = 0o600;

    pub fn new(file: Option<PathBuf>) -> Log {
        Log { file, lines: Vec::new(), rotation_warned: false }
    }

    /// Stops writing to the file, keeping the lines: for a command that removes the directory of
    /// the file, whose lines must not create it again.
    pub fn detach_file(&mut self) {
        self.file = None;
    }

    /// The path the log at `path` is moved to when it is rotated: `<file>.old`, next to it.
    pub fn old_path(path: &Path) -> PathBuf {
        let mut name = path.as_os_str().to_os_string();
        name.push(".old");
        PathBuf::from(name)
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
            Ok(current) if current.dev() == held.dev() && current.ino() == held.ino() => fs::rename(path, Log::old_path(path)),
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
                Err(error) => Some(format!("the log cannot be moved to {} and grows until it can be: {error}", Log::old_path(path).display())),
            },
            None => None,
        };
        if let Some(warning) = failed_move {
            self.rotation_warned = true;
            self.write(LogLevel::Warning, warning);
        }
        if let Some(path) = &self.file {
            // The log is diagnostic only; failing to write it must not fail the operation.
            // Only root reads it; created private, whatever the umask of the caller (0 under some
            // root shells) would make it.
            if let Ok(mut file) = std::os::unix::fs::OpenOptionsExt::mode(OpenOptions::new().create(true).append(true), Log::FILE_MODE).open(path) {
                // A file an earlier version created keeps its mode on opening; it is corrected.
                let _ = file.set_permissions(<fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(Log::FILE_MODE));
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A new directory of its own for the test `name`: tests run at once.
    fn temporary_directory(name: &str) -> PathBuf {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |duration| duration.as_nanos());
        let directory = std::env::temp_dir().join(format!("engine-log-test-{}-{name}-{nanos}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        directory
    }

    #[test]
    fn each_line_is_kept_and_appended_to_the_file() {
        let directory = temporary_directory("append");
        let path = directory.join("engine.log");
        let mut log = Log::new(Some(path.clone()));
        log.info("first");
        log.error("second");
        assert_eq!(
            log.lines.iter().map(|line| (line.level, line.message.as_str())).collect::<Vec<_>>(),
            [(LogLevel::Info, "first"), (LogLevel::Error, "second")]
        );
        let text = fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].ends_with(" INFO first"), "{}", lines[0]);
        assert!(lines[1].ends_with(" ERROR second"), "{}", lines[1]);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_file_over_its_size_moves_to_its_old_generation_before_the_next_line() {
        let directory = temporary_directory("rotate");
        let path = directory.join("engine.log");
        let full = "x".repeat(usize::try_from(Log::MAX_FILE_SIZE).unwrap() + 1);
        fs::write(&path, &full).unwrap();
        let mut log = Log::new(Some(path.clone()));
        log.info("after");
        assert_eq!(fs::read_to_string(directory.join("engine.log.old")).unwrap(), full);
        assert!(fs::read_to_string(&path).unwrap().ends_with(" INFO after\n"));
        assert!(log.lines.iter().all(|line| line.level == LogLevel::Info), "a rotation that succeeds warns of nothing");
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_file_within_its_size_stays() {
        let directory = temporary_directory("stay");
        let path = directory.join("engine.log");
        let within = "x".repeat(usize::try_from(Log::MAX_FILE_SIZE).unwrap());
        fs::write(&path, &within).unwrap();
        Log::new(Some(path.clone())).info("after");
        assert!(!directory.join("engine.log.old").exists());
        assert!(fs::read_to_string(&path).unwrap().starts_with(&within));
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn the_old_generation_is_the_name_with_old_appended() {
        assert_eq!(Log::old_path(Path::new("/data/adb/x/replay.log")), Path::new("/data/adb/x/replay.log.old"));
        assert_eq!(Log::old_path(Path::new("/data/adb/x/log")), Path::new("/data/adb/x/log.old"));
        assert_eq!(Log::old_path(Path::new("/data/adb/x/engine.txt")), Path::new("/data/adb/x/engine.txt.old"));
    }

    #[test]
    fn a_log_without_a_file_keeps_its_lines() {
        let mut log = Log::new(None);
        log.warning("only in memory");
        assert_eq!(log.lines.len(), 1);
        assert_eq!(log.lines[0].level, LogLevel::Warning);
    }
}

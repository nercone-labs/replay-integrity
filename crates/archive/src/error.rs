use std::fmt;
use std::io;

/// An error of reading an archive or a compressed stream.
#[derive(Debug)]
pub enum ArchiveError {
    /// Reading the input failed.
    IO(io::Error),
    /// The input is not of the format, or is damaged; the text says where.
    Malformed(String),
    /// The input uses a feature this crate does not read (encryption, a compression method,
    /// an archive split over several disks).
    Unsupported(String),
    /// The output would be larger than the limit the caller gave.
    TooLarge { limit: u64 },
}

impl fmt::Display for ArchiveError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ArchiveError::IO(error) => write!(formatter, "cannot read the archive: {error}"),
            ArchiveError::Malformed(reason) => write!(formatter, "malformed archive: {reason}"),
            ArchiveError::Unsupported(feature) => write!(formatter, "unsupported archive feature: {feature}"),
            ArchiveError::TooLarge { limit } => write!(formatter, "the content is larger than {limit} bytes"),
        }
    }
}

impl std::error::Error for ArchiveError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ArchiveError::IO(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for ArchiveError {
    fn from(error: io::Error) -> ArchiveError {
        ArchiveError::IO(error)
    }
}

//! Reading the containers that Android files and downloads come in, with every size bounded.
//!
//! - `ZipArchive` reads the central directory of a ZIP archive (PKWARE APPNOTE 6.3.10, ZIP64
//!   included), tells where the data of an entry lies (`ZipArchive::data_range`, for an entry
//!   stored without compression, such as an uncompressed asset of an APK) and reads an entry,
//!   stored or deflated, checking its CRC-32.
//! - `Gzip` decodes gzip members (RFC 1952), checking the CRC-32 and the size of each.
//! - `Deflate` decodes a raw DEFLATE stream (RFC 1951) and tells how much input it used.
//! - `CRC32` is the CRC-32 of ISO 3309 that both formats use.
//!
//! Every reader takes a limit of the bytes it produces, so that a crafted input (a small
//! stream that expands a thousandfold) cannot exhaust the memory. Nothing is written: the crate
//! only reads.

mod crc32;
mod deflate;
mod error;
mod gzip;
mod zip;

pub use crc32::CRC32;
pub use deflate::Deflate;
pub use error::ArchiveError;
pub use gzip::Gzip;
pub use zip::{CompressionMethod, ZipArchive, ZipEntry};

use miniz_oxide::inflate::stream::{InflateState, inflate};
use miniz_oxide::{DataFormat, MZError, MZFlush, MZStatus};

use crate::ArchiveError;

/// A raw DEFLATE stream (RFC 1951), without a zlib or gzip wrapper.
pub struct Deflate;

impl Deflate {
    /// The size of each piece the output grows by.
    pub const CHUNK: usize = 64 * 1024;

    /// Decodes the stream at the start of `input` into at most `limit` bytes. Returns the output
    /// and how many bytes of `input` the stream took, so that a caller can read what follows it
    /// (the trailer of a gzip member). A stream that ends before its last block is malformed.
    pub fn inflate(input: &[u8], limit: u64) -> Result<(Vec<u8>, usize), ArchiveError> {
        let mut state = InflateState::new_boxed(DataFormat::Raw);
        let mut output: Vec<u8> = Vec::new();
        let mut consumed = 0usize;
        // The output may grow one byte past the limit, which tells a stream that exceeds the
        // limit from one that fills it exactly.
        let capacity = limit.saturating_add(1);
        loop {
            let start = output.len();
            let room = usize::try_from(capacity - start as u64).unwrap_or(usize::MAX).min(Deflate::CHUNK);
            output.resize(start + room, 0);
            let result = inflate(&mut state, &input[consumed..], &mut output[start..], MZFlush::None);
            consumed += result.bytes_consumed;
            output.truncate(start + result.bytes_written);
            if output.len() as u64 > limit {
                return Err(ArchiveError::TooLarge { limit });
            }
            let progress = result.bytes_written > 0 || result.bytes_consumed > 0;
            match result.status {
                Ok(MZStatus::StreamEnd) => return Ok((output, consumed)),
                Ok(MZStatus::NeedDict) => return Err(ArchiveError::Malformed("the DEFLATE stream asks for a dictionary".to_string())),
                Ok(MZStatus::Ok) | Err(MZError::Buf) if progress => {}
                Ok(MZStatus::Ok) | Err(MZError::Buf) => return Err(ArchiveError::Malformed(Deflate::CUT_SHORT.to_string())),
                Err(error) => return Err(ArchiveError::Malformed(format!("invalid DEFLATE data ({error:?})"))),
            }
        }
    }

    /// The reason given for a stream that ends before its last block.
    pub const CUT_SHORT: &'static str = "the DEFLATE stream ends before its last block";
}

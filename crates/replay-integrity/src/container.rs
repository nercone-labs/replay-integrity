use std::io::Cursor;

use archive::{Gzip, ZipArchive};
use base64::Engine as _;
use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};

use crate::{KeyboxFormat, ReplayError};

/// The containers keybox sources serve a keybox in: plain XML, base64, gzip and a ZIP archive of
/// one file, in any nesting up to `MAX_DEPTH`.
///
/// With `KeyboxFormat::Auto` each layer is told apart with certainty — by its magic bytes (gzip,
/// ZIP) or its exact alphabet (base64) — so a container is never mistaken for a keybox or the
/// reverse. A declared format names the outer container, and the rest is told on its own. The
/// keybox itself is not parsed here; a source's leniency applies when it is
/// (`KeyboxDocument::recover`). Every layer is limited to `limit` bytes, so that a crafted
/// download (a gzip that expands a thousandfold, nested several times) cannot hold hundreds of
/// megabytes in memory.
pub struct Container;

impl Container {
    /// How deeply containers may nest, so a crafted file cannot loop the unwrapping.
    pub const MAX_DEPTH: usize = 5;
    /// The magic of a local file header, which a ZIP archive of files starts with.
    pub const ZIP_MAGIC: [u8; 4] = *b"PK\x03\x04";

    /// The keybox XML inside `bytes`, served in `format`. It is an error when the download is not
    /// the declared format, when it is not XML once every container it recognises is removed (an
    /// HTML error page, say), or when a layer holds more than `limit` bytes.
    pub fn keybox(bytes: Vec<u8>, format: KeyboxFormat, limit: usize) -> Result<Vec<u8>, ReplayError> {
        let refused = |what: &str| ReplayError::Rejected(vec![format!("the keybox source did not serve {what}")]);
        match format {
            KeyboxFormat::Auto => Container::unwrap(bytes, Container::MAX_DEPTH, limit),
            KeyboxFormat::XML => {
                if Container::looks_like_xml(&bytes) {
                    Container::within(bytes, limit)
                } else {
                    Err(refused("XML"))
                }
            }
            KeyboxFormat::Base64 => Container::unwrap(Container::base64(&bytes).ok_or_else(|| refused("base64"))?, Container::MAX_DEPTH - 1, limit),
            KeyboxFormat::Gzip => Container::unwrap(Container::gzip(&bytes, limit)?.ok_or_else(|| refused("gzip"))?, Container::MAX_DEPTH - 1, limit),
            KeyboxFormat::Zip => {
                Container::unwrap(Container::single_file(&bytes, limit)?.ok_or_else(|| refused("a ZIP archive"))?, Container::MAX_DEPTH - 1, limit)
            }
            KeyboxFormat::Index => Err(ReplayError::Rejected(vec!["the keybox source serves a list of keyboxes, not one keybox".to_string()])),
        }
    }

    /// `bytes` with every container it recognises removed, at most `depth` of them, until it is XML.
    pub fn unwrap(bytes: Vec<u8>, depth: usize, limit: usize) -> Result<Vec<u8>, ReplayError> {
        let bytes = Container::within(bytes, limit)?;
        if Container::looks_like_xml(&bytes) {
            return Ok(bytes);
        }
        if depth == 0 {
            return Err(ReplayError::Rejected(vec!["the keybox source nests its containers too deeply".to_string()]));
        }
        let inner = match Container::gzip(&bytes, limit)? {
            Some(inner) => inner,
            None => match Container::single_file(&bytes, limit)? {
                Some(inner) => inner,
                None => Container::base64(&bytes).ok_or_else(|| ReplayError::Rejected(vec!["the keybox source returned no keybox".to_string()]))?,
            },
        };
        Container::unwrap(inner, depth - 1, limit)
    }

    fn within(bytes: Vec<u8>, limit: usize) -> Result<Vec<u8>, ReplayError> {
        if bytes.len() > limit {
            return Err(ReplayError::Rejected(vec![format!("the keybox is larger than {limit} bytes")]));
        }
        Ok(bytes)
    }

    /// Whether `bytes` start, after white space and a byte order mark, with `<`.
    pub fn looks_like_xml(bytes: &[u8]) -> bool {
        Container::first_character(bytes) == Some(b'<')
    }

    /// Whether `bytes` start, after white space and a byte order mark, with `[`: a JSON array.
    pub fn looks_like_list(bytes: &[u8]) -> bool {
        Container::first_character(bytes) == Some(b'[')
    }

    /// The first byte of `bytes` after a UTF-8 byte order mark and white space.
    pub fn first_character(bytes: &[u8]) -> Option<u8> {
        let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
        bytes.iter().copied().find(|byte| !matches!(byte, b' ' | b'\t' | b'\r' | b'\n'))
    }

    /// The gzip member in `bytes`, at most `limit` bytes, or `None` when `bytes` are not gzip
    /// (`Gzip::MAGIC`). A damaged or truncated member is an error.
    pub fn gzip(bytes: &[u8], limit: usize) -> Result<Option<Vec<u8>>, ReplayError> {
        if !Gzip::is_gzip(bytes) {
            return Ok(None);
        }
        Gzip::decode(bytes, limit as u64)
            .map(Some)
            .map_err(|error| ReplayError::Rejected(vec![format!("the keybox source served a damaged gzip stream: {error}")]))
    }

    /// The single file of the ZIP archive `bytes`, at most `limit` bytes, or `None` when `bytes`
    /// are not a ZIP archive (`ZIP_MAGIC`). An archive is accepted only when it holds exactly one
    /// file, so that there is no guessing which entry is the keybox.
    pub fn single_file(bytes: &[u8], limit: usize) -> Result<Option<Vec<u8>>, ReplayError> {
        if !bytes.starts_with(&Container::ZIP_MAGIC) {
            return Ok(None);
        }
        let damaged = |error: archive::ArchiveError| ReplayError::Rejected(vec![format!("the keybox source served a damaged ZIP archive: {error}")]);
        let mut archive = ZipArchive::open(Cursor::new(bytes)).map_err(damaged)?;
        let files: Vec<_> = archive.entries.iter().filter(|entry| !entry.is_directory()).cloned().collect();
        match files.as_slice() {
            [] => Err(ReplayError::Rejected(vec!["the keybox source served an empty ZIP archive".to_string()])),
            [file] => archive.read(file, limit as u64).map(Some).map_err(damaged),
            _ => Err(ReplayError::Rejected(vec!["the keybox source served a ZIP archive of more than one file".to_string()])),
        }
    }

    /// `bytes` decoded from base64, or `None` when they are not base64: the whole body, but for
    /// surrounding white space and line breaks, must be the standard or the URL-safe alphabet, so
    /// that plain text, which holds spaces, `<` or other bytes, is never taken for base64.
    pub fn base64(bytes: &[u8]) -> Option<Vec<u8>> {
        let text = bytes.trim_ascii();
        let alphabet = |byte: &u8| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'-' | b'_' | b'=' | b'\r' | b'\n');
        if text.is_empty() || !text.iter().all(alphabet) {
            return None;
        }
        let compact: Vec<u8> = text.iter().copied().filter(|byte| !matches!(byte, b'\r' | b'\n')).collect();
        let config = GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent);
        let url_safe = compact.iter().any(|byte| matches!(byte, b'-' | b'_'));
        let engine = GeneralPurpose::new(if url_safe { &alphabet::URL_SAFE } else { &alphabet::STANDARD }, config);
        engine.decode(&compact).ok().filter(|decoded| !decoded.is_empty())
    }
}

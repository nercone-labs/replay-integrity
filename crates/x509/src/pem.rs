use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use crate::X509Error;

/// One PEM block: `-----BEGIN <label>-----`, the base64 of the data, `-----END <label>-----`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pem {
    pub label: String,
    pub data: Vec<u8>,
}

impl Pem {
    pub const CERTIFICATE: &'static str = "CERTIFICATE";
    pub const PRIVATE_KEY: &'static str = "PRIVATE KEY";
    pub const EC_PRIVATE_KEY: &'static str = "EC PRIVATE KEY";
    pub const RSA_PRIVATE_KEY: &'static str = "RSA PRIVATE KEY";

    /// Every block of `text`, in order. Text between blocks is ignored, and so is whitespace
    /// inside a block, including the indentation that XML documents give embedded PEM (the
    /// lax parsing that RFC 7468 section 3 describes).
    pub fn parse_all(text: &str) -> Result<Vec<Pem>, X509Error> {
        let mut blocks = Vec::new();
        let mut rest = text;
        while let Some(start) = rest.find("-----BEGIN ") {
            let after = &rest[start + "-----BEGIN ".len()..];
            let label_end = after.find("-----").ok_or(X509Error::PEM("a BEGIN line does not end with -----"))?;
            let label = &after[..label_end];
            if !Pem::is_label(label) {
                return Err(X509Error::PEM("a BEGIN line has an invalid label"));
            }
            let body = &after[label_end + "-----".len()..];
            let end_line = format!("-----END {label}-----");
            let body_end = body.find(&end_line).ok_or(X509Error::PEM("a block has no matching END line"))?;
            let encoded: String = body[..body_end].chars().filter(|character| !character.is_whitespace()).collect();
            let data = STANDARD.decode(encoded.as_bytes()).map_err(|_| X509Error::PEM("a block is not valid base64"))?;
            blocks.push(Pem { label: label.to_string(), data });
            rest = &body[body_end + end_line.len()..];
        }
        Ok(blocks)
    }

    /// Whether `label` is a label of RFC 7468 section 3: printable ASCII characters other than
    /// `-`, separated by at most one `-` or space, with none at either end; or nothing.
    pub fn is_label(label: &str) -> bool {
        let is_label_char = |byte: u8| matches!(byte, 0x21..=0x2c | 0x2e..=0x7e);
        let bytes = label.as_bytes();
        let ends = bytes.first().is_none_or(|first| is_label_char(*first)) && bytes.last().is_none_or(|last| is_label_char(*last));
        ends && bytes.iter().all(|byte| is_label_char(*byte) || matches!(byte, b'-' | b' '))
            && !bytes.windows(2).any(|pair| matches!(pair[0], b'-' | b' ') && matches!(pair[1], b'-' | b' '))
    }

    /// Encodes the block with lines of 64 characters, as RFC 7468 section 2 requires of generators.
    pub fn encode(&self) -> String {
        let encoded = STANDARD.encode(&self.data);
        let mut text = format!("-----BEGIN {}-----\n", self.label);
        for line in encoded.as_bytes().chunks(64) {
            text.push_str(&String::from_utf8_lossy(line));
            text.push('\n');
        }
        text.push_str(&format!("-----END {}-----\n", self.label));
        text
    }
}

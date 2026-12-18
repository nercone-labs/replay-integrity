use crate::{ArchiveError, CRC32, Deflate};

/// The gzip file format (RFC 1952).
pub struct Gzip;

impl Gzip {
    /// The two bytes every member starts with (ID1, ID2).
    pub const MAGIC: [u8; 2] = [0x1F, 0x8B];
    /// The compression method of DEFLATE (CM = 8), the only one RFC 1952 defines.
    pub const DEFLATE: u8 = 8;
    pub const FTEXT: u8 = 0x01;
    pub const FHCRC: u8 = 0x02;
    pub const FEXTRA: u8 = 0x04;
    pub const FNAME: u8 = 0x08;
    pub const FCOMMENT: u8 = 0x10;
    /// Flags RFC 1952 reserves, which must be zero.
    pub const RESERVED: u8 = 0xE0;

    /// Whether `data` starts like a gzip member.
    pub fn is_gzip(data: &[u8]) -> bool {
        data.starts_with(&Gzip::MAGIC)
    }

    /// Decodes every member of `data` (RFC 1952, section 2.2: a file is a series of members)
    /// into at most `limit` bytes. Each member's CRC-32 and size (ISIZE, modulo 2^32) are
    /// checked; a member cut short is an error, not a shorter output.
    pub fn decode(data: &[u8], limit: u64) -> Result<Vec<u8>, ArchiveError> {
        let mut output = Vec::new();
        let mut position = 0usize;
        loop {
            let remaining = limit - output.len() as u64;
            let (member, used) = Gzip::member(&data[position..], remaining)?;
            output.extend_from_slice(&member);
            position += used;
            if position == data.len() {
                return Ok(output);
            }
            if !Gzip::is_gzip(&data[position..]) {
                return Err(ArchiveError::Malformed(format!("{} bytes follow the last gzip member", data.len() - position)));
            }
        }
    }

    /// Decodes the member at the start of `data`; returns its content and its length in `data`.
    pub fn member(data: &[u8], limit: u64) -> Result<(Vec<u8>, usize), ArchiveError> {
        let short = || ArchiveError::Malformed("the gzip member is cut short".to_string());
        if data.len() < 10 {
            return Err(short());
        }
        if !Gzip::is_gzip(data) {
            return Err(ArchiveError::Malformed("not a gzip member".to_string()));
        }
        if data[2] != Gzip::DEFLATE {
            return Err(ArchiveError::Unsupported(format!("gzip compression method {}", data[2])));
        }
        let flags = data[3];
        if flags & Gzip::RESERVED != 0 {
            return Err(ArchiveError::Malformed("reserved gzip flags are set".to_string()));
        }
        let mut position = 10usize;
        if flags & Gzip::FEXTRA != 0 {
            let length = data.get(position..position + 2).ok_or_else(short)?;
            position += 2 + usize::from(u16::from_le_bytes([length[0], length[1]]));
        }
        for flag in [Gzip::FNAME, Gzip::FCOMMENT] {
            if flags & flag != 0 {
                let end = data.get(position..).ok_or_else(short)?.iter().position(|&byte| byte == 0).ok_or_else(short)?;
                position += end + 1;
            }
        }
        if flags & Gzip::FHCRC != 0 {
            let stored = data.get(position..position + 2).ok_or_else(short)?;
            let expected = u16::from_le_bytes([stored[0], stored[1]]);
            if (CRC32::of(&data[..position]) & 0xFFFF) as u16 != expected {
                return Err(ArchiveError::Malformed("the CRC of the gzip header does not match".to_string()));
            }
            position += 2;
        }
        let body = data.get(position..).ok_or_else(short)?;
        let (content, used) = Deflate::inflate(body, limit).map_err(|error| match error {
            ArchiveError::Malformed(reason) if reason == Deflate::CUT_SHORT => short(),
            other => other,
        })?;
        position += used;
        let trailer = data.get(position..position + 8).ok_or_else(short)?;
        let crc = u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
        let size = u32::from_le_bytes([trailer[4], trailer[5], trailer[6], trailer[7]]);
        if CRC32::of(&content) != crc {
            return Err(ArchiveError::Malformed("the CRC-32 of the gzip member does not match".to_string()));
        }
        if content.len() as u32 != size {
            return Err(ArchiveError::Malformed("the size of the gzip member does not match".to_string()));
        }
        Ok((content, position + 8))
    }
}

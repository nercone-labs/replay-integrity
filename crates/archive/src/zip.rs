use std::io::{Read, Seek, SeekFrom};

use crate::{ArchiveError, CRC32, Deflate};

/// How the data of an entry is compressed (APPNOTE 4.4.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompressionMethod {
    /// Method 0: the data is stored as it is.
    Stored,
    /// Method 8: raw DEFLATE (RFC 1951).
    Deflated,
    /// Any other method, which this crate does not read.
    Other(u16),
}

impl CompressionMethod {
    pub fn from_code(code: u16) -> CompressionMethod {
        match code {
            0 => CompressionMethod::Stored,
            8 => CompressionMethod::Deflated,
            other => CompressionMethod::Other(other),
        }
    }
}

/// One file of the central directory (APPNOTE 4.3.12), with the sizes and the offset of its
/// local header taken from the ZIP64 extra field where the directory defers to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZipEntry {
    /// The name, decoded as UTF-8; bytes that are not UTF-8 (names in code page 437) are
    /// replaced, so such a name can be listed but not looked up exactly.
    pub name: String,
    pub flags: u16,
    pub method: CompressionMethod,
    pub crc32: u32,
    pub compressed_size: u64,
    pub size: u64,
    /// The offset of the local file header of the entry.
    pub header_offset: u64,
}

impl ZipEntry {
    /// General purpose flag bit 0: the entry is encrypted.
    pub const ENCRYPTED: u16 = 0x0001;

    pub fn is_encrypted(&self) -> bool {
        self.flags & ZipEntry::ENCRYPTED != 0
    }

    /// Whether the entry names a directory rather than a file.
    pub fn is_directory(&self) -> bool {
        self.name.ends_with('/')
    }
}

/// A ZIP archive read from `reader`: the central directory is read when the archive is opened,
/// the data of an entry when it is asked for. Archives split over several disks are refused.
pub struct ZipArchive<R> {
    reader: R,
    length: u64,
    pub entries: Vec<ZipEntry>,
}

impl<R: Read + Seek> ZipArchive<R> {
    pub const LOCAL_HEADER: u32 = 0x0403_4B50;
    pub const CENTRAL_HEADER: u32 = 0x0201_4B50;
    pub const END_OF_DIRECTORY: u32 = 0x0605_4B50;
    pub const ZIP64_END_OF_DIRECTORY: u32 = 0x0606_4B50;
    pub const ZIP64_LOCATOR: u32 = 0x0706_4B50;
    /// The header ID of the ZIP64 extended information extra field (APPNOTE 4.5.3).
    pub const ZIP64_EXTRA: u16 = 0x0001;
    pub const END_OF_DIRECTORY_SIZE: u64 = 22;
    pub const ZIP64_LOCATOR_SIZE: u64 = 20;
    pub const LOCAL_HEADER_SIZE: u64 = 30;
    pub const CENTRAL_HEADER_SIZE: usize = 46;
    pub const MAX_COMMENT: u64 = 0xFFFF;
    /// The largest central directory read into memory.
    pub const MAX_DIRECTORY: u64 = 64 * 1024 * 1024;

    /// Opens the archive and reads its central directory.
    pub fn open(mut reader: R) -> Result<ZipArchive<R>, ArchiveError> {
        let length = reader.seek(SeekFrom::End(0))?;
        let (end, end_offset) = ZipArchive::find_end(&mut reader, length)?;
        let disk = u16::from_le_bytes([end[4], end[5]]);
        let directory_disk = u16::from_le_bytes([end[6], end[7]]);
        let mut count = u64::from(u16::from_le_bytes([end[10], end[11]]));
        let mut directory_size = u64::from(u32::from_le_bytes([end[12], end[13], end[14], end[15]]));
        let mut directory_offset = u64::from(u32::from_le_bytes([end[16], end[17], end[18], end[19]]));
        if count == 0xFFFF || directory_size == 0xFFFF_FFFF || directory_offset == 0xFFFF_FFFF {
            (count, directory_size, directory_offset) = ZipArchive::zip64_end(&mut reader, end_offset)?;
        } else if disk != 0 || directory_disk != 0 {
            return Err(ArchiveError::Unsupported("an archive split over several disks".to_string()));
        }
        if directory_size > ZipArchive::<R>::MAX_DIRECTORY {
            return Err(ArchiveError::Unsupported(format!("a central directory of {directory_size} bytes")));
        }
        if directory_offset.checked_add(directory_size).is_none_or(|end| end > end_offset) {
            return Err(ArchiveError::Malformed("the central directory lies outside the archive".to_string()));
        }
        let mut directory = vec![0u8; directory_size as usize];
        reader.seek(SeekFrom::Start(directory_offset))?;
        reader.read_exact(&mut directory)?;
        let entries = ZipArchive::<R>::parse_directory(&directory, count)?;
        Ok(ZipArchive { reader, length, entries })
    }

    /// Finds the end of central directory record: the last signature whose comment ends exactly
    /// at the end of the archive. Returns the record and its offset.
    fn find_end(reader: &mut R, length: u64) -> Result<([u8; 22], u64), ArchiveError> {
        let span = length.min(ZipArchive::<R>::END_OF_DIRECTORY_SIZE + ZipArchive::<R>::MAX_COMMENT);
        if span < ZipArchive::<R>::END_OF_DIRECTORY_SIZE {
            return Err(ArchiveError::Malformed("too short to be a ZIP archive".to_string()));
        }
        let start = length - span;
        let mut tail = vec![0u8; span as usize];
        reader.seek(SeekFrom::Start(start))?;
        reader.read_exact(&mut tail)?;
        let signature = ZipArchive::<R>::END_OF_DIRECTORY.to_le_bytes();
        for position in (0..=tail.len() - 22).rev() {
            if tail[position..position + 4] != signature {
                continue;
            }
            let comment = usize::from(u16::from_le_bytes([tail[position + 20], tail[position + 21]]));
            if position + 22 + comment == tail.len() {
                let mut record = [0u8; 22];
                record.copy_from_slice(&tail[position..position + 22]);
                return Ok((record, start + position as u64));
            }
        }
        Err(ArchiveError::Malformed("no end of central directory record".to_string()))
    }

    /// Reads the ZIP64 end of central directory record through its locator, which precedes the
    /// end of central directory record (APPNOTE 4.3.14, 4.3.15). Returns the count, size and
    /// offset of the central directory.
    fn zip64_end(reader: &mut R, end_offset: u64) -> Result<(u64, u64, u64), ArchiveError> {
        let locator_offset = end_offset
            .checked_sub(ZipArchive::<R>::ZIP64_LOCATOR_SIZE)
            .ok_or_else(|| ArchiveError::Malformed("no ZIP64 end of central directory locator".to_string()))?;
        let mut locator = [0u8; 20];
        reader.seek(SeekFrom::Start(locator_offset))?;
        reader.read_exact(&mut locator)?;
        if u32::from_le_bytes([locator[0], locator[1], locator[2], locator[3]]) != ZipArchive::<R>::ZIP64_LOCATOR {
            return Err(ArchiveError::Malformed("no ZIP64 end of central directory locator".to_string()));
        }
        let disks = u32::from_le_bytes([locator[16], locator[17], locator[18], locator[19]]);
        if u32::from_le_bytes([locator[4], locator[5], locator[6], locator[7]]) != 0 || disks > 1 {
            return Err(ArchiveError::Unsupported("an archive split over several disks".to_string()));
        }
        let record_offset = u64::from_le_bytes(locator[8..16].try_into().unwrap_or_default());
        if record_offset >= locator_offset {
            return Err(ArchiveError::Malformed("the ZIP64 end of central directory lies outside the archive".to_string()));
        }
        let mut record = [0u8; 56];
        reader.seek(SeekFrom::Start(record_offset))?;
        reader.read_exact(&mut record)?;
        if u32::from_le_bytes([record[0], record[1], record[2], record[3]]) != ZipArchive::<R>::ZIP64_END_OF_DIRECTORY {
            return Err(ArchiveError::Malformed("no ZIP64 end of central directory record".to_string()));
        }
        let field = |at: usize| u64::from_le_bytes(record[at..at + 8].try_into().unwrap_or_default());
        let disk = u32::from_le_bytes([record[16], record[17], record[18], record[19]]);
        let directory_disk = u32::from_le_bytes([record[20], record[21], record[22], record[23]]);
        if disk != 0 || directory_disk != 0 || field(24) != field(32) {
            return Err(ArchiveError::Unsupported("an archive split over several disks".to_string()));
        }
        Ok((field(32), field(40), field(48)))
    }

    /// Parses `count` central directory headers.
    fn parse_directory(directory: &[u8], count: u64) -> Result<Vec<ZipEntry>, ArchiveError> {
        if count > (directory.len() / ZipArchive::<R>::CENTRAL_HEADER_SIZE) as u64 {
            return Err(ArchiveError::Malformed(format!("the central directory cannot hold {count} entries")));
        }
        let short = || ArchiveError::Malformed("a central directory header is cut short".to_string());
        let mut entries = Vec::with_capacity(count as usize);
        let mut position = 0usize;
        for _ in 0..count {
            let header = directory.get(position..position + ZipArchive::<R>::CENTRAL_HEADER_SIZE).ok_or_else(short)?;
            let u16_at = |at: usize| u16::from_le_bytes([header[at], header[at + 1]]);
            let u32_at = |at: usize| u32::from_le_bytes([header[at], header[at + 1], header[at + 2], header[at + 3]]);
            if u32_at(0) != ZipArchive::<R>::CENTRAL_HEADER {
                return Err(ArchiveError::Malformed("a central directory header has no signature".to_string()));
            }
            let name_length = usize::from(u16_at(28));
            let extra_length = usize::from(u16_at(30));
            let comment_length = usize::from(u16_at(32));
            let variable = position + ZipArchive::<R>::CENTRAL_HEADER_SIZE;
            let name = directory.get(variable..variable + name_length).ok_or_else(short)?;
            let extra = directory.get(variable + name_length..variable + name_length + extra_length).ok_or_else(short)?;
            let mut size = u64::from(u32_at(24));
            let mut compressed_size = u64::from(u32_at(20));
            let mut header_offset = u64::from(u32_at(42));
            if size == 0xFFFF_FFFF || compressed_size == 0xFFFF_FFFF || header_offset == 0xFFFF_FFFF {
                let mut values = ZipArchive::<R>::zip64_extra(extra)?.into_iter();
                // APPNOTE 4.5.3: the fields appear in this order, each only when the header's is all ones.
                for field in [&mut size, &mut compressed_size, &mut header_offset] {
                    if *field == 0xFFFF_FFFF {
                        *field = values.next().ok_or_else(|| ArchiveError::Malformed("the ZIP64 extra field is cut short".to_string()))?;
                    }
                }
            }
            entries.push(ZipEntry {
                name: String::from_utf8_lossy(name).into_owned(),
                flags: u16_at(8),
                method: CompressionMethod::from_code(u16_at(10)),
                crc32: u32_at(16),
                compressed_size,
                size,
                header_offset,
            });
            position = variable + name_length + extra_length + comment_length;
            if position > directory.len() {
                return Err(short());
            }
        }
        Ok(entries)
    }

    /// The 8-byte values of the ZIP64 extra field among `extra`.
    fn zip64_extra(extra: &[u8]) -> Result<Vec<u64>, ArchiveError> {
        let mut position = 0usize;
        while position + 4 <= extra.len() {
            let id = u16::from_le_bytes([extra[position], extra[position + 1]]);
            let length = usize::from(u16::from_le_bytes([extra[position + 2], extra[position + 3]]));
            let data = extra.get(position + 4..position + 4 + length).ok_or_else(|| ArchiveError::Malformed("an extra field is cut short".to_string()))?;
            if id == ZipArchive::<R>::ZIP64_EXTRA {
                return Ok(data.as_chunks::<8>().0.iter().map(|chunk| u64::from_le_bytes(*chunk)).collect());
            }
            position += 4 + length;
        }
        Err(ArchiveError::Malformed("a ZIP64 entry has no ZIP64 extra field".to_string()))
    }

    /// The entry named exactly `name`, if any.
    pub fn entry(&self, name: &str) -> Option<&ZipEntry> {
        self.entries.iter().find(|entry| entry.name == name)
    }

    /// The offset and length of the data of `entry` as it lies in the archive (compressed, for
    /// an entry that is not stored), read from its local header.
    pub fn data_range(&mut self, entry: &ZipEntry) -> Result<(u64, u64), ArchiveError> {
        let mut header = [0u8; 30];
        self.reader.seek(SeekFrom::Start(entry.header_offset))?;
        self.reader.read_exact(&mut header)?;
        if u32::from_le_bytes([header[0], header[1], header[2], header[3]]) != ZipArchive::<R>::LOCAL_HEADER {
            return Err(ArchiveError::Malformed(format!("the local header of {} has no signature", entry.name)));
        }
        let name_length = u64::from(u16::from_le_bytes([header[26], header[27]]));
        let extra_length = u64::from(u16::from_le_bytes([header[28], header[29]]));
        let offset = entry.header_offset + ZipArchive::<R>::LOCAL_HEADER_SIZE + name_length + extra_length;
        if offset.checked_add(entry.compressed_size).is_none_or(|end| end > self.length) {
            return Err(ArchiveError::Malformed(format!("the data of {} lies outside the archive", entry.name)));
        }
        Ok((offset, entry.compressed_size))
    }

    /// Reads the content of `entry` (at most `limit` bytes), decompressed, and checks its CRC-32.
    pub fn read(&mut self, entry: &ZipEntry, limit: u64) -> Result<Vec<u8>, ArchiveError> {
        if entry.is_encrypted() {
            return Err(ArchiveError::Unsupported(format!("{} is encrypted", entry.name)));
        }
        if entry.size > limit {
            return Err(ArchiveError::TooLarge { limit });
        }
        // DEFLATE adds at most 5 bytes for every 65535 of stored data (RFC 1951, 3.2.4).
        let compressed_limit = entry.size + entry.size / 8 + 1024;
        if entry.compressed_size > compressed_limit {
            return Err(ArchiveError::Malformed(format!("{} is larger compressed than it can be", entry.name)));
        }
        let (offset, length) = self.data_range(entry)?;
        let mut data = vec![0u8; length as usize];
        self.reader.seek(SeekFrom::Start(offset))?;
        self.reader.read_exact(&mut data)?;
        let content = match entry.method {
            CompressionMethod::Stored if length == entry.size => data,
            CompressionMethod::Stored => return Err(ArchiveError::Malformed(format!("the stored sizes of {} differ", entry.name))),
            CompressionMethod::Deflated => Deflate::inflate(&data, entry.size)?.0,
            CompressionMethod::Other(code) => return Err(ArchiveError::Unsupported(format!("compression method {code} of {}", entry.name))),
        };
        if content.len() as u64 != entry.size {
            return Err(ArchiveError::Malformed(format!("{} is not of the size its header says", entry.name)));
        }
        if CRC32::of(&content) != entry.crc32 {
            return Err(ArchiveError::Malformed(format!("the CRC-32 of {} does not match", entry.name)));
        }
        Ok(content)
    }
}

//! Checks against the specifications: PKWARE APPNOTE 6.3.10 (ZIP), RFC 1952 (gzip), RFC 1951
//! (DEFLATE) and the CRC-32 of ISO 3309. The fixtures were written by Python's `zipfile` and
//! `gzip`, independent implementations; the ZIP64 archive is built here field by field.

use std::io::Cursor;

use archive::{ArchiveError, CRC32, CompressionMethod, Deflate, Gzip, ZipArchive};

const PLAIN: &[u8] = include_bytes!("fixtures/plain.zip");
const ONE: &[u8] = include_bytes!("fixtures/one.gz");
const TWO: &[u8] = include_bytes!("fixtures/two.gz");
const NAMED: &[u8] = include_bytes!("fixtures/named.gz");

fn keybox_content() -> Vec<u8> {
    let mut content = b"<AndroidAttestation>".to_vec();
    content.extend(std::iter::repeat_n(b'x', 5000));
    content.extend_from_slice(b"</AndroidAttestation>");
    content
}

#[test]
fn crc32_check_value() {
    // The check value of CRC-32/ISO-HDLC: the CRC of the ASCII digits 1 to 9.
    assert_eq!(CRC32::of(b"123456789"), 0xCBF4_3926);
    assert_eq!(CRC32::of(b""), 0);
    let mut incremental = CRC32::new();
    incremental.update(b"1234");
    incremental.update(b"56789");
    assert_eq!(incremental.value(), 0xCBF4_3926);
}

#[test]
fn zip_lists_the_central_directory() {
    let archive = ZipArchive::open(Cursor::new(PLAIN)).unwrap();
    let names: Vec<&str> = archive.entries.iter().map(|entry| entry.name.as_str()).collect();
    assert_eq!(names, ["assets/fonts/Sans.ttf", "keybox.xml", "assets/"]);
    let stored = archive.entry("assets/fonts/Sans.ttf").unwrap();
    assert_eq!(stored.method, CompressionMethod::Stored);
    assert_eq!(stored.size, 17);
    assert_eq!(stored.crc32, CRC32::of(b"stored font bytes"));
    assert!(archive.entry("assets/").unwrap().is_directory());
    assert_eq!(archive.entry("keybox.xml").unwrap().method, CompressionMethod::Deflated);
    assert!(archive.entry("missing").is_none());
}

#[test]
fn zip_ignores_a_signature_inside_the_comment() {
    // The comment holds the bytes of an end record signature; the record that counts is the one
    // whose comment ends at the end of the archive (APPNOTE 4.3.16).
    assert_eq!(ZipArchive::open(Cursor::new(PLAIN)).unwrap().entries.len(), 3);
}

#[test]
fn zip_data_range_of_a_stored_entry_holds_its_bytes() {
    let mut archive = ZipArchive::open(Cursor::new(PLAIN)).unwrap();
    let entry = archive.entry("assets/fonts/Sans.ttf").unwrap().clone();
    let (offset, length) = archive.data_range(&entry).unwrap();
    assert_eq!(&PLAIN[offset as usize..(offset + length) as usize], b"stored font bytes");
}

#[test]
fn zip_reads_stored_and_deflated_entries() {
    let mut archive = ZipArchive::open(Cursor::new(PLAIN)).unwrap();
    let stored = archive.entry("assets/fonts/Sans.ttf").unwrap().clone();
    assert_eq!(archive.read(&stored, 1024).unwrap(), b"stored font bytes");
    let deflated = archive.entry("keybox.xml").unwrap().clone();
    assert_eq!(archive.read(&deflated, 1 << 20).unwrap(), keybox_content());
}

#[test]
fn zip_read_respects_the_limit() {
    let mut archive = ZipArchive::open(Cursor::new(PLAIN)).unwrap();
    let deflated = archive.entry("keybox.xml").unwrap().clone();
    assert!(matches!(archive.read(&deflated, 100), Err(ArchiveError::TooLarge { limit: 100 })));
}

#[test]
fn zip_detects_a_damaged_entry() {
    let mut damaged = PLAIN.to_vec();
    let position = damaged.windows(17).position(|window| window == b"stored font bytes").unwrap();
    damaged[position] ^= 0xFF;
    let mut archive = ZipArchive::open(Cursor::new(damaged)).unwrap();
    let entry = archive.entry("assets/fonts/Sans.ttf").unwrap().clone();
    assert!(matches!(archive.read(&entry, 1024), Err(ArchiveError::Malformed(_))));
}

#[test]
fn zip_refuses_what_is_not_an_archive() {
    assert!(matches!(ZipArchive::open(Cursor::new(b"not an archive at all, just text".to_vec())), Err(ArchiveError::Malformed(_))));
    assert!(matches!(ZipArchive::open(Cursor::new(b"PK".to_vec())), Err(ArchiveError::Malformed(_))));
    // An archive cut before its end record.
    assert!(ZipArchive::open(Cursor::new(PLAIN[..PLAIN.len() - 30].to_vec())).is_err());
}

#[test]
fn zip_refuses_an_encrypted_entry() {
    let mut encrypted = PLAIN.to_vec();
    let directory = encrypted.windows(4).position(|window| window == 0x0201_4B50u32.to_le_bytes()).unwrap();
    encrypted[directory + 8] |= 0x01;
    let mut archive = ZipArchive::open(Cursor::new(encrypted)).unwrap();
    let entry = archive.entries[0].clone();
    assert!(entry.is_encrypted());
    assert!(matches!(archive.read(&entry, 1024), Err(ArchiveError::Unsupported(_))));
}

/// An archive of one stored entry whose central directory defers its sizes and offset to the
/// ZIP64 extra field, with a ZIP64 end of central directory record and locator.
fn zip64_archive(content: &[u8]) -> Vec<u8> {
    let name = b"big.bin";
    let crc = CRC32::of(content);
    let mut out = Vec::new();
    // Local file header (APPNOTE 4.3.7).
    out.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
    out.extend_from_slice(&45u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&(content.len() as u32).to_le_bytes());
    out.extend_from_slice(&(content.len() as u32).to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(name);
    out.extend_from_slice(content);
    let directory_offset = out.len() as u64;
    // Central directory header (APPNOTE 4.3.12) with every deferred field all ones.
    let mut extra = Vec::new();
    extra.extend_from_slice(&0x0001u16.to_le_bytes());
    extra.extend_from_slice(&24u16.to_le_bytes());
    extra.extend_from_slice(&(content.len() as u64).to_le_bytes());
    extra.extend_from_slice(&(content.len() as u64).to_le_bytes());
    extra.extend_from_slice(&0u64.to_le_bytes());
    out.extend_from_slice(&0x0201_4B50u32.to_le_bytes());
    out.extend_from_slice(&45u16.to_le_bytes());
    out.extend_from_slice(&45u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&u32::MAX.to_le_bytes());
    out.extend_from_slice(&u32::MAX.to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&(extra.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&u32::MAX.to_le_bytes());
    out.extend_from_slice(name);
    out.extend_from_slice(&extra);
    let directory_size = out.len() as u64 - directory_offset;
    let record_offset = out.len() as u64;
    // ZIP64 end of central directory record (APPNOTE 4.3.14).
    out.extend_from_slice(&0x0606_4B50u32.to_le_bytes());
    out.extend_from_slice(&44u64.to_le_bytes());
    out.extend_from_slice(&45u16.to_le_bytes());
    out.extend_from_slice(&45u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&1u64.to_le_bytes());
    out.extend_from_slice(&1u64.to_le_bytes());
    out.extend_from_slice(&directory_size.to_le_bytes());
    out.extend_from_slice(&directory_offset.to_le_bytes());
    // ZIP64 end of central directory locator (APPNOTE 4.3.15).
    out.extend_from_slice(&0x0706_4B50u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&record_offset.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    // End of central directory record (APPNOTE 4.3.16), deferring to the ZIP64 record.
    out.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0xFFFFu16.to_le_bytes());
    out.extend_from_slice(&0xFFFFu16.to_le_bytes());
    out.extend_from_slice(&u32::MAX.to_le_bytes());
    out.extend_from_slice(&u32::MAX.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[test]
fn zip64_records_and_extra_fields_are_read() {
    let mut archive = ZipArchive::open(Cursor::new(zip64_archive(b"zip64 content"))).unwrap();
    assert_eq!(archive.entries.len(), 1);
    let entry = archive.entries[0].clone();
    assert_eq!((entry.size, entry.compressed_size, entry.header_offset), (13, 13, 0));
    assert_eq!(archive.read(&entry, 1024).unwrap(), b"zip64 content");
}

#[test]
fn gzip_decodes_a_member() {
    assert!(Gzip::is_gzip(ONE));
    assert_eq!(Gzip::decode(ONE, 1024).unwrap(), b"hello gzip");
}

#[test]
fn gzip_skips_the_file_name() {
    assert_eq!(Gzip::decode(NAMED, 1024).unwrap(), b"named member");
}

#[test]
fn gzip_concatenates_members() {
    // RFC 1952, 2.2: a gzip file consists of a series of members.
    assert_eq!(Gzip::decode(TWO, 1024).unwrap(), b"first second");
}

#[test]
fn gzip_checks_crc_and_size() {
    let mut bad_crc = ONE.to_vec();
    let crc = bad_crc.len() - 8;
    bad_crc[crc] ^= 0x01;
    assert!(matches!(Gzip::decode(&bad_crc, 1024), Err(ArchiveError::Malformed(_))));
    let mut bad_size = ONE.to_vec();
    let size = bad_size.len() - 4;
    bad_size[size] ^= 0x01;
    assert!(matches!(Gzip::decode(&bad_size, 1024), Err(ArchiveError::Malformed(_))));
}

#[test]
fn gzip_refuses_a_cut_member_and_trailing_garbage() {
    for length in [5, 12, ONE.len() - 1] {
        assert!(matches!(Gzip::decode(&ONE[..length], 1024), Err(ArchiveError::Malformed(_))), "cut at {length}");
    }
    let mut trailing = ONE.to_vec();
    trailing.extend_from_slice(b"junk");
    assert!(matches!(Gzip::decode(&trailing, 1024), Err(ArchiveError::Malformed(_))));
}

#[test]
fn gzip_refuses_reserved_flags_and_other_methods() {
    let mut reserved = ONE.to_vec();
    reserved[3] |= 0x20;
    assert!(matches!(Gzip::decode(&reserved, 1024), Err(ArchiveError::Malformed(_))));
    let mut method = ONE.to_vec();
    method[2] = 7;
    assert!(matches!(Gzip::decode(&method, 1024), Err(ArchiveError::Unsupported(_))));
}

#[test]
fn gzip_respects_the_limit() {
    assert!(matches!(Gzip::decode(ONE, 9), Err(ArchiveError::TooLarge { limit: 9 })));
    assert_eq!(Gzip::decode(ONE, 10).unwrap(), b"hello gzip");
    assert!(matches!(Gzip::decode(TWO, 11), Err(ArchiveError::TooLarge { .. })));
}

#[test]
fn deflate_stored_block_and_its_length() {
    // RFC 1951, 3.2.4: BFINAL=1, BTYPE=00, LEN, NLEN, then the bytes; followed here by data
    // that is not part of the stream.
    let stream = [0x01, 0x03, 0x00, 0xFC, 0xFF, b'a', b'b', b'c', 0xAA, 0xBB];
    let (output, used) = Deflate::inflate(&stream, 16).unwrap();
    assert_eq!(output, b"abc");
    assert_eq!(used, 8);
}

#[test]
fn deflate_refuses_a_bad_stored_length_and_a_cut_stream() {
    assert!(matches!(Deflate::inflate(&[0x01, 0x03, 0x00, 0x00, 0x00, b'a', b'b', b'c'], 16), Err(ArchiveError::Malformed(_))));
    assert!(matches!(Deflate::inflate(&[0x01, 0x03, 0x00, 0xFC, 0xFF, b'a'], 16), Err(ArchiveError::Malformed(_))));
    // BTYPE=11 is reserved.
    assert!(matches!(Deflate::inflate(&[0x07, 0x00], 16), Err(ArchiveError::Malformed(_))));
}

#[test]
fn deflate_expansion_is_bounded() {
    // A raw stream of a million zero bytes (zlib level 9), about a kilobyte long.
    let compressed = include_bytes!("fixtures/zeros.deflate");
    assert!(compressed.len() < 5_000);
    assert!(matches!(Deflate::inflate(compressed, 65_536), Err(ArchiveError::TooLarge { limit: 65_536 })));
    let (output, used) = Deflate::inflate(compressed, 1_000_000).unwrap();
    assert_eq!((output.len(), used), (1_000_000, compressed.len()));
    assert!(output.iter().all(|&byte| byte == 0));
}

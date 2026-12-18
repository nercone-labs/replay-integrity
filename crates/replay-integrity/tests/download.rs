//! Tests of what a refresh downloads, against the specifications of the formats: the containers of
//! a keybox (base64 of RFC 4648, gzip of RFC 1952, ZIP of APPNOTE), the times of RFC 3339, and
//! the list of keyboxes a mirror publishes. Nothing here reaches the network.

use archive::CRC32;
use replay_integrity::{Container, Downloader, IndexEntry, KeyboxFormat, KeyboxIndex, RFC3339};

const KEYBOX: &[u8] = b"<?xml version=\"1.0\"?>\n<AndroidAttestation><NumberOfKeyboxes>1</NumberOfKeyboxes></AndroidAttestation>\n";
const LIMIT: usize = 1024 * 1024;

/// A gzip member (RFC 1952) of `data` in one stored DEFLATE block (RFC 1951, section 3.2.4).
fn gzip(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255];
    let length = data.len() as u16;
    out.push(1);
    out.extend_from_slice(&length.to_le_bytes());
    out.extend_from_slice(&(!length).to_le_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(&CRC32::of(data).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

/// A ZIP archive (APPNOTE 4.3) of `files`, each stored without compression; a name ending in `/`
/// is a directory.
fn zip(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in files {
        let offset = out.len() as u32;
        let crc = CRC32::of(data);
        let size = data.len() as u32;
        let mut common = Vec::new();
        common.extend_from_slice(&20u16.to_le_bytes()); // version needed
        common.extend_from_slice(&0u16.to_le_bytes()); // flags
        common.extend_from_slice(&0u16.to_le_bytes()); // method: stored
        common.extend_from_slice(&0u32.to_le_bytes()); // time and date
        common.extend_from_slice(&crc.to_le_bytes());
        common.extend_from_slice(&size.to_le_bytes());
        common.extend_from_slice(&size.to_le_bytes());
        common.extend_from_slice(&(name.len() as u16).to_le_bytes());
        common.extend_from_slice(&0u16.to_le_bytes()); // extra length
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&common);
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);
        central.extend_from_slice(b"PK\x01\x02");
        central.extend_from_slice(&20u16.to_le_bytes()); // version made by
        central.extend_from_slice(&common);
        central.extend_from_slice(&0u16.to_le_bytes()); // comment length
        central.extend_from_slice(&0u16.to_le_bytes()); // disk
        central.extend_from_slice(&0u16.to_le_bytes()); // internal attributes
        central.extend_from_slice(&0u32.to_le_bytes()); // external attributes
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let start = out.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&(files.len() as u16).to_le_bytes());
    out.extend_from_slice(&(files.len() as u16).to_le_bytes());
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&start.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn base64(data: &[u8], url_safe: bool) -> Vec<u8> {
    use base64::Engine;
    let engine = if url_safe { base64::engine::general_purpose::URL_SAFE_NO_PAD } else { base64::engine::general_purpose::STANDARD };
    engine.encode(data).into_bytes()
}

#[test]
fn base64_decodes_the_test_vectors_of_rfc_4648() {
    for (encoded, decoded) in [("Zg==", "f"), ("Zm8=", "fo"), ("Zm9v", "foo"), ("Zm9vYg==", "foob"), ("Zm9vYmE=", "fooba"), ("Zm9vYmFy", "foobar")] {
        assert_eq!(Container::base64(encoded.as_bytes()).as_deref(), Some(decoded.as_bytes()), "{encoded}");
    }
    // Section 3.2: padding may be left out where the length is known.
    assert_eq!(Container::base64(b"Zm9vYg").as_deref(), Some(&b"foob"[..]));
    // Section 5: the URL- and file-safe alphabet.
    assert_eq!(Container::base64(b"_-8").as_deref(), Some(&[0xff, 0xef][..]));
    // Line breaks, as MIME wraps base64, and surrounding white space are not data.
    assert_eq!(Container::base64(b"  Zm9v\r\nYmFy\n").as_deref(), Some(&b"foobar"[..]));
}

#[test]
fn text_that_is_not_base64_is_not_taken_for_it() {
    for text in [&b"<html>error</html>"[..], b"not base64", b"", b"   ", b"Zm9v YmFy"] {
        assert_eq!(Container::base64(text), None, "{}", String::from_utf8_lossy(text));
    }
}

#[test]
fn every_container_of_a_keybox_is_removed() {
    let gzipped = gzip(KEYBOX);
    let zipped = zip(&[("keybox.xml", KEYBOX)]);
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("xml", KEYBOX.to_vec()),
        ("base64", base64(KEYBOX, false)),
        ("url-safe base64", base64(KEYBOX, true)),
        ("gzip", gzipped.clone()),
        ("zip", zipped.clone()),
        ("base64 of gzip", base64(&gzipped, false)),
        ("gzip of base64", gzip(&base64(KEYBOX, false))),
        ("zip of base64 of gzip", zip(&[("k", &base64(&gzipped, false))])),
    ];
    for (name, bytes) in cases {
        assert_eq!(Container::keybox(bytes, KeyboxFormat::Auto, LIMIT).unwrap(), KEYBOX, "{name}");
    }
}

#[test]
fn a_keybox_with_a_byte_order_mark_is_kept_as_it_is() {
    // The mark belongs to the document's encoding (XML 1.0, section 4.3.3), which the XML parser reads.
    let marked = [&b"\xEF\xBB\xBF"[..], KEYBOX].concat();
    assert_eq!(Container::keybox(marked.clone(), KeyboxFormat::Auto, LIMIT).unwrap(), marked);
    assert_eq!(Container::keybox(gzip(&marked), KeyboxFormat::Auto, LIMIT).unwrap(), marked);
}

#[test]
fn a_declared_format_must_be_the_outer_container() {
    assert_eq!(Container::keybox(gzip(KEYBOX), KeyboxFormat::Gzip, LIMIT).unwrap(), KEYBOX);
    assert_eq!(Container::keybox(base64(KEYBOX, false), KeyboxFormat::Base64, LIMIT).unwrap(), KEYBOX);
    assert_eq!(Container::keybox(zip(&[("k.xml", KEYBOX)]), KeyboxFormat::Zip, LIMIT).unwrap(), KEYBOX);
    assert_eq!(Container::keybox(KEYBOX.to_vec(), KeyboxFormat::XML, LIMIT).unwrap(), KEYBOX);
    // Inside the declared container, further ones are still told on their own.
    assert_eq!(Container::keybox(gzip(&base64(KEYBOX, false)), KeyboxFormat::Gzip, LIMIT).unwrap(), KEYBOX);
    assert!(Container::keybox(KEYBOX.to_vec(), KeyboxFormat::Gzip, LIMIT).is_err());
    assert!(Container::keybox(gzip(KEYBOX), KeyboxFormat::XML, LIMIT).is_err());
    assert!(Container::keybox(gzip(KEYBOX), KeyboxFormat::Zip, LIMIT).is_err());
    // A list of keyboxes is not one keybox.
    assert!(Container::keybox(KEYBOX.to_vec(), KeyboxFormat::Index, LIMIT).is_err());
}

#[test]
fn what_is_not_a_keybox_is_refused() {
    // An error page, an empty archive, an archive of two files (which one is the keybox?), a
    // damaged gzip member.
    assert!(Container::keybox(b"Service Unavailable".to_vec(), KeyboxFormat::Auto, LIMIT).is_err());
    assert!(Container::keybox(zip(&[]), KeyboxFormat::Auto, LIMIT).is_err());
    assert!(Container::keybox(zip(&[("a.xml", KEYBOX), ("b.xml", KEYBOX)]), KeyboxFormat::Auto, LIMIT).is_err());
    let mut damaged = gzip(KEYBOX);
    let last = damaged.len() - 5;
    damaged[last] ^= 1;
    assert!(Container::keybox(damaged, KeyboxFormat::Auto, LIMIT).is_err());
    // A directory entry beside the one file does not count as a file.
    assert_eq!(Container::keybox(zip(&[("d/", b""), ("d/k.xml", KEYBOX)]), KeyboxFormat::Auto, LIMIT).unwrap(), KEYBOX);
}

#[test]
fn nesting_and_size_are_limited() {
    let mut bytes = KEYBOX.to_vec();
    for _ in 0..Container::MAX_DEPTH {
        bytes = gzip(&bytes);
    }
    assert_eq!(Container::keybox(bytes.clone(), KeyboxFormat::Auto, LIMIT).unwrap(), KEYBOX);
    assert!(Container::keybox(gzip(&bytes), KeyboxFormat::Auto, LIMIT).is_err(), "one layer more than MAX_DEPTH");
    // Every layer is held to the limit, also one that grows when unwrapped.
    let large = [&b"<"[..], &vec![b' '; 4000]].concat();
    assert!(Container::keybox(gzip(&large), KeyboxFormat::Auto, 1000).is_err());
    assert!(Container::keybox(large, KeyboxFormat::Auto, 1000).is_err());
}

#[test]
fn a_list_is_told_by_its_first_character() {
    assert!(Container::looks_like_list(b" \n[{\"file\": \"a\"}]"));
    assert!(Container::looks_like_list(b"\xEF\xBB\xBF[]"));
    assert!(!Container::looks_like_list(KEYBOX));
    assert!(!Container::looks_like_list(b"{\"file\": \"a\"}"));
}

#[test]
fn times_are_read_as_rfc_3339_gives_them() {
    // The examples of RFC 3339, section 5.8.
    assert_eq!(RFC3339::seconds("1985-04-12T23:20:50.52Z"), Some(482_196_050));
    assert_eq!(RFC3339::seconds("1996-12-19T16:39:57-08:00"), Some(851_042_397));
    assert_eq!(RFC3339::seconds("1990-12-31T23:59:60Z"), Some(662_688_000));
    assert_eq!(RFC3339::seconds("1990-12-31T15:59:60-08:00"), Some(662_688_000));
    assert_eq!(RFC3339::seconds("1937-01-01T12:00:27.87+00:20"), Some(-1_041_337_173));
    // Section 5.6: "T" and "Z" may be lower case.
    assert_eq!(RFC3339::seconds("1985-04-12t23:20:50z"), Some(482_196_050));
    // The day of a leap year, and the epoch.
    assert_eq!(RFC3339::seconds("2024-02-29T00:00:00Z"), Some(1_709_164_800));
    assert_eq!(RFC3339::seconds("1970-01-01T00:00:00+00:00"), Some(0));
}

#[test]
fn what_is_not_an_rfc_3339_time_is_none() {
    for text in [
        "",
        "2023-02-29T00:00:00Z",
        "2024-13-01T00:00:00Z",
        "2024-01-32T00:00:00Z",
        "2024-01-01T24:00:00Z",
        "2024-01-01T00:60:00Z",
        "2024-01-01T00:00:61Z",
        "2024-01-01T00:00:00",
        "2024-01-01 00:00:00Z",
        "2024-01-01T00:00:00+0900",
        "2024-01-01T00:00:00.Z",
        "24-01-01T00:00:00Z",
        "2024-01-01T00:00:00Z trailing",
    ] {
        assert_eq!(RFC3339::seconds(text), None, "{text}");
    }
}

fn entry(file: &str) -> IndexEntry {
    IndexEntry { file: file.to_string(), ..IndexEntry::default() }
}

#[test]
fn the_mirror_judgement_marks_keyboxes_that_cannot_work() {
    let now = RFC3339::seconds("2026-06-01T00:00:00Z").unwrap();
    assert!(!entry("a").known_bad(now));
    for status in ["revoked", "EXPIRED", "banned", "untrusted"] {
        assert!(IndexEntry { status: Some(status.to_string()), ..entry("a") }.known_bad(now), "{status}");
    }
    assert!(!IndexEntry { status: Some("strong".to_string()), ..entry("a") }.known_bad(now));
    assert!(IndexEntry { crl_revoked: Some(true), ..entry("a") }.known_bad(now));
    assert!(IndexEntry { chain_ok: Some(false), ..entry("a") }.known_bad(now));
    assert!(IndexEntry { key_match: Some(false), ..entry("a") }.known_bad(now));
    assert!(IndexEntry { red: 1, ..entry("a") }.known_bad(now));
    assert!(!IndexEntry { red: 1, green: 1, ..entry("a") }.known_bad(now));
    assert!(IndexEntry { expires_at: Some("2026-05-31T23:59:59Z".to_string()), ..entry("a") }.known_bad(now));
    assert!(!IndexEntry { expires_at: Some("2026-06-01T00:00:01Z".to_string()), ..entry("a") }.known_bad(now));
}

#[test]
fn candidates_are_the_best_keyboxes_resolved_against_the_list() {
    let json = br#"[
        {"file": "old.xml", "green": 3, "updated_at": "2026-01-01T00:00:00Z"},
        {"file": "keys/new.xml", "green": 3, "updated_at": "2026-02-01T00:00:00Z"},
        {"file": "/top.xml", "green": 3, "red": 1},
        {"file": "revoked.xml", "green": 9, "status": "revoked"},
        {"file": "plain.xml"},
        {"file": "http://elsewhere.example/k.xml", "green": 9},
        {"file": "new.xml", "green": 3, "updated_at": "2026-02-01T00:00:00Z"},
        {"no file": true},
        {"file": "typed.xml", "green": "many"},
        42
    ]"#;
    let index = KeyboxIndex::parse(json).unwrap();
    assert_eq!(index.entries.len(), 7, "elements that are not entries are left out");
    let list = https::URL::parse("https://mirror.example/lists/keys.json").unwrap();
    let now = RFC3339::seconds("2026-06-01T00:00:00Z").unwrap();
    let candidates = index.candidates(&list, now, KeyboxIndex::MAX_CANDIDATES);
    assert_eq!(
        candidates,
        [
            "https://mirror.example/lists/keys/new.xml",
            "https://mirror.example/lists/new.xml",
            "https://mirror.example/lists/old.xml",
            "https://mirror.example/top.xml",
            "https://mirror.example/lists/plain.xml",
        ]
    );
    assert_eq!(index.candidates(&list, now, 2).len(), 2);
}

#[test]
fn a_list_that_is_not_a_json_array_is_an_error() {
    assert!(KeyboxIndex::parse(b"{\"file\": \"a\"}").is_err());
    assert!(KeyboxIndex::parse(b"<html>").is_err());
    assert!(KeyboxIndex::parse(b"[]").unwrap().entries.is_empty());
}

#[test]
fn an_uncached_url_keeps_its_query() {
    // RFC 9111, section 2: a cache keys a response by its whole URL, query included.
    assert_eq!(Downloader::uncached("https://a.example/status", 7), "https://a.example/status?nocache=7");
    assert_eq!(Downloader::uncached("https://a.example/status?x=1", 7), "https://a.example/status?x=1&nocache=7");
}

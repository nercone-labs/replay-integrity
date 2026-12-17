//! Tests of the reader of TEESimulator-RS's persisted key files. The bytes are built here to
//! the layout of `GeneratedKeyPersistence.save` (a Java `DataOutputStream`), not captured.

use std::io::Write;

use replay_integrity::PersistedKey;

/// Builds a persisted-key file of format version 3 with the given alias and certificate chain.
fn persisted_key(uid: u32, alias: &str, chain: &[&[u8]]) -> Vec<u8> {
    let mut bytes = Vec::new();
    let int = |bytes: &mut Vec<u8>, value: i32| bytes.write_all(&value.to_be_bytes()).unwrap();
    int(&mut bytes, 3); // FORMAT_VERSION
    int(&mut bytes, 1); // securityLevel
    int(&mut bytes, uid as i32);
    // writeUTF: a 16-bit length then the bytes.
    bytes.write_all(&(alias.len() as u16).to_be_bytes()).unwrap();
    bytes.write_all(alias.as_bytes()).unwrap();
    bytes.write_all(&0u64.to_be_bytes()).unwrap(); // nspace
    bytes.push(0); // isAttestationKey
    int(&mut bytes, 3); // algorithm
    int(&mut bytes, 256); // keySize
    int(&mut bytes, 1); // ecCurve
    int(&mut bytes, 0); // purposes count
    int(&mut bytes, 0); // digests count
    int(&mut bytes, 0); // private key length
    int(&mut bytes, chain.len() as i32);
    for certificate in chain {
        int(&mut bytes, certificate.len() as i32);
        bytes.write_all(certificate).unwrap();
    }
    bytes
}

#[test]
fn a_persisted_key_is_read_with_its_chain() {
    let chain: &[&[u8]] = &[b"leaf-certificate", b"signer-certificate", b"root"];
    let bytes = persisted_key(10_123, "my-key", chain);
    let key = PersistedKey::parse(std::path::Path::new("x.bin"), &bytes).unwrap();
    assert_eq!(key.uid, 10_123);
    assert_eq!(key.alias, "my-key");
    assert_eq!(key.chain.len(), 3);
    // The signer is the second certificate: the attestation key of the keybox.
    assert_eq!(key.signer(), Some(&b"signer-certificate"[..]));
}

#[test]
fn a_key_is_stale_when_its_signer_is_not_a_current_keybox_certificate() {
    let bytes = persisted_key(10_001, "k", &[b"leaf", b"old-attestation-key", b"root"]);
    let key = PersistedKey::parse(std::path::Path::new("x.bin"), &bytes).unwrap();
    // Current keybox signs with "new-attestation-key": the key's old signer makes it stale.
    assert!(key.is_signed_by_other(&[&b"new-attestation-key"[..]]));
    // When the current keybox still has that signer, the key is not stale.
    assert!(!key.is_signed_by_other(&[&b"old-attestation-key"[..], &b"another"[..]]));
}

#[test]
fn another_format_version_is_skipped() {
    let mut bytes = persisted_key(1, "k", &[b"leaf", b"signer"]);
    // Change the version int (first four bytes) to 2.
    bytes[0..4].copy_from_slice(&2i32.to_be_bytes());
    assert!(PersistedKey::parse(std::path::Path::new("x.bin"), &bytes).is_none());
    // A truncated file is skipped, not a panic.
    assert!(PersistedKey::parse(std::path::Path::new("x.bin"), &bytes[..10]).is_none());
}

#[test]
fn an_alias_in_modified_utf8_that_is_not_utf8_is_not_exact() {
    let bytes = persisted_key(1, "plain-alias", &[b"leaf", b"signer"]);
    assert!(PersistedKey::parse(std::path::Path::new("x.bin"), &bytes).unwrap().alias_exact);
    // NUL is C0 80 in modified UTF-8; a character outside the BMP is a pair of surrogates.
    for alias in [&b"a\xC0\x80b"[..], &b"\xED\xA0\xBD\xED\xB8\x80"[..]] {
        let mut bytes = persisted_key(1, "", &[b"leaf", b"signer"]);
        let tail = bytes.split_off(14);
        bytes.truncate(12);
        bytes.extend_from_slice(&(alias.len() as u16).to_be_bytes());
        bytes.extend_from_slice(alias);
        bytes.extend_from_slice(&tail);
        let key = PersistedKey::parse(std::path::Path::new("x.bin"), &bytes).unwrap();
        assert!(!key.alias_exact, "{alias:?}");
    }
}

#[test]
fn a_chain_is_unusable_for_its_problems_unless_the_clock_is_behind() {
    use attestation::{CertificateStatus, ChainProblem};
    assert!(!PersistedKey::is_unusable(&[]));
    assert!(PersistedKey::is_unusable(&[ChainProblem::Expired { index: 1, not_after: 0 }]));
    let revoked = ChainProblem::Revoked { index: 1, serial: "1".into(), status: CertificateStatus::Revoked, reason: None };
    assert!(PersistedKey::is_unusable(std::slice::from_ref(&revoked)));
    // A certificate of the chain that is not valid yet means the clock is behind: validity
    // periods then tell nothing, and only the other problems count.
    let early = ChainProblem::NotYetValid { index: 0, not_before: 1 };
    assert!(!PersistedKey::is_unusable(std::slice::from_ref(&early)));
    assert!(!PersistedKey::is_unusable(&[early.clone(), ChainProblem::Expired { index: 1, not_after: 0 }]));
    assert!(PersistedKey::is_unusable(&[early.clone(), revoked]));
    assert!(PersistedKey::is_unusable(&[early, ChainProblem::UntrustedRoot { subject: String::new() }]));
}

#[test]
fn a_data_input_reads_the_encoding_of_a_java_data_output_stream() {
    use replay_integrity::DataInput;
    // java.io.DataOutput: big-endian integers; writeUTF writes a 16-bit length and modified UTF-8.
    let mut bytes = Vec::new();
    bytes.push(0x7f);
    bytes.extend_from_slice(&0xfffeu16.to_be_bytes());
    bytes.extend_from_slice(&(-2i32).to_be_bytes());
    bytes.extend_from_slice(&(-3i64).to_be_bytes());
    bytes.extend_from_slice(&[0x00, 0x03, b'k', 0xc3, 0xa9]); // "ké"
    let mut input = DataInput::new(&bytes);
    assert_eq!(input.byte(), Some(0x7f));
    assert_eq!(input.unsigned_short(), Some(0xfffe));
    assert_eq!(input.int(), Some(-2));
    assert_eq!(input.long(), Some(-3));
    assert_eq!(input.utf(), Some(("ké".to_string(), true)));
    assert!(input.remaining().is_empty());
    // Past the end, nothing is read and the position stays.
    assert_eq!(input.byte(), None);
    let mut short = DataInput::new(&[0x00, 0x00, 0x01]);
    assert_eq!(short.int(), None);
    assert_eq!(short.remaining(), [0x00, 0x00, 0x01]);
    // A length larger than the input reads nothing.
    assert_eq!(DataInput::new(&[0x00, 0x05, b'a']).utf(), None);
    // `bounded` refuses a negative count and one above its limit.
    assert_eq!(DataInput::new(&(-1i32).to_be_bytes()).bounded(10), None);
    assert_eq!(DataInput::new(&11i32.to_be_bytes()).bounded(10), None);
    assert_eq!(DataInput::new(&10i32.to_be_bytes()).bounded(10), Some(10));
}

#[test]
fn modified_utf8_that_is_not_utf8_is_not_read_exactly() {
    use replay_integrity::DataInput;
    // NUL is C0 80 in modified UTF-8, and a character outside the BMP is a pair of encoded
    // surrogates; neither is valid UTF-8, so the text is not the string Java wrote.
    assert_eq!(DataInput::new(&[0x00, 0x02, 0xc0, 0x80]).utf().map(|(_, exact)| exact), Some(false));
    assert_eq!(DataInput::new(&[0x00, 0x06, 0xed, 0xa0, 0xbd, 0xed, 0xb8, 0x80]).utf().map(|(_, exact)| exact), Some(false));
    // A four-byte sequence is valid UTF-8 that writeUTF never writes.
    assert_eq!(DataInput::new(&[0x00, 0x04, 0xf0, 0x9f, 0x98, 0x80]).utf().map(|(_, exact)| exact), Some(false));
}

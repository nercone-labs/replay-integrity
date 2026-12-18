//! Tests of the keybox check itself, on the throwaway key material of the keybox fixture: a key
//! whose private key cannot be compared with its certificate counts as not matching, so a
//! keybox that cannot show its keys belong to its chains never replaces a working one.

use der::Time;
use keybox::{KeyAlgorithm, KeyboxDocument, KeyboxKey};
use replay_integrity::{KeyProblem, KeyVerdict, KeyboxVerdict, Verifier};
use x509::PrivateKey;

const TEST_KEYBOX: &str = include_str!("../../keybox/tests/fixtures/test-keybox.xml");

/// An ECPrivateKey (RFC 5915) of version 1 with a 32-byte secret, without the curve and the
/// public point: parsed, it carries no public point to compare with a certificate.
const SEC1_WITHOUT_PUBLIC_POINT: [u8; 39] = [
    0x30, 0x25, // SEQUENCE of 37 bytes
    0x02, 0x01, 0x01, // version 1
    0x04, 0x20, // OCTET STRING of 32 bytes
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa,
    0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00,
];

fn usable_ec_key() -> KeyVerdict {
    KeyVerdict {
        algorithm: "ecdsa".to_string(),
        serial: String::new(),
        root: None,
        expires: None,
        issued: None,
        provisioning: None,
        factory: false,
        problems: Vec::new(),
    }
}

#[test]
fn a_private_key_that_cannot_be_compared_is_treated_as_not_matching() {
    let document = KeyboxDocument::parse(TEST_KEYBOX).unwrap();
    let fixture_key = document.keys().find(|key| key.algorithm == KeyAlgorithm::ECDSA).expect("the fixture holds an EC key");
    // The fixture's own certificate, with a private key that carries no public point to compare.
    let key = KeyboxKey {
        algorithm: KeyAlgorithm::ECDSA,
        private_key: PrivateKey::from_sec1(&SEC1_WITHOUT_PUBLIC_POINT, None).unwrap(),
        private_key_block: fixture_key.private_key_block.clone(),
        certificates: fixture_key.certificates.clone(),
    };
    assert_eq!(key.matches_certificate(), None);

    let verdict = Verifier::new(None).check_key(&key, Time { seconds: 0 });
    assert!(verdict.problems.contains(&KeyProblem::KeyMismatch));
    assert!(!verdict.is_usable());

    // The keybox of such a key neither reaches STRONG, ranks above an installed one, is
    // installable, nor keeps the key when it is written.
    let offered = KeyboxVerdict { keys: vec![verdict], revocation_checked: false, defect: None };
    let installed = KeyboxVerdict { keys: vec![usable_ec_key()], revocation_checked: false, defect: None };
    assert!(!offered.is_strong_capable());
    assert!(!offered.may_replace(Some(&installed)));
    assert!(!offered.is_installable());
    assert!(offered.keys_to_write().is_empty());
}

#[test]
fn a_clock_before_the_epoch_judges_no_validity() {
    use attestation::ChainProblem;
    use replay_integrity::Clock;
    let document = KeyboxDocument::parse(TEST_KEYBOX).unwrap();
    let verifier = Verifier::new(None);
    let validity = |problem: &KeyProblem| matches!(problem, KeyProblem::Chain(ChainProblem::NotYetValid { .. } | ChainProblem::Expired { .. }));
    // At the epoch, the certificates of the fixture are not valid yet.
    let at_epoch = verifier.judge(&document, Clock { now: Time { seconds: 0 }, before_epoch: false });
    assert!(at_epoch.keys.iter().any(|key| key.problems.iter().any(validity)));
    // A clock before the epoch is certainly wrong: the validity is not judged, the rest is.
    let wrong = verifier.judge(&document, Clock { now: Time { seconds: 0 }, before_epoch: true });
    assert!(wrong.keys.iter().all(|key| !key.problems.iter().any(validity)));
    // A later clock keeps whether it is wrong, and saturates rather than wraps.
    let clock = Clock { now: Time { seconds: i64::MAX - 1 }, before_epoch: true };
    assert_eq!(clock.after(10), Clock { now: Time { seconds: i64::MAX }, before_epoch: true });
}

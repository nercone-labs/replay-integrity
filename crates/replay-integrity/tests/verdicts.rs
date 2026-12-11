//! Tests of how keybox verdicts are judged and compared. The verdicts are built directly, so
//! that a usable key does not need a keybox signed by Google.

use attestation::{CertificateStatus, ChainProblem};
use replay_integrity::{KeyProblem, KeyVerdict, KeyboxVerdict};

fn key(algorithm: &str, problems: Vec<KeyProblem>) -> KeyVerdict {
    KeyVerdict { algorithm: algorithm.to_string(), serial: String::new(), root: None, expires: None, problems }
}

fn usable(algorithm: &str) -> KeyVerdict {
    key(algorithm, Vec::new())
}

fn revoked(algorithm: &str) -> KeyVerdict {
    key(algorithm, vec![KeyProblem::Chain(ChainProblem::Revoked { index: 0, serial: "1".to_string(), status: CertificateStatus::Revoked, reason: None })])
}

fn verdict(keys: Vec<KeyVerdict>) -> KeyboxVerdict {
    KeyboxVerdict { keys, revocation_checked: true, defect: None }
}

#[test]
fn a_usable_ec_key_is_enough_for_strong() {
    assert!(verdict(vec![usable("ecdsa")]).is_strong_capable());
    assert!(verdict(vec![usable("ecdsa"), revoked("rsa")]).is_strong_capable());
    assert!(!verdict(vec![usable("rsa")]).is_strong_capable());
    assert!(!verdict(vec![revoked("ecdsa"), usable("rsa")]).is_strong_capable());
    assert!(!verdict(Vec::new()).is_strong_capable());
}

#[test]
fn a_file_the_daemon_cannot_read_is_not_strong_capable() {
    let malformed = KeyboxVerdict { defect: Some("invalid XML".to_string()), ..verdict(vec![usable("ecdsa")]) };
    assert!(!malformed.is_strong_capable());
}

#[test]
fn a_better_or_equal_keybox_may_replace_the_installed_one() {
    let strong = verdict(vec![usable("ecdsa")]);
    let both = verdict(vec![usable("ecdsa"), usable("rsa")]);
    let broken = verdict(vec![revoked("ecdsa")]);
    assert!(strong.may_replace(None));
    assert!(broken.may_replace(None));
    assert!(strong.may_replace(Some(&broken)));
    assert!(both.may_replace(Some(&strong)));
    // An equal keybox replaces the installed one: a mirror rotates before a leak is listed.
    assert!(strong.may_replace(Some(&strong.clone())));
    assert!(!broken.may_replace(Some(&strong)));
    assert!(!strong.may_replace(Some(&both)));
    assert!(!verdict(vec![usable("rsa")]).may_replace(Some(&strong)));
}

#[test]
fn an_installed_file_the_daemon_cannot_read_ranks_by_its_recovered_keys() {
    // The next apply writes it again, so its usable keys still count: a revoked keybox from a
    // mirror does not replace it.
    let installed = KeyboxVerdict { defect: Some("invalid XML".to_string()), ..verdict(vec![usable("ecdsa")]) };
    assert!(!verdict(vec![revoked("ecdsa")]).may_replace(Some(&installed)));
    assert!(verdict(vec![usable("ecdsa")]).may_replace(Some(&installed)));
}

#[test]
fn the_defect_of_an_offered_keybox_does_not_lower_its_rank() {
    // An offered keybox is written again as a well-formed one, so its markup does not count.
    let offered = KeyboxVerdict { defect: Some("invalid XML".to_string()), ..verdict(vec![usable("ecdsa")]) };
    assert!(offered.may_replace(Some(&verdict(vec![usable("ecdsa")]))));
}

#[test]
fn only_usable_keys_are_written_when_there_are_any() {
    assert_eq!(verdict(vec![revoked("rsa"), usable("ecdsa")]).keys_to_write(), [1]);
    assert_eq!(verdict(vec![usable("ecdsa"), usable("rsa")]).keys_to_write(), [0, 1]);
    // A keybox without a usable key keeps every key: a weak keybox the user chose is theirs.
    assert_eq!(verdict(vec![revoked("ecdsa"), revoked("rsa")]).keys_to_write(), [0, 1]);
    // But never a key whose private key does not match its certificate.
    assert_eq!(verdict(vec![key("ecdsa", vec![KeyProblem::KeyMismatch]), revoked("rsa")]).keys_to_write(), [1]);
}

#[test]
fn a_keybox_is_installable_with_one_matching_key() {
    assert!(verdict(vec![key("ecdsa", vec![KeyProblem::KeyMismatch]), revoked("rsa")]).is_installable());
    assert!(!verdict(vec![key("ecdsa", vec![KeyProblem::KeyMismatch])]).is_installable());
    assert!(!verdict(Vec::new()).is_installable());
}

/// At a clock that is known to be wrong — before the Unix epoch, where no certificate can be
/// valid — the validity problems are set aside and every other problem stays, so that a revoked
/// keybox still cannot replace a working one by way of the wrong clock.
#[test]
fn a_wrong_clock_sets_the_validity_problems_aside_and_keeps_every_other() {
    let not_yet_valid = key("ecdsa", vec![KeyProblem::Chain(ChainProblem::NotYetValid { index: 0, not_before: 1 })]);
    let expired = key("rsa", vec![KeyProblem::Chain(ChainProblem::Expired { index: 0, not_after: 1 })]);
    let mixed = key(
        "ecdsa",
        vec![
            KeyProblem::Chain(ChainProblem::NotYetValid { index: 0, not_before: 1 }),
            KeyProblem::Chain(ChainProblem::Revoked { index: 0, serial: "1".to_string(), status: CertificateStatus::Revoked, reason: None }),
        ],
    );
    let checked = verdict(vec![not_yet_valid, expired, revoked("ecdsa"), mixed, key("ecdsa", vec![KeyProblem::KeyMismatch])]);
    let lenient = checked.without_validity();
    // A key whose only problem was a validity period is usable again at a wrong clock.
    assert!(lenient.keys[0].is_usable());
    assert!(lenient.keys[1].is_usable());
    // Revocation and the key match stay, also in a key that carried a validity problem.
    assert!(!lenient.keys[2].is_usable());
    assert_eq!(
        lenient.keys[3].problems,
        vec![KeyProblem::Chain(ChainProblem::Revoked { index: 0, serial: "1".to_string(), status: CertificateStatus::Revoked, reason: None })]
    );
    assert_eq!(lenient.keys[4].problems, vec![KeyProblem::KeyMismatch]);
    // The rest of the verdict is untouched.
    assert_eq!(lenient.revocation_checked, checked.revocation_checked);
    assert_eq!(lenient.defect, checked.defect);
}

#[test]
fn at_a_wrong_clock_a_revoked_keybox_still_ranks_below_a_usable_one() {
    let offered = verdict(vec![revoked("ecdsa")]).without_validity();
    let installed = verdict(vec![usable("ecdsa")]).without_validity();
    assert!(!offered.may_replace(Some(&installed)));
    // A keybox whose only problem was a validity period ranks as usable, so it may replace one.
    let not_yet_valid = verdict(vec![key("ecdsa", vec![KeyProblem::Chain(ChainProblem::NotYetValid { index: 0, not_before: 1 })])]).without_validity();
    assert!(not_yet_valid.may_replace(Some(&installed)));
    assert_eq!(not_yet_valid.rank(), (true, 1));
}

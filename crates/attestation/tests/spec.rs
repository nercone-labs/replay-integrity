//! Tests of the status list, the trust anchors, and the parsing of the attestation extension.
//! The attestation extension is built here from the Android schema, not captured, so the test
//! states the expected encoding rather than echoing this parser.

use attestation::{AttestationError, KeyDescription, SecurityLevel, StatusList, TrustAnchors, VerifiedBootState};

const STATUS: &str = include_str!("fixtures/status.json");

#[test]
fn the_status_list_is_read_by_serial_number() {
    let list = StatusList::parse(STATUS).unwrap();
    assert!(list.status_of("2c8cdddfd5e03bfc").is_some());
    assert_eq!(list.status_of("c8966fcb2fbb0d7a").unwrap().status, attestation::CertificateStatus::Suspended);
    assert!(list.status_of("notlisted").is_none());
}

#[test]
fn a_status_list_with_a_bad_serial_number_is_rejected() {
    // Serial numbers must be lowercase hexadecimal without leading zeros (the documented pattern).
    assert!(matches!(StatusList::parse(r#"{"entries":{"0abc":{"status":"REVOKED"}}}"#), Err(AttestationError::Structure(_))));
    assert!(matches!(StatusList::parse(r#"{"entries":{"ABCD":{"status":"REVOKED"}}}"#), Err(AttestationError::Structure(_))));
    // An empty list is valid.
    assert!(StatusList::parse(r#"{"entries":{}}"#).unwrap().entries.is_empty());
}

#[test]
fn the_embedded_trust_anchors_parse_and_hold_two_roots() {
    let anchors = TrustAnchors::google();
    assert_eq!(anchors.roots.len(), 2);
    // Each root trusts itself: `trusts` matches by public key.
    assert!(anchors.roots.iter().all(|root| anchors.trusts(root)));
    // One of them is the documented factory root.
    assert!(anchors.roots.iter().any(|root| root.subject.attribute(&[2, 5, 4, 5]).as_deref() == Some(TrustAnchors::FACTORY_ROOT_SERIAL_NUMBER)));
}

#[test]
fn a_factory_chain_does_not_expire_and_any_other_chain_does() {
    // Google trusts the keys of the factory RSA root after their certificates expire; a chain of
    // the other root stops being valid at the earliest end of its validity periods.
    let anchors = TrustAnchors::google();
    for root in &anchors.roots {
        let chain = attestation::Chain::new(vec![root.clone()]);
        let factory = root.subject.attribute(&[2, 5, 4, 5]).as_deref() == Some(TrustAnchors::FACTORY_ROOT_SERIAL_NUMBER);
        assert_eq!(chain.requires_validity(), !factory);
        assert_eq!(chain.is_factory(), factory);
        assert_eq!(chain.expires(), if factory { None } else { Some(root.not_after) });
    }
}

/// Builds a DER element `tag || length || contents` (lengths here are all below 128).
fn element(tag: u8, contents: &[u8]) -> Vec<u8> {
    assert!(contents.len() < 128);
    let mut bytes = vec![tag, contents.len() as u8];
    bytes.extend_from_slice(contents);
    bytes
}

fn sequence(parts: &[Vec<u8>]) -> Vec<u8> {
    element(0x30, &parts.concat())
}

#[test]
fn the_attestation_extension_is_parsed_per_the_schema() {
    // RootOfTrust { verifiedBootKey OCTET_STRING, deviceLocked BOOLEAN, verifiedBootState
    // ENUMERATED, verifiedBootHash OCTET_STRING }.
    let root_of_trust = sequence(&[
        element(0x04, &[0xaa; 4]), // verifiedBootKey
        element(0x01, &[0xff]),    // deviceLocked = true
        element(0x0a, &[0x00]),    // verifiedBootState = Verified (0)
        element(0x04, &[0xbb; 4]), // verifiedBootHash
    ]);
    // hardwareEnforced AuthorizationList { rootOfTrust [704], osPatchLevel [706] }.
    // 704 and 706 use the high-tag-number form: 0xbf 0x85 0x40 / 0xbf 0x85 0x42.
    let mut field_704 = vec![0xbf, 0x85, 0x40, root_of_trust.len() as u8];
    field_704.extend_from_slice(&root_of_trust);
    let os_patch = element(0x02, &[0x03, 0x14, 0x4e]); // INTEGER 0x03144e = 201806
    let mut field_706 = vec![0xbf, 0x85, 0x42, os_patch.len() as u8];
    field_706.extend_from_slice(&os_patch);
    let hardware = element(0x30, &[field_704, field_706].concat());
    let software = sequence(&[]);
    // KeyDescription { version INTEGER 300, securityLevel ENUMERATED 1 (TrustedEnvironment),
    // keyMintVersion INTEGER 300, keyMintSecurityLevel ENUMERATED 1, challenge OCTET_STRING,
    // uniqueId OCTET_STRING, softwareEnforced, hardwareEnforced }.
    let description = sequence(&[
        element(0x02, &[0x01, 0x2c]), // 300
        element(0x0a, &[0x01]),       // TrustedEnvironment
        element(0x02, &[0x01, 0x2c]),
        element(0x0a, &[0x01]),
        element(0x04, b"challenge"),
        element(0x04, &[]),
        software,
        hardware,
    ]);
    let parsed = KeyDescription::parse(&description).unwrap();
    assert_eq!(parsed.attestation_version, 300);
    assert_eq!(parsed.attestation_security_level, SecurityLevel::TrustedEnvironment);
    assert!(parsed.attestation_security_level.is_hardware());
    assert_eq!(parsed.attestation_challenge, b"challenge");
    let root = parsed.root_of_trust().unwrap();
    assert!(root.device_locked);
    assert_eq!(root.verified_boot_state, VerifiedBootState::Verified);
    assert_eq!(root.verified_boot_hash.as_deref(), Some(&[0xbb; 4][..]));
    assert_eq!(parsed.hardware_enforced.os_patch_level, Some(201_806));

    // The documented extension OIDs.
    assert_eq!(KeyDescription::EXTENSION, &[1, 3, 6, 1, 4, 1, 11129, 2, 1, 17]);
    assert_eq!(KeyDescription::PROVISIONING_INFORMATION, &[1, 3, 6, 1, 4, 1, 11129, 2, 1, 30]);
}

#[test]
fn a_software_security_level_is_not_hardware() {
    assert!(!SecurityLevel::Software.is_hardware());
    assert!(SecurityLevel::StrongBox.is_hardware());
    assert_eq!(SecurityLevel::from_value(1).unwrap(), SecurityLevel::TrustedEnvironment);
    assert!(SecurityLevel::from_value(9).is_err());
    assert_eq!(VerifiedBootState::from_value(3).unwrap(), VerifiedBootState::Failed);
}

mod provisioning {
    //! The provisioning information extension, encoded here by hand from the CDDL schema of
    //! source.android.com ("Provisioning information extension") and RFC 8949.

    use attestation::{AttestationError, ProvisioningInformation};

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len()).step_by(2).map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap()).collect()
    }

    #[test]
    fn every_documented_field_is_read() {
        // {1: 4, 4: "TEE", 6: false, 7: 20260705, 8: "green"}
        let information = ProvisioningInformation::parse(&hex("a50104046354454506f4071a013527610865677265656e")).unwrap();
        assert_eq!(information.certificates_issued, Some(4));
        assert_eq!(information.attested_entity.as_deref(), Some("TEE"));
        assert_eq!(information.lost_device, Some(false));
        assert_eq!(information.system_patch_level, Some(20260705));
        assert_eq!(information.verified_boot_state.as_deref(), Some("green"));
        assert_eq!(information.approval, None);
        assert_eq!(information.is_approved(), None);
    }

    #[test]
    fn the_optional_fields_may_be_missing_and_unknown_keys_are_ignored() {
        // {1: 1, 4: "STRONG_BOX", 99: [1, 2]}: the map is unversioned and may gain fields.
        let information = ProvisioningInformation::parse(&hex("a20101046a5354524f4e475f424f58")).unwrap();
        assert_eq!(information.attested_entity.as_deref(), Some("STRONG_BOX"));
        assert_eq!(information.system_patch_level, None);
        let extended = ProvisioningInformation::parse(&hex("a3010104635445451863820102")).unwrap();
        assert_eq!(extended.certificates_issued, Some(1));
    }

    #[test]
    fn the_keys_seen_beyond_the_schema_are_read_when_they_have_the_seen_shape() {
        // The value of a certificate Google issued: {1: 4, 3: "Xiaomi", 5: {1: "APPROVED",
        // 2: "79a2…", 6: "PHONE"}, 7: 20261101, 8: "orange"}, without the required key 4.
        let issued = hex(
            "a5010403665869616f6d6905a30168415050524f56454402784037396132643566323634346434376532353962636361326365646466616639336165313265326534306435343065363565616263613962363535353530353836066550484f4e45071a013528ed08666f72616e6765",
        );
        let information = ProvisioningInformation::parse(&issued).unwrap();
        assert_eq!(information.manufacturer.as_deref(), Some("Xiaomi"));
        assert_eq!(information.approval.as_deref(), Some(ProvisioningInformation::APPROVED));
        assert_eq!(information.is_approved(), Some(true));
        assert_eq!(information.system_patch_level, Some(20261101));
        assert_eq!(information.verified_boot_state.as_deref(), Some("orange"));
        assert_eq!(information.attested_entity, None);
        // Another shape of key 3 or 5 is not an error: their meaning is not documented.
        let other = ProvisioningInformation::parse(&hex("a3010103010505")).unwrap();
        assert_eq!((other.manufacturer, other.approval), (None, None));
        let pending = ProvisioningInformation::parse(&hex("a105a1016750454e44494e47")).unwrap();
        assert_eq!(pending.is_approved(), Some(false));
    }

    #[test]
    fn a_documented_field_of_another_type_is_ignored() {
        let ignored = [
            "a1016131",         // certs_issued as text
            "a10401",           // validated_attested_entity as an integer
            "a10601",           // is_lost_device as an integer
            "a107653230323630", // system_patch_level as text
            "a1071a00030d41",   // system_patch_level 200001, not YYYYMMDD
            "a1071a013529b9",   // system_patch_level 20261305: month 13
            "a1071a013528ec",   // system_patch_level 20261100: day 0
            "a108f5",           // vb_state as a boolean
        ];
        for encoding in ignored {
            assert_eq!(ProvisioningInformation::parse(&hex(encoding)).unwrap(), ProvisioningInformation::default(), "{encoding}");
        }
        // certs_issued is an `int` in the schema, which includes negative integers.
        assert_eq!(ProvisioningInformation::parse(&hex("a10120")).unwrap().certificates_issued, Some(-1));
    }

    #[test]
    fn only_a_value_that_is_not_a_cbor_map_is_an_error() {
        assert!(matches!(ProvisioningInformation::parse(&hex("8101")), Err(AttestationError::Structure(_))));
        assert!(matches!(ProvisioningInformation::parse(&hex("a101")), Err(AttestationError::CBOR(_))));
    }

    #[test]
    fn patch_levels_are_dates() {
        assert_eq!(ProvisioningInformation::patch_level(20260101), Some(20260101));
        assert_eq!(ProvisioningInformation::patch_level(20261231), Some(20261231));
        assert_eq!(ProvisioningInformation::patch_level(202607), None);
        assert_eq!(ProvisioningInformation::patch_level(20260732), None);
        // Days that the month does not have.
        assert_eq!(ProvisioningInformation::patch_level(20260231), None);
        assert_eq!(ProvisioningInformation::patch_level(20260431), None);
        assert_eq!(ProvisioningInformation::patch_level(20260229), None);
        assert_eq!(ProvisioningInformation::patch_level(20280229), Some(20280229));
        assert_eq!(ProvisioningInformation::patch_level(21000229), None);
        assert_eq!(ProvisioningInformation::patch_level(20000229), Some(20000229));
        assert_eq!(ProvisioningInformation::patch_level(u64::MAX), None);
    }
}

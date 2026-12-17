//! Tests of PEM decoding, certificate parsing and name formatting. The certificates are the
//! Google attestation roots that developer.android.com publishes, which are stable public data.

use x509::{Certificate, Name, Pem, PrivateKey, PublicKey, X509Error};

/// The 2022 RSA attestation root of Google (shared public key with the 2016/2019/2021 roots).
const RSA_ROOT: &str = "-----BEGIN CERTIFICATE-----
MIIFHDCCAwSgAwIBAgIJAPHBcqaZ6vUdMA0GCSqGSIb3DQEBCwUAMBsxGTAXBgNV
BAUTEGY5MjAwOWU4NTNiNmIwNDUwHhcNMjIwMzIwMTgwNzQ4WhcNNDIwMzE1MTgw
NzQ4WjAbMRkwFwYDVQQFExBmOTIwMDllODUzYjZiMDQ1MIICIjANBgkqhkiG9w0B
AQEFAAOCAg8AMIICCgKCAgEAr7bHgiuxpwHsK7Qui8xUFmOr75gvMsd/dTEDDJdS
Sxtf6An7xyqpRR90PL2abxM1dEqlXnf2tqw1Ne4Xwl5jlRfdnJLmN0pTy/4lj4/7
tv0Sk3iiKkypnEUtR6WfMgH0QZfKHM1+di+y9TFRtv6y//0rb+T+W8a9nsNL/ggj
nar86461qO0rOs2cXjp3kOG1FEJ5MVmFmBGtnrKpa73XpXyTqRxB/M0n1n/W9nGq
C4FSYa04T6N5RIZGBN2z2MT5IKGbFlbC8UrW0DxW7AYImQQcHtGl/m00QLVWutHQ
oVJYnFPlXTcHYvASLu+RhhsbDmxMgJJ0mcDpvsC4PjvB+TxywElgS70vE0XmLD+O
JtvsBslHZvPBKCOdT0MS+tgSOIfga+z1Z1g7+DVagf7quvmag8jfPioyKvxnK/Eg
sTUVi2ghzq8wm27ud/mIM7AY2qEORR8Go3TVB4HzWQgpZrt3i5MIlCaY504LzSRi
igHCzAPlHws+W0rB5N+er5/2pJKnfBSDiCiFAVtCLOZ7gLiMm0jhO2B6tUXHI/+M
RPjy02i59lINMRRev56GKtcd9qO/0kUJWdZTdA2XoS82ixPvZtXQpUpuL12ab+9E
aDK8Z4RHJYYfCT3Q5vNAXaiWQ+8PTWm2QgBR/bkwSWc+NpUFgNPN9PvQi8WEg5Um
AGMCAwEAAaNjMGEwHQYDVR0OBBYEFDZh4QB8iAUJUYtEbEf/GkzJ6k8SMB8GA1Ud
IwQYMBaAFDZh4QB8iAUJUYtEbEf/GkzJ6k8SMA8GA1UdEwEB/wQFMAMBAf8wDgYD
VR0PAQH/BAQDAgIEMA0GCSqGSIb3DQEBCwUAA4ICAQB8cMqTllHc8U+qCrOlg3H7
174lmaCsbo/bJ0C17JEgMLb4kvrqsXZs01U3mB/qABg/1t5Pd5AORHARs1hhqGIC
W/nKMav574f9rZN4PC2ZlufGXb7sIdJpGiO9ctRhiLuYuly10JccUZGEHpHSYM2G
tkgYbZba6lsCPYAAP83cyDV+1aOkTf1RCp/lM0PKvmxYN10RYsK631jrleGdcdkx
oSK//mSQbgcWnmAEZrzHoF1/0gso1HZgIn0YLzVhLSA/iXCX4QT2h3J5z3znluKG
1nv8NQdxei2DIIhASWfu804CA96cQKTTlaae2fweqXjdN1/v2nqOhngNyz1361mF
mr4XmaKH/ItTwOe72NI9ZcwS1lVaCvsIkTDCEXdm9rCNPAY10iTunIHFXRh+7KPz
lHGewCq/8TOohBRn0/NNfh7uRslOSZ/xKbN9tMBtw37Z8d2vvnXq/YWdsm1+JLVw
n6yYD/yacNJBlwpddla8eaVMjsF6nBnIgQOf9zKSe06nSTqvgwUHosgOECZJZ1Eu
zbH4yswbt02tKtKEFhx+v+OTge/06V+jGsqTWLsfrOCNLuA8H++z+pUENmpqnnHo
vaI47gC+TNpkgYGkkBT6B/m/U01BuOBBTzhIlMEZq9qkDWuM2cA5kW5V3FJUcfHn
w1IdYIg2Wxg7yHcQZemFQg==
-----END CERTIFICATE-----";

/// The EC attestation root "Key Attestation CA1".
const EC_ROOT: &str = "-----BEGIN CERTIFICATE-----
MIICIjCCAaigAwIBAgIRAISp0Cl7DrWK5/8OgN52BgUwCgYIKoZIzj0EAwMwUjEc
MBoGA1UEAwwTS2V5IEF0dGVzdGF0aW9uIENBMTEQMA4GA1UECwwHQW5kcm9pZDET
MBEGA1UECgwKR29vZ2xlIExMQzELMAkGA1UEBhMCVVMwHhcNMjUwNzE3MjIzMjE4
WhcNMzUwNzE1MjIzMjE4WjBSMRwwGgYDVQQDDBNLZXkgQXR0ZXN0YXRpb24gQ0Ex
MRAwDgYDVQQLDAdBbmRyb2lkMRMwEQYDVQQKDApHb29nbGUgTExDMQswCQYDVQQG
EwJVUzB2MBAGByqGSM49AgEGBSuBBAAiA2IABCPaI3FO3z5bBQo8cuiEas4HjqCt
G/mLFfRT0MsIssPBEEU5Cfbt6sH5yOAxqEi5QagpU1yX4HwnGb7OtBYpDTB57uH5
Eczm34A5FNijV3s0/f0UPl7zbJcTx6xwqMIRq6NCMEAwDwYDVR0TAQH/BAUwAwEB
/zAOBgNVHQ8BAf8EBAMCAQYwHQYDVR0OBBYEFFIyuyz7RkOb3NaBqQ5lZuA0QepA
MAoGCCqGSM49BAMDA2gAMGUCMETfjPO/HwqReR2CS7p0ZWoD/LHs6hDi422opifH
EUaYLxwGlT9SLdjkVpz0UUOR5wIxAIoGyxGKRHVTpqpGRFiJtQEOOTp/+s1GcxeY
uR2zh/80lQyu9vAFCj6E4AXc+osmRg==
-----END CERTIFICATE-----";

/// A SEQUENCE of `contents`, for the keys the tests craft by hand. The tests keep them under
/// 128 bytes, so the short form is the one DER requires for their length.
fn der_sequence(contents: &[u8]) -> Vec<u8> {
    assert!(contents.len() < 0x80);
    let mut der = vec![0x30, contents.len() as u8];
    der.extend_from_slice(contents);
    der
}

#[test]
fn pem_blocks_are_read_in_order_despite_surrounding_text() {
    let text = format!("preamble\n{RSA_ROOT}\nbetween blocks\n{EC_ROOT}\ntrailer");
    let blocks = Pem::parse_all(&text).unwrap();
    assert_eq!(blocks.len(), 2);
    assert!(blocks.iter().all(|block| block.label == Pem::CERTIFICATE));
    // Round-trips: re-encoding and decoding gives the same bytes.
    let reencoded = Pem::parse_all(&blocks[0].encode()).unwrap();
    assert_eq!(reencoded[0].data, blocks[0].data);
    // Indented PEM, as keybox XML holds, is read too (RFC 7468 lax whitespace).
    let indented: String = RSA_ROOT.lines().map(|line| format!("        {line}\n")).collect();
    assert_eq!(Pem::parse_all(&indented).unwrap()[0].data, blocks[0].data);
}

#[test]
fn the_rsa_root_is_parsed_with_its_fields() {
    let certificate = Certificate::parse(&Pem::parse_all(RSA_ROOT).unwrap()[0].data).unwrap();
    assert_eq!(certificate.version, 3);
    // A root is self-issued.
    assert_eq!(certificate.issuer, certificate.subject);
    assert!(certificate.is_issued_by(&certificate));
    // The subject serial number is the one Google documents as the factory root.
    assert_eq!(certificate.subject.attribute(&[2, 5, 4, 5]).as_deref(), Some("f92009e853b6b045"));
    assert!(matches!(certificate.public_key(), PublicKey::RSA { .. }));
    // Its validity is 2022 to 2042.
    assert!(certificate.not_before.seconds < certificate.not_after.seconds);
    assert!(certificate.is_valid_at(der::Time { seconds: 1_800_000_000 }));
}

#[test]
fn the_ec_root_has_an_elliptic_curve_key_and_a_readable_name() {
    let certificate = Certificate::parse(&Pem::parse_all(EC_ROOT).unwrap()[0].data).unwrap();
    assert!(matches!(certificate.public_key(), PublicKey::EC { curve: Some(_), .. }));
    // The name is shown in order, with the short attribute names.
    assert_eq!(certificate.subject.to_string(), "CN=Key Attestation CA1, OU=Android, O=Google LLC, C=US");
    assert_eq!(certificate.subject.common_name().as_deref(), Some("Key Attestation CA1"));
}

#[test]
fn a_subject_public_key_info_round_trips_through_the_name_type() {
    let certificate = Certificate::parse(&Pem::parse_all(EC_ROOT).unwrap()[0].data).unwrap();
    // A name parsed from its own encoding equals the original.
    assert_eq!(Name::from_element(&der::Element::parse(&certificate.subject.der).unwrap()).unwrap(), certificate.subject);
}

#[test]
fn garbage_is_rejected() {
    assert!(matches!(Certificate::parse(&[0x30, 0x00]), Err(X509Error::DER(_) | X509Error::Structure(_))));
    assert!(Pem::parse_all("-----BEGIN X-----\nnot base64 @@@\n-----END X-----").is_err());
    assert!(Certificate::parse_pem("no blocks here").unwrap().is_empty());
}

#[test]
fn a_negative_serial_number_is_rejected() {
    // RFC 5280 4.1.2.2: the serial number MUST be positive, and the status list represents a
    // serial by its hexadecimal, which a negative number has none of: a revocation of such a
    // certificate could never be seen, so the certificate is refused. The EC root's serial is
    // the INTEGER at offset 13 (the two SEQUENCE headers and the version take 13 bytes), and
    // its first contents byte, the 0x00 sign byte, is at offset 15; setting its sign bit makes
    // the serial negative and nothing else of the certificate change.
    let mut der = Pem::parse_all(EC_ROOT).unwrap()[0].data.clone();
    assert_eq!(&der[13..15], &[0x02, 0x11]);
    assert_eq!(der[15], 0x00);
    der[15] |= 0x80;
    assert!(matches!(Certificate::parse(&der), Err(X509Error::Structure(_))));
}

#[test]
fn a_zero_serial_number_is_rejected() {
    // RFC 5280 4.1.2.2: the serial number MUST be positive, and zero is not. The status list
    // has no key for it — a serial is written without leading zeros, and a key that starts
    // with 0 is refused — so the revocation of a certificate carrying zero could never be
    // seen, and it is refused as a negative serial is. The EC root's serial is the INTEGER at
    // offset 13; replacing its 17 contents bytes with the single 0x00 of zero shortens the
    // contents of the TBS and of the certificate by 16 bytes, so both lengths are written
    // back and nothing else of the certificate changes.
    let mut der = Pem::parse_all(EC_ROOT).unwrap()[0].data.clone();
    assert_eq!(&der[0..2], &[0x30, 0x82]);
    assert_eq!(&der[4..6], &[0x30, 0x82]);
    assert_eq!(&der[13..15], &[0x02, 0x11]);
    let certificate_length = u16::from_be_bytes([der[2], der[3]]);
    let tbs_length = u16::from_be_bytes([der[6], der[7]]);
    der.splice(13..32, [0x02, 0x01, 0x00]);
    der[2..4].copy_from_slice(&(certificate_length - 16).to_be_bytes());
    der[6..8].copy_from_slice(&(tbs_length - 16).to_be_bytes());
    assert!(matches!(Certificate::parse(&der), Err(X509Error::Structure(_))));
}

#[test]
fn an_rsa_private_key_that_stops_at_its_public_half_is_rejected() {
    // RFC 8017 A.1.2 requires the private components d, p, q, exponent1, exponent2 and the
    // coefficient. A block that carries only the version, the modulus and the exponent is an
    // RSAPublicKey wearing a private key's clothes: a keystore daemon cannot load it, and a
    // verdict of "usable" would let such a keybox replace a working one under no-downgrade,
    // so the parser refuses it. The block ends after the exponent, so the first missing
    // component ends the data.
    let stub = der_sequence(&[
        0x02, 0x01, 0x00, // version 0
        0x02, 0x01, 0x7b, // the modulus, a positive number
        0x02, 0x01, 0x03, // the exponent, 3
    ]);
    assert!(matches!(PrivateKey::from_pkcs1(&stub), Err(X509Error::DER(_))));
}

#[test]
fn an_ec_private_key_without_a_usable_private_value_is_rejected() {
    // RFC 5915 3: the OCTET STRING holds the private value d, in the range 1 to n-1. A key
    // that carries none, or the zero one, can sign nothing, yet it would count towards STRONG
    // and replace a working keybox, so it is refused.
    let without_scalar = der_sequence(&[
        0x02, 0x01, 0x01, // version 1
        0x04, 0x00, // an OCTET STRING without contents
    ]);
    let with_zero_scalar = der_sequence(&[
        0x02, 0x01, 0x01, // version 1
        0x04, 0x01, 0x00, // an OCTET STRING of the zero
    ]);
    assert!(matches!(PrivateKey::from_sec1(&without_scalar, None), Err(X509Error::Structure(_))));
    assert!(matches!(PrivateKey::from_sec1(&with_zero_scalar, None), Err(X509Error::Structure(_))));
}

#[test]
fn an_rsa_key_with_a_negative_or_zero_modulus_or_exponent_is_rejected() {
    // RFC 8017 A.1.1 and A.1.2: the modulus and the exponent are positive. A DER INTEGER can
    // be negative, and [0xff] is the minimal encoding of -1, which the magnitude alone would
    // carry into the key; zero is a valid modulus or exponent for no key. The public and the
    // private key refuse them the same way.
    let negative_modulus = der_sequence(&[
        0x02, 0x01, 0xff, // the modulus, -1
        0x02, 0x01, 0x03, // the exponent, 3
    ]);
    let zero_exponent = der_sequence(&[
        0x02, 0x01, 0x7b, // the modulus
        0x02, 0x01, 0x00, // the exponent, zero
    ]);
    let private_with_negative_modulus = der_sequence(&[
        0x02, 0x01, 0x00, // version 0
        0x02, 0x01, 0xff, // the modulus, -1
        0x02, 0x01, 0x03, // the exponent, 3
        0x02, 0x01, 0x01, // d
        0x02, 0x01, 0x01, // p
        0x02, 0x01, 0x01, // q
        0x02, 0x01, 0x01, // exponent1
        0x02, 0x01, 0x01, // exponent2
        0x02, 0x01, 0x01, // coefficient
    ]);
    assert!(matches!(PublicKey::from_rsa_public_key(&negative_modulus), Err(X509Error::Structure(_))));
    assert!(matches!(PublicKey::from_rsa_public_key(&zero_exponent), Err(X509Error::Structure(_))));
    assert!(matches!(PrivateKey::from_pkcs1(&private_with_negative_modulus), Err(X509Error::Structure(_))));
}

#[test]
fn an_elliptic_curve_point_is_one_of_the_encodings_of_sec_1() {
    // RFC 5480 2.2 and SEC 1 2.3.3: 0x04 then two coordinates of one length, or 0x02/0x03 then
    // one coordinate. The point at infinity, an empty point and an unknown form are no key.
    assert_eq!(PublicKey::ec_point(&[0x04, 0x01, 0x02]).unwrap(), [0x04, 0x01, 0x02]);
    assert!(PublicKey::ec_point(&[0x02, 0x01]).is_ok());
    assert!(PublicKey::ec_point(&[0x03, 0x01]).is_ok());
    for invalid in [&[][..], &[0x00], &[0x04], &[0x04, 0x01], &[0x02], &[0x05, 0x01, 0x02]] {
        assert!(matches!(PublicKey::ec_point(invalid), Err(X509Error::Structure(_))), "{invalid:02x?}");
    }
}

/// An ECPrivateKey (RFC 5915 3) of version 1, a private value 1 and `public_key` as the
/// contents of its `[1] publicKey` BIT STRING.
fn sec1_with_public_key(bit_string: &[u8]) -> Vec<u8> {
    let mut contents = vec![0x02, 0x01, 0x01, 0x04, 0x01, 0x01];
    contents.extend_from_slice(&[0xa1, bit_string.len() as u8 + 2, 0x03, bit_string.len() as u8]);
    contents.extend_from_slice(bit_string);
    der_sequence(&contents)
}

#[test]
fn the_public_key_of_an_ec_private_key_is_a_whole_point() {
    // RFC 5915 3 and RFC 5480 2.2: the publicKey is the encoded point as a BIT STRING of whole
    // bytes; a point with unused bits, or no point, names no key to match a certificate with.
    let whole = PrivateKey::from_sec1(&sec1_with_public_key(&[0x00, 0x04, 0x01, 0x02]), None).unwrap();
    assert_eq!(whole, PrivateKey::EC { curve: None, public_point: Some(vec![0x04, 0x01, 0x02]) });
    assert!(matches!(PrivateKey::from_sec1(&sec1_with_public_key(&[0x01, 0x04, 0x01, 0x02]), None), Err(X509Error::Structure(_))));
    assert!(matches!(PrivateKey::from_sec1(&sec1_with_public_key(&[0x00]), None), Err(X509Error::Structure(_))));
    // An empty point never matches the empty point of a certificate.
    assert!(
        PublicKey::from_subject_public_key_info(&der_sequence(&[
            0x30, 0x09, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, // id-ecPublicKey
            0x03, 0x01, 0x00, // a BIT STRING without a point
        ]))
        .is_err()
    );
}

/// The fields of an RSAPrivateKey (RFC 8017 A.1.2) after its version: a modulus, an exponent
/// and the six private components, all small positive numbers.
const RSA_PRIVATE_FIELDS: [u8; 24] =
    [0x02, 0x01, 0x7b, 0x02, 0x01, 0x03, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01];

fn rsa_private_key(version: u8, other_primes: Option<&[u8]>) -> Vec<u8> {
    let mut contents = vec![0x02, 0x01, version];
    contents.extend_from_slice(&RSA_PRIVATE_FIELDS);
    if let Some(primes) = other_primes {
        contents.extend_from_slice(&[0x30, primes.len() as u8]);
        contents.extend_from_slice(primes);
    }
    der_sequence(&contents)
}

#[test]
fn the_version_of_an_rsa_private_key_says_whether_other_primes_follow() {
    // RFC 8017 A.1.2: version 0 (two-prime) has no otherPrimeInfos; version 1 (multi-prime)
    // has one of at least one OtherPrimeInfo (SIZE(1..MAX)).
    let info = [0x30, 0x09, 0x02, 0x01, 0x05, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01];
    assert!(PrivateKey::from_pkcs1(&rsa_private_key(0, None)).is_ok());
    assert!(PrivateKey::from_pkcs1(&rsa_private_key(1, Some(&info))).is_ok());
    assert!(PrivateKey::from_pkcs1(&rsa_private_key(0, Some(&info))).is_err());
    assert!(PrivateKey::from_pkcs1(&rsa_private_key(1, None)).is_err());
    assert!(PrivateKey::from_pkcs1(&rsa_private_key(1, Some(&[]))).is_err());
    assert!(PrivateKey::from_pkcs1(&rsa_private_key(2, None)).is_err());
}

#[test]
fn the_private_components_of_an_rsa_key_are_integers() {
    // RFC 8017 A.1.2: each component is an INTEGER; an INTEGER without contents is none (X.690
    // 8.3.1).
    let mut contents = vec![0x02, 0x01, 0x00];
    contents.extend_from_slice(&RSA_PRIVATE_FIELDS[..21]);
    contents.extend_from_slice(&[0x02, 0x00]);
    assert!(PrivateKey::from_pkcs1(&der_sequence(&contents)).is_err());
}

#[test]
fn the_private_components_of_an_rsa_key_may_be_encoded_loosely() {
    // The private components are never used: one encoded in more bytes than DER allows (a
    // valid BER INTEGER, X.690 8.3.2) does not make the key, and so the keybox, unreadable.
    let mut contents = vec![0x02, 0x01, 0x00];
    contents.extend_from_slice(&RSA_PRIVATE_FIELDS[..21]);
    contents.extend_from_slice(&[0x02, 0x02, 0x00, 0x01]);
    assert_eq!(PrivateKey::from_pkcs1(&der_sequence(&contents)).unwrap(), PrivateKey::RSA { modulus: vec![0x7b], exponent: vec![0x03] });
}

#[test]
fn a_name_has_no_empty_relative_distinguished_name() {
    // RFC 5280 4.1.2.4: RelativeDistinguishedName ::= SET SIZE (1..MAX) OF AttributeTypeAndValue.
    let empty_rdn = der::Element::parse(&[0x30, 0x02, 0x31, 0x00]).unwrap();
    assert!(Name::from_element(&empty_rdn).is_err());
    // An empty RDNSequence is a valid, empty name.
    let empty_name = der::Element::parse(&[0x30, 0x00]).unwrap();
    assert!(Name::from_element(&empty_name).unwrap().attributes().unwrap().is_empty());
}

#[test]
fn a_list_of_extensions_is_not_empty() {
    // RFC 5280 4.1: Extensions ::= SEQUENCE SIZE (1..MAX) OF Extension.
    assert!(Certificate::parse_extensions(der::Reader::new(&[])).is_err());
    // One extension, basicConstraints with an empty SEQUENCE, is a list.
    let extension = [0x30, 0x07, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x04, 0x00];
    assert_eq!(Certificate::parse_extensions(der::Reader::new(&extension)).unwrap().len(), 1);
}

#[test]
fn a_pem_label_follows_the_grammar_of_rfc_7468() {
    // RFC 7468 3: label = [ labelchar *( ["-" / SP] labelchar ) ], labelchar = %x21-2C / %x2E-7E.
    for label in ["", "CERTIFICATE", "EC PRIVATE KEY", "X509 CRL", "A-B", "a,b"] {
        assert!(Pem::is_label(label), "{label:?}");
    }
    for label in ["-A", "A-", " A", "A ", "A--B", "A  B", "A -B", "A\tB", "É"] {
        assert!(!Pem::is_label(label), "{label:?}");
    }
    assert!(Pem::parse_all("-----BEGIN A--B-----\nAA==\n-----END A--B-----\n").is_err());
}

use der::{Element, ObjectIdentifier, Tag};

use crate::{AlgorithmIdentifier, Pem, X509Error};

/// A public key, by algorithm.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublicKey {
    /// An elliptic curve key (RFC 5480): the named curve and the encoded point.
    EC { curve: Option<ObjectIdentifier>, point: Vec<u8> },
    /// An RSA key (RFC 8017): the modulus and the exponent, without leading zeros.
    RSA { modulus: Vec<u8>, exponent: Vec<u8> },
    /// A key of another algorithm, as the contents of its BIT STRING.
    Other { algorithm: ObjectIdentifier, key: Vec<u8> },
}

impl PublicKey {
    pub const EC_PUBLIC_KEY: &'static [u64] = &[1, 2, 840, 10045, 2, 1];
    pub const RSA_ENCRYPTION: &'static [u64] = &[1, 2, 840, 113549, 1, 1, 1];

    /// Parses a SubjectPublicKeyInfo (RFC 5280 4.1.2.7).
    pub fn from_subject_public_key_info(der: &[u8]) -> Result<PublicKey, X509Error> {
        let info = Element::parse(der)?;
        if info.tag != Tag::SEQUENCE {
            return Err(X509Error::Structure("a public key is not a SEQUENCE"));
        }
        let mut fields = info.reader()?;
        let algorithm = AlgorithmIdentifier::from_element(&fields.read()?)?;
        let key = fields.expect(Tag::BIT_STRING)?.bit_string()?;
        fields.finish()?;
        if key.unused_bits != 0 {
            return Err(X509Error::Structure("a public key is not a whole number of bytes"));
        }
        if algorithm.algorithm.is(PublicKey::EC_PUBLIC_KEY) {
            let point = PublicKey::ec_point(key.bytes)?;
            Ok(PublicKey::EC { curve: PublicKey::named_curve(algorithm.parameters.as_deref())?, point })
        } else if algorithm.algorithm.is(PublicKey::RSA_ENCRYPTION) {
            PublicKey::from_rsa_public_key(key.bytes)
        } else {
            Ok(PublicKey::Other { algorithm: algorithm.algorithm, key: key.bytes.to_vec() })
        }
    }

    /// The curve of ECParameters, when they name one (RFC 5480 2.1.1).
    pub fn named_curve(parameters: Option<&[u8]>) -> Result<Option<ObjectIdentifier>, X509Error> {
        match parameters {
            None => Ok(None),
            Some(der) => {
                let element = Element::parse(der)?;
                if element.tag == Tag::OBJECT_IDENTIFIER { Ok(Some(element.object_identifier()?)) } else { Ok(None) }
            }
        }
    }

    /// `bytes` as an encoded elliptic curve point (RFC 5480 2.2, SEC 1 2.3.3): `0x04` and the
    /// two coordinates of equal length for the uncompressed form, `0x02` or `0x03` and one
    /// coordinate for the compressed form. The point at infinity (`0x00`) is no public key,
    /// and an empty or unknown encoding names no point.
    pub fn ec_point(bytes: &[u8]) -> Result<Vec<u8>, X509Error> {
        let valid = match bytes {
            [0x04, coordinates @ ..] => !coordinates.is_empty() && coordinates.len() % 2 == 0,
            [0x02 | 0x03, coordinate @ ..] => !coordinate.is_empty(),
            _ => false,
        };
        if !valid {
            return Err(X509Error::Structure("an elliptic curve public key is not an encoded point"));
        }
        Ok(bytes.to_vec())
    }

    /// The magnitude of an INTEGER of an RSA key, which RFC 8017 A.1.1 and A.1.2 require to be
    /// positive: a DER INTEGER can be negative, and `[0xff]` is the minimal encoding of -1, which
    /// the magnitude alone would carry into the key; zero is a valid modulus or exponent for no
    /// key.
    pub fn rsa_integer(field: &Element) -> Result<Vec<u8>, X509Error> {
        let integer = field.integer()?;
        if integer.is_negative() {
            return Err(X509Error::Structure("an RSA key holds a negative integer"));
        }
        if integer.is_zero() {
            return Err(X509Error::Structure("an RSA key holds a zero integer"));
        }
        Ok(integer.magnitude().to_vec())
    }

    /// Parses an RSAPublicKey (RFC 8017 A.1.1).
    pub fn from_rsa_public_key(der: &[u8]) -> Result<PublicKey, X509Error> {
        let key = Element::parse(der)?;
        if key.tag != Tag::SEQUENCE {
            return Err(X509Error::Structure("an RSA public key is not a SEQUENCE"));
        }
        let mut fields = key.reader()?;
        let modulus = PublicKey::rsa_integer(&fields.expect(Tag::INTEGER)?)?;
        let exponent = PublicKey::rsa_integer(&fields.expect(Tag::INTEGER)?)?;
        fields.finish()?;
        Ok(PublicKey::RSA { modulus, exponent })
    }

    /// A short name of the algorithm: `ec`, `rsa` or the identifier of another one.
    pub fn algorithm_name(&self) -> String {
        match self {
            PublicKey::EC { .. } => "ec".to_string(),
            PublicKey::RSA { .. } => "rsa".to_string(),
            PublicKey::Other { algorithm, .. } => algorithm.to_string(),
        }
    }
}

/// What can be learned of a private key without using it: its algorithm and the public key
/// that its encoding carries. The secret parts are not kept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PrivateKey {
    /// An elliptic curve key; SEC 1 encodings may omit the curve and the public point.
    EC { curve: Option<ObjectIdentifier>, public_point: Option<Vec<u8>> },
    /// An RSA key, which always carries its modulus and public exponent.
    RSA { modulus: Vec<u8>, exponent: Vec<u8> },
}

impl PrivateKey {
    /// Parses a PEM block of a private key: `PRIVATE KEY` (PKCS #8, RFC 5958),
    /// `EC PRIVATE KEY` (SEC 1, RFC 5915) or `RSA PRIVATE KEY` (PKCS #1, RFC 8017).
    pub fn from_pem(block: &Pem) -> Result<PrivateKey, X509Error> {
        match block.label.as_str() {
            Pem::PRIVATE_KEY => PrivateKey::from_pkcs8(&block.data),
            Pem::EC_PRIVATE_KEY => PrivateKey::from_sec1(&block.data, None),
            Pem::RSA_PRIVATE_KEY => PrivateKey::from_pkcs1(&block.data),
            _ => Err(X509Error::PEM("the block is not a private key")),
        }
    }

    /// Parses a OneAsymmetricKey (RFC 5958 2), versions 1 and 2.
    pub fn from_pkcs8(der: &[u8]) -> Result<PrivateKey, X509Error> {
        let info = Element::parse(der)?;
        if info.tag != Tag::SEQUENCE {
            return Err(X509Error::Structure("a private key is not a SEQUENCE"));
        }
        let mut fields = info.reader()?;
        let version = fields.expect(Tag::INTEGER)?.integer()?.to_u64();
        if !matches!(version, Some(0) | Some(1)) {
            return Err(X509Error::Structure("an unknown private key version"));
        }
        let algorithm = AlgorithmIdentifier::from_element(&fields.read()?)?;
        let key = fields.expect(Tag::OCTET_STRING)?.octet_string()?;
        if algorithm.algorithm.is(PublicKey::EC_PUBLIC_KEY) {
            PrivateKey::from_sec1(key, PublicKey::named_curve(algorithm.parameters.as_deref())?)
        } else if algorithm.algorithm.is(PublicKey::RSA_ENCRYPTION) {
            PrivateKey::from_pkcs1(key)
        } else {
            Err(X509Error::UnsupportedAlgorithm(algorithm.algorithm.to_string()))
        }
    }

    /// Parses an ECPrivateKey (RFC 5915 3); `curve` is the curve named outside it, if any.
    pub fn from_sec1(der: &[u8], curve: Option<ObjectIdentifier>) -> Result<PrivateKey, X509Error> {
        let key = Element::parse(der)?;
        if key.tag != Tag::SEQUENCE {
            return Err(X509Error::Structure("an EC private key is not a SEQUENCE"));
        }
        let mut fields = key.reader()?;
        if fields.expect(Tag::INTEGER)?.integer()?.to_u64() != Some(1) {
            return Err(X509Error::Structure("an EC private key is not version 1"));
        }
        // RFC 5915 3: the OCTET STRING holds the private value, the integer d in the range
        // 1 to n-1. A key that carries none, or the zero one, can sign nothing its certificate
        // chain vouches for, so it is refused rather than judged usable and counted towards
        // STRONG.
        let scalar = fields.expect(Tag::OCTET_STRING)?.octet_string()?;
        if scalar.is_empty() || scalar.iter().all(|byte| *byte == 0) {
            return Err(X509Error::Structure("an EC private key has no usable private value"));
        }
        let inner_curve = match fields.read_optional(Tag::context(0, true))? {
            Some(explicit) => {
                let mut inner = explicit.reader()?;
                let parameters = inner.read()?;
                inner.finish()?;
                PublicKey::named_curve(Some(parameters.encoded))?
            }
            None => None,
        };
        let public_point = match fields.read_optional(Tag::context(1, true))? {
            Some(explicit) => {
                let mut inner = explicit.reader()?;
                let point = inner.expect(Tag::BIT_STRING)?.bit_string()?;
                inner.finish()?;
                if point.unused_bits != 0 {
                    return Err(X509Error::Structure("the public key of an EC private key is not a whole number of bytes"));
                }
                Some(PublicKey::ec_point(point.bytes)?)
            }
            None => None,
        };
        fields.finish()?;
        if let (Some(outer), Some(inner)) = (&curve, &inner_curve)
            && outer != inner
        {
            return Err(X509Error::Structure("an EC private key names two different curves"));
        }
        Ok(PrivateKey::EC { curve: inner_curve.or(curve), public_point })
    }

    /// Parses an RSAPrivateKey (RFC 8017 A.1.2): the version, the nine required fields and the
    /// optional `otherPrimeInfos` of a multi-prime key. A block that stops after the modulus and
    /// the exponent is an RSAPublicKey wearing a private key's clothes: a keystore daemon cannot
    /// load it, so it is refused here rather than judged usable and installed over a working one.
    pub fn from_pkcs1(der: &[u8]) -> Result<PrivateKey, X509Error> {
        let key = Element::parse(der)?;
        if key.tag != Tag::SEQUENCE {
            return Err(X509Error::Structure("an RSA private key is not a SEQUENCE"));
        }
        let mut fields = key.reader()?;
        let version = fields.expect(Tag::INTEGER)?.integer()?.to_u64();
        if !matches!(version, Some(0) | Some(1)) {
            return Err(X509Error::Structure("an unknown RSA private key version"));
        }
        let modulus = PublicKey::rsa_integer(&fields.expect(Tag::INTEGER)?)?;
        let exponent = PublicKey::rsa_integer(&fields.expect(Tag::INTEGER)?)?;
        // The private components d, p, q, exponent1, exponent2 and coefficient are required.
        // Each must be an INTEGER with contents, which BER requires as well (X.690 8.3.1); a
        // longer encoding than DER allows is accepted, because the engine never uses these
        // components and a keybox written by a loose encoder still holds a usable public key.
        for _ in 0..6 {
            if fields.expect(Tag::INTEGER)?.contents.is_empty() {
                return Err(X509Error::Structure("a private component of an RSA key is empty"));
            }
        }
        // `otherPrimeInfos` is omitted when the version is 0 (two-prime), and holds at least one
        // `OtherPrimeInfo` when it is 1 (multi-prime).
        if version == Some(1) {
            let others = fields.expect(Tag::SEQUENCE)?;
            if others.contents.is_empty() {
                return Err(X509Error::Structure("a multi-prime RSA private key has no other primes"));
            }
        }
        fields.finish()?;
        Ok(PrivateKey::RSA { modulus, exponent })
    }

    /// Whether this key belongs to `public`: `Some(true)` or `Some(false)` when the encodings
    /// tell, `None` when they cannot (an EC key without its public point).
    pub fn matches(&self, public: &PublicKey) -> Option<bool> {
        match (self, public) {
            (PrivateKey::EC { curve, public_point }, PublicKey::EC { curve: public_curve, point }) => {
                if let (Some(curve), Some(public_curve)) = (curve, public_curve)
                    && curve != public_curve
                {
                    return Some(false);
                }
                public_point.as_ref().map(|own| own == point)
            }
            (PrivateKey::RSA { modulus, exponent }, PublicKey::RSA { modulus: public_modulus, exponent: public_exponent }) => {
                Some(modulus == public_modulus && exponent == public_exponent)
            }
            _ => Some(false),
        }
    }

    pub fn algorithm_name(&self) -> &'static str {
        match self {
            PrivateKey::EC { .. } => "ec",
            PrivateKey::RSA { .. } => "rsa",
        }
    }
}

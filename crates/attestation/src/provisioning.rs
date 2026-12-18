use cbor::Value;
use serde::Serialize;

use crate::AttestationError;

/// The provisioning information extension (OID 1.3.6.1.4.1.11129.2.1.30): what the remote
/// provisioning server knew about the device when it certified the key, as a CBOR map
/// (https://source.android.com/docs/security/features/keystore/attestation, "Provisioning
/// information extension").
///
/// The documented fields are `certs_issued` (1), `validated_attested_entity` (4),
/// `is_lost_device` (6), `system_patch_level` (7) and `vb_state` (8). The map is unversioned and
/// may gain optional fields, so a key this parser does not know is ignored, and so is a field of
/// another type than the schema's, or a patch level that is not a date: the schema has drifted
/// from the certificates before, and a key that works must not be judged unusable because a
/// field it does not need changed shape.
///
/// The schema marks keys 1 and 4 as required, yet the certificates Google issues were seen
/// without key 4, so neither is required here. They were seen with two keys the documentation
/// does not list: 3, a text string naming the manufacturer, and 5, a map whose key 1 is a text
/// string such as `APPROVED`. Both are read when they have exactly that shape and ignored
/// otherwise, because nothing guarantees their meaning.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProvisioningInformation {
    /// About how many certificates the device was issued in the last 30 days (key 1, a CBOR
    /// `int`).
    pub certificates_issued: Option<i64>,
    /// The manufacturer (key 3, not documented).
    pub manufacturer: Option<String>,
    /// The origin of the key that the chipset vouches for, such as `TEE` or `STRONG_BOX` (key 4).
    pub attested_entity: Option<String>,
    /// The approval of the device (key 1 of the map at key 5, not documented), such as `APPROVED`.
    pub approval: Option<String>,
    /// Whether the device was reported lost (key 6).
    pub lost_device: Option<bool>,
    /// The system security patch level at provisioning, as `YYYYMMDD` (key 7).
    pub system_patch_level: Option<u32>,
    /// The verified boot state at provisioning: `green`, `yellow`, `orange` or `red` (key 8).
    pub verified_boot_state: Option<String>,
}

impl ProvisioningInformation {
    /// The value of `approval` that the certificates of approved devices carry.
    pub const APPROVED: &'static str = "APPROVED";

    /// Parses the value of the extension: the encoding of one CBOR map. Only a value that is not
    /// well-formed CBOR, or not a map, is an error.
    pub fn parse(value: &[u8]) -> Result<ProvisioningInformation, AttestationError> {
        let map = Value::decode(value)?;
        if map.as_map().is_none() {
            return Err(AttestationError::Structure("the provisioning information is not a CBOR map"));
        }
        let field = |key: u64| map.get(&Value::Unsigned(key));
        let text = |key: u64| field(key).and_then(Value::as_text).map(str::to_string);
        Ok(ProvisioningInformation {
            certificates_issued: field(1).and_then(Value::as_i64),
            manufacturer: text(3),
            attested_entity: text(4),
            approval: field(5).and_then(|value| value.get(&Value::Unsigned(1))).and_then(Value::as_text).map(str::to_string),
            lost_device: field(6).and_then(Value::as_bool),
            system_patch_level: field(7).and_then(Value::as_u64).and_then(ProvisioningInformation::patch_level),
            verified_boot_state: text(8),
        })
    }

    /// `value` when it is a date of the Gregorian calendar written as `YYYYMMDD`, from year 1000.
    /// The schema appends day 01 to a patch level of a year and month only, so the day is always
    /// there.
    pub fn patch_level(value: u64) -> Option<u32> {
        let value = u32::try_from(value).ok().filter(|value| (10_000_101..=99_991_231).contains(value))?;
        let year = value / 10_000;
        let month = value / 100 % 100;
        let day = value % 100;
        let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
        let days = match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 if leap => 29,
            2 => 28,
            _ => return None,
        };
        (1..=days).contains(&day).then_some(value)
    }

    /// Whether `approval` says the device is approved; `None` when the certificate does not say.
    pub fn is_approved(&self) -> Option<bool> {
        self.approval.as_deref().map(|approval| approval == ProvisioningInformation::APPROVED)
    }
}

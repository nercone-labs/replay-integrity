use serde::Deserialize;
use serde_json::Value;

use crate::ReplayError;

/// One keybox of a list (`KeyboxIndex`). Every field but `file` is the mirror's and may be missing;
/// a field this version does not know is ignored.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct IndexEntry {
    /// The keybox's URL, relative to the list.
    pub file: String,
    /// The mirror's grade, such as `strong`, `revoked` or `expired`.
    pub status: Option<String>,
    /// Whether Google's status list lists the keybox.
    pub crl_revoked: Option<bool>,
    /// Whether the chain links.
    pub chain_ok: Option<bool>,
    /// Whether the private key matches the chain.
    pub key_match: Option<bool>,
    /// When the keybox stops being valid (RFC 3339).
    pub expires_at: Option<String>,
    /// When the mirror published it (RFC 3339).
    pub updated_at: Option<String>,
    /// The maintainer's approval, as the green and red dots of its channel post (three green:
    /// passes STRONG; red alone: it failed).
    pub green: u32,
    pub red: u32,
}

impl IndexEntry {
    /// The grades of `status` that mean the keybox cannot work.
    pub const BAD_STATUSES: [&'static str; 4] = ["revoked", "expired", "banned", "untrusted"];

    /// Whether the mirror says the keybox cannot work at `now` (seconds since the Unix epoch).
    pub fn known_bad(&self, now: i64) -> bool {
        self.status.as_deref().is_some_and(|status| IndexEntry::BAD_STATUSES.contains(&status.to_ascii_lowercase().as_str()))
            || self.crl_revoked == Some(true)
            || self.chain_ok == Some(false)
            || self.key_match == Some(false)
            || (self.green == 0 && self.red > 0)
            || self.expires_at.as_deref().and_then(RFC3339::seconds).is_some_and(|expires| expires <= now)
    }
}

/// A list of keyboxes that a mirror publishes with what it knows of each (`KeyboxFormat::Index`),
/// in the form of `https://evoker.qzz.io/keys.json`: a JSON array of objects, each with `file`
/// and optionally the mirror's judgement of it.
///
/// The judgement only chooses which keyboxes are worth downloading (`candidates`). Nothing here
/// decides what is installed: the engine judges every downloaded keybox itself, against Google's
/// status list, so a mirror that judges wrongly can only make it see fewer keyboxes, never install
/// a bad one.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyboxIndex {
    pub entries: Vec<IndexEntry>,
}

impl KeyboxIndex {
    /// How many keyboxes of one list a refresh downloads at most.
    pub const MAX_CANDIDATES: usize = 8;

    /// Parses a list. One that is not a JSON array is an error; an element that is not an entry
    /// (no `file`, a field of another type) is left out, so that one odd entry does not take the
    /// others with it.
    pub fn parse(bytes: &[u8]) -> Result<KeyboxIndex, ReplayError> {
        let value: Value = serde_json::from_slice(bytes).map_err(|error| ReplayError::Rejected(vec![format!("the keybox list is not valid JSON: {error}")]))?;
        let Value::Array(elements) = value else {
            return Err(ReplayError::Rejected(vec!["the keybox list is not a JSON array".to_string()]));
        };
        let entries =
            elements.into_iter().filter_map(|element| serde_json::from_value::<IndexEntry>(element).ok()).filter(|entry| !entry.file.is_empty()).collect();
        Ok(KeyboxIndex { entries })
    }

    /// The URLs of the keyboxes worth downloading, at most `limit`, resolved against `list`: those
    /// not known to be bad, the most green dots first, then the fewest red, then the newest. An
    /// entry that does not resolve to an HTTPS URL is left out.
    pub fn candidates(&self, list: &https::URL, now: i64, limit: usize) -> Vec<String> {
        let mut entries: Vec<&IndexEntry> = self.entries.iter().filter(|entry| !entry.known_bad(now)).collect();
        entries.sort_by(|a, b| {
            let updated = |entry: &IndexEntry| entry.updated_at.as_deref().and_then(RFC3339::seconds).unwrap_or(i64::MIN);
            b.green.cmp(&a.green).then(a.red.cmp(&b.red)).then(updated(b).cmp(&updated(a)))
        });
        let mut urls: Vec<String> = Vec::new();
        for entry in entries {
            let Ok(url) = list.join(&entry.file) else { continue };
            let url = url.to_string();
            if !urls.contains(&url) {
                urls.push(url);
            }
            if urls.len() == limit {
                break;
            }
        }
        urls
    }
}

/// Times of RFC 3339 (`2026-01-02T03:04:05.678+09:00`, `…Z`): `T` and `Z` may be written in
/// lower case (section 5.6), a fraction of a second is ignored, and a leap second counts as the
/// first second after it. As Java's `OffsetDateTime.parse`, which the application of earlier
/// versions read the times with, the seconds may also be left out.
pub struct RFC3339;

impl RFC3339 {
    /// The seconds since the Unix epoch of `text`, or `None` when it is not such a time.
    pub fn seconds(text: &str) -> Option<i64> {
        let text = text.trim().as_bytes();
        let number = |range: std::ops::Range<usize>| -> Option<i64> {
            let digits = text.get(range)?;
            if digits.iter().all(u8::is_ascii_digit) { std::str::from_utf8(digits).ok()?.parse().ok() } else { None }
        };
        let year = number(0..4)?;
        let month = number(5..7)?;
        let day = number(8..10)?;
        if text.get(4) != Some(&b'-') || text.get(7) != Some(&b'-') || !matches!(text.get(10), Some(b'T' | b't')) {
            return None;
        }
        let hour = number(11..13)?;
        let minute = number(14..16)?;
        if text.get(13) != Some(&b':') {
            return None;
        }
        let mut position = 16;
        let mut second = 0;
        if text.get(position) == Some(&b':') {
            second = number(17..19)?;
            position = 19;
            if text.get(position) == Some(&b'.') {
                position += 1;
                let start = position;
                while text.get(position).is_some_and(u8::is_ascii_digit) {
                    position += 1;
                }
                if position == start {
                    return None;
                }
            }
        }
        let offset = match text.get(position..)? {
            [b'Z' | b'z'] => 0,
            [sign @ (b'+' | b'-'), ..] if text.len() == position + 6 && text[position + 3] == b':' => {
                let hours = number(position + 1..position + 3)?;
                let minutes = number(position + 4..position + 6)?;
                if hours > 18 || minutes > 59 {
                    return None;
                }
                let offset = hours * 3600 + minutes * 60;
                if *sign == b'-' { -offset } else { offset }
            }
            _ => return None,
        };
        let days_in_month = match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 => 29,
            2 => 28,
            _ => return None,
        };
        // RFC 3339 allows the leap second 60 (section 5.7); it counts as the first second after.
        if day < 1 || day > days_in_month || hour > 23 || minute > 59 || second > 60 {
            return None;
        }
        Some(RFC3339::days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second - offset)
    }

    /// The days since 1970-01-01 of a date of the proleptic Gregorian calendar (Howard Hinnant's
    /// `days_from_civil`).
    pub fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
        let year = if month <= 2 { year - 1 } else { year };
        let era = year.div_euclid(400);
        let year_of_era = year - era * 400;
        let day_of_year = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
        let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
        era * 146_097 + day_of_era - 719_468
    }
}

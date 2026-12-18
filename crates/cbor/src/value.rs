use std::collections::HashMap;
use std::hash::{BuildHasher, Hash, Hasher, RandomState};

use crate::CBORError;

/// A CBOR data item (RFC 8949 section 3), as decoded.
///
/// Integers keep their major type: `Negative(n)` is the integer `-1 - n`, so that the whole range
/// of both major types is represented without loss. A float keeps the value of its encoding,
/// whatever its precision was.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    /// Major type 0.
    Unsigned(u64),
    /// Major type 1: the integer `-1 - n`.
    Negative(u64),
    /// Major type 2; the chunks of an indefinite-length string are joined.
    Bytes(Vec<u8>),
    /// Major type 3; the chunks of an indefinite-length string are joined.
    Text(String),
    /// Major type 4.
    Array(Vec<Value>),
    /// Major type 5, its pairs in the order of the encoding.
    Map(Vec<(Value, Value)>),
    /// Major type 6: a tag number and the item it tags.
    Tag(u64, Box<Value>),
    Bool(bool),
    Null,
    Undefined,
    /// A simple value other than `false`, `true`, `null` and `undefined`: 0 to 19 or 32 to 255.
    Simple(u8),
    /// A half-, single- or double-precision float.
    Float(f64),
}

impl Value {
    /// The deepest nesting of arrays, maps and tags that `decode` reads.
    pub const MAX_DEPTH: usize = 64;

    /// The byte that ends an indefinite-length item (RFC 8949 section 3.2.1).
    pub const BREAK: u8 = 0xFF;

    /// Decodes exactly one data item that fills `data`.
    pub fn decode(data: &[u8]) -> Result<Value, CBORError> {
        let mut position = 0;
        let value = Value::decode_at(data, &mut position, 0)?;
        if position != data.len() {
            return Err(CBORError::TrailingData);
        }
        Ok(value)
    }

    /// Decodes the data item at `position` of `data`, nested `depth` deep, and moves `position`
    /// past it.
    pub fn decode_at(data: &[u8], position: &mut usize, depth: usize) -> Result<Value, CBORError> {
        if depth > Value::MAX_DEPTH {
            return Err(CBORError::TooDeep);
        }
        let initial = Value::byte_at(data, position)?;
        let major = initial >> 5;
        let information = initial & 0x1F;
        if major == 7 {
            return Value::decode_simple(data, position, information);
        }
        let argument = Value::argument(data, position, information)?;
        match (major, argument) {
            (0, Some(value)) => Ok(Value::Unsigned(value)),
            (1, Some(value)) => Ok(Value::Negative(value)),
            (2, _) => Ok(Value::Bytes(Value::decode_string(data, position, major, argument)?)),
            (3, _) => {
                // Each chunk was checked to be UTF-8 on its own, so the joined text is too.
                let bytes = Value::decode_string(data, position, major, argument)?;
                String::from_utf8(bytes).map(Value::Text).map_err(|_| CBORError::InvalidText)
            }
            (4, Some(length)) => {
                // Every item takes at least one byte, so the length cannot exceed what is left.
                let length = Value::length_within(data, *position, length, 1)?;
                let mut items = Vec::with_capacity(length);
                for _ in 0..length {
                    items.push(Value::decode_at(data, position, depth + 1)?);
                }
                Ok(Value::Array(items))
            }
            (4, None) => {
                let mut items = Vec::new();
                while !Value::take_break(data, position)? {
                    items.push(Value::decode_at(data, position, depth + 1)?);
                }
                Ok(Value::Array(items))
            }
            (5, Some(length)) => {
                let length = Value::length_within(data, *position, length, 2)?;
                let mut pairs = Vec::with_capacity(length);
                for _ in 0..length {
                    pairs.push(Value::decode_pair(data, position, depth)?);
                }
                Value::refuse_duplicate_keys(&pairs)?;
                Ok(Value::Map(pairs))
            }
            (5, None) => {
                let mut pairs = Vec::new();
                while !Value::take_break(data, position)? {
                    pairs.push(Value::decode_pair(data, position, depth)?);
                }
                Value::refuse_duplicate_keys(&pairs)?;
                Ok(Value::Map(pairs))
            }
            (6, Some(number)) => Ok(Value::Tag(number, Box::new(Value::decode_at(data, position, depth + 1)?))),
            // Major types 0, 1 and 6 have no indefinite-length form.
            _ => Err(CBORError::InvalidIndefiniteLength),
        }
    }

    /// The byte at `position`, moving past it.
    fn byte_at(data: &[u8], position: &mut usize) -> Result<u8, CBORError> {
        let byte = *data.get(*position).ok_or(CBORError::Truncated)?;
        *position += 1;
        Ok(byte)
    }

    /// The `count` bytes at `position`, moving past them.
    fn bytes_at<'a>(data: &'a [u8], position: &mut usize, count: usize) -> Result<&'a [u8], CBORError> {
        let end = position.checked_add(count).filter(|end| *end <= data.len()).ok_or(CBORError::Truncated)?;
        let bytes = &data[*position..end];
        *position = end;
        Ok(bytes)
    }

    /// The argument of a head with `information` (RFC 8949 section 3), read from `position`;
    /// `None` for the indefinite-length form (31).
    fn argument(data: &[u8], position: &mut usize, information: u8) -> Result<Option<u64>, CBORError> {
        let size = match information {
            0..=23 => return Ok(Some(u64::from(information))),
            24 => 1,
            25 => 2,
            26 => 4,
            27 => 8,
            28..=30 => return Err(CBORError::ReservedAdditionalInformation),
            _ => return Ok(None),
        };
        let bytes = Value::bytes_at(data, position, size)?;
        Ok(Some(bytes.iter().fold(0u64, |value, byte| (value << 8) | u64::from(*byte))))
    }

    /// `length` as a count of items that each take at least `size` bytes, after checking that
    /// the data left at `position` can hold them, so that no capacity is reserved for data that
    /// is not there.
    fn length_within(data: &[u8], position: usize, length: u64, size: usize) -> Result<usize, CBORError> {
        let left = (data.len() - position) / size;
        usize::try_from(length).ok().filter(|length| *length <= left).ok_or(CBORError::Truncated)
    }

    /// Whether the next byte is a "break", moving past it when it is.
    fn take_break(data: &[u8], position: &mut usize) -> Result<bool, CBORError> {
        let byte = *data.get(*position).ok_or(CBORError::Truncated)?;
        if byte == Value::BREAK {
            *position += 1;
        }
        Ok(byte == Value::BREAK)
    }

    /// The contents of a byte or text string of `major` type with `argument`: the bytes of a
    /// definite-length string, or the joined chunks of an indefinite-length one, each of which
    /// must be a definite-length string of the same type (RFC 8949 section 3.2.3). A chunk of
    /// text must be UTF-8 on its own: a character is never split between chunks.
    fn decode_string(data: &[u8], position: &mut usize, major: u8, argument: Option<u64>) -> Result<Vec<u8>, CBORError> {
        let chunk = |position: &mut usize, length: u64| -> Result<&[u8], CBORError> {
            let length = usize::try_from(length).map_err(|_| CBORError::Truncated)?;
            let bytes = Value::bytes_at(data, position, length)?;
            if major == 3 && std::str::from_utf8(bytes).is_err() {
                return Err(CBORError::InvalidText);
            }
            Ok(bytes)
        };
        if let Some(length) = argument {
            return Ok(chunk(position, length)?.to_vec());
        }
        let mut joined = Vec::new();
        while !Value::take_break(data, position)? {
            let initial = Value::byte_at(data, position)?;
            if initial >> 5 != major {
                return Err(CBORError::InvalidIndefiniteLength);
            }
            let length = Value::argument(data, position, initial & 0x1F)?.ok_or(CBORError::InvalidIndefiniteLength)?;
            joined.extend_from_slice(chunk(position, length)?);
        }
        Ok(joined)
    }

    /// Decodes a key and its value, the pair of a map nested `depth` deep.
    fn decode_pair(data: &[u8], position: &mut usize, depth: usize) -> Result<(Value, Value), CBORError> {
        let key = Value::decode_at(data, position, depth + 1)?;
        let value = Value::decode_at(data, position, depth + 1)?;
        Ok((key, value))
    }

    /// Refuses `pairs` when two of their keys are equivalent (`is_equivalent`). The keys are
    /// grouped by `equivalence_hash`, so the time grows with the size of the keys, not with the
    /// square of their number: a map of many keys must not stall the decoder.
    fn refuse_duplicate_keys(pairs: &[(Value, Value)]) -> Result<(), CBORError> {
        let hasher = RandomState::new();
        let mut seen: HashMap<u64, Vec<&Value>> = HashMap::with_capacity(pairs.len());
        for (key, _) in pairs {
            let group = seen.entry(key.equivalence_hash(&hasher)).or_default();
            if group.iter().any(|existing| existing.is_equivalent(key)) {
                return Err(CBORError::DuplicateKey);
            }
            group.push(key);
        }
        Ok(())
    }

    /// Whether `self` and `other` are the same key of a map in the generic data model (RFC 8949
    /// section 5.6.1): of the same major type (integers of major types 0 and 1 are compared as
    /// integers), floats numerically equal (`-0.0` is `0.0`) or NaNs of the same significand,
    /// strings byte by byte, arrays element by element, maps as sets of pairs whatever their
    /// order, tags by number and content, simple values by value. Unlike `==`, which compares the
    /// decoded form (maps in order, NaN unequal to itself).
    pub fn is_equivalent(&self, other: &Value) -> bool {
        match (self, other) {
            (Value::Float(a), Value::Float(b)) if a.is_nan() && b.is_nan() => Value::significand(*a) == Value::significand(*b),
            (Value::Array(a), Value::Array(b)) => a.len() == b.len() && a.iter().zip(b).all(|(a, b)| a.is_equivalent(b)),
            (Value::Map(a), Value::Map(b)) => {
                if a.len() != b.len() {
                    return false;
                }
                // The keys of a decoded map are unique, so the pairs of `a` are equivalent to
                // those of `b` when each finds an equivalent pair, looked up by hash.
                let hasher = RandomState::new();
                let mut pairs: HashMap<u64, Vec<&(Value, Value)>> = HashMap::with_capacity(b.len());
                for pair in b {
                    pairs.entry(Value::pair_hash(pair, &hasher)).or_default().push(pair);
                }
                a.iter().all(|pair| {
                    pairs
                        .get(&Value::pair_hash(pair, &hasher))
                        .is_some_and(|group| group.iter().any(|candidate| candidate.0.is_equivalent(&pair.0) && candidate.1.is_equivalent(&pair.1)))
                })
            }
            (Value::Tag(a, content), Value::Tag(b, other)) => a == b && content.is_equivalent(other),
            _ => self == other,
        }
    }

    /// A hash of `self` that is the same for equivalent values (`is_equivalent`), made with
    /// `hasher`.
    pub fn equivalence_hash(&self, hasher: &RandomState) -> u64 {
        let mut state = hasher.build_hasher();
        match self {
            Value::Unsigned(value) => (0u8, value).hash(&mut state),
            Value::Negative(value) => (1u8, value).hash(&mut state),
            Value::Bytes(bytes) => (2u8, bytes).hash(&mut state),
            Value::Text(text) => (3u8, text).hash(&mut state),
            Value::Array(items) => {
                (4u8, items.len()).hash(&mut state);
                for item in items {
                    item.equivalence_hash(hasher).hash(&mut state);
                }
            }
            Value::Map(pairs) => {
                // The order of the pairs does not count, so their hashes are added.
                let sum = pairs.iter().fold(0u64, |sum, pair| sum.wrapping_add(Value::pair_hash(pair, hasher)));
                (5u8, pairs.len(), sum).hash(&mut state);
            }
            Value::Tag(number, content) => (6u8, number, content.equivalence_hash(hasher)).hash(&mut state),
            Value::Bool(value) => (7u8, 0u8, value).hash(&mut state),
            Value::Null => (7u8, 1u8).hash(&mut state),
            Value::Undefined => (7u8, 2u8).hash(&mut state),
            Value::Simple(value) => (7u8, 3u8, value).hash(&mut state),
            Value::Float(value) if value.is_nan() => (7u8, 4u8, Value::significand(*value)).hash(&mut state),
            // `-0.0 == 0.0`, so both hash as `0.0`.
            Value::Float(value) => (7u8, 5u8, if *value == 0.0 { 0 } else { value.to_bits() }).hash(&mut state),
        }
        state.finish()
    }

    /// The hash of a pair of a map, from the hashes of its key and value.
    fn pair_hash(pair: &(Value, Value), hasher: &RandomState) -> u64 {
        hasher.hash_one((pair.0.equivalence_hash(hasher), pair.1.equivalence_hash(hasher)))
    }

    /// The 52 bits of the significand of `value`.
    fn significand(value: f64) -> u64 {
        value.to_bits() & ((1u64 << 52) - 1)
    }

    /// A data item of major type 7 with `information` (RFC 8949 section 3.3).
    fn decode_simple(data: &[u8], position: &mut usize, information: u8) -> Result<Value, CBORError> {
        match information {
            20 => Ok(Value::Bool(false)),
            21 => Ok(Value::Bool(true)),
            22 => Ok(Value::Null),
            23 => Ok(Value::Undefined),
            0..=19 => Ok(Value::Simple(information)),
            24 => {
                let value = Value::byte_at(data, position)?;
                if value < 32 { Err(CBORError::InvalidSimpleValue) } else { Ok(Value::Simple(value)) }
            }
            25 => {
                let bytes = Value::bytes_at(data, position, 2)?;
                Ok(Value::Float(Value::half(u16::from_be_bytes([bytes[0], bytes[1]]))))
            }
            26 => {
                let bytes = Value::bytes_at(data, position, 4)?;
                Ok(Value::Float(Value::single(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))))
            }
            27 => {
                let bytes = Value::bytes_at(data, position, 8)?;
                let mut array = [0u8; 8];
                array.copy_from_slice(bytes);
                Ok(Value::Float(f64::from_be_bytes(array)))
            }
            28..=30 => Err(CBORError::ReservedAdditionalInformation),
            // A "break" where a data item is expected.
            _ => Err(CBORError::InvalidIndefiniteLength),
        }
    }

    /// The value of a half-precision float (IEEE 754 binary16), as RFC 8949 Appendix D decodes it.
    pub fn half(bits: u16) -> f64 {
        let exponent = i32::from((bits >> 10) & 0x1F);
        let mantissa = f64::from(bits & 0x3FF);
        let magnitude = match exponent {
            0 => mantissa * 2f64.powi(-24),
            31 if mantissa == 0.0 => f64::INFINITY,
            31 => return Value::nan(bits & 0x8000 != 0, u64::from(bits & 0x3FF) << 42),
            _ => (mantissa + 1024.0) * 2f64.powi(exponent - 25),
        };
        if bits & 0x8000 != 0 { -magnitude } else { magnitude }
    }

    /// The value of a single-precision float of `bits` (IEEE 754 binary32). A NaN keeps its sign
    /// and significand, zero-extended at the right, as RFC 8949 section 5.6.1 compares them;
    /// every other value converts exactly.
    pub fn single(bits: u32) -> f64 {
        let value = f32::from_bits(bits);
        if value.is_nan() { Value::nan(bits & 0x8000_0000 != 0, u64::from(bits & 0x007F_FFFF) << 29) } else { f64::from(value) }
    }

    /// The double-precision NaN of `negative` sign and `significand` (52 bits, not zero).
    fn nan(negative: bool, significand: u64) -> f64 {
        f64::from_bits(u64::from(negative) << 63 | 0x7FF0_0000_0000_0000 | significand)
    }

    /// The integer of major type 0 or 1.
    pub fn integer(&self) -> Option<i128> {
        match self {
            Value::Unsigned(value) => Some(i128::from(*value)),
            Value::Negative(value) => Some(-1 - i128::from(*value)),
            _ => None,
        }
    }

    /// The integer of major type 0 or 1, when it fits an `i64`.
    pub fn as_i64(&self) -> Option<i64> {
        self.integer().and_then(|value| i64::try_from(value).ok())
    }

    /// The integer of major type 0.
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Value::Unsigned(value) => Some(*value),
            _ => None,
        }
    }

    pub fn as_text(&self) -> Option<&str> {
        match self {
            Value::Text(text) => Some(text),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Value::Bytes(bytes) => Some(bytes),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(value) => Some(*value),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(items) => Some(items),
            _ => None,
        }
    }

    pub fn as_map(&self) -> Option<&[(Value, Value)]> {
        match self {
            Value::Map(pairs) => Some(pairs),
            _ => None,
        }
    }

    /// The value under `key` in a map, compared as map keys are (`is_equivalent`); `None` for a
    /// missing key or an item that is not a map.
    pub fn get(&self, key: &Value) -> Option<&Value> {
        self.as_map()?.iter().find(|(existing, _)| existing.is_equivalent(key)).map(|(_, value)| value)
    }
}

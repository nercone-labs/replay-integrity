//! The examples of RFC 8949 Appendix A and the not-well-formed items of Appendix F.

use cbor::{CBORError, Value};

fn hex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap()).collect()
}

fn decode(text: &str) -> Result<Value, CBORError> {
    Value::decode(&hex(text))
}

fn text(value: &str) -> Value {
    Value::Text(value.to_string())
}

#[test]
fn integers_of_appendix_a() {
    let cases: [(&str, i128); 15] = [
        ("00", 0),
        ("01", 1),
        ("0a", 10),
        ("17", 23),
        ("1818", 24),
        ("1819", 25),
        ("1864", 100),
        ("1903e8", 1000),
        ("1a000f4240", 1_000_000),
        ("1b000000e8d4a51000", 1_000_000_000_000),
        ("1bffffffffffffffff", 18_446_744_073_709_551_615),
        ("3bffffffffffffffff", -18_446_744_073_709_551_616),
        ("20", -1),
        ("29", -10),
        ("3903e7", -1000),
    ];
    for (encoding, expected) in cases {
        assert_eq!(decode(encoding).unwrap().integer(), Some(expected), "{encoding}");
    }
    assert_eq!(decode("3863").unwrap().as_i64(), Some(-100));
    assert_eq!(decode("3bffffffffffffffff").unwrap().as_i64(), None);
    assert_eq!(decode("1bffffffffffffffff").unwrap().as_u64(), Some(u64::MAX));
}

#[test]
fn bignums_are_tagged_byte_strings() {
    assert_eq!(decode("c249010000000000000000").unwrap(), Value::Tag(2, Box::new(Value::Bytes(hex("010000000000000000")))));
    assert_eq!(decode("c349010000000000000000").unwrap(), Value::Tag(3, Box::new(Value::Bytes(hex("010000000000000000")))));
}

#[test]
fn floats_of_appendix_a() {
    let cases: [(&str, f64); 19] = [
        ("f90000", 0.0),
        ("f98000", -0.0),
        ("f93c00", 1.0),
        ("fb3ff199999999999a", 1.1),
        ("f93e00", 1.5),
        ("f97bff", 65504.0),
        ("fa47c35000", 100000.0),
        ("fa7f7fffff", 3.4028234663852886e+38),
        ("fb7e37e43c8800759c", 1.0e+300),
        ("f90001", 5.960464477539063e-8),
        ("f90400", 0.00006103515625),
        ("f9c400", -4.0),
        ("fbc010666666666666", -4.1),
        ("f97c00", f64::INFINITY),
        ("f9fc00", f64::NEG_INFINITY),
        ("fa7f800000", f64::INFINITY),
        ("faff800000", f64::NEG_INFINITY),
        ("fb7ff0000000000000", f64::INFINITY),
        ("fbfff0000000000000", f64::NEG_INFINITY),
    ];
    for (encoding, expected) in cases {
        match decode(encoding).unwrap() {
            Value::Float(value) => assert!(value == expected && value.is_sign_negative() == expected.is_sign_negative(), "{encoding}: {value}"),
            other => panic!("{encoding}: {other:?}"),
        }
    }
    for encoding in ["f97e00", "fa7fc00000", "fb7ff8000000000000"] {
        assert!(matches!(decode(encoding).unwrap(), Value::Float(value) if value.is_nan()), "{encoding}");
    }
}

#[test]
fn simple_values_of_appendix_a() {
    assert_eq!(decode("f4").unwrap(), Value::Bool(false));
    assert_eq!(decode("f5").unwrap(), Value::Bool(true));
    assert_eq!(decode("f6").unwrap(), Value::Null);
    assert_eq!(decode("f7").unwrap(), Value::Undefined);
    assert_eq!(decode("f0").unwrap(), Value::Simple(16));
    assert_eq!(decode("f8ff").unwrap(), Value::Simple(255));
}

#[test]
fn tags_of_appendix_a() {
    assert_eq!(decode("c074323031332d30332d32315432303a30343a30305a").unwrap(), Value::Tag(0, Box::new(text("2013-03-21T20:04:00Z"))));
    assert_eq!(decode("c11a514b67b0").unwrap(), Value::Tag(1, Box::new(Value::Unsigned(1363896240))));
    assert_eq!(decode("d74401020304").unwrap(), Value::Tag(23, Box::new(Value::Bytes(hex("01020304")))));
    assert_eq!(decode("d818456449455446").unwrap(), Value::Tag(24, Box::new(Value::Bytes(hex("6449455446")))));
}

#[test]
fn strings_of_appendix_a() {
    assert_eq!(decode("40").unwrap(), Value::Bytes(Vec::new()));
    assert_eq!(decode("4401020304").unwrap(), Value::Bytes(hex("01020304")));
    assert_eq!(decode("60").unwrap(), text(""));
    assert_eq!(decode("6161").unwrap(), text("a"));
    assert_eq!(decode("6449455446").unwrap(), text("IETF"));
    assert_eq!(decode("62225c").unwrap(), text("\"\\"));
    assert_eq!(decode("62c3bc").unwrap(), text("\u{00fc}"));
    assert_eq!(decode("63e6b0b4").unwrap(), text("\u{6c34}"));
    assert_eq!(decode("64f0908591").unwrap(), text("\u{10151}"));
}

#[test]
fn arrays_and_maps_of_appendix_a() {
    let one_two_three = Value::Array(vec![Value::Unsigned(1), Value::Unsigned(2), Value::Unsigned(3)]);
    assert_eq!(decode("80").unwrap(), Value::Array(Vec::new()));
    assert_eq!(decode("83010203").unwrap(), one_two_three);
    let nested = Value::Array(vec![
        Value::Unsigned(1),
        Value::Array(vec![Value::Unsigned(2), Value::Unsigned(3)]),
        Value::Array(vec![Value::Unsigned(4), Value::Unsigned(5)]),
    ]);
    assert_eq!(decode("8301820203820405").unwrap(), nested);
    let twenty_five = decode("98190102030405060708090a0b0c0d0e0f101112131415161718181819").unwrap();
    assert_eq!(twenty_five.as_array().unwrap().iter().map(|item| item.as_u64().unwrap()).collect::<Vec<_>>(), (1..=25).collect::<Vec<_>>());
    assert_eq!(decode("a0").unwrap(), Value::Map(Vec::new()));
    let map = decode("a201020304").unwrap();
    assert_eq!(map.get(&Value::Unsigned(1)), Some(&Value::Unsigned(2)));
    assert_eq!(map.get(&Value::Unsigned(3)), Some(&Value::Unsigned(4)));
    assert_eq!(map.get(&Value::Unsigned(5)), None);
    let mixed = decode("a26161016162820203").unwrap();
    assert_eq!(mixed.get(&text("b")), Some(&Value::Array(vec![Value::Unsigned(2), Value::Unsigned(3)])));
    assert_eq!(decode("826161a161626163").unwrap(), Value::Array(vec![text("a"), Value::Map(vec![(text("b"), text("c"))])]));
    let letters = decode("a56161614161626142616361436164614461656145").unwrap();
    assert_eq!(letters.get(&text("e")), Some(&text("E")));
    assert_eq!(letters.as_map().unwrap().len(), 5);
}

#[test]
fn indefinite_lengths_of_appendix_a() {
    assert_eq!(decode("5f42010243030405ff").unwrap(), Value::Bytes(hex("0102030405")));
    assert_eq!(decode("7f657374726561646d696e67ff").unwrap(), text("streaming"));
    assert_eq!(decode("9fff").unwrap(), Value::Array(Vec::new()));
    let expected = Value::Array(vec![
        Value::Unsigned(1),
        Value::Array(vec![Value::Unsigned(2), Value::Unsigned(3)]),
        Value::Array(vec![Value::Unsigned(4), Value::Unsigned(5)]),
    ]);
    for encoding in ["9f018202039f0405ffff", "9f01820203820405ff", "83018202039f0405ff", "83019f0203ff820405"] {
        assert_eq!(decode(encoding).unwrap(), expected, "{encoding}");
    }
    let twenty_five = decode("9f0102030405060708090a0b0c0d0e0f101112131415161718181819ff").unwrap();
    assert_eq!(twenty_five.as_array().unwrap().len(), 25);
    let map = decode("bf61610161629f0203ffff").unwrap();
    assert_eq!(map.get(&text("a")), Some(&Value::Unsigned(1)));
    assert_eq!(decode("826161bf61626163ff").unwrap(), Value::Array(vec![text("a"), Value::Map(vec![(text("b"), text("c"))])]));
    let fun = decode("bf6346756ef563416d7421ff").unwrap();
    assert_eq!(fun.get(&text("Fun")), Some(&Value::Bool(true)));
    assert_eq!(fun.get(&text("Amt")), Some(&Value::Negative(1)));
}

/// RFC 8949 Appendix F.1: every example there is not well-formed.
#[test]
fn not_well_formed_items_of_appendix_f() {
    let examples = [
        // End of input in a head.
        "18",
        "19",
        "1a",
        "1b",
        "1901",
        "1a0102",
        "1b01020304050607",
        "38",
        "58",
        "78",
        "98",
        "9a01ff00",
        "b8",
        "d8",
        "f8",
        "f900",
        "fa0000",
        "fb000000",
        // Definite-length strings with short data.
        "41",
        "61",
        "5affffffff00",
        "5bffffffffffffffff010203",
        "7affffffff00",
        "7b7fffffffffffffff010203",
        // Definite-length maps and arrays not closed with enough items.
        "81",
        "818181818181818181",
        "8200",
        "a1",
        "a20102",
        "a100",
        "a2000000",
        // Tag number not followed by tag content.
        "c0",
        // Indefinite-length strings not closed by a "break".
        "5f4100",
        "7f6100",
        // Indefinite-length maps and arrays not closed by a "break".
        "9f",
        "9f0102",
        "bf",
        "bf01020102",
        "819f",
        "9f8000",
        "9f9f9f9f9fffffffff",
        "9f819f819f9fffffff",
        // Reserved additional information values.
        "1c",
        "1d",
        "1e",
        "3c",
        "3d",
        "3e",
        "5c",
        "5d",
        "5e",
        "7c",
        "7d",
        "7e",
        "9c",
        "9d",
        "9e",
        "bc",
        "bd",
        "be",
        "dc",
        "dd",
        "de",
        "fc",
        "fd",
        "fe",
        // Reserved two-byte encodings of simple values.
        "f800",
        "f801",
        "f818",
        "f81f",
        // Indefinite-length string chunks not of the correct type.
        "5f00ff",
        "5f21ff",
        "5f6100ff",
        "5f80ff",
        "5fa0ff",
        "5fc000ff",
        "5fe0ff",
        "7f4100ff",
        // Indefinite-length string chunks not definite length.
        "5f5f4100ffff",
        "7f7f6100ffff",
        // Break occurring on its own outside of an indefinite-length item.
        "ff",
        // Break occurring in a definite-length array or map or a tag.
        "81ff",
        "8200ff",
        "a1ff",
        "a1ff00",
        "a100ff",
        "a20000ff",
        "9f81ff",
        "9f829f819f9fffffffff",
        // Break in an indefinite-length map that would lead to an odd number of items.
        "bf00ff",
        "bf000000ff",
        // Major type 0, 1, 6 with additional information 31.
        "1f",
        "3f",
        "df",
    ];
    for example in examples {
        assert!(decode(example).is_err(), "{example} decoded");
    }
}

#[test]
fn invalid_items_are_refused() {
    // A text string that is not UTF-8, and one whose character is split between chunks.
    assert_eq!(decode("62c328"), Err(CBORError::InvalidText));
    assert_eq!(decode("7f61c361bcff"), Err(CBORError::InvalidText));
    // Duplicate keys (RFC 8949 section 5.6).
    assert_eq!(decode("a201020103"), Err(CBORError::DuplicateKey));
    assert_eq!(decode("0000"), Err(CBORError::TrailingData));
}

#[test]
fn duplicate_keys_are_equivalent_keys_of_section_5_6_1() {
    let duplicates = [
        // -0.0 is equal to 0.0, whatever the precision.
        "a2f9000000f9800000",
        "a2f9000000fb000000000000000000",
        // NaNs of the same significand, zero-extended, whatever the precision and sign.
        "a2f97e0000fa7fc0000000",
        "a2f97e0000f9fe0000",
        // Maps are equal whatever the order of their pairs.
        "a2a20102030400a2030401020000",
        // Arrays element by element, tags by number and content.
        "a2820102008201020000",
        "a2c10100c10100",
        // Equal integers in a longer encoding than needed.
        "a20100180100",
    ];
    for encoding in duplicates {
        assert_eq!(decode(encoding), Err(CBORError::DuplicateKey), "{encoding}");
    }
    let distinct = [
        // NaNs of different significands.
        "a2f97e0000f97e0100",
        // An integer and a float of the same value, an integer and a simple value.
        "a20100f93c0000",
        "a20200e200",
        // A text string and a byte string of the same bytes.
        "a2616100416100",
        // A tagged and an untagged value, and two tags.
        "a2c101000100",
        "a2c10100c20100",
        // Maps with a pair of another value.
        "a2a1010200a1010300",
    ];
    for encoding in distinct {
        assert!(decode(encoding).is_ok(), "{encoding}");
    }
}

#[test]
fn a_map_of_many_keys_is_decoded_in_linear_time() {
    // 150,000 distinct keys, about 900 KB: checked pair by pair against every earlier key, this
    // took seconds; a crafted certificate extension must not stall the decoder.
    let count: u32 = 150_000;
    let mut data = vec![0xBA];
    data.extend_from_slice(&count.to_be_bytes());
    for key in 0..count {
        data.push(0x1A);
        data.extend_from_slice(&key.to_be_bytes());
        data.push(0x00);
    }
    let started = std::time::Instant::now();
    assert_eq!(Value::decode(&data).unwrap().as_map().unwrap().len(), count as usize);
    assert!(started.elapsed() < std::time::Duration::from_secs(5), "{:?}", started.elapsed());
}

#[test]
fn nesting_is_bounded() {
    let deep = "81".repeat(Value::MAX_DEPTH + 1) + "00";
    assert_eq!(decode(&deep), Err(CBORError::TooDeep));
    let deepest = "81".repeat(Value::MAX_DEPTH) + "00";
    assert!(decode(&deepest).is_ok());
}

#[test]
fn a_length_beyond_the_data_reserves_nothing() {
    // An array that claims 2^32 - 1 items in a few bytes must fail without reserving memory for them.
    assert_eq!(decode("9affffffff00"), Err(CBORError::Truncated));
    assert_eq!(decode("baffffffff0000"), Err(CBORError::Truncated));
}

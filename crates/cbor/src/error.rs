use std::fmt;

/// Data that is not one well-formed and valid CBOR data item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CBORError {
    /// The data ends inside a data item.
    Truncated,
    /// Additional information 28 to 30, which RFC 8949 reserves (section 3).
    ReservedAdditionalInformation,
    /// The indefinite-length form where a major type has none, a "break" outside an
    /// indefinite-length item, or a chunk of an indefinite-length string of another type.
    InvalidIndefiniteLength,
    /// A simple value below 32 encoded in two bytes (RFC 8949 section 3.3).
    InvalidSimpleValue,
    /// A text string that is not UTF-8 (RFC 8949 section 3.1).
    InvalidText,
    /// A map whose keys are not unique (RFC 8949 section 5.6).
    DuplicateKey,
    /// Items are nested deeper than `Value::MAX_DEPTH`.
    TooDeep,
    /// Data follows the data item.
    TrailingData,
}

impl fmt::Display for CBORError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            CBORError::Truncated => "the data ends inside a data item",
            CBORError::ReservedAdditionalInformation => "reserved additional information",
            CBORError::InvalidIndefiniteLength => "an invalid indefinite-length item or break",
            CBORError::InvalidSimpleValue => "a simple value below 32 encoded in two bytes",
            CBORError::InvalidText => "a text string that is not UTF-8",
            CBORError::DuplicateKey => "a map with a duplicate key",
            CBORError::TooDeep => "data items nested too deeply",
            CBORError::TrailingData => "unexpected data after the data item",
        })
    }
}

impl std::error::Error for CBORError {}

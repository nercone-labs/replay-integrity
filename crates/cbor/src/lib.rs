//! A decoder of Concise Binary Object Representation data items (RFC 8949).
//!
//! `Value::decode` reads one data item that fills its input and accepts only items that are
//! well-formed (RFC 8949 section 3, Appendix C) and valid (section 5.3.1: text strings are UTF-8 and
//! the keys of a map are unique, as section 5.6.1 compares them in the generic data model:
//! `Value::is_equivalent`). Both the definite and the indefinite-length forms are read.
//! Nesting is bounded (`Value::MAX_DEPTH`), and no length is trusted before the data that it
//! announces is there, so a crafted item cannot exhaust the stack or the memory.

mod error;
mod value;

pub use error::CBORError;
pub use value::Value;

/// A reader of the binary encoding of Java's `DataOutputStream` (`java.io.DataInput`): big-endian
/// integers and strings in modified UTF-8 with a 16-bit length (`writeUTF`). Every read checks
/// the bounds first and returns `None` past the end, so that a damaged input cannot make it read
/// or allocate more than the input holds.
#[derive(Clone, Debug)]
pub struct DataInput<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> DataInput<'a> {
    pub fn new(bytes: &'a [u8]) -> DataInput<'a> {
        DataInput { bytes, position: 0 }
    }

    /// The bytes not read yet.
    pub fn remaining(&self) -> &'a [u8] {
        &self.bytes[self.position..]
    }

    /// The next `length` bytes.
    pub fn take(&mut self, length: usize) -> Option<&'a [u8]> {
        let end = self.position.checked_add(length)?;
        let slice = self.bytes.get(self.position..end)?;
        self.position = end;
        Some(slice)
    }

    /// Skips the next `length` bytes.
    pub fn skip(&mut self, length: usize) -> Option<()> {
        self.take(length).map(|_| ())
    }

    /// A `byte` (`writeByte`, `writeBoolean`).
    pub fn byte(&mut self) -> Option<u8> {
        self.take(1).map(|bytes| bytes[0])
    }

    /// A `short` (`writeShort`), as the unsigned value `readUnsignedShort` gives.
    pub fn unsigned_short(&mut self) -> Option<u16> {
        self.take(2).map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    /// An `int` (`writeInt`).
    pub fn int(&mut self) -> Option<i32> {
        self.take(4).map(|bytes| i32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    /// A `long` (`writeLong`).
    pub fn long(&mut self) -> Option<i64> {
        let bytes = self.take(8)?;
        let mut array = [0; 8];
        array.copy_from_slice(bytes);
        Some(i64::from_be_bytes(array))
    }

    /// An `int` that must be in `0..=max`, such as a length or a count.
    pub fn bounded(&mut self, max: i32) -> Option<usize> {
        let value = self.int()?;
        if (0..=max).contains(&value) { usize::try_from(value).ok() } else { None }
    }

    /// A string of `writeUTF`: a 16-bit length and modified UTF-8. Modified UTF-8 is UTF-8 but
    /// for NUL (`C0 80`) and the characters outside the Basic Multilingual Plane (a pair of
    /// encoded surrogates), whose encodings are not valid UTF-8, and it has no four-byte
    /// sequences. Returns the string and whether it was read exactly: when it was not, the bytes
    /// that are not UTF-8 are replaced by U+FFFD, and a four-byte sequence, which `writeUTF`
    /// never writes, makes the text another string than the one `readUTF` would refuse.
    pub fn utf(&mut self) -> Option<(String, bool)> {
        let length = usize::from(self.unsigned_short()?);
        let bytes = self.take(length)?;
        Some(match std::str::from_utf8(bytes) {
            Ok(text) => (text.to_string(), text.chars().all(|character| u32::from(character) <= 0xffff)),
            Err(_) => (String::from_utf8_lossy(bytes).into_owned(), false),
        })
    }
}

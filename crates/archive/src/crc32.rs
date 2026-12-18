/// The CRC-32 of ISO 3309 and ITU-T V.42 (reflected polynomial `0xEDB88320`), as ZIP (APPNOTE
/// 4.4.7) and gzip (RFC 1952, section 8) use it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CRC32 {
    state: u32,
}

impl Default for CRC32 {
    fn default() -> CRC32 {
        CRC32::new()
    }
}

impl CRC32 {
    pub const POLYNOMIAL: u32 = 0xEDB8_8320;
    const TABLE: [u32; 256] = CRC32::table();

    const fn table() -> [u32; 256] {
        let mut table = [0u32; 256];
        let mut index = 0;
        while index < 256 {
            let mut value = index as u32;
            let mut bit = 0;
            while bit < 8 {
                value = if value & 1 != 0 { (value >> 1) ^ CRC32::POLYNOMIAL } else { value >> 1 };
                bit += 1;
            }
            table[index] = value;
            index += 1;
        }
        table
    }

    pub fn new() -> CRC32 {
        CRC32 { state: 0xFFFF_FFFF }
    }

    pub fn update(&mut self, data: &[u8]) {
        let mut state = self.state;
        for &byte in data {
            state = CRC32::TABLE[((state ^ u32::from(byte)) & 0xFF) as usize] ^ (state >> 8);
        }
        self.state = state;
    }

    pub fn value(&self) -> u32 {
        self.state ^ 0xFFFF_FFFF
    }

    /// The CRC-32 of `data`.
    pub fn of(data: &[u8]) -> u32 {
        let mut crc = CRC32::new();
        crc.update(data);
        crc.value()
    }
}

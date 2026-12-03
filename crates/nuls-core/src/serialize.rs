use crate::error::{CoreError, Result};

pub trait NulsEncode {
    fn encode(&self, out: &mut Vec<u8>);

    fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode(&mut out);
        out
    }
}

pub trait NulsDecode: Sized {
    fn decode(reader: &mut NulsReader<'_>) -> Result<Self>;
}

#[derive(Debug, Clone)]
pub struct NulsReader<'a> {
    input: &'a [u8],
    cursor: usize,
}

impl<'a> NulsReader<'a> {
    pub const fn new(input: &'a [u8]) -> Self {
        Self { input, cursor: 0 }
    }

    pub fn is_finished(&self) -> bool {
        self.cursor == self.input.len()
    }

    /// Returns the next byte without consuming it. This is used only for
    /// backwards-compatible, explicitly tagged optional tails.
    pub fn peek_u8(&self) -> Option<u8> {
        self.input.get(self.cursor).copied()
    }

    pub fn read_u8(&mut self) -> Result<u8> {
        Ok(self.read_array::<1>()?[0])
    }

    pub fn read_u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.read_array()?))
    }

    pub fn read_u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.read_array()?))
    }

    pub fn read_u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.read_array()?))
    }

    pub fn read_u128(&mut self) -> Result<u128> {
        let bytes = self.read_array::<32>()?;
        let mut high = [0u8; 16];
        high.copy_from_slice(&bytes[..16]);
        if u128::from_be_bytes(high) != 0 {
            return Err(CoreError::AmountOverflow);
        }

        let mut low = [0u8; 16];
        low.copy_from_slice(&bytes[16..]);
        Ok(u128::from_be_bytes(low))
    }

    pub fn read_var_u64(&mut self) -> Result<u64> {
        let first = self.read_u8()?;
        match first {
            0x00..=0xfc => Ok(first as u64),
            0xfd => {
                let value = self.read_u16()? as u64;
                if value < 0xfd {
                    return Err(CoreError::NonCanonicalVarInt);
                }
                Ok(value)
            }
            0xfe => {
                let value = u32::from_le_bytes(self.read_array()?) as u64;
                if value <= u16::MAX as u64 {
                    return Err(CoreError::NonCanonicalVarInt);
                }
                Ok(value)
            }
            0xff => {
                let value = self.read_u64()?;
                if value <= u32::MAX as u64 {
                    return Err(CoreError::NonCanonicalVarInt);
                }
                Ok(value)
            }
        }
    }

    pub fn read_var_bytes(&mut self, max_len: usize) -> Result<Vec<u8>> {
        let len = self.read_var_u64()? as usize;
        if len > max_len {
            return Err(CoreError::LengthLimitExceeded {
                actual: len,
                max: max_len,
            });
        }
        Ok(self.read_slice(len)?.to_vec())
    }

    pub fn read_array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let slice = self.read_slice(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .cursor
            .checked_add(len)
            .ok_or(CoreError::UnexpectedEof)?;
        let slice = self
            .input
            .get(self.cursor..end)
            .ok_or(CoreError::UnexpectedEof)?;
        self.cursor = end;
        Ok(slice)
    }
}

pub fn write_u8(out: &mut Vec<u8>, value: u8) {
    out.push(value);
}

pub fn write_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

pub fn write_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

pub fn write_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

pub fn write_u128(out: &mut Vec<u8>, value: u128) {
    out.extend_from_slice(&[0u8; 16]);
    out.extend_from_slice(&value.to_be_bytes());
}

pub fn write_var_u64(out: &mut Vec<u8>, value: u64) {
    match value {
        0x00..=0xfc => out.push(value as u8),
        0xfd..=0xffff => {
            out.push(0xfd);
            out.extend_from_slice(&(value as u16).to_le_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(0xfe);
            out.extend_from_slice(&(value as u32).to_le_bytes());
        }
        _ => {
            out.push(0xff);
            out.extend_from_slice(&value.to_le_bytes());
        }
    }
}

pub fn write_var_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    write_var_u64(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

impl NulsEncode for u8 {
    fn encode(&self, out: &mut Vec<u8>) {
        write_u8(out, *self);
    }
}

impl NulsDecode for u8 {
    fn decode(reader: &mut NulsReader<'_>) -> Result<Self> {
        reader.read_u8()
    }
}

impl NulsEncode for u16 {
    fn encode(&self, out: &mut Vec<u8>) {
        write_u16(out, *self);
    }
}

impl NulsDecode for u16 {
    fn decode(reader: &mut NulsReader<'_>) -> Result<Self> {
        reader.read_u16()
    }
}

impl NulsEncode for u32 {
    fn encode(&self, out: &mut Vec<u8>) {
        write_u32(out, *self);
    }
}

impl NulsDecode for u32 {
    fn decode(reader: &mut NulsReader<'_>) -> Result<Self> {
        reader.read_u32()
    }
}

impl NulsEncode for u64 {
    fn encode(&self, out: &mut Vec<u8>) {
        write_u64(out, *self);
    }
}

impl NulsDecode for u64 {
    fn decode(reader: &mut NulsReader<'_>) -> Result<Self> {
        reader.read_u64()
    }
}

impl NulsEncode for u128 {
    fn encode(&self, out: &mut Vec<u8>) {
        write_u128(out, *self);
    }
}

impl NulsDecode for u128 {
    fn decode(reader: &mut NulsReader<'_>) -> Result<Self> {
        reader.read_u128()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_round_trips_boundary_values() {
        for value in [0, 1, 252, 253, 65_535, 65_536, u32::MAX as u64, u64::MAX] {
            let mut bytes = Vec::new();
            write_var_u64(&mut bytes, value);
            assert_eq!(NulsReader::new(&bytes).read_var_u64().unwrap(), value);
        }
    }

    #[test]
    fn varint_rejects_non_canonical_encodings() {
        assert_eq!(
            NulsReader::new(&[0xfd, 0xfc, 0x00])
                .read_var_u64()
                .unwrap_err(),
            CoreError::NonCanonicalVarInt
        );
        assert_eq!(
            NulsReader::new(&[0xfe, 0xff, 0xff, 0x00, 0x00])
                .read_var_u64()
                .unwrap_err(),
            CoreError::NonCanonicalVarInt
        );
    }

    #[test]
    fn primitive_integer_encoding_matches_protocol_byte_order() {
        let mut bytes = Vec::new();
        0x1234u16.encode(&mut bytes);
        0x0102_0304u32.encode(&mut bytes);
        0x0102_0304_0506_0708u64.encode(&mut bytes);
        0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10u128.encode(&mut bytes);

        assert_eq!(&bytes[..2], &[0x34, 0x12]);
        assert_eq!(&bytes[2..6], &[0x04, 0x03, 0x02, 0x01]);
        assert_eq!(
            &bytes[6..14],
            &[0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01]
        );
        assert_eq!(&bytes[14..30], &[0u8; 16]);
        assert_eq!(
            &bytes[30..46],
            &[
                0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
                0x0f, 0x10
            ]
        );

        let mut reader = NulsReader::new(&bytes);
        assert_eq!(u16::decode(&mut reader).unwrap(), 0x1234);
        assert_eq!(u32::decode(&mut reader).unwrap(), 0x0102_0304);
        assert_eq!(u64::decode(&mut reader).unwrap(), 0x0102_0304_0506_0708);
        assert_eq!(
            u128::decode(&mut reader).unwrap(),
            0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10
        );
        assert!(reader.is_finished());
    }

    #[test]
    fn u128_decode_rejects_values_outside_u128_range() {
        let mut bytes = [0u8; 32];
        bytes[15] = 1;

        assert_eq!(
            NulsReader::new(&bytes).read_u128().unwrap_err(),
            CoreError::AmountOverflow
        );
    }
}

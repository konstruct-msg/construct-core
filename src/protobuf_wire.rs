//! Schema-independent protobuf field scanning and varint encoding.

/// Bytes that do not form a valid field in the supported protobuf wire types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("malformed")]
pub(crate) struct Malformed;

/// One field as it appears on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Value<'a> {
    Varint(u64),
    Fixed64,
    Bytes(&'a [u8]),
    Fixed32,
}

/// A varint at `buf[*pos..]`, advancing `pos`. `None` when the buffer ends first; an error for a
/// varint longer than ten bytes.
pub(crate) fn read_varint(buf: &[u8], pos: &mut usize) -> Result<Option<u64>, Malformed> {
    let mut value = 0u64;
    for i in 0..10 {
        let Some(&byte) = buf.get(*pos + i) else {
            return Ok(None);
        };
        if i == 9 && byte > 1 {
            return Err(Malformed);
        }
        value |= u64::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            *pos += i + 1;
            return Ok(Some(value));
        }
    }
    Err(Malformed)
}

/// The fields of a complete message, in wire order.
pub(crate) fn fields(buf: &[u8]) -> Fields<'_> {
    Fields { buf, pos: 0 }
}

pub(crate) struct Fields<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Iterator for Fields<'a> {
    type Item = Result<(u32, Value<'a>), Malformed>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.pos >= self.buf.len() {
            return None;
        }
        Some(self.field())
    }
}

impl<'a> Fields<'a> {
    fn field(&mut self) -> Result<(u32, Value<'a>), Malformed> {
        let key = read_varint(self.buf, &mut self.pos)?.ok_or(Malformed)?;
        let number = u32::try_from(key >> 3).map_err(|_| Malformed)?;
        if number == 0 {
            return Err(Malformed);
        }
        let value = match key & 7 {
            0 => Value::Varint(read_varint(self.buf, &mut self.pos)?.ok_or(Malformed)?),
            1 => {
                self.skip(8)?;
                Value::Fixed64
            }
            2 => {
                let len = read_varint(self.buf, &mut self.pos)?.ok_or(Malformed)?;
                let len = usize::try_from(len).map_err(|_| Malformed)?;
                let start = self.pos;
                self.skip(len)?;
                Value::Bytes(&self.buf[start..self.pos])
            }
            5 => {
                self.skip(4)?;
                Value::Fixed32
            }
            // Groups (3, 4) are proto2 and absent from every schema here; 6 and 7 do not exist.
            _ => return Err(Malformed),
        };
        Ok((number, value))
    }

    fn skip(&mut self, n: usize) -> Result<(), Malformed> {
        let end = self.pos.checked_add(n).ok_or(Malformed)?;
        if end > self.buf.len() {
            return Err(Malformed);
        }
        self.pos = end;
        Ok(())
    }
}

/// A single-byte protobuf tag for small field numbers and their wire types.
pub(crate) const fn tag(number: u8, wire_type: u8) -> u8 {
    (number << 3) | wire_type
}

pub(crate) fn write_varint(mut value: u64, out: &mut Vec<u8>) {
    while value >= 0x80 {
        out.push((value as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

/// Writes a proto3 message field by field: an empty or zero field is left out, as proto3 does.
#[derive(Default)]
pub(crate) struct FieldWriter {
    pub(crate) out: Vec<u8>,
}

impl FieldWriter {
    fn key(&mut self, number: u32, wire_type: u8) {
        write_varint(u64::from(number) << 3 | u64::from(wire_type), &mut self.out);
    }

    /// The key and the length of a bytes field whose content the caller writes itself.
    pub(crate) fn bytes_head(&mut self, number: u32, len: u64) {
        self.key(number, 2);
        write_varint(len, &mut self.out);
    }

    /// A bytes field written even when empty: a set oneof case, a nested message.
    pub(crate) fn always_bytes(&mut self, number: u32, b: &[u8]) {
        self.bytes_head(number, b.len() as u64);
        self.out.extend_from_slice(b);
    }

    pub(crate) fn bytes(&mut self, number: u32, b: &[u8]) {
        if !b.is_empty() {
            self.always_bytes(number, b);
        }
    }

    pub(crate) fn varint(&mut self, number: u32, v: u64) {
        if v != 0 {
            self.key(number, 0);
            write_varint(v, &mut self.out);
        }
    }

    pub(crate) fn int(&mut self, number: u32, v: i64) {
        self.varint(number, v as u64);
    }

    pub(crate) fn bool(&mut self, number: u32, v: bool) {
        self.varint(number, u64::from(v));
    }
}

/// One field, for tests that build a message by hand.
#[cfg(test)]
pub(crate) fn bytes_field(number: u32, b: &[u8]) -> Vec<u8> {
    let mut w = FieldWriter::default();
    w.always_bytes(number, b);
    w.out
}

#[cfg(test)]
pub(crate) fn varint_field(number: u32, v: u64) -> Vec<u8> {
    let mut w = FieldWriter::default();
    w.varint(number, v);
    w.out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A negative int64 is its two's complement in ten bytes, as protobuf writes it.
    ///
    /// Mutation: `v.unsigned_abs()` in `int`.
    #[test]
    fn a_negative_int_is_twos_complement() {
        let mut w = FieldWriter::default();
        w.int(1, -1);
        let mut expected = vec![0x08];
        expected.extend_from_slice(&[0xff; 9]);
        expected.push(0x01);
        assert_eq!(w.out, expected);
    }
}

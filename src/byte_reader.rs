//! Reading a byte layout field by field, for the formats that are not protobuf or MessagePack: the
//! message on the wire, an invite, the history frames. Each format adds only its own fields and
//! turns `CutShort` into its own error.

/// A read past the end of the bytes, whose whole length is inside.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CutShort(pub usize);

pub(crate) struct ByteReader<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> ByteReader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, at: 0 }
    }

    pub fn take(&mut self, n: usize) -> Result<&'a [u8], CutShort> {
        let (taken, _) = self.data[self.at..]
            .split_at_checked(n)
            .ok_or(CutShort(self.data.len()))?;
        self.at += n;
        Ok(taken)
    }

    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], CutShort> {
        let mut out = [0; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    pub fn u8(&mut self) -> Result<u8, CutShort> {
        self.array().map(|[byte]| byte)
    }

    /// Everything not read yet.
    pub fn rest(self) -> &'a [u8] {
        &self.data[self.at..]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fields_come_in_order_and_a_read_past_the_end_takes_nothing() {
        let mut r = ByteReader::new(&[1, 2, 3, 4, 5]);
        assert_eq!(r.u8(), Ok(1));
        assert_eq!(r.array(), Ok([2, 3]));
        assert_eq!(r.take(3), Err(CutShort(5)));
        assert_eq!(r.take(usize::MAX), Err(CutShort(5)), "no overflow");
        assert_eq!(r.rest(), [4, 5]);
    }
}

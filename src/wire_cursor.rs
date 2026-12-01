//! Slice decoding for Bitcoin Cash wire payloads. Callers own resource limits and errors.

use std::marker::PhantomData;

pub(crate) trait SliceError {
    fn truncated() -> Self;
    fn noncanonical_compact_size() -> Self;
}

pub(crate) struct SliceCursor<'a, E> {
    rest: &'a [u8],
    error: PhantomData<fn() -> E>,
}

impl<'a, E: SliceError> SliceCursor<'a, E> {
    pub(crate) fn new(rest: &'a [u8]) -> Self {
        Self {
            rest,
            error: PhantomData,
        }
    }

    pub(crate) fn tail(&self) -> &'a [u8] {
        self.rest
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.tail().is_empty()
    }

    pub(crate) fn take(&mut self, length: usize) -> Result<&'a [u8], E> {
        let (field, rest) = self
            .rest
            .split_at_checked(length)
            .ok_or_else(E::truncated)?;
        self.rest = rest;
        Ok(field)
    }

    pub(crate) fn byte(&mut self) -> Result<u8, E> {
        Ok(self.take(1)?[0])
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], E> {
        Ok(self.take(N)?.try_into().expect("fixed cursor field width"))
    }

    pub(crate) fn compact_size(&mut self) -> Result<u64, E> {
        let (value, minimum) = match self.byte()? {
            0xfd => (u64::from(u16::from_le_bytes(self.array()?)), 0xfd),
            0xfe => (u64::from(u32::from_le_bytes(self.array()?)), 0x1_0000),
            0xff => (u64::from_le_bytes(self.array()?), 0x1_0000_0000),
            byte => return Ok(u64::from(byte)),
        };
        if value < minimum {
            return Err(E::noncanonical_compact_size());
        }
        Ok(value)
    }
}

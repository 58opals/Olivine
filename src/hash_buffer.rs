//! Block buffering for hashes with a trailing encoded message length.

pub(crate) struct BlockBuffer<const N: usize> {
    block: [u8; N],
    used: usize,
}

impl<const N: usize> BlockBuffer<N> {
    pub(crate) const fn new() -> Self {
        Self {
            block: [0; N],
            used: 0,
        }
    }

    pub(crate) fn update(&mut self, mut bytes: &[u8], mut compress: impl FnMut(&[u8; N])) {
        if self.used != 0 {
            let count = bytes.len().min(N - self.used);
            let end = self.used + count;
            self.block[self.used..end].copy_from_slice(&bytes[..count]);
            self.used = end;
            bytes = &bytes[count..];
            if self.used < N {
                return;
            }
            compress(&self.block);
            self.used = 0;
        }

        let (blocks, remainder) = bytes.as_chunks::<N>();
        for block in blocks {
            compress(block);
        }
        self.block[..remainder.len()].copy_from_slice(remainder);
        self.used = remainder.len();
    }

    /// Pad the final block with a marker, zeros and the caller's encoded length.
    pub(crate) fn finish(mut self, length: &[u8], mut compress: impl FnMut(&[u8; N])) {
        let length_start = N - length.len();
        self.block[self.used] = 0x80;
        self.block[self.used + 1..].fill(0);
        if self.used >= length_start {
            compress(&self.block);
            self.block.fill(0);
        }
        self.block[length_start..].copy_from_slice(length);
        compress(&self.block);
    }
}

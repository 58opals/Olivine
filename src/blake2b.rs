//! Sequential BLAKE2b with configurable digest length and optional key (RFC 7693).

use std::{error::Error, fmt};

const IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

const SIGMA: [[usize; 16]; 12] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParameterError {
    DigestLength,
    KeyLength,
}

impl fmt::Display for ParameterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::DigestLength => "BLAKE2b digest length must be 1 through 64 bytes",
            Self::KeyLength => "BLAKE2b key must be at most 64 bytes",
        })
    }
}

impl Error for ParameterError {}

pub struct Blake2b {
    state: [u64; 8],
    buffer: [u8; 128],
    buffered: usize,
    counter: u128,
    output_length: usize,
}

impl Blake2b {
    /// Construct the sequential, unsalted, unpersonalized BLAKE2b profile.
    /// An empty key selects unkeyed hashing. Digest length is a hash parameter,
    /// so a shorter digest is not a truncation of BLAKE2b-512.
    pub fn new(output_length: usize, key: &[u8]) -> Result<Self, ParameterError> {
        if !(1..=64).contains(&output_length) {
            return Err(ParameterError::DigestLength);
        }
        if key.len() > 64 {
            return Err(ParameterError::KeyLength);
        }
        let mut state = IV;
        state[0] ^= 0x0101_0000 | ((key.len() as u64) << 8) | output_length as u64;
        let mut engine = Self {
            state,
            buffer: [0; 128],
            buffered: 0,
            counter: 0,
            output_length,
        };
        if !key.is_empty() {
            engine.buffer[..key.len()].copy_from_slice(key);
            engine.buffered = 128;
        }
        Ok(engine)
    }

    /// Append bytes, retaining the final block until finalization. Panics if
    /// the total byte counter would exceed BLAKE2b's 128-bit representation.
    pub fn update(&mut self, mut bytes: &[u8]) {
        self.counter
            .checked_add(self.buffered as u128)
            .and_then(|length| length.checked_add(bytes.len() as u128))
            .expect("BLAKE2b message length exceeds its 128-bit byte counter");
        if self.buffered != 0 {
            let available = 128 - self.buffered;
            if bytes.len() <= available {
                self.buffer[self.buffered..self.buffered + bytes.len()].copy_from_slice(bytes);
                self.buffered += bytes.len();
                return;
            }
            self.buffer[self.buffered..].copy_from_slice(&bytes[..available]);
            self.counter += 128;
            compress(&mut self.state, &self.buffer, self.counter, false);
            self.buffered = 0;
            bytes = &bytes[available..];
        }
        while bytes.len() > 128 {
            let block: &[u8; 128] = bytes[..128].try_into().unwrap();
            self.counter += 128;
            compress(&mut self.state, block, self.counter, false);
            bytes = &bytes[128..];
        }
        self.buffer[..bytes.len()].copy_from_slice(bytes);
        self.buffered = bytes.len();
    }

    /// Return exactly the digest length selected at construction.
    pub fn finalize(mut self) -> Vec<u8> {
        self.counter += self.buffered as u128;
        self.buffer[self.buffered..].fill(0);
        compress(&mut self.state, &self.buffer, self.counter, true);
        let mut digest = [0; 64];
        for (bytes, word) in digest.as_chunks_mut::<8>().0.iter_mut().zip(self.state) {
            bytes.copy_from_slice(&word.to_le_bytes());
        }
        digest[..self.output_length].to_vec()
    }
}

pub fn blake2b(bytes: &[u8], output_length: usize, key: &[u8]) -> Result<Vec<u8>, ParameterError> {
    let mut engine = Blake2b::new(output_length, key)?;
    engine.update(bytes);
    Ok(engine.finalize())
}

fn compress(state: &mut [u64; 8], block: &[u8; 128], counter: u128, last: bool) {
    let message = std::array::from_fn::<_, 16, _>(|i| {
        u64::from_le_bytes(block[i * 8..i * 8 + 8].try_into().unwrap())
    });
    let mut v = [0; 16];
    v[..8].copy_from_slice(state);
    v[8..].copy_from_slice(&IV);
    v[12] ^= counter as u64;
    v[13] ^= (counter >> 64) as u64;
    if last {
        v[14] = !v[14];
    }
    for s in SIGMA {
        mix(&mut v, [0, 4, 8, 12], message[s[0]], message[s[1]]);
        mix(&mut v, [1, 5, 9, 13], message[s[2]], message[s[3]]);
        mix(&mut v, [2, 6, 10, 14], message[s[4]], message[s[5]]);
        mix(&mut v, [3, 7, 11, 15], message[s[6]], message[s[7]]);
        mix(&mut v, [0, 5, 10, 15], message[s[8]], message[s[9]]);
        mix(&mut v, [1, 6, 11, 12], message[s[10]], message[s[11]]);
        mix(&mut v, [2, 7, 8, 13], message[s[12]], message[s[13]]);
        mix(&mut v, [3, 4, 9, 14], message[s[14]], message[s[15]]);
    }
    for i in 0..8 {
        state[i] ^= v[i] ^ v[i + 8];
    }
}

fn mix(v: &mut [u64; 16], indices: [usize; 4], x: u64, y: u64) {
    let [a, b, c, d] = indices;
    let (mut va, mut vb, mut vc, mut vd) = (v[a], v[b], v[c], v[d]);
    va = va.wrapping_add(vb).wrapping_add(x);
    vd = (vd ^ va).rotate_right(32);
    vc = vc.wrapping_add(vd);
    vb = (vb ^ vc).rotate_right(24);
    va = va.wrapping_add(vb).wrapping_add(y);
    vd = (vd ^ va).rotate_right(16);
    vc = vc.wrapping_add(vd);
    vb = (vb ^ vc).rotate_right(63);
    (v[a], v[b], v[c], v[d]) = (va, vb, vc, vd);
}

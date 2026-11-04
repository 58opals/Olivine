//! ChaCha20-Poly1305 (RFC 8439) and XChaCha20-Poly1305 (CFRG draft 03).
//!
//! `seal` appends a complete 16-byte tag. `open` verifies that tag before
//! allocating or releasing plaintext. These primitives do not create nonces;
//! callers must enforce the selected key/nonce-generation contract.

use std::{error::Error as StdError, fmt};

const MAX_TEXT_LENGTH: u64 = u32::MAX as u64 * 64;
const LIMB_MASK: u64 = (1 << 26) - 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Length,
    Authentication,
    Allocation,
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Length => "ChaCha20-Poly1305 input exceeds its counter or length bound",
            Self::Authentication => "ChaCha20-Poly1305 authentication failed",
            Self::Allocation => "ChaCha20-Poly1305 output allocation failed",
        })
    }
}

impl StdError for Error {}

pub fn seal(
    key: &[u8; 32],
    nonce: &[u8; 24],
    associated_data: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, Error> {
    let (subkey, short_nonce) = xchacha_key_nonce(key, nonce);
    chacha20poly1305_seal(&subkey, &short_nonce, associated_data, plaintext)
}

pub fn open(
    key: &[u8; 32],
    nonce: &[u8; 24],
    associated_data: &[u8],
    sealed: &[u8],
) -> Result<Vec<u8>, Error> {
    let (subkey, short_nonce) = xchacha_key_nonce(key, nonce);
    chacha20poly1305_open(&subkey, &short_nonce, associated_data, sealed)
}

/// RFC 8439 AEAD with a 96-bit nonce, returning ciphertext followed by tag.
pub fn chacha20poly1305_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    associated_data: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, Error> {
    check_length(plaintext.len() as u64)?;
    let length = plaintext.len().checked_add(16).ok_or(Error::Length)?;
    let mut output = Vec::new();
    output
        .try_reserve_exact(length)
        .map_err(|_| Error::Allocation)?;
    output.resize(plaintext.len(), 0);
    xor_message(key, nonce, plaintext, &mut output);
    let tag = authentication_tag(key, nonce, associated_data, &output);
    output.extend_from_slice(&tag);
    Ok(output)
}

/// Authenticate the complete tag before producing any plaintext buffer.
pub fn chacha20poly1305_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    associated_data: &[u8],
    sealed: &[u8],
) -> Result<Vec<u8>, Error> {
    let length = sealed.len().checked_sub(16).ok_or(Error::Authentication)?;
    check_length(length as u64)?;
    let (ciphertext, tag) = sealed.split_at(length);
    let expected = authentication_tag(key, nonce, associated_data, ciphertext);
    let difference = tag
        .iter()
        .zip(expected)
        .fold(0_u8, |difference, (actual, expected)| {
            difference | (*actual ^ expected)
        });
    if difference != 0 {
        return Err(Error::Authentication);
    }
    let mut output = Vec::new();
    output
        .try_reserve_exact(length)
        .map_err(|_| Error::Allocation)?;
    output.resize(length, 0);
    xor_message(key, nonce, ciphertext, &mut output);
    Ok(output)
}

/// HChaCha20's 256-bit subkey, without the ChaCha block feed-forward addition.
pub fn hchacha20(key: &[u8; 32], nonce: &[u8; 16]) -> [u8; 32] {
    let mut state = key_state(key);
    for (word, bytes) in state[12..].iter_mut().zip(nonce.as_chunks::<4>().0) {
        *word = u32::from_le_bytes(*bytes);
    }
    rounds(&mut state);
    let mut output = [0; 32];
    for (bytes, index) in output
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip([0, 1, 2, 3, 12, 13, 14, 15])
    {
        bytes.copy_from_slice(&state[index].to_le_bytes());
    }
    output
}

fn xchacha_key_nonce(key: &[u8; 32], nonce: &[u8; 24]) -> ([u8; 32], [u8; 12]) {
    let subkey = hchacha20(key, nonce[..16].try_into().unwrap());
    let mut short_nonce = [0; 12];
    short_nonce[4..].copy_from_slice(&nonce[16..]);
    (subkey, short_nonce)
}

fn check_length(length: u64) -> Result<(), Error> {
    if length > MAX_TEXT_LENGTH {
        return Err(Error::Length);
    }
    Ok(())
}

fn xor_message(key: &[u8; 32], nonce: &[u8; 12], input: &[u8], output: &mut [u8]) {
    for (index, (source, target)) in input.chunks(64).zip(output.chunks_mut(64)).enumerate() {
        // check_length reserves counter 0 for the one-time Poly1305 key and
        // ensures the message uses counters 1 through u32::MAX without wrap.
        let stream = block(key, nonce, 1 + index as u32);
        for ((target, source), key_byte) in target.iter_mut().zip(source).zip(stream) {
            *target = *source ^ key_byte;
        }
    }
}

fn key_state(key: &[u8; 32]) -> [u32; 16] {
    let mut state = [0; 16];
    state[..4].copy_from_slice(&[0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]);
    for (word, bytes) in state[4..12].iter_mut().zip(key.as_chunks::<4>().0) {
        *word = u32::from_le_bytes(*bytes);
    }
    state
}

fn block(key: &[u8; 32], nonce: &[u8; 12], counter: u32) -> [u8; 64] {
    let mut initial = key_state(key);
    initial[12] = counter;
    for (word, bytes) in initial[13..].iter_mut().zip(nonce.as_chunks::<4>().0) {
        *word = u32::from_le_bytes(*bytes);
    }
    let mut state = initial;
    rounds(&mut state);
    let mut output = [0; 64];
    for ((bytes, word), original) in output
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip(state)
        .zip(initial)
    {
        bytes.copy_from_slice(&word.wrapping_add(original).to_le_bytes());
    }
    output
}

fn rounds(state: &mut [u32; 16]) {
    for _ in 0..10 {
        for [a, b, c, d] in [
            [0, 4, 8, 12],
            [1, 5, 9, 13],
            [2, 6, 10, 14],
            [3, 7, 11, 15],
            [0, 5, 10, 15],
            [1, 6, 11, 12],
            [2, 7, 8, 13],
            [3, 4, 9, 14],
        ] {
            let (mut va, mut vb, mut vc, mut vd) = (state[a], state[b], state[c], state[d]);
            va = va.wrapping_add(vb);
            vd = (vd ^ va).rotate_left(16);
            vc = vc.wrapping_add(vd);
            vb = (vb ^ vc).rotate_left(12);
            va = va.wrapping_add(vb);
            vd = (vd ^ va).rotate_left(8);
            vc = vc.wrapping_add(vd);
            vb = (vb ^ vc).rotate_left(7);
            (state[a], state[b], state[c], state[d]) = (va, vb, vc, vd);
        }
    }
}

fn authentication_tag(
    key: &[u8; 32],
    nonce: &[u8; 12],
    associated_data: &[u8],
    ciphertext: &[u8],
) -> [u8; 16] {
    let first = block(key, nonce, 0);
    let mut mac = Poly1305::new(first[..32].try_into().unwrap());
    for data in [associated_data, ciphertext] {
        for bytes in data.as_chunks::<16>().0 {
            mac.process(bytes);
        }
        let remainder = data.len() % 16;
        if remainder != 0 {
            let mut padded = [0; 16];
            padded[..remainder].copy_from_slice(&data[data.len() - remainder..]);
            mac.process(&padded);
        }
    }
    let mut lengths = [0; 16];
    lengths[..8].copy_from_slice(&(associated_data.len() as u64).to_le_bytes());
    lengths[8..].copy_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    mac.process(&lengths);
    mac.finalize()
}

struct Poly1305 {
    r: [u64; 5],
    accumulator: [u64; 5],
    pad: u128,
}

impl Poly1305 {
    fn new(key: &[u8; 32]) -> Self {
        let clamped = u128::from_le_bytes(key[..16].try_into().unwrap())
            & 0x0fff_fffc_0fff_fffc_0fff_fffc_0fff_ffff;
        Self {
            r: std::array::from_fn(|index| ((clamped >> (26 * index)) as u64) & LIMB_MASK),
            accumulator: [0; 5],
            pad: u128::from_le_bytes(key[16..].try_into().unwrap()),
        }
    }

    fn process(&mut self, bytes: &[u8; 16]) {
        let value = u128::from_le_bytes(*bytes);
        for (index, word) in self.accumulator.iter_mut().enumerate() {
            *word += ((value >> (26 * index)) as u64) & LIMB_MASK;
        }
        self.accumulator[4] += 1 << 24;
        let [h0, h1, h2, h3, h4] = self.accumulator;
        let [r0, r1, r2, r3, r4] = self.r;
        let mut product = [
            h0 * r0 + 5 * (h1 * r4 + h2 * r3 + h3 * r2 + h4 * r1),
            h0 * r1 + h1 * r0 + 5 * (h2 * r4 + h3 * r3 + h4 * r2),
            h0 * r2 + h1 * r1 + h2 * r0 + 5 * (h3 * r4 + h4 * r3),
            h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + 5 * h4 * r4,
            h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0,
        ];
        for index in 0..4 {
            self.accumulator[index] = product[index] & LIMB_MASK;
            product[index + 1] += product[index] >> 26;
        }
        self.accumulator[4] = product[4] & LIMB_MASK;
        self.accumulator[0] += 5 * (product[4] >> 26);
        self.accumulator[1] += self.accumulator[0] >> 26;
        self.accumulator[0] &= LIMB_MASK;
    }

    fn finalize(mut self) -> [u8; 16] {
        let h = &mut self.accumulator;
        for index in 1..4 {
            h[index + 1] += h[index] >> 26;
            h[index] &= LIMB_MASK;
        }
        h[0] += 5 * (h[4] >> 26);
        h[4] &= LIMB_MASK;
        h[1] += h[0] >> 26;
        h[0] &= LIMB_MASK;

        // Compute h-p = h+5-2^130 and select it only without underflow.
        let mut reduced = [0; 5];
        reduced[0] = h[0] + 5;
        for index in 1..5 {
            reduced[index] = h[index] + (reduced[index - 1] >> 26);
            reduced[index - 1] &= LIMB_MASK;
        }
        reduced[4] = reduced[4].wrapping_sub(1 << 26);
        let mask = (reduced[4] >> 63).wrapping_sub(1);
        for (word, reduced) in h.iter_mut().zip(reduced) {
            *word = (*word & !mask) | (reduced & mask);
        }
        let value = h.iter().enumerate().fold(0_u128, |sum, (index, word)| {
            sum.wrapping_add((*word as u128) << (26 * index))
        });
        value.wrapping_add(self.pad).to_le_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_counter_bound_reserves_block_zero() {
        assert_eq!(check_length(0), Ok(()));
        assert_eq!(check_length(274_877_906_880), Ok(()));
        assert_eq!(check_length(274_877_906_881), Err(Error::Length));
    }

    #[test]
    fn poly1305_published_reduction_and_carry_edge_vectors() {
        fn hex(text: &str) -> Vec<u8> {
            assert!(text.len().is_multiple_of(2));
            (0..text.len())
                .step_by(2)
                .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
                .collect()
        }

        let mut count = 0;
        for line in include_str!("../tests/fixtures/poly1305-rfc8439.txt")
            .lines()
            .filter(|line| !line.starts_with('#'))
        {
            let columns: Vec<_> = line.split_ascii_whitespace().collect();
            assert_eq!(columns.len(), 4);
            let key = hex(columns[1]).try_into().unwrap();
            let message = hex(columns[2]);
            let (blocks, remainder) = message.as_chunks::<16>();
            assert!(remainder.is_empty());
            let mut mac = Poly1305::new(&key);
            for bytes in blocks {
                mac.process(bytes);
            }
            assert_eq!(
                mac.finalize().as_slice(),
                hex(columns[3]),
                "case {}",
                columns[0]
            );
            count += 1;
        }
        assert_eq!(count, 7);
    }
}

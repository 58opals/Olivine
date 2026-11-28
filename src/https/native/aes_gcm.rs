//! AES-128-GCM for TLS records, with a 96-bit nonce and a 128-bit tag.

use std::fmt;

const BLOCK_BYTES: usize = 16;
const TAG_BYTES: usize = 16;
const MAX_DATA: usize = 16 * 1024 + 256 - TAG_BYTES;
const MAX_AAD: usize = 256;

pub(super) fn seal(
    key: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Option<Vec<u8>> {
    if aad.len() > MAX_AAD || plaintext.len() > MAX_DATA {
        return None;
    }
    let cipher = Aes128::new(key);
    let mut output = Vec::new();
    output.try_reserve_exact(plaintext.len() + TAG_BYTES).ok()?;
    counter_xor(&cipher, nonce, plaintext, &mut output);
    output.extend_from_slice(&tag(&cipher, nonce, aad, &output).to_be_bytes());
    Some(output)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum OpenError {
    Length,
    Authentication,
    Allocation,
}

impl fmt::Display for OpenError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Length => "TLS AES-GCM record exceeds its length bounds",
            Self::Authentication => "TLS AES-GCM record authentication failed",
            Self::Allocation => "TLS AES-GCM record allocation failed",
        })
    }
}

impl std::error::Error for OpenError {}

pub(super) fn open(
    key: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    sealed: &[u8],
) -> Result<Vec<u8>, OpenError> {
    let (ciphertext, expected) = sealed
        .split_last_chunk::<TAG_BYTES>()
        .ok_or(OpenError::Authentication)?;
    let size = ciphertext.len();
    if aad.len() > MAX_AAD || size > MAX_DATA {
        return Err(OpenError::Length);
    }
    let cipher = Aes128::new(key);
    let provided = u128::from_be_bytes(*expected);
    let difference = tag(&cipher, nonce, aad, ciphertext) ^ provided;
    let combined = (difference as u64) | ((difference >> 64) as u64);
    if std::hint::black_box(combined) != 0 {
        return Err(OpenError::Authentication);
    }

    let mut plaintext = Vec::new();
    plaintext
        .try_reserve_exact(size)
        .map_err(|_| OpenError::Allocation)?;
    counter_xor(&cipher, nonce, ciphertext, &mut plaintext);
    Ok(plaintext)
}

fn counter(nonce: &[u8; 12], value: u32) -> [u8; BLOCK_BYTES] {
    let mut block = [0; BLOCK_BYTES];
    block[..nonce.len()].copy_from_slice(nonce);
    block[nonce.len()..].copy_from_slice(&value.to_be_bytes());
    block
}

fn counter_xor(cipher: &Aes128, nonce: &[u8; 12], input: &[u8], output: &mut Vec<u8>) {
    // With a 96-bit nonce, the initial counter is 1. GCTR starts at 2.
    // MAX_DATA keeps the counter far from exhaustion.
    for (index, block) in input.chunks(BLOCK_BYTES).enumerate() {
        let stream = cipher.encrypt(counter(nonce, 2 + index as u32));
        output.extend(block.iter().zip(stream).map(|(byte, mask)| byte ^ mask));
    }
}

fn tag(cipher: &Aes128, nonce: &[u8; 12], aad: &[u8], ciphertext: &[u8]) -> u128 {
    let key = u128::from_be_bytes(cipher.encrypt([0; BLOCK_BYTES]));
    let mut hash = 0;
    for bytes in [aad, ciphertext] {
        for chunk in bytes.chunks(BLOCK_BYTES) {
            let mut block = [0; BLOCK_BYTES];
            block[..chunk.len()].copy_from_slice(chunk);
            hash = ghash_product(hash ^ u128::from_be_bytes(block), key);
        }
    }
    let lengths = ((aad.len() as u128 * 8) << 64) | (ciphertext.len() as u128 * 8);
    let hashed = ghash_product(hash ^ lengths, key);
    hashed ^ u128::from_be_bytes(cipher.encrypt(counter(nonce, 1)))
}

// SP 800-38D uses the most significant input bit as the first coefficient.
fn ghash_product(mut left: u128, mut right: u128) -> u128 {
    const REDUCTION: u128 = 0xe1 << 120;
    let mut product = 0;
    for _ in 0..128 {
        product ^= right & 0_u128.wrapping_sub(left >> 127);
        right = (right >> 1) ^ (REDUCTION & 0_u128.wrapping_sub(right & 1));
        left <<= 1;
    }
    product
}

struct Aes128([u128; 11]);

impl Aes128 {
    fn new(key: &[u8; BLOCK_BYTES]) -> Self {
        let mut keys = [0; 11];
        keys[0] = u128::from_le_bytes(*key);
        let mut round_constant = 1_u128;
        for round in 1..keys.len() {
            let previous = keys[round - 1];
            let last_word = (previous >> 96) as u32;
            let rotated = last_word.rotate_right(8);
            let first = (substitute(u128::from(rotated)) & u128::from(u32::MAX)) ^ round_constant;
            let expanded = previous ^ first;
            // Each word folds in the word that precedes it.
            let prefix = expanded ^ (expanded << 32);
            keys[round] = prefix ^ (prefix << 64);
            round_constant = double_lanes(round_constant);
        }
        Self(keys)
    }

    fn encrypt(&self, block: [u8; BLOCK_BYTES]) -> [u8; BLOCK_BYTES] {
        let mut state = u128::from_le_bytes(block) ^ self.0[0];
        for &key in &self.0[1..10] {
            state = mix_columns(shift_rows(substitute(state))) ^ key;
        }
        (shift_rows(substitute(state)) ^ self.0[10]).to_le_bytes()
    }
}

impl Drop for Aes128 {
    fn drop(&mut self) {
        self.0.fill(0);
        std::hint::black_box(self.0.as_slice());
    }
}

const BYTE_ONES: u128 = u128::from_le_bytes([1; BLOCK_BYTES]);
const BYTE_LOW_BITS: u128 = u128::from_le_bytes([0x7f; BLOCK_BYTES]);

// Sixteen independent GF(2^8) lanes. The reduction polynomial is 0x11b.
fn double_lanes(value: u128) -> u128 {
    let reduction = (value >> 7) & BYTE_ONES;
    ((value & BYTE_LOW_BITS) << 1)
        ^ (reduction | (reduction << 1) | (reduction << 3) | (reduction << 4))
}

fn lane_product(mut left: u128, mut right: u128) -> u128 {
    let mut product = 0;
    for _ in 0..8 {
        let bit = right & BYTE_ONES;
        // Multiplying each 0/1 lane by 255 makes an independent byte mask.
        product ^= left & (bit << 8).wrapping_sub(bit);
        left = double_lanes(left);
        right = (right >> 1) & BYTE_LOW_BITS;
    }
    product
}

fn lane_rotate(value: u128, bits: u32) -> u128 {
    let low = u128::from_le_bytes([u8::MAX >> bits; BLOCK_BYTES]);
    ((value & low) << bits) | ((value & !low) >> (8 - bits))
}

// Invert each byte with the fixed exponent 254, then apply the AES affine map.
// This uses the same arithmetic and memory access for every byte value.
fn substitute(bytes: u128) -> u128 {
    let power_2 = lane_product(bytes, bytes);
    let power_3 = lane_product(power_2, bytes);
    let power_6 = lane_product(power_3, power_3);
    let power_12 = lane_product(power_6, power_6);
    let power_15 = lane_product(power_12, power_3);
    let power_30 = lane_product(power_15, power_15);
    let power_60 = lane_product(power_30, power_30);
    let power_120 = lane_product(power_60, power_60);
    let power_240 = lane_product(power_120, power_120);
    let power_252 = lane_product(power_240, power_12);
    let inverse = lane_product(power_252, power_2);
    inverse
        ^ lane_rotate(inverse, 1)
        ^ lane_rotate(inverse, 2)
        ^ lane_rotate(inverse, 3)
        ^ lane_rotate(inverse, 4)
        ^ u128::from_le_bytes([0x63; BLOCK_BYTES])
}

fn shift_rows(state: u128) -> u128 {
    let state = state.to_le_bytes();
    let mut output = [0; BLOCK_BYTES];
    for column in 0..4 {
        for row in 0..4 {
            output[4 * column + row] = state[4 * ((column + row) % 4) + row];
        }
    }
    u128::from_le_bytes(output)
}

fn rotate_column(state: u128) -> u128 {
    const FIRST_BYTES: u128 = 0x0000_00ff_0000_00ff_0000_00ff_0000_00ff;
    ((state & !FIRST_BYTES) >> 8) | ((state & FIRST_BYTES) << 24)
}

fn mix_columns(state: u128) -> u128 {
    let next = rotate_column(state);
    let opposite = rotate_column(next);
    let last = rotate_column(opposite);
    let column_sum = state ^ next ^ opposite ^ last;
    state ^ column_sum ^ double_lanes(state ^ next)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(hex: &str) -> Vec<u8> {
        let (pairs, trailing) = hex.as_bytes().as_chunks::<2>();
        assert!(trailing.is_empty());
        pairs
            .iter()
            .map(|row| u8::from_str_radix(std::str::from_utf8(row).unwrap(), 16).unwrap())
            .collect()
    }

    fn fixed<const N: usize>(hex: &str) -> [u8; N] {
        bytes(hex).try_into().unwrap()
    }

    #[test]
    fn fips_197_aes128_known_answer() {
        let key = fixed("000102030405060708090a0b0c0d0e0f");
        let input = fixed("00112233445566778899aabbccddeeff");
        assert_eq!(
            Aes128::new(&key).encrypt(input),
            fixed("69c4e0d86a7b0430d8cdb78070b4c55a")
        );
    }

    #[test]
    fn nist_gcm_aes128_empty_and_partial_blocks() {
        // NIST AES-GCM examples 1 and 5.
        let key = fixed("feffe9928665731c6d6a8f9467308308");
        let nonce = fixed("cafebabefacedbaddecaf888");
        let empty_tag = bytes("3247184b3c4f69a44dbcd22887bbb418");
        assert_eq!(seal(&key, &nonce, &[], &[]), Some(empty_tag.clone()));
        assert_eq!(open(&key, &nonce, &[], &empty_tag), Ok(Vec::new()));

        let aad = bytes("3ad77bb40d7a3660a89ecaf32466ef97f5d3d585");
        let plaintext = bytes(concat!(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72",
            "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39"
        ));
        let expected = bytes(concat!(
            "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e",
            "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
            "f07c2528eea2fca1211f905e1b6a881b"
        ));
        assert_eq!(seal(&key, &nonce, &aad, &plaintext), Some(expected.clone()));
        assert_eq!(open(&key, &nonce, &aad, &expected), Ok(plaintext));
    }

    #[test]
    fn rfc_8448_record_authenticates_header_ciphertext_and_tag() {
        // The first client application record in section 3 uses sequence zero.
        let key = fixed("17422dda596ed5d9acd890e3c63f5051");
        let nonce = fixed("5b78923dee08579033e523d9");
        let mut aad = [23, 3, 3, 0, 67];
        let plaintext: Vec<u8> = (0..50).chain([23]).collect();
        let expected = bytes(concat!(
            "a23f7054b62c94d0affafe8228ba55cbefacea42f914aa66bcab3f2b9819a8",
            "a5b46b395bd54a9a20441e2b62974e1f5a6292a2977014bd1e3deae63aeebb",
            "21694915e4"
        ));
        assert_eq!(seal(&key, &nonce, &aad, &plaintext), Some(expected.clone()));
        assert_eq!(open(&key, &nonce, &aad, &expected), Ok(plaintext));
        for index in [0, 32, expected.len() - TAG_BYTES, expected.len() - 1] {
            let mut tampered = expected.clone();
            tampered[index] ^= 1;
            assert_eq!(
                open(&key, &nonce, &aad, &tampered),
                Err(OpenError::Authentication)
            );
        }
        let mut wrong_nonce = nonce;
        wrong_nonce[11] ^= 1;
        assert_eq!(
            open(&key, &wrong_nonce, &aad, &expected),
            Err(OpenError::Authentication)
        );
        aad[4] ^= 1;
        assert_eq!(
            open(&key, &nonce, &aad, &expected),
            Err(OpenError::Authentication)
        );
    }

    #[test]
    fn rejects_missing_tag_and_oversized_inputs() {
        let key = [0; 16];
        let nonce = [0; 12];
        assert_eq!(
            open(&key, &nonce, &[], &[0; TAG_BYTES - 1]),
            Err(OpenError::Authentication)
        );
        assert!(seal(&key, &nonce, &[0; MAX_AAD + 1], &[]).is_none());
        assert_eq!(
            open(&key, &nonce, &[0; MAX_AAD + 1], &[0; TAG_BYTES]),
            Err(OpenError::Length)
        );
        assert!(seal(&key, &nonce, &[], &[0; MAX_DATA + 1]).is_none());
        assert_eq!(
            open(&key, &nonce, &[], &[0; MAX_DATA + TAG_BYTES + 1]),
            Err(OpenError::Length)
        );
    }
}

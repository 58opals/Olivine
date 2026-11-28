//! SHA-1 supplies the OpenSSL certificate-directory lookup key.
//! It has no role in authenticating certificates or TLS records.

pub(super) fn subject_hash(canonical: &[u8]) -> u32 {
    let mut state = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
    let (blocks, tail) = canonical.as_chunks::<64>();
    for block in blocks {
        compress(&mut state, block);
    }
    let mut padding = [0; 128];
    padding[..tail.len()].copy_from_slice(tail);
    padding[tail.len()] = 0x80;
    let length = if tail.len() < 56 { 64 } else { 128 };
    let bits = (canonical.len() as u64).wrapping_mul(8);
    padding[length - 8..length].copy_from_slice(&bits.to_be_bytes());
    for block in padding[..length].as_chunks::<64>().0 {
        compress(&mut state, block);
    }
    u32::from_le_bytes(state[0].to_be_bytes())
}

fn compress(state: &mut [u32; 5], block: &[u8; 64]) {
    let mut schedule = [0_u32; 80];
    for (word, bytes) in schedule.iter_mut().zip(block.as_chunks::<4>().0) {
        *word = u32::from_be_bytes(*bytes);
    }
    for i in 16..80 {
        schedule[i] = (schedule[i - 3] ^ schedule[i - 8] ^ schedule[i - 14] ^ schedule[i - 16])
            .rotate_left(1);
    }
    let [mut a, mut b, mut c, mut d, mut e] = *state;
    for (i, word) in schedule.into_iter().enumerate() {
        let (function, constant) = match i {
            0..20 => ((b & c) | (!b & d), 0x5a827999),
            20..40 => (b ^ c ^ d, 0x6ed9eba1),
            40..60 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdc),
            _ => (b ^ c ^ d, 0xca62c1d6),
        };
        let next = a
            .rotate_left(5)
            .wrapping_add(function)
            .wrapping_add(e)
            .wrapping_add(constant)
            .wrapping_add(word);
        [a, b, c, d, e] = [next, a, b.rotate_left(30), c, d];
    }
    for (word, value) in state.iter_mut().zip([a, b, c, d, e]) {
        *word = word.wrapping_add(value);
    }
}

#[cfg(test)]
mod tests {
    use super::subject_hash;

    #[test]
    fn sha1_digest_prefix_has_openssl_byte_order() {
        assert_eq!(subject_hash(b""), 0xeea3_39da);
        assert_eq!(subject_hash(b"abc"), 0x363e_99a9);
        assert_eq!(
            subject_hash(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            0x443e_9884
        );
        assert_eq!(subject_hash(&[b'a'; 64]), 0x82ba_9800);
    }
}

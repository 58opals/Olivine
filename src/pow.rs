use bitcoin_hashes::{Hash, sha256d};
use std::io;

/// Check a header against its declared target and the BCH mainnet proof-of-work limit.
/// Required difficulty, timestamps and chain selection need separate contextual checks.
pub fn validate_header(header: &[u8; 80]) -> io::Result<[u8; 32]> {
    let bits = u32::from_le_bytes(header[72..76].try_into().unwrap());
    let target = decode_target(bits)?;
    let hash = sha256d::Hash::hash(header).to_byte_array();
    if !hash_at_or_below_target(&hash, &target) {
        return Err(invalid(
            "header proof of work does not satisfy its declared target",
        ));
    }
    Ok(hash)
}

fn decode_target(bits: u32) -> io::Result<[u8; 32]> {
    let size = (bits >> 24) as usize;
    let mut word = bits & 0x007f_ffff;
    // Small exponents discard low mantissa bytes, including for the sign test.
    // Compact targets need not be a canonical re-encoding of the decoded value.
    if size <= 3 {
        word >>= 8 * (3 - size);
    }
    if word == 0 {
        return Err(invalid("header proof-of-work target is zero"));
    }
    if bits & 0x0080_0000 != 0 {
        return Err(invalid("header proof-of-work target is negative"));
    }
    if size > 34 || (word > 0xff && size > 33) || (word > 0xffff && size > 32) {
        return Err(invalid("header proof-of-work target overflows 256 bits"));
    }

    let mut target = [0_u8; 32];
    if size <= 3 {
        target[..4].copy_from_slice(&word.to_le_bytes());
    } else {
        let offset = size - 3;
        for (index, byte) in word.to_le_bytes()[..3].iter().copied().enumerate() {
            // The overflow checks guarantee every nonzero byte fits.
            if byte != 0 {
                target[offset + index] = byte;
            }
        }
    }
    // BCH mainnet powLimit is 2^224 - 1: four leading zero bytes.
    if target[28..].iter().any(|byte| *byte != 0) {
        return Err(invalid(
            "header proof-of-work target exceeds the BCH mainnet limit",
        ));
    }
    Ok(target)
}

fn hash_at_or_below_target(hash: &[u8; 32], target: &[u8; 32]) -> bool {
    // Both raw SHA256d hashes and targets represent little-endian integers.
    hash.iter().rev().cmp(target.iter().rev()) != std::cmp::Ordering::Greater
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex<const N: usize>(text: &str) -> [u8; N] {
        assert_eq!(text.len(), N * 2);
        std::array::from_fn(|index| {
            u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).unwrap()
        })
    }

    #[test]
    fn compact_targets_match_integer_and_truncation_vectors() {
        // Expected little-endian integers are fixed independently of the decoder.
        for (bits, low_bytes) in [
            (0x0112_3456, vec![0x12]),
            (0x0200_8000, vec![0x80]),
            (0x0300_0080, vec![0x80]),
            (0x0401_2345, vec![0, 0x45, 0x23, 1]),
            (0x0500_9234, vec![0, 0, 0x34, 0x92]),
            // Valid noncanonical encodings are not a separate consensus failure.
            (0x0200_0100, vec![1]),
            (0x0300_0001, vec![1]),
            (0x0400_0001, vec![0, 1]),
        ] {
            let mut expected = [0_u8; 32];
            expected[..low_bytes.len()].copy_from_slice(&low_bytes);
            assert_eq!(decode_target(bits).unwrap(), expected, "{bits:08x}");
        }
        let mut genesis_target = [0_u8; 32];
        genesis_target[26..28].fill(0xff);
        assert_eq!(decode_target(0x1d00_ffff).unwrap(), genesis_target);
    }

    #[test]
    fn invalid_compact_targets_reject_zero_sign_overflow_and_network_range() {
        for bits in [
            0,
            0x1d00_0000,
            0x0000_0001,
            0x0100_3456,
            0x0200_0001,
            0x0180_0001, // Truncates to zero; a sign bit does not rescue zero.
            0x1d80_0000, // Negative zero.
            0x1d80_ffff,
            0x0380_0001,
            0x2300_0001,
            0x2200_0100,
            0x2101_0000, // First overflowing words.
            0xff00_0001,
            0x2200_00ff,
            0x2100_ffff,
            0x207f_ffff, // Fit in 256 bits, above mainnet limit.
            0x1d01_0000, // First compact target above the 224-bit mainnet limit.
        ] {
            assert_eq!(
                decode_target(bits).unwrap_err().kind(),
                io::ErrorKind::InvalidData,
                "{bits:08x}"
            );
        }
    }

    #[test]
    fn hash_comparison_uses_integer_byte_order_and_includes_equality() {
        let mut target = [0_u8; 32];
        target[1] = 1; // 256.
        assert!(hash_at_or_below_target(&target, &target));
        let mut hash = [0_u8; 32];
        hash[0] = 0xff; // 255: lexicographic wire-byte comparison would be wrong.
        assert!(hash_at_or_below_target(&hash, &target));
        hash = target;
        hash[0] = 1; // 257.
        assert!(!hash_at_or_below_target(&hash, &target));
        hash = [0_u8; 32];
        hash[31] = 1;
        assert!(!hash_at_or_below_target(&hash, &target));
    }

    #[test]
    fn mined_genesis_passes_and_fixed_nonce_mutation_fails() {
        let mut header = hex::<80>(concat!(
            "010000000000000000000000000000000000000000000000000000000000000000000000",
            "3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a",
            "29ab5f49ffff001d1dac2b7c"
        ));
        let expected =
            hex::<32>("6fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000");
        assert_eq!(validate_header(&header).unwrap(), expected);
        header[76..].fill(0);
        assert_eq!(
            sha256d::Hash::hash(&header).to_byte_array(),
            hex::<32>("bf483998a9b44cbf5a113973e34da96b5cf3c7757d75ac3bd7c6b30af5a7c12b")
        );
        let error = validate_header(&header).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("proof of work"));
    }
}

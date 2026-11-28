//! X25519 for RFC 7748 sections 5 and 6.1.
//! The fixed-length ladder and mask-based swaps have no secret-dependent
//! indexing.

const BASE_POINT: [u8; 32] = {
    let mut point = [0; 32];
    point[0] = 9;
    point
};
const LIMB_BITS: u32 = 51;
const LIMB_MASK: u64 = (1 << LIMB_BITS) - 1;
const MODULUS: [u64; 5] = [LIMB_MASK - 18, LIMB_MASK, LIMB_MASK, LIMB_MASK, LIMB_MASK];
const A24: u64 = 121665;

#[derive(Clone, Copy)]
struct Field([u64; 5]);

impl Field {
    const ZERO: Self = Self([0; 5]);
    const ONE: Self = Self([1, 0, 0, 0, 0]);

    fn from_bytes(bytes: &[u8; 32]) -> Self {
        let window = |offset: usize, shift| {
            let word = u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap());
            (word >> shift) & LIMB_MASK
        };
        // Each window ends at its 51st bit, so this also masks wire bit 255.
        Self([
            window(0, 0),
            window(6, 3),
            window(12, 6),
            window(19, 1),
            window(24, 12),
        ])
    }

    fn to_bytes(self) -> [u8; 32] {
        let mut limbs = self.0;
        // For a normalized radix-2^51 value, adding 19 wraps at 2^255
        // exactly when the value is at least p. Wrap only in that case.
        let mut carry = (limbs[0] + 19) >> LIMB_BITS;
        for limb in &limbs[1..] {
            carry = (*limb + carry) >> LIMB_BITS;
        }
        limbs[0] += 19 * carry;
        for index in 0..4 {
            limbs[index + 1] += limbs[index] >> LIMB_BITS;
            limbs[index] &= LIMB_MASK;
        }
        limbs[4] &= LIMB_MASK;

        let [a, b, c, d, e] = limbs;
        let words = [
            a | (b << 51),
            (b >> 13) | (c << 38),
            (c >> 26) | (d << 25),
            (d >> 39) | (e << 12),
        ];
        let mut bytes = [0; 32];
        for (chunk, word) in bytes.as_chunks_mut::<8>().0.iter_mut().zip(words) {
            chunk.copy_from_slice(&word.to_le_bytes());
        }
        bytes
    }

    fn reduce(mut limbs: [u128; 5]) -> Self {
        // A convolution term after folding is below 100 * (2^51)^2.
        // The first sweep leaves a wider low limb. The second leaves at most
        // a single wraparound carry of 19. If that last carry produces another
        // wrap in the third sweep, the reduced low limb is at most 18 + 19.
        let mask = u128::from(LIMB_MASK);
        for _ in 0..3 {
            for index in 0..4 {
                limbs[index + 1] += limbs[index] >> LIMB_BITS;
                limbs[index] &= mask;
            }
            limbs[0] += 19 * (limbs[4] >> LIMB_BITS);
            limbs[4] &= mask;
        }
        Self(limbs.map(|limb| limb as u64))
    }

    fn add(self, other: Self) -> Self {
        Self::reduce(std::array::from_fn(|i| u128::from(self.0[i] + other.0[i])))
    }

    fn sub(self, other: Self) -> Self {
        // Add two copies of p so each limb can be subtracted independently.
        Self::reduce(std::array::from_fn(|i| {
            u128::from(self.0[i] + 2 * MODULUS[i] - other.0[i])
        }))
    }

    fn mul(self, other: Self) -> Self {
        let mut products = [0_u128; 9];
        for (i, left) in self.0.into_iter().enumerate() {
            for (j, right) in other.0.into_iter().enumerate() {
                products[i + j] += u128::from(left) * u128::from(right);
            }
        }
        // Radix powers of degree five and higher fold back using 2^255 = 19.
        for i in 0..4 {
            products[i] += 19 * products[i + 5];
        }
        Self::reduce(products[..5].try_into().unwrap())
    }

    fn mul_small(self, small: u64) -> Self {
        Self::reduce(self.0.map(|limb| u128::from(limb) * u128::from(small)))
    }

    fn square(self) -> Self {
        self.mul(self)
    }

    fn invert(self) -> Self {
        let mut result = Self::ONE;
        // For p - 2 = 2^255 - 21, the only clear bits below bit 255 are 4 and 2.
        for bit in (0..255).rev() {
            result = result.square();
            if bit != 4 && bit != 2 {
                result = result.mul(self);
            }
        }
        result
    }

    fn conditional_swap(a: &mut Self, b: &mut Self, swap: u64) {
        let mask = 0_u64.wrapping_sub(swap);
        for (first, second) in a.0.iter_mut().zip(&mut b.0) {
            let difference = (*first ^ *second) & mask;
            *first ^= difference;
            *second ^= difference;
        }
    }
}

fn scalar_mult(scalar: &[u8; 32], point: &[u8; 32]) -> [u8; 32] {
    let x1 = Field::from_bytes(point);
    let (mut x2, mut z2) = (Field::ONE, Field::ZERO);
    let (mut x3, mut z3) = (x1, Field::ONE);
    let mut swap = 0;

    for bit in (0..255).rev() {
        // Clamp the scalar as it is read, omitting bit 255, setting bit 254,
        // and clearing the three low bits.
        let input_bit = (scalar[bit / 8] >> (bit % 8)) & 1;
        let bit_value = u64::from((input_bit & u8::from(bit >= 3)) | u8::from(bit == 254));
        Field::conditional_swap(&mut x2, &mut x3, swap ^ bit_value);
        Field::conditional_swap(&mut z2, &mut z3, swap ^ bit_value);
        swap = bit_value;

        let a = x2.add(z2);
        let b = x2.sub(z2);
        let aa = a.square();
        let bb = b.square();
        let e = aa.sub(bb);
        let da = x3.sub(z3).mul(a);
        let cb = x3.add(z3).mul(b);
        x3 = da.add(cb).square();
        z3 = x1.mul(da.sub(cb).square());
        x2 = aa.mul(bb);
        z2 = e.mul(aa.add(e.mul_small(A24)));
    }

    Field::conditional_swap(&mut x2, &mut x3, swap);
    Field::conditional_swap(&mut z2, &mut z3, swap);
    x2.mul(z2.invert()).to_bytes()
}

pub fn public_key(secret: &[u8; 32]) -> [u8; 32] {
    scalar_mult(secret, &BASE_POINT)
}

pub fn shared_secret(secret: &[u8; 32], peer: &[u8; 32]) -> Option<[u8; 32]> {
    let result = scalar_mult(secret, peer);
    let nonzero = result.iter().fold(0, |bits, &byte| bits | byte) != 0;
    nonzero.then_some(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(hex: &str) -> [u8; 32] {
        assert_eq!(hex.len(), 64);
        std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
    }

    #[test]
    fn rfc_7748_inputs_and_outputs() {
        for (scalar, input, output) in [
            (
                "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
                "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
                "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
            ),
            (
                "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
                "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
                "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957",
            ),
        ] {
            assert_eq!(
                shared_secret(&bytes(scalar), &bytes(input)),
                Some(bytes(output))
            );
        }
    }

    #[test]
    fn rfc_7748_alice_and_bob() {
        let alice = bytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let bob = bytes("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        let alice_public =
            bytes("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        let bob_public = bytes("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        let expected = bytes("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
        assert_eq!(public_key(&alice), alice_public);
        assert_eq!(public_key(&bob), bob_public);
        assert_eq!(shared_secret(&alice, &bob_public), Some(expected));
        assert_eq!(shared_secret(&bob, &alice_public), Some(expected));
    }

    #[test]
    fn rfc_7748_one_and_one_thousand_iterations() {
        let (mut scalar, mut point) = (BASE_POINT, BASE_POINT);
        for iteration in 1..=1000 {
            (scalar, point) = (shared_secret(&scalar, &point).unwrap(), scalar);
            if iteration == 1 {
                assert_eq!(
                    scalar,
                    bytes("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079")
                );
            }
        }
        assert_eq!(
            scalar,
            bytes("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51")
        );
    }

    #[test]
    fn masks_high_bit_and_accepts_noncanonical_coordinates() {
        let scalar = [42; 32];
        let mut high_bit = BASE_POINT;
        high_bit[31] = 0x80;
        let mut p_plus_nine = [255; 32];
        p_plus_nine[0] = 246;
        p_plus_nine[31] = 127;
        let public = public_key(&scalar);
        for peer in [BASE_POINT, high_bit, p_plus_nine] {
            assert_eq!(shared_secret(&scalar, &peer), Some(public));
        }
        assert_eq!(public[31] & 0x80, 0);
    }

    #[test]
    fn rejects_low_order_peers_including_noncanonical_encodings() {
        let mut one = [0; 32];
        one[0] = 1;
        let mut p_minus_one = [255; 32];
        p_minus_one[31] = 127;
        p_minus_one[0] = 236;
        let mut p = p_minus_one;
        p[0] = 237;
        let mut p_plus_one = p;
        p_plus_one[0] = 238;
        for mut peer in [[0; 32], one, p_minus_one, p, p_plus_one] {
            assert_eq!(shared_secret(&[42; 32], &peer), None);
            peer[31] |= 0x80;
            assert_eq!(shared_secret(&[42; 32], &peer), None);
        }
    }
}

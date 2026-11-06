//! secp256k1 arithmetic and compressed keys (SEC 2 v2, section 2.4.1).
//!
//! Scalar multiplication uses a fixed 256-step schedule and masked point
//! selection, without secret-indexed tables. This is an implementation property,
//! not supported-target constant-time or side-channel qualification. Safe Rust
//! does not guarantee secret erasure or protection from a compromised process.

use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidSecretKey,
    InvalidTweak,
    ZeroResult,
    InvalidPublicKey,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidSecretKey => "secp256k1 secret must be in 1..order",
            Self::InvalidTweak => "secp256k1 tweak must be below the curve order",
            Self::ZeroResult => "secp256k1 secret tweak produced zero",
            Self::InvalidPublicKey => "invalid compressed secp256k1 public key",
        })
    }
}

impl std::error::Error for Error {}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Words([u64; 4]);

const FIELD_MODULUS: Words = Words([
    0xffff_fffe_ffff_fc2f,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
]);
const ORDER: Words = Words([
    0xbfd2_5e8c_d036_4141,
    0xbaae_dce6_af48_a03b,
    0xffff_ffff_ffff_fffe,
    0xffff_ffff_ffff_ffff,
]);

impl Words {
    const ZERO: Self = Self([0; 4]);
    const ONE: Self = Self([1, 0, 0, 0]);

    fn from_bytes(bytes: &[u8; 32]) -> Self {
        Self(std::array::from_fn(|i| {
            u64::from_be_bytes(bytes[(3 - i) * 8..(4 - i) * 8].try_into().unwrap())
        }))
    }

    fn to_bytes(self) -> [u8; 32] {
        let mut bytes = [0; 32];
        for (part, word) in bytes
            .as_chunks_mut::<8>()
            .0
            .iter_mut()
            .zip(self.0.iter().rev())
        {
            part.copy_from_slice(&word.to_be_bytes());
        }
        bytes
    }

    fn zero_bit(self) -> u64 {
        let value = self.0.into_iter().fold(0, |all, word| all | word);
        ((value | value.wrapping_neg()) >> 63) ^ 1
    }

    fn bit(self, index: usize) -> u64 {
        (self.0[index / 64] >> (index % 64)) & 1
    }

    fn select(first: Self, second: Self, second_bit: u64) -> Self {
        let mask = 0_u64.wrapping_sub(second_bit);
        Self(std::array::from_fn(|i| {
            first.0[i] ^ ((first.0[i] ^ second.0[i]) & mask)
        }))
    }

    fn subtract(self, other: Self) -> (Self, u64) {
        let mut output = [0; 4];
        let mut borrow = 0;
        for (i, word) in output.iter_mut().enumerate() {
            let (first, a) = self.0[i].overflowing_sub(other.0[i]);
            let (result, b) = first.overflowing_sub(borrow);
            *word = result;
            borrow = u64::from(a | b);
        }
        (Self(output), borrow)
    }

    fn add_mod(self, other: Self, modulus: Self) -> Self {
        let mut output = [0; 4];
        let mut carry = 0_u128;
        for (i, word) in output.iter_mut().enumerate() {
            let sum = u128::from(self.0[i]) + u128::from(other.0[i]) + carry;
            *word = sum as u64;
            carry = sum >> 64;
        }
        let sum = Self(output);
        let (reduced, borrow) = sum.subtract(modulus);
        Self::select(sum, reduced, (carry as u64) | (borrow ^ 1))
    }

    fn sub_mod(self, other: Self, modulus: Self) -> Self {
        let (difference, borrow) = self.subtract(other);
        // Form the wrapped correction unconditionally before selecting by borrow.
        let mut corrected = [0; 4];
        let mut carry = 0_u128;
        for (i, word) in corrected.iter_mut().enumerate() {
            let sum = u128::from(difference.0[i]) + u128::from(modulus.0[i]) + carry;
            *word = sum as u64;
            carry = sum >> 64;
        }
        Self::select(difference, Self(corrected), borrow)
    }

    fn reduce_once(self, modulus: Self) -> Self {
        let (reduced, borrow) = self.subtract(modulus);
        Self::select(self, reduced, borrow ^ 1)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Scalar(Words);

impl Scalar {
    // Keep the fixed-width validity calculation separate from caller branches.
    #[inline(never)]
    fn is_in_range(value: Words, allow_zero: bool) -> bool {
        let (_, borrow) = value.subtract(ORDER);
        (borrow != 0) & (allow_zero | (value.zero_bit() == 0))
    }

    pub(crate) fn from_bytes(bytes: &[u8; 32]) -> Option<Self> {
        let value = Words::from_bytes(bytes);
        Self::is_in_range(value, true).then_some(Self(value))
    }

    pub(crate) fn secret(bytes: &[u8; 32]) -> Result<Self, Error> {
        let value = Words::from_bytes(bytes);
        Self::is_in_range(value, false)
            .then_some(Self(value))
            .ok_or(Error::InvalidSecretKey)
    }

    pub(crate) fn reduced(bytes: &[u8; 32]) -> Self {
        Self(Words::from_bytes(bytes).reduce_once(ORDER))
    }

    pub(crate) fn to_bytes(self) -> [u8; 32] {
        self.0.to_bytes()
    }

    pub(crate) fn add(self, other: Self) -> Self {
        Self(self.0.add_mod(other.0, ORDER))
    }

    pub(crate) fn negate(self) -> Self {
        Self(Words::ZERO.sub_mod(self.0, ORDER))
    }

    pub(crate) fn select(first: Self, second: Self, bit: u64) -> Self {
        Self(Words::select(first.0, second.0, bit))
    }

    pub(crate) fn mul(self, other: Self) -> Self {
        let mut result = Words::ZERO;
        for index in (0..256).rev() {
            result = result.add_mod(result, ORDER);
            let added = result.add_mod(self.0, ORDER);
            result = Words::select(result, added, other.0.bit(index));
        }
        Self(result)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Field(Words);

impl Field {
    const ZERO: Self = Self(Words::ZERO);
    const ONE: Self = Self(Words::ONE);

    pub(crate) fn from_bytes(bytes: &[u8; 32]) -> Option<Self> {
        let value = Words::from_bytes(bytes);
        let (_, borrow) = value.subtract(FIELD_MODULUS);
        (borrow != 0).then_some(Self(value))
    }

    pub(crate) fn to_bytes(self) -> [u8; 32] {
        self.0.to_bytes()
    }

    fn add(self, other: Self) -> Self {
        Self(self.0.add_mod(other.0, FIELD_MODULUS))
    }

    fn sub(self, other: Self) -> Self {
        Self(self.0.sub_mod(other.0, FIELD_MODULUS))
    }

    fn negate(self) -> Self {
        Self::ZERO.sub(self)
    }

    fn select(first: Self, second: Self, bit: u64) -> Self {
        Self(Words::select(first.0, second.0, bit))
    }

    fn square(self) -> Self {
        self.mul(self)
    }

    fn mul(self, other: Self) -> Self {
        let mut product = [0_u64; 8];
        for i in 0..4 {
            let mut carry = 0_u128;
            for j in 0..4 {
                let value = u128::from(self.0.0[i]) * u128::from(other.0.0[j])
                    + u128::from(product[i + j])
                    + carry;
                product[i + j] = value as u64;
                carry = value >> 64;
            }
            product[i + 4] = carry as u64;
        }

        // p = 2^256 - c, c = 2^32 + 977. Fold the high half using
        // 2^256 = c (mod p). The first carry is at most c; subsequent
        // carries are at most one. Three fixed folds leave a 256-bit value.
        const C: u128 = 0x1_0000_03d1;
        let mut folded = [0_u64; 5];
        let mut carry = 0_u128;
        for i in 0..4 {
            let value = u128::from(product[i + 4]) * C + u128::from(product[i]) + carry;
            folded[i] = value as u64;
            carry = value >> 64;
        }
        folded[4] = carry as u64;
        for _ in 0..3 {
            let mut carry = u128::from(folded[4]) * C;
            folded[4] = 0;
            for word in &mut folded[..4] {
                let value = u128::from(*word) + carry;
                *word = value as u64;
                carry = value >> 64;
            }
            folded[4] = carry as u64;
        }
        debug_assert_eq!(folded[4], 0);
        Self(Words(folded[..4].try_into().unwrap()).reduce_once(FIELD_MODULUS))
    }

    fn pow(self, exponent: Words) -> Self {
        let mut result = Self::ONE;
        for index in (0..256).rev() {
            result = result.square();
            // Exponents used here are fixed public field parameters.
            if exponent.bit(index) != 0 {
                result = result.mul(self);
            }
        }
        result
    }

    fn inverse(self) -> Self {
        self.pow(Words([
            0xffff_fffe_ffff_fc2d,
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_ffff_ffff,
        ]))
    }

    fn square_root(self) -> Self {
        self.pow(Words([
            0xffff_ffff_bfff_ff0c,
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_ffff_ffff,
            0x3fff_ffff_ffff_ffff,
        ]))
    }

    pub(crate) fn residue_bit(self) -> u64 {
        let legendre = self.pow(Words([
            0xffff_ffff_7fff_fe17,
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_ffff_ffff,
            0x7fff_ffff_ffff_ffff,
        ]));
        legendre.sub(Self::ONE).0.zero_bit()
    }
}

/// Jacobian coordinates; infinity has Z=0. Point formulas follow the
/// Bernstein-Lange/Lange formulas in the Explicit-Formulas Database, with
/// masked handling of equal/opposite points and infinity.
#[derive(Clone, Copy)]
pub(crate) struct Point {
    x: Field,
    y: Field,
    z: Field,
}

impl Point {
    const INFINITY: Self = Self {
        x: Field::ZERO,
        y: Field::ONE,
        z: Field::ZERO,
    };

    pub(crate) fn generator() -> Self {
        Self {
            x: Field(Words([
                0x59f2_815b_16f8_1798,
                0x029b_fcdb_2dce_28d9,
                0x55a0_6295_ce87_0b07,
                0x79be_667e_f9dc_bbac,
            ])),
            y: Field(Words([
                0x9c47_d08f_fb10_d4b8,
                0xfd17_b448_a685_5419,
                0x5da4_fbfc_0e11_08a8,
                0x483a_da77_26a3_c465,
            ])),
            z: Field::ONE,
        }
    }

    fn select(first: Self, second: Self, bit: u64) -> Self {
        Self {
            x: Field::select(first.x, second.x, bit),
            y: Field::select(first.y, second.y, bit),
            z: Field::select(first.z, second.z, bit),
        }
    }

    fn normalize_infinity(self) -> Self {
        Self::select(self, Self::INFINITY, self.z.0.zero_bit())
    }

    fn double(self) -> Self {
        let a = self.x.square();
        let b = self.y.square();
        let c = b.square();
        let d = self.x.add(b).square().sub(a).sub(c);
        let d = d.add(d);
        let e = a.add(a).add(a);
        let f = e.square();
        let x = f.sub(d.add(d));
        let eight_c = c.add(c).add(c.add(c));
        let eight_c = eight_c.add(eight_c);
        Self {
            x,
            y: e.mul(d.sub(x)).sub(eight_c),
            z: self.y.mul(self.z).add(self.y.mul(self.z)),
        }
        .normalize_infinity()
    }

    pub(crate) fn add(self, other: Self) -> Self {
        let z1 = self.z.square();
        let z2 = other.z.square();
        let u1 = self.x.mul(z2);
        let u2 = other.x.mul(z1);
        let s1 = self.y.mul(other.z).mul(z2);
        let s2 = other.y.mul(self.z).mul(z1);
        let h = u2.sub(u1);
        let i = h.add(h).square();
        let j = h.mul(i);
        let r = s2.sub(s1).add(s2.sub(s1));
        let v = u1.mul(i);
        let x = r.square().sub(j).sub(v.add(v));
        let y = r.mul(v.sub(x)).sub(s1.mul(j).add(s1.mul(j)));
        let z = self.z.add(other.z).square().sub(z1).sub(z2).mul(h);
        let general = Self { x, y, z }.normalize_infinity();
        let equal = h.0.zero_bit() & s2.sub(s1).0.zero_bit();
        let result = Self::select(general, self.double(), equal);
        let result = Self::select(result, other, self.z.0.zero_bit());
        Self::select(result, self, other.z.0.zero_bit())
    }

    pub(crate) fn negate(self) -> Self {
        Self {
            y: self.y.negate(),
            ..self
        }
    }

    pub(crate) fn mul(self, scalar: Scalar) -> Self {
        let mut result = Self::INFINITY;
        for index in (0..256).rev() {
            let doubled = result.double();
            let added = doubled.add(self);
            result = Self::select(doubled, added, scalar.0.bit(index));
        }
        result
    }

    pub(crate) fn affine(self) -> Option<(Field, Field)> {
        if self.z.0.zero_bit() != 0 {
            return None;
        }
        let inverse = self.z.inverse();
        let square = inverse.square();
        Some((self.x.mul(square), self.y.mul(square).mul(inverse)))
    }

    pub(crate) fn from_compressed(bytes: &[u8; 33]) -> Result<Self, Error> {
        if !matches!(bytes[0], 2 | 3) {
            return Err(Error::InvalidPublicKey);
        }
        let x = Field::from_bytes(bytes[1..].try_into().unwrap()).ok_or(Error::InvalidPublicKey)?;
        let rhs = x.square().mul(x).add(Field(Words([7, 0, 0, 0])));
        let y = rhs.square_root();
        if y.square() != rhs {
            return Err(Error::InvalidPublicKey);
        }
        let negate = (y.0.0[0] & 1) ^ u64::from(bytes[0] & 1);
        Ok(Self {
            x,
            y: Field::select(y, y.negate(), negate),
            z: Field::ONE,
        })
    }

    pub(crate) fn to_compressed(self) -> Result<[u8; 33], Error> {
        let (x, y) = self.affine().ok_or(Error::InvalidPublicKey)?;
        let mut bytes = [0; 33];
        bytes[0] = 2 + (y.0.0[0] & 1) as u8;
        bytes[1..].copy_from_slice(&x.to_bytes());
        Ok(bytes)
    }
}

pub fn public_key(secret: &[u8; 32]) -> Result<[u8; 33], Error> {
    Point::generator()
        .mul(Scalar::secret(secret)?)
        .to_compressed()
}

pub fn validate_public_key(public: &[u8; 33]) -> Result<(), Error> {
    Point::from_compressed(public).map(|_| ())
}

/// Add a BIP32-style scalar tweak. Zero tweak is permitted; an out-of-range
/// tweak or zero result is a distinct error so callers can skip that child.
pub fn add_secret_tweak(secret: &[u8; 32], tweak: &[u8; 32]) -> Result<[u8; 32], Error> {
    let secret = Scalar::secret(secret)?;
    let tweak = Scalar::from_bytes(tweak).ok_or(Error::InvalidTweak)?;
    let result = secret.add(tweak);
    if result.0.zero_bit() != 0 {
        return Err(Error::ZeroResult);
    }
    Ok(result.to_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex<const N: usize>(text: &str) -> [u8; N] {
        assert_eq!(text.len(), 2 * N);
        std::array::from_fn(|i| u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap())
    }

    #[test]
    fn field_and_scalar_extremes_reduce_to_independent_integer_answers() {
        // Integer identities exercise full-width product folding/carry, not a
        // result derived from another operation in this implementation.
        let minus_one = Field::from_bytes(&hex(
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2e",
        ))
        .unwrap();
        let minus_two = Field::from_bytes(&hex(
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2d",
        ))
        .unwrap();
        assert!(minus_one.mul(minus_one) == Field::ONE);
        assert!(minus_one.mul(minus_two) == Field(Words([2, 0, 0, 0])));
        assert!(minus_one.add(Field::ONE) == Field::ZERO);
        assert!(Field::ZERO.sub(Field::ONE) == minus_one);
        let order_minus_one = Scalar::from_bytes(&hex(
            "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140",
        ))
        .unwrap();
        assert!(order_minus_one.mul(order_minus_one) == Scalar(Words::ONE));
        assert_eq!(
            Scalar::reduced(&[0xff; 32]).to_bytes(),
            hex("000000000000000000000000000000014551231950b75fc4402da1732fc9bebe")
        );
    }

    #[test]
    fn exceptional_group_additions_preserve_generator_double_and_infinity() {
        let generator = Point::generator();
        let expected_double =
            hex("02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5");
        assert_eq!(
            generator.add(generator).to_compressed(),
            Ok(expected_double)
        );
        assert!(generator.add(generator.negate()).affine().is_none());
        assert_eq!(
            generator.add(Point::INFINITY).to_compressed(),
            generator.to_compressed()
        );
        assert!(generator.mul(Scalar(Words::ZERO)).affine().is_none());
    }
}

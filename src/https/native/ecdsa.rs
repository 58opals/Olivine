//! P-256 ephemeral key agreement and P-256/P-384 signature verification.
//!
//! The domain parameters come from NIST SP 800-186 sections 3.2.1.3–4.
//! Verification follows FIPS 186-5 section 6.4.2 and may branch on public
//! inputs. Key agreement uses a fixed scalar schedule and masked selections.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Curve {
    P256,
    P384,
}

const LIMBS: usize = 6;
const BITS: usize = LIMBS * 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Words([u64; LIMBS]);

impl Words {
    const ZERO: Self = Self([0; LIMBS]);
    const ONE: Self = Self([1, 0, 0, 0, 0, 0]);
    const TWO: Self = Self([2, 0, 0, 0, 0, 0]);

    fn from_be(input: &[u8]) -> Self {
        debug_assert!(input.len() <= LIMBS * 8);
        let mut result = Self::ZERO;
        for (index, byte) in input.iter().rev().enumerate() {
            result.0[index / 8] |= u64::from(*byte) << (8 * (index % 8));
        }
        result
    }

    fn bit(self, index: usize) -> u64 {
        (self.0[index / 64] >> (index % 64)) & 1
    }

    fn zero_bit(self) -> u64 {
        let bits = self.0.into_iter().fold(0, |all, word| all | word);
        ((bits | bits.wrapping_neg()) >> 63) ^ 1
    }

    fn select(first: Self, second: Self, second_bit: u64) -> Self {
        // Keep the mask opaque to optimizations that can turn the selection
        // into a branch. The compiled path still needs target-level review.
        let mask = std::hint::black_box(second_bit.wrapping_neg());
        Self(std::array::from_fn(|i| {
            first.0[i] ^ ((first.0[i] ^ second.0[i]) & mask)
        }))
    }

    fn add(self, right: Self) -> (Self, bool) {
        let mut result = Self::ZERO;
        let mut carry = 0_u128;
        for ((out, a), b) in result.0.iter_mut().zip(self.0).zip(right.0) {
            let sum = u128::from(a) + u128::from(b) + carry;
            *out = sum as u64;
            carry = sum >> 64;
        }
        (result, carry != 0)
    }

    fn sub(self, right: Self) -> (Self, bool) {
        let mut result = Self::ZERO;
        let mut borrow = false;
        for ((out, a), b) in result.0.iter_mut().zip(self.0).zip(right.0) {
            let (difference, first) = a.overflowing_sub(b);
            let (difference, second) = difference.overflowing_sub(u64::from(borrow));
            *out = difference;
            borrow = first | second;
        }
        (result, borrow)
    }

    fn below(self, right: Self) -> bool {
        self.0.iter().rev().lt(right.0.iter().rev())
    }
}

struct Parameters {
    size: usize,
    p: Words,
    n: Words,
    b: Words,
    gx: Words,
    gy: Words,
}

const P256: Parameters = Parameters {
    size: 32,
    p: Words([
        0xffff_ffff_ffff_ffff,
        0x0000_0000_ffff_ffff,
        0x0000_0000_0000_0000,
        0xffff_ffff_0000_0001,
        0,
        0,
    ]),
    n: Words([
        0xf3b9_cac2_fc63_2551,
        0xbce6_faad_a717_9e84,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_0000_0000,
        0,
        0,
    ]),
    b: Words([
        0x3bce_3c3e_27d2_604b,
        0x651d_06b0_cc53_b0f6,
        0xb3eb_bd55_7698_86bc,
        0x5ac6_35d8_aa3a_93e7,
        0,
        0,
    ]),
    gx: Words([
        0xf4a1_3945_d898_c296,
        0x7703_7d81_2deb_33a0,
        0xf8bc_e6e5_63a4_40f2,
        0x6b17_d1f2_e12c_4247,
        0,
        0,
    ]),
    gy: Words([
        0xcbb6_4068_37bf_51f5,
        0x2bce_3357_6b31_5ece,
        0x8ee7_eb4a_7c0f_9e16,
        0x4fe3_42e2_fe1a_7f9b,
        0,
        0,
    ]),
};

const P384: Parameters = Parameters {
    size: 48,
    p: Words([
        0x0000_0000_ffff_ffff,
        0xffff_ffff_0000_0000,
        0xffff_ffff_ffff_fffe,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
    ]),
    n: Words([
        0xecec_196a_ccc5_2973,
        0x581a_0db2_48b0_a77a,
        0xc763_4d81_f437_2ddf,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
    ]),
    b: Words([
        0x2a85_c8ed_d3ec_2aef,
        0xc656_398d_8a2e_d19d,
        0x0314_088f_5013_875a,
        0x181d_9c6e_fe81_4112,
        0x988e_056b_e3f8_2d19,
        0xb331_2fa7_e23e_e7e4,
    ]),
    gx: Words([
        0x3a54_5e38_7276_0ab7,
        0x5502_f25d_bf55_296c,
        0x59f7_41e0_8254_2a38,
        0x6e1d_3b62_8ba7_9b98,
        0x8eb1_c71e_f320_ad74,
        0xaa87_ca22_be8b_0537,
    ]),
    gy: Words([
        0x7a43_1d7c_90ea_0e5f,
        0x0a60_b1ce_1d7e_819d,
        0xe9da_3113_b5f0_b8c0,
        0xf8f4_1dbd_289a_147c,
        0x5d9e_98bf_9292_dc29,
        0x3617_de4a_9626_2c6f,
    ]),
};

impl Curve {
    fn parameters(self) -> &'static Parameters {
        match self {
            Self::P256 => &P256,
            Self::P384 => &P384,
        }
    }
}

// Montgomery residues use R = 2^384 for all four moduli. Plain and encoded
// operands meet only at encode/decode and the public verifier boundaries.
struct Modulus {
    value: Words,
    negative_low_inverse: u64,
    r_squared: Words,
    one: Words,
}

impl Modulus {
    fn new(value: Words) -> Self {
        let low = value.0[0];
        debug_assert_eq!(low & 1, 1);
        let mut inverse = 1_u64;
        for _ in 0..6 {
            inverse = inverse.wrapping_mul(2_u64.wrapping_sub(low.wrapping_mul(inverse)));
        }
        let mut modulus = Self {
            value,
            negative_low_inverse: inverse.wrapping_neg(),
            r_squared: Words::ONE,
            one: Words::ZERO,
        };
        for _ in 0..2 * BITS {
            modulus.r_squared = modulus.add(modulus.r_squared, modulus.r_squared);
        }
        modulus.one = modulus.encode(Words::ONE);
        modulus
    }

    fn reduced_sum(&self, sum: Words, carry: bool) -> Words {
        let (reduced, borrow) = sum.sub(self.value);
        Words::select(sum, reduced, u64::from(carry | !borrow))
    }

    fn add(&self, left: Words, right: Words) -> Words {
        let (sum, carry) = left.add(right);
        self.reduced_sum(sum, carry)
    }

    fn sub(&self, left: Words, right: Words) -> Words {
        let (difference, borrow) = left.sub(right);
        let correction = Words::select(Words::ZERO, self.value, u64::from(borrow));
        difference.add(correction).0
    }

    fn mul(&self, left: Words, right: Words) -> Words {
        let mut wide = [0_u64; 2 * LIMBS + 1];
        for (i, a) in left.0.into_iter().enumerate() {
            let mut carry = 0_u128;
            for (word, b) in wide[i..i + LIMBS].iter_mut().zip(right.0) {
                let value = u128::from(a) * u128::from(b) + u128::from(*word) + carry;
                *word = value as u64;
                carry = value >> 64;
            }
            wide[i + LIMBS] = carry as u64;
        }

        // Eliminate one low limb at a time by adding a multiple of the modulus.
        // The resulting upper limbs encode (left * right * R^-1) below 2m.
        for i in 0..LIMBS {
            let factor = wide[i].wrapping_mul(self.negative_low_inverse);
            let mut carry = 0_u128;
            for (word, part) in wide[i..i + LIMBS].iter_mut().zip(self.value.0) {
                let value = u128::from(factor) * u128::from(part) + u128::from(*word) + carry;
                *word = value as u64;
                carry = value >> 64;
            }
            for word in &mut wide[i + LIMBS..] {
                let value = u128::from(*word) + carry;
                *word = value as u64;
                carry = value >> 64;
            }
        }
        let product = Words(wide[LIMBS..2 * LIMBS].try_into().unwrap());
        self.reduced_sum(product, wide[2 * LIMBS] != 0)
    }

    fn square(&self, value: Words) -> Words {
        self.mul(value, value)
    }

    fn encode(&self, value: Words) -> Words {
        self.mul(value, self.r_squared)
    }

    fn decode(&self, value: Words) -> Words {
        self.mul(value, Words::ONE)
    }

    fn inverse(&self, value: Words, bits: usize) -> Words {
        // Both the prime field modulus and the prime group order use Fermat's
        // little theorem. Callers first exclude zero.
        let exponent = self.value.sub(Words::TWO).0;
        let mut result = self.one;
        for index in (0..bits).rev() {
            result = self.square(result);
            if exponent.bit(index) != 0 {
                result = self.mul(result, value);
            }
        }
        result
    }
}

#[derive(Clone, Copy)]
struct Affine {
    x: Words,
    y: Words,
}

impl Affine {
    fn generator(parameters: &Parameters, field: &Modulus) -> Self {
        Self {
            x: field.encode(parameters.gx),
            y: field.encode(parameters.gy),
        }
    }

    fn from_sec1(parameters: &Parameters, field: &Modulus, input: &[u8]) -> Option<Self> {
        let coordinates = input.strip_prefix(&[4])?;
        if coordinates.len() != parameters.size * 2 {
            return None;
        }
        let (x, y) = coordinates.split_at(parameters.size);
        let x = Words::from_be(x);
        let y = Words::from_be(y);
        if !x.below(field.value) || !y.below(field.value) {
            return None;
        }
        let x = field.encode(x);
        let y = field.encode(y);
        let x_cubed = field.mul(field.square(x), x);
        let three_x = field.add(field.add(x, x), x);
        let curve = field.add(field.sub(x_cubed, three_x), field.encode(parameters.b));
        // Both curves have cofactor 1, so a finite on-curve point is in the
        // order-n subgroup.
        (field.square(y) == curve).then_some(Self { x, y })
    }
}

#[derive(Clone, Copy)]
struct Point {
    x: Words,
    y: Words,
    z: Words,
}

impl Point {
    const IDENTITY: Self = Self {
        x: Words::ZERO,
        y: Words::ZERO,
        z: Words::ZERO,
    };

    fn select(first: Self, second: Self, second_bit: u64) -> Self {
        Self {
            x: Words::select(first.x, second.x, second_bit),
            y: Words::select(first.y, second.y, second_bit),
            z: Words::select(first.z, second.z, second_bit),
        }
    }

    fn double(self, f: &Modulus) -> Self {
        // Jacobian coordinates represent the affine pair (X/Z², Y/Z³).
        // With a = -3 the numerator of the slope is 3(X - Z²)(X + Z²).
        let zz = f.square(self.z);
        let slope_term = f.mul(f.sub(self.x, zz), f.add(self.x, zz));
        let slope = f.add(f.add(slope_term, slope_term), slope_term);
        let yy = f.square(self.y);
        let x_yy = f.mul(self.x, yy);
        let twice_x_yy = f.add(x_yy, x_yy);
        let four_x_yy = f.add(twice_x_yy, twice_x_yy);
        let x = f.sub(f.square(slope), f.add(four_x_yy, four_x_yy));
        let y_fourth = f.square(yy);
        let two_y_fourth = f.add(y_fourth, y_fourth);
        let four_y_fourth = f.add(two_y_fourth, two_y_fourth);
        let eight_y_fourth = f.add(four_y_fourth, four_y_fourth);
        let y = f.sub(f.mul(slope, f.sub(four_x_yy, x)), eight_y_fourth);
        let yz = f.mul(self.y, self.z);
        Self {
            x,
            y,
            z: f.add(yz, yz),
        }
    }

    fn add_affine(self, f: &Modulus, other: Affine) -> Self {
        let zz = f.square(self.z);
        let h = f.sub(f.mul(other.x, zz), self.x);
        let r = f.sub(f.mul(f.mul(other.y, zz), self.z), self.y);
        let hh = f.square(h);
        let hhh = f.mul(hh, h);
        let v = f.mul(self.x, hh);
        let x = f.sub(f.sub(f.square(r), hhh), f.add(v, v));
        let y = f.sub(f.mul(r, f.sub(v, x)), f.mul(self.y, hhh));
        let z = f.mul(self.z, h);
        let sum = Self { x, y, z };
        let equal_x = Self::select(Self::IDENTITY, self.double(f), r.zero_bit());
        let finite_sum = Self::select(sum, equal_x, h.zero_bit());
        let other = Self {
            x: other.x,
            y: other.y,
            z: f.one,
        };
        Self::select(finite_sum, other, self.z.zero_bit())
    }
}

fn der_element<'a>(input: &mut &'a [u8], tag: u8) -> Option<&'a [u8]> {
    let [actual, length, rest @ ..] = *input else {
        return None;
    };
    // The longest supported signature uses two 49-byte INTEGERs, so every
    // required length fits DER's canonical short form.
    if *actual != tag || *length & 0x80 != 0 {
        return None;
    }
    let (value, trailing) = rest.split_at_checked(usize::from(*length))?;
    *input = trailing;
    Some(value)
}

fn der_scalar(input: &mut &[u8], count: usize, order: Words) -> Option<Words> {
    let mut value = der_element(input, 2)?;
    match value {
        [0, next, ..] if next & 0x80 != 0 => value = &value[1..],
        [first, ..] if *first > 0 && first & 0x80 == 0 => {}
        _ => return None,
    }
    if value.len() > count {
        return None;
    }
    let value = Words::from_be(value);
    (value.below(order)).then_some(value)
}

fn verify_inner(
    curve: Curve,
    uncompressed_sec1: &[u8],
    digest: &[u8],
    mut der_signature: &[u8],
) -> Option<bool> {
    let parameters = curve.parameters();
    let size = parameters.size;
    if digest.len() != size {
        return None;
    }
    let mut sequence = der_element(&mut der_signature, 0x30)?;
    let r = der_scalar(&mut sequence, size, parameters.n)?;
    let s = der_scalar(&mut sequence, size, parameters.n)?;
    if !der_signature.is_empty() || !sequence.is_empty() {
        return None;
    }
    let field = Modulus::new(parameters.p);
    let public_key = Affine::from_sec1(parameters, &field, uncompressed_sec1)?;
    let generator = Affine::generator(parameters, &field);
    let order = Modulus::new(parameters.n);
    let bits = size * 8;
    // A full-width digest is below 2n. The affine x-coordinate is also below
    // 2n because p < 2n for both supported curves.
    let e = order.reduced_sum(Words::from_be(digest), false);
    let w = order.inverse(order.encode(s), bits);
    let u1 = order.decode(order.mul(order.encode(e), w));
    let u2 = order.decode(order.mul(order.encode(r), w));
    let mut point = Point::IDENTITY;
    for bit in (0..bits).rev() {
        point = point.double(&field);
        if u1.bit(bit) != 0 {
            point = point.add_affine(&field, generator);
        }
        if u2.bit(bit) != 0 {
            point = point.add_affine(&field, public_key);
        }
    }
    if point.z == Words::ZERO {
        return None;
    }
    let inverse_z = field.inverse(point.z, bits);
    let x = field.decode(field.mul(point.x, field.square(inverse_z)));
    Some(order.reduced_sum(x, false) == r)
}

/// Verify a canonical DER signature with an uncompressed SEC1 public key.
/// The caller selects the curve and hashes the message using the corresponding
/// SHA-256 or SHA-384 profile.
pub fn verify(curve: Curve, uncompressed_sec1: &[u8], digest: &[u8], der_signature: &[u8]) -> bool {
    verify_inner(curve, uncompressed_sec1, digest, der_signature) == Some(true)
}

pub(crate) fn is_valid_public_key(curve: Curve, uncompressed: &[u8]) -> bool {
    let parameters = curve.parameters();
    let field = Modulus::new(parameters.p);
    Affine::from_sec1(parameters, &field, uncompressed).is_some()
}

pub(crate) mod p256 {
    use super::{Affine, Modulus, P256, Point, Words};

    fn scalar(secret: &[u8; 32]) -> Option<Words> {
        let scalar = Words::from_be(secret);
        let (_, below_order) = scalar.sub(P256.n);
        let valid = (scalar.zero_bit() ^ 1) & u64::from(below_order);
        (valid == 1).then_some(scalar)
    }

    fn multiply(field: &Modulus, point: Affine, scalar: Words) -> Point {
        let mut product = Point::IDENTITY;
        for bit in (0..256).rev() {
            let doubled = product.double(field);
            let added = doubled.add_affine(field, point);
            product = Point::select(doubled, added, scalar.bit(bit));
        }
        product
    }

    fn bytes(value: Words) -> [u8; 32] {
        let mut result = [0; 32];
        for (chunk, word) in result
            .as_chunks_mut::<8>()
            .0
            .iter_mut()
            .zip(value.0[..4].iter().rev())
        {
            *chunk = word.to_be_bytes();
        }
        result
    }

    /// Derive the TLS uncompressed SEC1 share from a valid big-endian scalar.
    pub(crate) fn public_key(secret: &[u8; 32]) -> Option<[u8; 65]> {
        let scalar = scalar(secret)?;
        let field = Modulus::new(P256.p);
        let point = multiply(&field, Affine::generator(&P256, &field), scalar);
        // P-256 has prime order. A valid scalar times a finite point is finite.
        let inverse = field.inverse(point.z, 256);
        let inverse_squared = field.square(inverse);
        let inverse_cubed = field.mul(inverse_squared, inverse);
        let x = field.decode(field.mul(point.x, inverse_squared));
        let y = field.decode(field.mul(point.y, inverse_cubed));
        let mut result = [4; 65];
        result[1..33].copy_from_slice(&bytes(x));
        result[33..].copy_from_slice(&bytes(y));
        Some(result)
    }

    /// Validate the peer share and return the fixed-width affine x-coordinate.
    pub(crate) fn shared_secret(secret: &[u8; 32], peer: &[u8]) -> Option<[u8; 32]> {
        let scalar = scalar(secret)?;
        let field = Modulus::new(P256.p);
        let peer = Affine::from_sec1(&P256, &field, peer)?;
        let point = multiply(&field, peer, scalar);
        let inverse = field.inverse(point.z, 256);
        let x = field.decode(field.mul(point.x, field.square(inverse)));
        Some(bytes(x))
    }
}

#[cfg(test)]
mod tests {
    use super::{Curve, p256, verify};

    fn hex<const N: usize>(value: &str) -> [u8; N] {
        assert_eq!(value.len(), N * 2);
        std::array::from_fn(|index| {
            u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).unwrap()
        })
    }

    #[test]
    fn nist_p256_public_share_and_shared_secret() {
        // NIST CAVP ECCCDH Primitive Test Vectors, P-256, COUNT 0 and 24.
        for (secret, peer, share, shared) in [
            (
                "7d7dc5f71eb29ddaf80d6214632eeae03d9058af1fb6d22ed80badb62bc1a534",
                concat!(
                    "04700c48f77f56584c5cc632ca65640db91b6bacce3a4df6b42ce7cc838833d287",
                    "db71e509e3fd9b060ddb20ba5c51dcc5948d46fbf640dfe0441782cab85fa4ac",
                ),
                concat!(
                    "04ead218590119e8876b29146ff89ca61770c4edbbf97d38ce385ed281d8a6b230",
                    "28af61281fd35e2fa7002523acc85a429cb06ee6648325389f59edfce1405141",
                ),
                "46fc62106420ff012e54a434fbdd2d25ccc5852060561e68040dd7778997bd7b",
            ),
            (
                "85a268f9d7772f990c36b42b0a331adc92b5941de0b862d5d89a347cbf8faab0",
                concat!(
                    "04356c5a444c049a52fee0adeb7e5d82ae5aa83030bfff31bbf8ce2096cf161c4b",
                    "57d128de8b2a57a094d1a001e572173f96e8866ae352bf29cddaf92fc85b2f92",
                ),
                concat!(
                    "049cf4b98581ca1779453cc816ff28b4100af56cf1bf2e5bc312d83b6b1b21d333",
                    "7a5504fcac5231a0d12d658218284868229c844a04a3450d6c7381abe080bf3b",
                ),
                "1e51373bd2c6044c129c436e742a55be2a668a85ae08441b6756445df5493857",
            ),
        ] {
            let secret = hex(secret);
            assert_eq!(p256::public_key(&secret), Some(hex(share)));
            assert_eq!(
                p256::shared_secret(&secret, &hex::<65>(peer)),
                Some(hex(shared))
            );
        }
    }

    #[test]
    fn p256_rejects_invalid_secret_and_peer_encodings() {
        let mut scalar_one = [0; 32];
        scalar_one[31] = 1;
        let generator = p256::public_key(&scalar_one).unwrap();
        for invalid in [
            [0; 32],
            hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"),
            [255; 32],
        ] {
            assert!(p256::public_key(&invalid).is_none());
            assert!(p256::shared_secret(&invalid, &generator).is_none());
        }
        let mut out_of_field = generator;
        out_of_field[1..33].copy_from_slice(&hex::<32>(
            "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
        ));
        let mut off_curve = generator;
        off_curve[64] ^= 1;
        let mut other_tag = generator;
        other_tag[0] = 2;
        for invalid in [
            &[0][..],
            &off_curve,
            &out_of_field,
            &other_tag,
            &generator[..64],
        ] {
            assert!(p256::shared_secret(&scalar_one, invalid).is_none());
        }
    }

    #[test]
    fn rfc6979_signature_profiles_still_verify() {
        // RFC 6979 A.2.5 and A.2.6, message "sample" using SHA-256/SHA-384.
        let p256_public = hex::<65>(concat!(
            "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6",
            "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299",
        ));
        let p256_signature = hex::<72>(concat!(
            "3046022100efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716",
            "022100f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8",
        ));
        let p384_public = hex::<97>(concat!(
            "04ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b300c64def8f0ea9055866064a254515480bc13",
            "8015d9b72d7d57244ea8ef9ac0c621896708a59367f9dfb9f54ca84b3f1c9db1288b231c3ae0d4fe7344fd2533264720",
        ));
        let p384_signature = hex::<104>(concat!(
            "306602310094edbb92a5ecb8aad4736e56c691916b3f88140666ce9fa73d64c4ea95ad133c81a648152e44acf96e36dd1e80fabe46",
            "02310099ef4aeb15f178cea1fe40db2603138f130e740a19624526203b6351d0a3a94fa329c145786e679e7b82c71a38628ac8",
        ));
        let p256_digest =
            hex::<32>("af2bdbe1aa9b6ec1e2ade1d694f41fc71a831d0268e9891562113d8a62add1bf");
        let p384_digest = hex::<48>(concat!(
            "9a9083505bc92276aec4be312696ef7bf3bf603f4bbd381196a029f340585312313",
            "bca4a9b5b890efee42c77b1ee25fe",
        ));
        for (curve, public, digest, signature) in [
            (
                Curve::P256,
                &p256_public[..],
                &p256_digest[..],
                &p256_signature[..],
            ),
            (
                Curve::P384,
                &p384_public[..],
                &p384_digest[..],
                &p384_signature[..],
            ),
        ] {
            assert!(verify(curve, public, digest, signature));
            let mut altered = digest.to_vec();
            altered[0] ^= 1;
            assert!(!verify(curve, public, &altered, signature));
        }
    }
}

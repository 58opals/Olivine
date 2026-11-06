//! BCH Schnorr signatures, following the 2019-05-15 BCH specification.
//! This is not BIP340. Nonces bind the raw 32-byte message and the exact BCH
//! `Schnorr+SHA256  ` algorithm domain, matching the pinned BCH reference.
//! No timing, secret-erasure or funded-custody qualification is claimed.

use std::fmt;

use crate::{
    hash::sha256,
    hmac::HmacSha256,
    secp256k1::{Field, Point, Scalar},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidSecretKey,
    InvalidPublicKey,
    InvalidSignature,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidSecretKey => "invalid BCH Schnorr secret key",
            Self::InvalidPublicKey => "invalid BCH Schnorr compressed public key",
            Self::InvalidSignature => "invalid BCH Schnorr signature",
        })
    }
}

impl std::error::Error for Error {}

fn challenge(r: &[u8; 32], public: &[u8; 33], message: &[u8; 32]) -> Scalar {
    let mut bytes = [0; 97];
    bytes[..32].copy_from_slice(r);
    bytes[32..65].copy_from_slice(public);
    bytes[65..].copy_from_slice(message);
    Scalar::reduced(&sha256(&bytes))
}

fn mac(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    let mut engine = HmacSha256::new(key);
    for part in parts {
        engine.update(part);
    }
    engine.finalize()
}

struct Nonces {
    key: [u8; 32],
    value: [u8; 32],
    retry: bool,
}

impl Nonces {
    fn new(secret: &[u8; 32], message: &[u8; 32]) -> Self {
        let mut seed = [0; 80];
        seed[..32].copy_from_slice(secret);
        seed[32..64].copy_from_slice(message);
        seed[64..].copy_from_slice(b"Schnorr+SHA256  ");
        let mut key = mac(&[0; 32], &[&[1; 32], &[0], &seed]);
        let mut value = mac(&key, &[&[1; 32]]);
        key = mac(&key, &[&value, &[1], &seed]);
        value = mac(&key, &[&value]);
        Self {
            key,
            value,
            retry: false,
        }
    }

    fn next(&mut self) -> [u8; 32] {
        if self.retry {
            self.key = mac(&self.key, &[&self.value, &[0]]);
            self.value = mac(&self.key, &[&self.value]);
        }
        self.value = mac(&self.key, &[&self.value]);
        self.retry = true;
        self.value
    }
}

pub fn sign(secret: &[u8; 32], message: &[u8; 32]) -> Result<[u8; 64], Error> {
    let secret_scalar = Scalar::secret(secret).map_err(|_| Error::InvalidSecretKey)?;
    let public = Point::generator()
        .mul(secret_scalar)
        .to_compressed()
        .map_err(|_| Error::InvalidSecretKey)?;
    let mut nonces = Nonces::new(secret, message);
    let nonce = loop {
        if let Ok(nonce) = Scalar::secret(&nonces.next()) {
            break nonce;
        }
    };
    let (x, y) = Point::generator()
        .mul(nonce)
        .affine()
        .ok_or(Error::InvalidSignature)?;
    let nonce = Scalar::select(nonce, nonce.negate(), y.residue_bit() ^ 1);
    let r = x.to_bytes();
    let s = nonce.add(challenge(&r, &public, message).mul(secret_scalar));
    let mut signature = [0; 64];
    signature[..32].copy_from_slice(&r);
    signature[32..].copy_from_slice(&s.to_bytes());
    Ok(signature)
}

pub fn verify(public: &[u8; 33], message: &[u8; 32], signature: &[u8; 64]) -> Result<(), Error> {
    let point = Point::from_compressed(public).map_err(|_| Error::InvalidPublicKey)?;
    let r_bytes: &[u8; 32] = signature[..32].try_into().unwrap();
    let r = Field::from_bytes(r_bytes).ok_or(Error::InvalidSignature)?;
    let s =
        Scalar::from_bytes(signature[32..].try_into().unwrap()).ok_or(Error::InvalidSignature)?;
    let e = challenge(r_bytes, public, message);
    let result = Point::generator().mul(s).add(point.mul(e).negate());
    let (x, y) = result.affine().ok_or(Error::InvalidSignature)?;
    if x != r || y.residue_bit() == 0 {
        return Err(Error::InvalidSignature);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::Nonces;

    #[test]
    fn deterministic_retry_advances_the_exact_bch_nonce_stream() {
        // Public maximum-message fixture input with independently derived candidates.
        let mut secret = [0; 32];
        secret[31] = 1;
        let mut nonces = Nonces::new(&secret, &[0xff; 32]);
        assert_eq!(
            nonces.next(),
            [
                0x4c, 0x53, 0x34, 0xcc, 0x05, 0xb7, 0x69, 0x94, 0x56, 0xd6, 0xb6, 0x7d, 0x0f, 0xc2,
                0xdd, 0xe5, 0x2a, 0x77, 0x4f, 0xa6, 0xe6, 0xb6, 0xb0, 0x07, 0x60, 0x5b, 0x73, 0x95,
                0x28, 0xd1, 0x41, 0xc7
            ]
        );
        assert_eq!(
            nonces.next(),
            [
                0x08, 0xdc, 0xa0, 0x30, 0x32, 0xc4, 0x72, 0x50, 0x2c, 0x57, 0xe2, 0x6d, 0xee, 0x4e,
                0x5d, 0xe6, 0xe4, 0x59, 0x33, 0xe9, 0x41, 0x61, 0xab, 0xcc, 0x9a, 0xa8, 0x37, 0x89,
                0x99, 0x5a, 0x72, 0x54
            ]
        );
    }
}

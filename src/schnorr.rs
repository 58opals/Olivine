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

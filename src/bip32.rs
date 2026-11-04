//! Private derivation for the fixed wallet profile; no extended-key export.
use crate::{hmac::hmac_sha512, secp256k1};

pub(crate) const EXHAUSTED: u32 = 1 << 31;
pub(crate) struct Key {
    secret: [u8; 32],
    chain_code: [u8; 32],
}
impl Drop for Key {
    fn drop(&mut self) {
        self.secret.fill(0);
        self.chain_code.fill(0);
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Error {
    InvalidMaster,
    InvalidChild,
    Exhausted,
}

impl Key {
    pub fn master(seed: &[u8]) -> Result<Self, Error> {
        let mut digest = hmac_sha512(b"Bitcoin seed", seed);
        let secret = digest[..32].try_into().unwrap();
        let chain_code = digest[32..].try_into().unwrap();
        digest.fill(0);
        secp256k1::public_key(&secret).map_err(|_| Error::InvalidMaster)?;
        Ok(Self { secret, chain_code })
    }
    pub fn public_key(&self) -> [u8; 33] {
        secp256k1::public_key(&self.secret).expect("validated BIP32 key")
    }
    /// The authority owns the digest and exact derivation path. Private scalar
    /// bytes never cross this bridge or become an adapter signing capability.
    pub(crate) fn sign_digest(&self, digest: &[u8; 32]) -> Result<[u8; 64], crate::schnorr::Error> {
        crate::schnorr::sign(&self.secret, digest)
    }
    fn apply_digest(&self, mut digest: [u8; 64]) -> Result<Self, Error> {
        let tweak: [u8; 32] = digest[..32].try_into().unwrap();
        let result = secp256k1::add_secret_tweak(&self.secret, &tweak).map(|secret| Self {
            secret,
            chain_code: digest[32..].try_into().unwrap(),
        });
        digest.fill(0);
        result.map_err(|_| Error::InvalidChild)
    }
    pub fn child(&self, index: u32) -> Result<Self, Error> {
        let mut data = [0; 37];
        if index & EXHAUSTED != 0 {
            data[1..33].copy_from_slice(&self.secret);
        } else {
            data[..33].copy_from_slice(&self.public_key());
        }
        data[33..].copy_from_slice(&index.to_be_bytes());
        let digest = hmac_sha512(&self.chain_code, &data);
        data.fill(0);
        self.apply_digest(digest)
    }
    pub fn next(&self, mut candidate: u32) -> Result<(Self, u32, u32), Error> {
        while candidate < EXHAUSTED {
            match self.child(candidate) {
                Ok(key) => return Ok((key, candidate, candidate + 1)),
                Err(Error::InvalidChild) => candidate += 1,
                Err(error) => return Err(error),
            }
        }
        Err(Error::Exhausted)
    }
}

pub(crate) fn account(seed: &[u8; 32], chipnet: bool, change: bool) -> Result<Key, Error> {
    let mut key = Key::master(seed)?;
    // These fixed nodes identify the profile. An invalid fixed path is refused,
    // never silently relabeled as a different purpose, coin type or account.
    for index in [
        44 | EXHAUSTED,
        (if chipnet { 1 } else { 145 }) | EXHAUSTED,
        EXHAUSTED,
        u32::from(change),
    ] {
        key = key.child(index)?;
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
    #[test]
    fn pinned_bip32_raw_vectors_and_invalid_candidates() {
        let mut count = 0;
        for line in include_str!("../tests/fixtures/bip32-raw.tsv")
            .lines()
            .filter(|s| !s.starts_with('#') && !s.is_empty())
        {
            let c: Vec<_> = line.split_ascii_whitespace().collect();
            let mut key = Key::master(&hex(c[0])).unwrap();
            for part in c[1].split('/').skip(1) {
                let hardened = part.ends_with('h');
                let index: u32 = part.trim_end_matches('h').parse().unwrap();
                key = key
                    .child(index | if hardened { EXHAUSTED } else { 0 })
                    .unwrap();
            }
            assert_eq!(key.secret.as_slice(), hex(c[2]));
            assert_eq!(key.chain_code.as_slice(), hex(c[3]));
            assert_eq!(key.public_key().as_slice(), hex(c[4]));
            count += 1;
        }
        assert_eq!(count, 25);
        let key = Key::master(&[1; 32]).unwrap();
        let mut digest = [0; 64];
        digest[..32].copy_from_slice(&hex(
            "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
        ));
        assert!(matches!(key.apply_digest(digest), Err(Error::InvalidChild)));
        digest[..32].fill(0);
        let same = key.apply_digest(digest).unwrap();
        assert_eq!(same.secret, key.secret);
        assert!(matches!(key.next(EXHAUSTED), Err(Error::Exhausted)));
    }
}

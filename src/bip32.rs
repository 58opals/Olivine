//! Private derivation for the fixed wallet profile; no extended-key export.
use crate::{bip39, hmac::hmac_sha512, secp256k1, wallet::Secret};
use std::hint::black_box;

pub(crate) const EXHAUSTED: u32 = 1 << 31;

/// The stored 32 bytes have meaning only under their recorded derivation profile.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Seed {
    Raw([u8; 32]),
    Words([u8; 32]),
}

impl Seed {
    pub(crate) fn profile(&self) -> &'static str {
        match self {
            Self::Raw(_) => "bip44-v1",
            Self::Words(_) => "bip44-bip39-english-24-v1",
        }
    }

    pub(crate) fn from_profile(profile: &str, bytes: [u8; 32]) -> Option<Self> {
        match profile {
            "bip44-v1" => Some(Self::Raw(bytes)),
            "bip44-bip39-english-24-v1" => Some(Self::Words(bytes)),
            _ => None,
        }
    }

    pub(crate) fn bytes(&self) -> &[u8; 32] {
        match self {
            Self::Raw(bytes) | Self::Words(bytes) => bytes,
        }
    }

    pub(crate) fn clear(&mut self) {
        let bytes = match self {
            Self::Raw(bytes) | Self::Words(bytes) => bytes,
        };
        bytes.fill(0);
        black_box(bytes);
    }

    pub(crate) fn account(&self, chipnet: bool, change: bool) -> Result<Key, Error> {
        match self {
            Self::Raw(seed) => account(seed, chipnet, change),
            Self::Words(entropy) => {
                let mut seed = Secret::from_bytes(bip39::seed(entropy));
                let result = account_from_seed(seed.as_bytes(), chipnet, change);
                seed.as_mut_bytes().fill(0);
                black_box(seed.as_bytes());
                result
            }
        }
    }
}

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
    account_from_seed(seed, chipnet, change)
}

fn account_from_seed(seed: &[u8], chipnet: bool, change: bool) -> Result<Key, Error> {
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

    #[test]
    fn fixed_mnemonic_profile_uses_the_entire_derived_seed() {
        let mut seed = Seed::Words([0; 32]);
        let tag = seed.profile();
        assert_eq!(tag, "bip44-bip39-english-24-v1");
        assert!(Seed::from_profile(tag, *seed.bytes()) == Some(seed));
        assert!(Seed::from_profile("unknown", [0; 32]).is_none());

        // Python PBKDF2, BIP32 and secp256k1 known answers for this empty
        // passphrase sentence. These exercise both network and branch choices.
        for (chipnet, change, compressed) in [
            (
                false,
                false,
                "02cd17a7a563def7aefb5249639e4d531cfc9c4e5badea1e59e2fcbe179fe49bcf",
            ),
            (
                false,
                true,
                "038efbf51817487b9900bef408131f4beb545ea58ca397daaa416008331b8bb48e",
            ),
            (
                true,
                false,
                "035a6f28253f35e2ff1ab0b086b8c87f731159661157e5be2ca98188369625dc32",
            ),
            (
                true,
                true,
                "03c71cdd713224479fff24b56db524c2385acf09725605e7440de0c34272e2abf5",
            ),
        ] {
            let derived = seed.account(chipnet, change).unwrap().child(0).unwrap();
            assert_eq!(derived.public_key().as_slice(), hex(compressed));
        }

        let raw = Seed::Raw([1; 32]);
        assert_eq!(raw.profile(), "bip44-v1");
        assert!(Seed::from_profile(raw.profile(), *raw.bytes()) == Some(raw));
        let legacy = account(raw.bytes(), false, false).unwrap();
        assert_eq!(
            raw.account(false, false).unwrap().public_key(),
            legacy.public_key()
        );
        seed = Seed::Words([0xff; 32]);
        seed.clear();
        assert!(seed == Seed::Words([0; 32]));
    }
}

//! BIP32 derivation for wallet accounts and their receive and change branches.
use crate::{bip39, hmac::hmac_sha512, secp256k1, wallet::Secret};
use std::{fmt, hint::black_box, str::FromStr};

pub(crate) const EXHAUSTED: u32 = 1 << 31;
// BIP32 serializes depth in a byte. Leave room for the branch and address index.
const MAX_ACCOUNT_DEPTH: usize = u8::MAX as usize - 2;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AccountPath(Box<[u32]>);

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct InvalidAccountPath;

impl FromStr for AccountPath {
    type Err = InvalidAccountPath;

    fn from_str(path: &str) -> Result<Self, Self::Err> {
        let mut parts = path.split('/');
        if parts.next() != Some("m") {
            return Err(InvalidAccountPath);
        }
        let mut indices = Vec::new();
        for part in parts {
            let number = part.strip_suffix(['\'', 'h']);
            let digits = number.unwrap_or(part);
            if indices.len() == MAX_ACCOUNT_DEPTH
                || digits.is_empty()
                || (digits.len() > 1 && digits.starts_with('0'))
                || !digits.bytes().all(|byte| byte.is_ascii_digit())
            {
                return Err(InvalidAccountPath);
            }
            let index = digits
                .parse::<u32>()
                .ok()
                .filter(|index| *index < EXHAUSTED)
                .ok_or(InvalidAccountPath)?;
            indices.push(index | if number.is_some() { EXHAUSTED } else { 0 });
        }
        Ok(Self(indices.into_boxed_slice()))
    }
}

impl fmt::Display for AccountPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("m")?;
        for &index in self.0.iter() {
            write!(f, "/{}", index & !EXHAUSTED)?;
            if index & EXHAUSTED != 0 {
                f.write_str("'")?;
            }
        }
        Ok(())
    }
}

impl AccountPath {
    pub(crate) fn for_network(chipnet: bool) -> Self {
        Self(default_account_indices(chipnet).into())
    }

    pub(crate) fn isolates_account(&self) -> bool {
        self.0.last().is_some_and(|index| index & EXHAUSTED != 0)
    }
}

pub(crate) const CONFIGURED_PROFILE: &str = "bip32-bip39-english-v1";
pub(crate) const DELEGATED_PROFILE: &str = "bip32-delegated-account-v1";

/// Seed material has meaning only under its recorded derivation profile.
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum Seed {
    Raw([u8; 32]),
    Words([u8; 32]),
    Configured(Box<ConfiguredSeed>),
    Delegated(Box<DelegatedAccount>),
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct DelegatedAccount {
    pub(crate) path: AccountPath,
    material: [u8; 64],
}

impl DelegatedAccount {
    pub(crate) fn new(path: AccountPath, material: &[u8; 64]) -> Result<Self, Error> {
        if !path.isolates_account() {
            return Err(Error::InvalidChild);
        }
        secp256k1::public_key(material[..32].try_into().expect("scalar length"))
            .map_err(|_| Error::InvalidChild)?;
        Ok(Self {
            path,
            material: *material,
        })
    }

    pub(crate) fn bytes(&self) -> &[u8; 64] {
        &self.material
    }

    fn node(&self) -> Key {
        Key {
            secret: self.material[..32].try_into().expect("scalar length"),
            chain_code: self.material[32..].try_into().expect("chain code length"),
        }
    }

    fn clear(&mut self) {
        self.material.fill(0);
        black_box(&mut self.material);
    }
}

impl Drop for DelegatedAccount {
    fn drop(&mut self) {
        self.clear();
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ConfiguredSeed {
    pub(crate) entropy: bip39::Entropy,
    pub(crate) path: AccountPath,
    pub(crate) uses_passphrase: bool,
    pub(crate) derived: [u8; 64],
}

impl ConfiguredSeed {
    fn clear(&mut self) {
        self.derived.fill(0);
        black_box(&mut self.derived);
    }
}

impl Drop for ConfiguredSeed {
    fn drop(&mut self) {
        self.clear();
    }
}

impl Seed {
    pub(crate) fn from_mnemonic(
        entropy: bip39::Entropy,
        passphrase: &str,
        path: Option<AccountPath>,
        chipnet: bool,
    ) -> Self {
        let default = AccountPath::for_network(chipnet);
        let path = path.unwrap_or_else(|| default.clone());
        if passphrase.is_empty()
            && path == default
            && let Ok(bytes) = entropy.as_bytes().try_into()
        {
            return Self::Words(bytes);
        }
        Self::configured_mnemonic(entropy, passphrase, path)
    }

    pub(crate) fn configured_mnemonic(
        entropy: bip39::Entropy,
        passphrase: &str,
        path: AccountPath,
    ) -> Self {
        let derived = bip39::seed_with_passphrase(&entropy, passphrase);
        Self::Configured(Box::new(ConfiguredSeed {
            entropy,
            path,
            uses_passphrase: !passphrase.is_empty(),
            derived,
        }))
    }

    pub(crate) fn profile(&self) -> &'static str {
        match self {
            Self::Raw(_) => "bip44-v1",
            Self::Words(_) => "bip44-bip39-english-24-v1",
            Self::Configured(_) => CONFIGURED_PROFILE,
            Self::Delegated(_) => DELEGATED_PROFILE,
        }
    }

    pub(crate) fn from_profile(profile: &str, bytes: [u8; 32]) -> Option<Self> {
        match profile {
            "bip44-v1" => Some(Self::Raw(bytes)),
            "bip44-bip39-english-24-v1" => Some(Self::Words(bytes)),
            _ => None,
        }
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        match self {
            Self::Raw(bytes) | Self::Words(bytes) => bytes,
            Self::Configured(configured) => configured.entropy.as_bytes(),
            Self::Delegated(account) => account.bytes(),
        }
    }

    pub(crate) fn is_words(&self) -> bool {
        matches!(self, Self::Words(_) | Self::Configured(_))
    }

    pub(crate) fn mnemonic(&self) -> Option<bip39::Mnemonic> {
        match self {
            Self::Raw(_) | Self::Delegated(_) => None,
            Self::Words(entropy) => Some(bip39::mnemonic(entropy)),
            Self::Configured(configured) => Some(bip39::mnemonic_from_entropy(&configured.entropy)),
        }
    }

    pub(crate) fn clear(&mut self) {
        let bytes = match self {
            Self::Raw(bytes) | Self::Words(bytes) => bytes,
            Self::Configured(configured) => return configured.clear(),
            Self::Delegated(account) => return account.clear(),
        };
        bytes.fill(0);
        black_box(bytes);
    }

    pub(crate) fn account(&self, chipnet: bool, change: bool) -> Result<Key, Error> {
        self.account_node(chipnet)?.child(u32::from(change))
    }

    fn account_node(&self, chipnet: bool) -> Result<Key, Error> {
        match self {
            Self::Raw(seed) => derive_path(seed, &default_account_indices(chipnet)),
            Self::Words(entropy) => {
                let mut seed = Secret::from_bytes(bip39::seed(entropy));
                let result = derive_path(seed.as_bytes(), &default_account_indices(chipnet));
                seed.as_mut_bytes().fill(0);
                black_box(seed.as_bytes());
                result
            }
            Self::Configured(configured) => derive_path(&configured.derived, &configured.path.0),
            Self::Delegated(account) => Ok(account.node()),
        }
    }

    pub(crate) fn public_account(&self, chipnet: bool) -> Result<(AccountPath, PublicKey), Error> {
        let path = match self {
            Self::Configured(configured) => configured.path.clone(),
            Self::Delegated(account) => account.path.clone(),
            _ => AccountPath::for_network(chipnet),
        };
        let node = self.account_node(chipnet)?;
        Ok((path, PublicKey::new(node.public_key(), node.chain_code)?))
    }

    pub(crate) fn delegate(&self, chipnet: bool) -> Result<DelegatedAccount, Error> {
        let (path, _) = self.public_account(chipnet)?;
        if !self.is_words() || !path.isolates_account() {
            return Err(Error::InvalidChild);
        }
        let node = self.account_node(chipnet)?;
        let mut material = Secret::from_bytes([0; 64]);
        material.as_mut_bytes()[..32].copy_from_slice(&node.secret);
        material.as_mut_bytes()[32..].copy_from_slice(&node.chain_code);
        DelegatedAccount::new(path, material.as_bytes())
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

/// Extended public key material. This type derives unhardened children only.
#[derive(Clone, Copy)]
pub(crate) struct PublicKey {
    compressed: [u8; 33],
    point: secp256k1::Point,
    chain_code: [u8; 32],
}

impl PublicKey {
    pub(crate) fn new(compressed: [u8; 33], chain_code: [u8; 32]) -> Result<Self, Error> {
        let point =
            secp256k1::Point::from_compressed(&compressed).map_err(|_| Error::InvalidChild)?;
        Ok(Self {
            compressed,
            point,
            chain_code,
        })
    }

    pub(crate) fn public_key(&self) -> [u8; 33] {
        self.compressed
    }

    pub(crate) fn chain_code(&self) -> [u8; 32] {
        self.chain_code
    }

    pub(crate) fn child(&self, index: u32) -> Result<Self, Error> {
        if index >= EXHAUSTED {
            return Err(Error::Exhausted);
        }
        let mut data = [0; 37];
        data[..33].copy_from_slice(&self.compressed);
        data[33..].copy_from_slice(&index.to_be_bytes());
        let digest = hmac_sha512(&self.chain_code, &data);
        let tweak = secp256k1::Scalar::from_bytes(digest[..32].try_into().unwrap())
            .ok_or(Error::InvalidChild)?;
        let point = self.point.add(secp256k1::Point::generator().mul(tweak));
        let compressed = point.to_compressed().map_err(|_| Error::InvalidChild)?;
        Ok(Self {
            compressed,
            point,
            chain_code: digest[32..].try_into().unwrap(),
        })
    }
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

#[cfg(test)]
pub(crate) fn account(seed: &[u8; 32], chipnet: bool, change: bool) -> Result<Key, Error> {
    derive_path(seed, &default_account_indices(chipnet))?.child(u32::from(change))
}

fn default_account_indices(chipnet: bool) -> [u32; 3] {
    [
        44 | EXHAUSTED,
        (if chipnet { 1 } else { 145 }) | EXHAUSTED,
        EXHAUSTED,
    ]
}

fn derive_path(seed: &[u8], indices: &[u32]) -> Result<Key, Error> {
    let mut key = Key::master(seed)?;
    // A path identifies exact nodes. Refuse an invalid fixed child rather than
    // advancing to a different path. Only the address allocator uses `next`.
    for &index in indices {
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
            let path: AccountPath = c[1].parse().unwrap();
            let key = derive_path(&hex(c[0]), &path.0).unwrap();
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
    fn public_children_match_independent_bip32_vectors() {
        let vectors: Vec<Vec<&str>> = include_str!("../tests/fixtures/bip32-raw.tsv")
            .lines()
            .filter(|s| !s.starts_with('#') && !s.is_empty())
            .map(|s| s.split_ascii_whitespace().collect())
            .collect();
        let mut checked = 0;
        for child in &vectors {
            let Some((path, index)) = child[1].rsplit_once('/') else {
                continue;
            };
            let Ok(index) = index.parse() else {
                continue;
            };
            let Some(parent) = vectors
                .iter()
                .find(|row| row[0] == child[0] && row[1] == path)
            else {
                continue;
            };
            let parent = PublicKey::new(
                hex(parent[4]).try_into().unwrap(),
                hex(parent[3]).try_into().unwrap(),
            )
            .unwrap();
            let key = parent.child(index).unwrap();
            assert_eq!(key.public_key().as_slice(), hex(child[4]));
            assert_eq!(key.chain_code().as_slice(), hex(child[3]));
            assert!(matches!(parent.child(EXHAUSTED), Err(Error::Exhausted)));
            checked += 1;
        }
        assert_eq!(checked, 6);
    }

    #[test]
    fn account_path_requires_absolute_canonical_components_and_address_depth() {
        for (input, canonical) in [
            ("m", "m"),
            ("m/0h/1/2'", "m/0'/1/2'"),
            ("m/2147483647/2147483647'", "m/2147483647/2147483647'"),
        ] {
            let path = input.parse::<AccountPath>().unwrap();
            assert_eq!(path.to_string(), canonical);
            assert_eq!(canonical.parse::<AccountPath>().unwrap(), path);
        }
        for input in [
            "",
            "M",
            "44'/145'/0'",
            "m/",
            "m//0",
            "m/0/",
            " m/0",
            "m/0 ",
            "m/00",
            "m/-1",
            "m/+1",
            "m/h",
            "m/0hh",
            "m/１",
            "m/0/*",
            "m/2147483648",
            "m/2147483648'",
            "m/4294967296",
        ] {
            assert_eq!(
                input.parse::<AccountPath>(),
                Err(InvalidAccountPath),
                "{input}"
            );
        }
        let deepest = format!("m{}", "/0".repeat(253));
        assert_eq!(deepest.parse::<AccountPath>().unwrap().to_string(), deepest);
        assert_eq!(
            format!("{deepest}/0").parse::<AccountPath>(),
            Err(InvalidAccountPath)
        );
        assert_eq!(AccountPath::for_network(false).to_string(), "m/44'/145'/0'");
        assert_eq!(AccountPath::for_network(true).to_string(), "m/44'/1'/0'");
    }

    #[test]
    fn mixed_account_appends_ordinary_receive_and_change_branches() {
        let seed = hex("000102030405060708090a0b0c0d0e0f");
        let path: AccountPath = "m/0'/1/2'".parse().unwrap();
        // Extend BIP32 vector 1's m/0'/1/2' using Python HMAC and LibreSSL.
        for (change, public) in [
            (
                false,
                "039d33e949692a8c161529e712d5835b6280ffc19e792fe260e454ccb9edb4843c",
            ),
            (
                true,
                "0383717a90e986308ef01619a7ab59308d872918d7b6db7c61903182d8651c60d8",
            ),
        ] {
            let child = derive_path(&seed, &path.0)
                .unwrap()
                .child(u32::from(change))
                .unwrap()
                .child(7)
                .unwrap();
            assert_eq!(child.public_key().as_slice(), hex(public));
        }
    }

    #[test]
    fn fixed_mnemonic_profile_uses_the_entire_derived_seed() {
        let mut seed = Seed::Words([0; 32]);
        let tag = seed.profile();
        assert_eq!(tag, "bip44-bip39-english-24-v1");
        assert!(Seed::from_profile(tag, seed.bytes().try_into().unwrap()).as_ref() == Some(&seed));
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
        assert!(
            Seed::from_profile(raw.profile(), raw.bytes().try_into().unwrap()).as_ref()
                == Some(&raw)
        );
        let legacy = account(raw.bytes().try_into().unwrap(), false, false).unwrap();
        assert_eq!(
            raw.account(false, false).unwrap().public_key(),
            legacy.public_key()
        );
        seed = Seed::Words([0xff; 32]);
        seed.clear();
        assert!(seed == Seed::Words([0; 32]));
    }
}

//! English BIP39, with 24-word generation and optional seed passphrases.

use crate::{
    hash::sha256,
    hmac::{HmacSha512, hmac_sha512},
    wallet::Secret,
};
use std::{hint::black_box, sync::OnceLock};

mod normalization;

const WORD_COUNT: usize = 24;
const WORD_BITS: usize = 11;
const DICTIONARY_LEN: usize = 1 << WORD_BITS;
const ENTROPY_LEN: usize = 32;
const PACKED_LEN: usize = ENTROPY_LEN + 1;
const MAX_WORD_LEN: usize = 8;
const SENTENCE_LEN: usize = WORD_COUNT * MAX_WORD_LEN + WORD_COUNT - 1;

// BIP39 English list, MIT, bitcoin/bips 9f3d3bc6a60db16efbdc71ac8f7ea30217fc0c39.
const ENGLISH: &str = include_str!("bip39/english.txt");

fn wordlist() -> &'static [&'static str; DICTIONARY_LEN] {
    static WORDS: OnceLock<[&str; DICTIONARY_LEN]> = OnceLock::new();
    WORDS.get_or_init(|| {
        let mut lines = ENGLISH.lines();
        let words = std::array::from_fn(|_| lines.next().expect("complete BIP39 wordlist"));
        assert!(lines.next().is_none(), "complete BIP39 wordlist");
        words
    })
}

pub(crate) struct Mnemonic {
    bytes: [u8; SENTENCE_LEN],
    len: usize,
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Entropy {
    bytes: [u8; ENTROPY_LEN],
    len: usize,
}

impl Entropy {
    pub(crate) fn from_slice(bytes: &[u8]) -> Result<Self, ()> {
        if !matches!(bytes.len(), 16 | 20 | 24 | 28 | 32) {
            return Err(());
        }
        let mut entropy = Self {
            bytes: [0; ENTROPY_LEN],
            len: bytes.len(),
        };
        entropy.bytes[..entropy.len].copy_from_slice(bytes);
        Ok(entropy)
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

impl Drop for Entropy {
    fn drop(&mut self) {
        self.bytes.fill(0);
        black_box(&self.bytes);
    }
}

impl Mnemonic {
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    fn append(&mut self, text: &[u8]) {
        let end = self.len + text.len();
        self.bytes[self.len..end].copy_from_slice(text);
        self.len = end;
    }
}

impl Drop for Mnemonic {
    fn drop(&mut self) {
        self.bytes.fill(0);
        black_box(&self.bytes);
    }
}

fn ascii_whitespace(byte: &u8) -> bool {
    matches!(byte, b'\t'..=b'\r' | b' ')
}

pub(crate) fn parse(input: &[u8]) -> Result<[u8; ENTROPY_LEN], ()> {
    parse_entropy(input)?.as_bytes().try_into().map_err(|_| ())
}

/// English words already have their BIP39 NFKD form. Only ASCII whitespace
/// separates words, including in the legacy 24-word profile.
pub(crate) fn parse_entropy(input: &[u8]) -> Result<Entropy, ()> {
    let words = input
        .split(ascii_whitespace)
        .filter(|word| !word.is_empty());
    let mut packed = Secret::from_bytes([0; PACKED_LEN]);
    let mut count = 0;
    for (word, selected) in words.enumerate() {
        if word == WORD_COUNT {
            return Err(());
        }
        let index = wordlist()
            .binary_search_by(|candidate| candidate.as_bytes().cmp(selected))
            .map_err(|_| ())?;
        for bit in 0..WORD_BITS {
            let offset = word * WORD_BITS + bit;
            let value = ((index >> (WORD_BITS - 1 - bit)) & 1) as u8;
            packed.as_mut_bytes()[offset / 8] |= value << (7 - offset % 8);
        }
        count += 1;
    }
    if !matches!(count, 12 | 15 | 18 | 21 | 24) {
        return Err(());
    }
    let len = count / 3 * 4;
    let (entropy, checksum) = packed.as_bytes().split_at(len);
    let mask = u8::MAX << (8 - len / 4);
    if (sha256(entropy)[0] ^ checksum[0]) & mask != 0 {
        return Err(());
    }
    Entropy::from_slice(entropy)
}

pub(crate) fn mnemonic(entropy: &[u8; ENTROPY_LEN]) -> Mnemonic {
    render(entropy)
}

pub(crate) fn mnemonic_from_entropy(entropy: &Entropy) -> Mnemonic {
    render(entropy.as_bytes())
}

fn render(entropy: &[u8]) -> Mnemonic {
    let mut packed = Secret::from_bytes([0; PACKED_LEN]);
    let (contents, checksum) = packed.as_mut_bytes().split_at_mut(entropy.len());
    contents.copy_from_slice(entropy);
    checksum[0] = sha256(entropy)[0];
    let mut output = Mnemonic {
        bytes: [0; SENTENCE_LEN],
        len: 0,
    };
    for word in 0..entropy.len() / 4 * 3 {
        let mut index = 0;
        for bit in 0..WORD_BITS {
            let offset = word * WORD_BITS + bit;
            let value = (packed.as_bytes()[offset / 8] >> (7 - offset % 8)) & 1;
            index = (index << 1) | usize::from(value);
        }
        if word != 0 {
            output.append(b" ");
        }
        output.append(wordlist()[index].as_bytes());
    }
    output
}

pub(crate) fn seed(entropy: &[u8; ENTROPY_LEN]) -> [u8; 64] {
    seed_from_sentence(mnemonic(entropy).as_bytes(), b"")
}

pub(crate) fn seed_with_passphrase(entropy: &Entropy, passphrase: &str) -> [u8; 64] {
    let words = mnemonic_from_entropy(entropy);
    if passphrase.is_ascii() {
        return seed_from_sentence(words.as_bytes(), passphrase.as_bytes());
    }
    derive_seed(words.as_bytes(), |hmac| {
        let mut encoded = Secret::<4>::from_bytes([0; 4]);
        normalization::for_each_nfkd(passphrase, |scalar| {
            hmac.update(scalar.encode_utf8(encoded.as_mut_bytes()).as_bytes());
        });
    })
}

// PBKDF2-HMAC-SHA512, 2048 iterations. A 64-byte result uses one block.
// Callers supply the BIP39 NFKD sentence and passphrase bytes.
fn seed_from_sentence(sentence: &[u8], passphrase: &[u8]) -> [u8; 64] {
    derive_seed(sentence, |hmac| hmac.update(passphrase))
}

fn derive_seed(sentence: &[u8], salt: impl FnOnce(&mut HmacSha512)) -> [u8; 64] {
    let mut hmac = HmacSha512::new(sentence);
    hmac.update(b"mnemonic");
    salt(&mut hmac);
    hmac.update(&1u32.to_be_bytes());
    let mut block = hmac.finalize();
    let mut derived = block;
    for _ in 1..2048 {
        block = hmac_sha512(sentence, &block);
        for (result_byte, block_byte) in derived.iter_mut().zip(&block) {
            *result_byte ^= block_byte;
        }
    }
    block.fill(0);
    black_box(&block);
    derived
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet_state::{hex, unhex};

    #[test]
    fn official_english_list_and_fixed_profile_sentence() {
        let words = wordlist();
        assert_eq!(
            hex(&sha256(ENGLISH.as_bytes())),
            "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"
        );
        assert!(words.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(words.iter().all(|word| {
            !word.is_empty()
                && word.len() <= MAX_WORD_LEN
                && word.bytes().all(|b| b.is_ascii_lowercase())
        }));

        let entropy: [u8; 32] = std::array::from_fn(|index| index as u8);
        let expected = b"abandon amount liar amount expire adjust cage candy arch gather drum bullet absurd math era live bid rhythm alien crouch range attend journey unaware";
        assert_eq!(mnemonic(&entropy).as_bytes(), expected);
        assert_eq!(parse(expected), Ok(entropy));

        let spaced = format!(
            "\r\n {}\t\x0b ",
            std::str::from_utf8(expected)
                .unwrap()
                .replace(' ', "\x0c\t  ")
        );
        assert_eq!(parse(spaced.as_bytes()), Ok(entropy));
    }

    #[test]
    fn profile_refuses_wrong_counts_unknown_and_noncanonical_words_and_bad_checksum() {
        let valid = "abandon ".repeat(23) + "art";
        assert_eq!(parse(valid.as_bytes()), Ok([0; 32]));
        for invalid in [
            "abandon ".repeat(11) + "about",
            "abandon ".repeat(22) + "art",
            valid.clone() + " art",
            valid.replacen("abandon", "Abandon", 1),
            valid.replacen("abandon", "nonword", 1),
            valid.replacen(' ', "\u{a0}", 1),
            "abandon ".repeat(23) + "abandon",
        ] {
            assert_eq!(parse(invalid.as_bytes()), Err(()));
        }
        assert_eq!(parse(&[0xff]), Err(()));
    }

    #[test]
    fn bip39_published_trezor_seeds_and_empty_passphrase_profile() {
        // Trezor python-mnemonic d4b106cdec196202d44628026fcb8fedc8ea50c1.
        // The 12/18/24-word vectors are published. The same pinned reference
        // computed the 15/21-word answers from ascending public entropy bytes.
        for (entropy, words, expected) in [
            (
                vec![0; 16],
                "abandon ".repeat(11) + "about",
                "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04",
            ),
            (
                (0..20).collect(),
                "abandon amount liar amount expire adjust cage candy arch gather drum bullet absurd math exhibit".into(),
                "cba70e181dbb47eb96b810e56bca069555cd70ec95acc73a1639fafae2acf1b71b404a29d501857e6cffc28b2544883f47d861fd08bd767dccca7382793f3154",
            ),
            (
                vec![0; 24],
                "abandon ".repeat(17) + "agent",
                "035895f2f481b1b0f01fcf8c289c794660b289981a78f8106447707fdd9666ca06da5a9a565181599b79f53b844d8a71dd9f439c52a3d7b3e8a79c906ac845fa",
            ),
            (
                (0..28).collect(),
                "abandon amount liar amount expire adjust cage candy arch gather drum bullet absurd math era live bid rhythm alien crouch saddle".into(),
                "a3e86fc4e3dd1d295b325c5b441ffc8e996693c368cdf79e21a1ec5ff0b97eb4802ef1ef862b1dabacd5bbe05cb9b5c40e5a474ad95467ee3bdce0d1b083ab15",
            ),
            (
                vec![0; 32],
                "abandon ".repeat(23) + "art",
                "bda85446c68413707090a52022edd26a1c9462295029f2e60cd7c4f2bbd3097170af7a4d73245cafa9c3cca8d561a7c3de6f5d4a10be8ed2a5e608d68f92fcc8",
            ),
        ] {
            let parsed = parse_entropy(words.as_bytes()).unwrap();
            assert_eq!(parsed.as_bytes(), entropy);
            assert_eq!(mnemonic_from_entropy(&parsed).as_bytes(), words.as_bytes());
            assert_eq!(seed_with_passphrase(&parsed, "TREZOR"), unhex(expected).unwrap());

            let (prefix, tail) = words.rsplit_once(' ').unwrap();
            let index = wordlist().binary_search(&tail).unwrap();
            // The last bit of the last word belongs to the checksum at every width.
            let invalid = format!("{prefix} {}", wordlist()[index ^ 1]);
            assert!(parse_entropy(invalid.as_bytes()).is_err());
        }
        // Independently derived with Python hashlib.pbkdf2_hmac.
        assert_eq!(
            seed(&[0; 32]),
            unhex("408b285c123836004f4b8842c89324c1f01382450c0d439af345ba7fc49acf705489c6fc77dbd4e3dc1dd8cc6bc9f043db8ada1e243c4a0eafb290d399480840").unwrap(),
        );
    }

    #[test]
    fn seed_passphrase_nfkd_preserves_spaces_and_canonical_order() {
        let entropy = Entropy::from_slice(&[0; 16]).unwrap();
        let composed = "  \u{212b}\u{0315}\u{0300}\u{2126}\u{ff21}\u{ac01}\u{fb03}\u{a0}\u{1f642} ";
        let decomposed =
            "  A\u{030a}\u{0300}\u{0315}\u{03a9}A\u{1100}\u{1161}\u{11a8}ffi \u{1f642} ";
        // Independently normalized and derived by Python unicodedata and hashlib.
        let expected = unhex("04f0d9d941bf4d2b57934d135f55cbdffd16474e348d4739a6614b371c6cdb883b9a137619322e8a9a1c13008851cb414a69b8037903b695dcc67eed48a60aa2").unwrap();
        assert_eq!(seed_with_passphrase(&entropy, composed), expected);
        assert_eq!(seed_with_passphrase(&entropy, decomposed), expected);
        assert_ne!(seed_with_passphrase(&entropy, composed.trim()), expected);
    }
}

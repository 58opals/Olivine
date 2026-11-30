//! English 24-word BIP39 with an empty BIP39 passphrase.

use crate::{
    hash::sha256,
    hmac::{HmacSha512, hmac_sha512},
    wallet::Secret,
};
use std::{hint::black_box, sync::OnceLock};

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

/// Only the fixed English profile is accepted. Lowercase ASCII words already
/// have their BIP39 NFKD form, and ASCII whitespace separates the words.
pub(crate) fn parse(input: &[u8]) -> Result<[u8; ENTROPY_LEN], ()> {
    let mut input = input
        .split(ascii_whitespace)
        .filter(|word| !word.is_empty());
    let mut packed = Secret::from_bytes([0; PACKED_LEN]);
    for word in 0..WORD_COUNT {
        let selected = input.next().ok_or(())?;
        let index = wordlist()
            .binary_search_by(|candidate| candidate.as_bytes().cmp(selected))
            .map_err(|_| ())?;
        for bit in 0..WORD_BITS {
            let offset = word * WORD_BITS + bit;
            let value = ((index >> (WORD_BITS - 1 - bit)) & 1) as u8;
            packed.as_mut_bytes()[offset / 8] |= value << (7 - offset % 8);
        }
    }
    let (entropy, checksum) = packed.as_bytes().split_at(ENTROPY_LEN);
    if input.next().is_some() || sha256(entropy)[0] != checksum[0] {
        return Err(());
    }
    Ok(entropy.try_into().expect("fixed BIP39 entropy length"))
}

pub(crate) fn mnemonic(entropy: &[u8; ENTROPY_LEN]) -> Mnemonic {
    let mut packed = Secret::from_bytes([0; PACKED_LEN]);
    let (contents, checksum) = packed.as_mut_bytes().split_at_mut(ENTROPY_LEN);
    contents.copy_from_slice(entropy);
    checksum[0] = sha256(entropy)[0];
    let mut output = Mnemonic {
        bytes: [0; SENTENCE_LEN],
        len: 0,
    };
    for word in 0..WORD_COUNT {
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

// PBKDF2-HMAC-SHA512, 2048 iterations. A 64-byte result uses one block.
// Callers supply the BIP39 NFKD sentence and passphrase bytes.
fn seed_from_sentence(sentence: &[u8], passphrase: &[u8]) -> [u8; 64] {
    let mut hmac = HmacSha512::new(sentence);
    hmac.update(b"mnemonic");
    hmac.update(passphrase);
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
        let twelve = "abandon ".repeat(11) + "about";
        let twenty_four = mnemonic(&[0; 32]);
        assert_eq!(
            twenty_four.as_bytes(),
            ("abandon ".repeat(23) + "art").as_bytes()
        );
        assert_eq!(
            seed_from_sentence(twelve.as_bytes(), b"TREZOR"),
            unhex("c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04").unwrap(),
        );
        assert_eq!(
            seed_from_sentence(twenty_four.as_bytes(), b"TREZOR"),
            unhex("bda85446c68413707090a52022edd26a1c9462295029f2e60cd7c4f2bbd3097170af7a4d73245cafa9c3cca8d561a7c3de6f5d4a10be8ed2a5e608d68f92fcc8").unwrap(),
        );
        // Independently derived with Python hashlib.pbkdf2_hmac.
        assert_eq!(
            seed(&[0; 32]),
            unhex("408b285c123836004f4b8842c89324c1f01382450c0d439af345ba7fc49acf705489c6fc77dbd4e3dc1dd8cc6bc9f043db8ada1e243c4a0eafb290d399480840").unwrap(),
        );
    }
}

//! Strict explicit-prefix, plain 160-bit P2PKH CashAddr for the wallet profile.
//! `bchtest` identifies the address namespace, not chipnet's chain by itself.

use std::fmt;

use crate::{hash::sha256, ripemd160::ripemd160};

const ALPHABET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const GENERATORS: [u64; 5] = [
    0x98f2bc8e61,
    0x79b76d99e2,
    0xf33e5fb3c4,
    0xae2eabe2a8,
    0x1e4f43e470,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Network {
    Mainnet,
    Chipnet,
}

impl Network {
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::Mainnet => "bitcoincash",
            Self::Chipnet => "bchtest",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidEncoding,
    MixedCase,
    WrongNetwork,
    Checksum,
    UnsupportedPayload,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidEncoding => "invalid explicit-prefix CashAddr encoding",
            Self::MixedCase => "mixed-case CashAddr is invalid",
            Self::WrongNetwork => "CashAddr prefix does not match the selected network",
            Self::Checksum => "CashAddr checksum mismatch",
            Self::UnsupportedPayload => "only plain 160-bit P2PKH CashAddr is supported",
        })
    }
}

impl std::error::Error for Error {}

pub fn hash160(bytes: &[u8]) -> [u8; 20] {
    ripemd160(&sha256(bytes))
}

pub fn p2pkh_script(hash: &[u8; 20]) -> [u8; 25] {
    let mut script = [0; 25];
    script[..3].copy_from_slice(&[0x76, 0xa9, 0x14]);
    script[3..23].copy_from_slice(hash);
    script[23..].copy_from_slice(&[0x88, 0xac]);
    script
}

fn polymod(values: impl IntoIterator<Item = u8>) -> u64 {
    let mut checksum = 1_u64;
    for value in values {
        let top = checksum >> 35;
        checksum = ((checksum & 0x07_ffff_ffff) << 5) ^ u64::from(value);
        for (index, generator) in GENERATORS.into_iter().enumerate() {
            if top & (1 << index) != 0 {
                checksum ^= generator;
            }
        }
    }
    checksum ^ 1
}

fn expanded(prefix: &str) -> impl Iterator<Item = u8> + '_ {
    prefix.bytes().map(|byte| byte & 31).chain([0])
}

pub fn encode(network: Network, hash: &[u8; 20]) -> String {
    let mut bytes = [0; 21];
    bytes[1..].copy_from_slice(hash);
    let mut payload = Vec::with_capacity(42);
    let mut accumulator = 0_u32;
    let mut bits = 0;
    for byte in bytes {
        accumulator = (accumulator << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            payload.push(((accumulator >> bits) & 31) as u8);
        }
    }
    if bits != 0 {
        payload.push(((accumulator << (5 - bits)) & 31) as u8);
    }
    let checksum = polymod(
        expanded(network.prefix())
            .chain(payload.iter().copied())
            .chain([0; 8]),
    );
    for shift in (0..8).rev() {
        payload.push(((checksum >> (shift * 5)) & 31) as u8);
    }
    let mut address = String::with_capacity(network.prefix().len() + 43);
    address.push_str(network.prefix());
    address.push(':');
    for value in payload {
        address.push(char::from(ALPHABET[usize::from(value)]));
    }
    address
}

pub fn decode(network: Network, address: &str) -> Result<[u8; 20], Error> {
    if !address.is_ascii() || address.len() > 128 {
        return Err(Error::InvalidEncoding);
    }
    let lower = address.bytes().any(|byte| byte.is_ascii_lowercase());
    let upper = address.bytes().any(|byte| byte.is_ascii_uppercase());
    if lower && upper {
        return Err(Error::MixedCase);
    }
    let address = address.to_ascii_lowercase();
    let (prefix, payload) = address.split_once(':').ok_or(Error::InvalidEncoding)?;
    if prefix != network.prefix() {
        return Err(Error::WrongNetwork);
    }
    let values: Vec<u8> = payload
        .bytes()
        .map(|byte| {
            ALPHABET
                .iter()
                .position(|candidate| *candidate == byte)
                .map(|value| value as u8)
                .ok_or(Error::InvalidEncoding)
        })
        .collect::<Result<_, _>>()?;
    if values.len() < 8 {
        return Err(Error::InvalidEncoding);
    }
    if polymod(expanded(prefix).chain(values.iter().copied())) != 0 {
        return Err(Error::Checksum);
    }
    let mut decoded = Vec::new();
    let mut accumulator = 0_u32;
    let mut bits = 0;
    for value in &values[..values.len() - 8] {
        accumulator = (accumulator << 5) | u32::from(*value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            decoded.push((accumulator >> bits) as u8);
        }
    }
    if bits >= 5 || (accumulator & ((1 << bits) - 1)) != 0 {
        return Err(Error::InvalidEncoding);
    }
    let Some((&version, hash)) = decoded.split_first() else {
        return Err(Error::InvalidEncoding);
    };
    let sizes = [20, 24, 28, 32, 40, 48, 56, 64];
    if version & 0x80 != 0 || hash.len() != sizes[usize::from(version & 7)] {
        return Err(Error::InvalidEncoding);
    }
    if version != 0 {
        return Err(Error::UnsupportedPayload);
    }
    Ok(hash.try_into().unwrap())
}

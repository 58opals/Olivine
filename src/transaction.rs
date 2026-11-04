//! Immutable generated non-token P2PKH transaction bytes and BCH fork-ID digests.
//!
//! Version 2, final input sequences, lock time zero and hash type 0x00000041
//! are fixed by the first wallet profile. This mechanism checks structure,
//! amounts and signatures; the payment planner owns fee/dust/selection policy.
//! The caller or wallet authority must establish chain readiness and permission.
//! Digest serialization follows the pinned replay-protected-sighash spec at
//! bitcoincash.org commit fd304d1612a8495631cc1cfc118119c4e19a4175.

use std::{collections::BTreeSet, fmt};

use crate::{cashaddr, hash::sha256d, schnorr, secp256k1};

/// BCHN v29.2.0, src/amount.h: 21,000,000 * 100,000,000 satoshis.
pub const MAX_MONEY: u64 = 2_100_000_000_000_000;
pub const MAX_INPUTS: usize = 100;
const VERSION: u32 = 2;
const LOCK_TIME: u32 = 0;
const SEQUENCE: u32 = u32::MAX;
const HASH_TYPE: u32 = 0x41;
const UNLOCKING_SCRIPT_SIZE: usize = 100;
const LOCKING_SCRIPT_SIZE: usize = 25;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Outpoint {
    /// Internal/wire-order transaction hash, not its reversed display spelling.
    pub txid: [u8; 32],
    pub index: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AssetKind {
    PlainBch,
    TokenBearing,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Input {
    pub previous_output: Outpoint,
    pub amount_sat: u64,
    pub script_pubkey: Vec<u8>,
    pub asset: AssetKind,
}

impl Input {
    pub fn validate(&self) -> Result<(), Error> {
        if self.asset != AssetKind::PlainBch {
            return Err(Error::TokenBearing);
        }
        if self.amount_sat > MAX_MONEY {
            return Err(Error::MoneyRange);
        }
        if self.previous_output.txid == [0; 32] && self.previous_output.index == u32::MAX {
            return Err(Error::NullOutpoint);
        }
        if !is_p2pkh(&self.script_pubkey) {
            return Err(Error::UnsupportedScript);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Output {
    pub amount_sat: u64,
    pub script_pubkey: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InputCount,
    OutputCount,
    MoneyRange,
    DuplicateOutpoint,
    NullOutpoint,
    TokenBearing,
    UnsupportedScript,
    InsufficientInputValue,
    InputIndex,
    SignatureCount,
    InvalidPublicKey,
    KeyScriptMismatch,
    InvalidSignature,
    InvalidSignedTransaction,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InputCount => "transaction requires 1 through 100 inputs",
            Self::OutputCount => "transaction requires 1 or 2 outputs",
            Self::MoneyRange => "transaction amount or aggregate is outside BCH money range",
            Self::DuplicateOutpoint => "transaction repeats an input outpoint",
            Self::NullOutpoint => "generated transaction cannot spend a null outpoint",
            Self::TokenBearing => "generated transaction cannot spend a token-bearing output",
            Self::UnsupportedScript => "generated transaction requires exact plain P2PKH scripts",
            Self::InsufficientInputValue => "transaction outputs exceed known input value",
            Self::InputIndex => "signature input index is outside the transaction",
            Self::SignatureCount => "transaction requires exactly one signature per input",
            Self::InvalidPublicKey => "invalid compressed secp256k1 public key",
            Self::KeyScriptMismatch => "signature public key does not own the input script",
            Self::InvalidSignature => "invalid BCH Schnorr signature for the actual input digest",
            Self::InvalidSignedTransaction => {
                "signed transaction does not match its canonical profile"
            }
        })
    }
}

impl std::error::Error for Error {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transaction {
    inputs: Vec<Input>,
    outputs: Vec<Output>,
    fee_sat: u64,
}

impl Transaction {
    pub fn new(inputs: Vec<Input>, outputs: Vec<Output>) -> Result<Self, Error> {
        if !(1..=MAX_INPUTS).contains(&inputs.len()) {
            return Err(Error::InputCount);
        }
        if !(1..=2).contains(&outputs.len()) {
            return Err(Error::OutputCount);
        }
        let mut outpoints = BTreeSet::new();
        let mut input_total = 0;
        for input in &inputs {
            input.validate()?;
            if !outpoints.insert(input.previous_output) {
                return Err(Error::DuplicateOutpoint);
            }
            input_total = add_money(input_total, input.amount_sat)?;
        }
        let mut output_total = 0;
        for output in &outputs {
            if !is_p2pkh(&output.script_pubkey) {
                return Err(Error::UnsupportedScript);
            }
            output_total = add_money(output_total, output.amount_sat)?;
        }
        let fee_sat = input_total
            .checked_sub(output_total)
            .ok_or(Error::InsufficientInputValue)?;
        Ok(Self {
            inputs,
            outputs,
            fee_sat,
        })
    }

    pub fn inputs(&self) -> &[Input] {
        &self.inputs
    }

    pub fn outputs(&self) -> &[Output] {
        &self.outputs
    }

    pub(crate) const fn fee_sat(&self) -> u64 {
        self.fee_sat
    }

    /// Canonical transaction serialization with every unlocking script empty.
    pub fn unsigned_bytes(&self) -> Vec<u8> {
        self.serialize(None)
    }

    pub fn signed_size(&self) -> usize {
        // Constructor bounds and exact script shapes make overflow impossible.
        signed_size_for_counts(self.inputs.len(), self.outputs.len()).unwrap()
    }

    /// Non-token SIGHASH_ALL | SIGHASH_FORKID, with the full u32 hash type 0x41.
    pub fn signature_preimage(&self, index: usize) -> Result<Vec<u8>, Error> {
        let selected = self.inputs.get(index).ok_or(Error::InputIndex)?;
        let mut previous_outputs = Vec::with_capacity(self.inputs.len() * 36);
        for input in &self.inputs {
            write_outpoint(input.previous_output, &mut previous_outputs);
        }
        let sequences = vec![0xff; self.inputs.len() * 4];
        let mut outputs = Vec::with_capacity(self.outputs.len() * 34);
        for output in &self.outputs {
            write_output(output, &mut outputs);
        }
        let mut preimage = Vec::with_capacity(182);
        preimage.extend_from_slice(&VERSION.to_le_bytes());
        preimage.extend_from_slice(&sha256d(&previous_outputs));
        preimage.extend_from_slice(&sha256d(&sequences));
        write_outpoint(selected.previous_output, &mut preimage);
        write_bytes(&selected.script_pubkey, &mut preimage);
        preimage.extend_from_slice(&selected.amount_sat.to_le_bytes());
        preimage.extend_from_slice(&SEQUENCE.to_le_bytes());
        preimage.extend_from_slice(&sha256d(&outputs));
        preimage.extend_from_slice(&LOCK_TIME.to_le_bytes());
        preimage.extend_from_slice(&HASH_TYPE.to_le_bytes());
        Ok(preimage)
    }

    pub fn signature_digest(&self, index: usize) -> Result<[u8; 32], Error> {
        Ok(sha256d(&self.signature_preimage(index)?))
    }

    /// Verify all signatures and key ownership before returning immutable bytes.
    /// This does not establish chain readiness or authority to relay a payment.
    pub fn finalize(
        &self,
        signatures: &[([u8; 64], [u8; 33])],
    ) -> Result<SignedTransaction, Error> {
        if signatures.len() != self.inputs.len() {
            return Err(Error::SignatureCount);
        }
        for (index, (signature, public_key)) in signatures.iter().enumerate() {
            secp256k1::validate_public_key(public_key).map_err(|_| Error::InvalidPublicKey)?;
            let owned_script = cashaddr::p2pkh_script(&cashaddr::hash160(public_key));
            if self.inputs[index].script_pubkey != owned_script {
                return Err(Error::KeyScriptMismatch);
            }
            schnorr::verify(public_key, &self.signature_digest(index)?, signature)
                .map_err(|_| Error::InvalidSignature)?;
        }
        let bytes = self.serialize(Some(signatures));
        let txid = sha256d(&bytes);
        Ok(SignedTransaction {
            bytes,
            txid,
            fee_sat: self.fee_sat,
        })
    }

    /// Validate retained authority bytes against this exact fixed transaction
    /// and its independently derived owned keys. This is bounded extraction of
    /// our serializer's fixed profile, not a general transaction parser.
    pub(crate) fn validate_signed_bytes(
        &self,
        bytes: &[u8],
        expected_keys: &[[u8; 33]],
    ) -> Result<SignedTransaction, Error> {
        if bytes.len() != self.signed_size() || expected_keys.len() != self.inputs.len() {
            return Err(Error::InvalidSignedTransaction);
        }
        // At most 100 inputs keeps both counts in their one-byte encoding.
        // Constructor bounds and the exact length check bound every slice.
        let mut cursor = 4 + 1;
        let mut signatures = Vec::with_capacity(self.inputs.len());
        for expected_key in expected_keys {
            cursor += 36;
            if bytes[cursor] != UNLOCKING_SCRIPT_SIZE as u8 {
                return Err(Error::InvalidSignedTransaction);
            }
            cursor += 1;
            let script = &bytes[cursor..cursor + UNLOCKING_SCRIPT_SIZE];
            if script[0] != 65 || script[65] != HASH_TYPE as u8 || script[66] != 33 {
                return Err(Error::InvalidSignedTransaction);
            }
            let signature = script[1..65].try_into().expect("fixed signature width");
            let public_key = script[67..].try_into().expect("fixed public key width");
            if public_key != *expected_key {
                return Err(Error::KeyScriptMismatch);
            }
            signatures.push((signature, public_key));
            cursor += UNLOCKING_SCRIPT_SIZE + 4;
        }
        let signed = self.finalize(&signatures)?;
        if signed.bytes() != bytes {
            return Err(Error::InvalidSignedTransaction);
        }
        Ok(signed)
    }

    fn serialize(&self, signatures: Option<&[([u8; 64], [u8; 33])]>) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(self.signed_size());
        bytes.extend_from_slice(&VERSION.to_le_bytes());
        write_compact_size(self.inputs.len(), &mut bytes);
        for (index, input) in self.inputs.iter().enumerate() {
            write_outpoint(input.previous_output, &mut bytes);
            if let Some(signatures) = signatures {
                let (signature, public_key) = &signatures[index];
                let mut script = [0; UNLOCKING_SCRIPT_SIZE];
                script[0] = 65; // Direct push of signature64 and the 0x41 byte.
                script[1..65].copy_from_slice(signature);
                script[65] = HASH_TYPE as u8;
                script[66] = 33;
                script[67..].copy_from_slice(public_key);
                write_bytes(&script, &mut bytes);
            } else {
                write_bytes(&[], &mut bytes);
            }
            bytes.extend_from_slice(&SEQUENCE.to_le_bytes());
        }
        write_compact_size(self.outputs.len(), &mut bytes);
        for output in &self.outputs {
            write_output(output, &mut bytes);
        }
        bytes.extend_from_slice(&LOCK_TIME.to_le_bytes());
        bytes
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedTransaction {
    bytes: Vec<u8>,
    txid: [u8; 32],
    fee_sat: u64,
}

impl SignedTransaction {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Internal/wire-order transaction hash.
    pub const fn txid(&self) -> [u8; 32] {
        self.txid
    }

    pub const fn fee_sat(&self) -> u64 {
        self.fee_sat
    }
}

fn is_p2pkh(script: &[u8]) -> bool {
    script.len() == LOCKING_SCRIPT_SIZE
        && script[..3] == [0x76, 0xa9, 0x14]
        && script[23..] == [0x88, 0xac]
}

fn add_money(total: u64, amount: u64) -> Result<u64, Error> {
    total
        .checked_add(amount)
        .filter(|sum| *sum <= MAX_MONEY)
        .ok_or(Error::MoneyRange)
}

fn write_outpoint(outpoint: Outpoint, target: &mut Vec<u8>) {
    target.extend_from_slice(&outpoint.txid);
    target.extend_from_slice(&outpoint.index.to_le_bytes());
}

fn write_output(output: &Output, target: &mut Vec<u8>) {
    target.extend_from_slice(&output.amount_sat.to_le_bytes());
    write_bytes(&output.script_pubkey, target);
}

fn write_bytes(bytes: &[u8], target: &mut Vec<u8>) {
    write_compact_size(bytes.len(), target);
    target.extend_from_slice(bytes);
}

fn compact_size_width(value: usize) -> usize {
    match value {
        0..=252 => 1,
        253..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

fn write_compact_size(value: usize, target: &mut Vec<u8>) {
    match compact_size_width(value) {
        1 => target.push(value as u8),
        3 => {
            target.push(0xfd);
            target.extend_from_slice(&(value as u16).to_le_bytes());
        }
        5 => {
            target.push(0xfe);
            target.extend_from_slice(&(value as u32).to_le_bytes());
        }
        _ => {
            target.push(0xff);
            target.extend_from_slice(&(value as u64).to_le_bytes());
        }
    }
}

/// Exact size for fixed Schnorr/P2PKH scripts, including canonical count widths.
/// This arithmetic helper intentionally does not apply the constructor's caps.
pub(crate) fn signed_size_for_counts(inputs: usize, outputs: usize) -> Option<usize> {
    4usize
        .checked_add(compact_size_width(inputs))?
        .checked_add(inputs.checked_mul(36 + 1 + UNLOCKING_SCRIPT_SIZE + 4)?)?
        .checked_add(compact_size_width(outputs))?
        .checked_add(outputs.checked_mul(8 + 1 + LOCKING_SCRIPT_SIZE)?)?
        .checked_add(4)
}

#[cfg(test)]
mod tests {
    use super::*;
    mod signing_conformance;

    #[test]
    fn cost_classification_keeps_compact_size_boundaries_and_checked_arithmetic() {
        // Literal counts/sizes are independently calculated from 141-byte
        // signed inputs, 34-byte outputs and canonical CompactSize widths.
        for (inputs, outputs, expected) in [
            (0, 0, 10),
            (1, 1, 185),
            (1, 2, 219),
            (2, 2, 360),
            (100, 2, 14_178),
            (252, 1, 35_576),
            (253, 1, 35_719),
            (65_535, 1, 9_240_481),
            (65_536, 1, 9_240_624),
            (1, 252, 8_719),
            (1, 253, 8_755),
        ] {
            assert_eq!(signed_size_for_counts(inputs, outputs), Some(expected));
        }
        assert_eq!(signed_size_for_counts(usize::MAX, 0), None);
        assert_eq!(signed_size_for_counts(0, usize::MAX), None);

        for (value, expected) in [
            (252u64, vec![0xfc]),
            (253, vec![0xfd, 0xfd, 0]),
            (65_535, vec![0xfd, 0xff, 0xff]),
            (65_536, vec![0xfe, 0, 0, 1, 0]),
            (0xffff_ffff, vec![0xfe, 0xff, 0xff, 0xff, 0xff]),
            (0x1_0000_0000, vec![0xff, 0, 0, 0, 0, 1, 0, 0, 0]),
        ] {
            if let Ok(value) = usize::try_from(value) {
                let mut encoded = Vec::new();
                write_compact_size(value, &mut encoded);
                assert_eq!(encoded, expected);
            }
        }
    }
}

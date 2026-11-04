//! Deterministic offline selection and fee policy for one plain BCH payment.
//!
//! Callers supply inputs already established as confirmed, mature, scanned,
//! owned and unreserved. This module does not establish spending authority,
//! reserve inputs or claim chain readiness. It still validates every candidate's
//! amounts, outpoint, script and asset kind before selecting any of them.

use std::{collections::BTreeSet, error::Error as StdError, fmt};

use crate::{
    cashaddr,
    contextual::Profile,
    secp256k1,
    transaction::{self, Input, MAX_INPUTS, MAX_MONEY, Output, Transaction},
};

pub const MAX_CANDIDATES: usize = 65_536;
pub const P2PKH_DUST_SAT: u64 = 546;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidRecipient(cashaddr::Error),
    InvalidChangeKey,
    InvalidInput(transaction::Error),
    InvalidAmount,
    MoneyRange,
    DuplicateOutpoint,
    CandidateLimit,
    InsufficientFunds,
    FragmentedFunds,
    SizeOverflow,
    Transaction(transaction::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRecipient(error) => {
                write!(formatter, "invalid payment recipient: {error}")
            }
            Self::InvalidInput(error) => write!(formatter, "invalid payment candidate: {error}"),
            Self::Transaction(error) => write!(formatter, "invalid payment transaction: {error}"),
            Self::InvalidChangeKey => formatter.write_str("invalid compressed change public key"),
            Self::InvalidAmount => {
                formatter.write_str("payment recipient amount must be at least 546 satoshis")
            }
            Self::MoneyRange => {
                formatter.write_str("payment amount or candidate sum exceeds the BCH money range")
            }
            Self::DuplicateOutpoint => {
                formatter.write_str("payment candidates contain a duplicate outpoint")
            }
            Self::CandidateLimit => {
                formatter.write_str("payment candidate pool exceeds 65536 inputs")
            }
            Self::InsufficientFunds => {
                formatter.write_str("ordered payment candidates cannot cover amount and fee")
            }
            Self::FragmentedFunds => {
                formatter.write_str("payment requires more than 100 ordered inputs")
            }
            Self::SizeOverflow => {
                formatter.write_str("payment signed size exceeds the supported integer range")
            }
        }
    }
}

impl StdError for Error {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Self::InvalidInput(error) | Self::Transaction(error) => Some(error),
            _ => None,
        }
    }
}

/// An immutable offline payment plan. Construction uses the first sufficient
/// prefix ordered by value, raw transaction-ID bytes and numeric output index.
#[derive(Clone, Debug)]
pub struct Plan {
    transaction: Transaction,
    recipient: String,
}

impl Plan {
    pub fn build(
        profile: Profile,
        inputs: &[Input],
        recipient: &str,
        amount_sat: u64,
        change_public_key: &[u8; 33],
    ) -> Result<Self, Error> {
        if inputs.len() > MAX_CANDIDATES {
            return Err(Error::CandidateLimit);
        }
        if amount_sat > MAX_MONEY {
            return Err(Error::MoneyRange);
        }
        if amount_sat < P2PKH_DUST_SAT {
            return Err(Error::InvalidAmount);
        }
        let network = match profile {
            Profile::Mainnet => cashaddr::Network::Mainnet,
            Profile::Chipnet => cashaddr::Network::Chipnet,
        };
        let recipient_hash =
            cashaddr::decode(network, recipient).map_err(Error::InvalidRecipient)?;
        secp256k1::validate_public_key(change_public_key).map_err(|_| Error::InvalidChangeKey)?;

        let mut seen = BTreeSet::new();
        let mut available = 0_u64;
        for input in inputs {
            input.validate().map_err(Error::InvalidInput)?;
            if !seen.insert(input.previous_output) {
                return Err(Error::DuplicateOutpoint);
            }
            available = available
                .checked_add(input.amount_sat)
                .filter(|sum| *sum <= MAX_MONEY)
                .ok_or(Error::MoneyRange)?;
        }

        let mut ordered: Vec<_> = inputs.iter().collect();
        ordered.sort_by_key(|input| {
            (
                input.amount_sat,
                input.previous_output.txid,
                input.previous_output.index,
            )
        });
        let mut selected_value = 0_u64;
        for (index, input) in ordered.iter().enumerate() {
            let count = index + 1;
            selected_value = selected_value
                .checked_add(input.amount_sat)
                .ok_or(Error::MoneyRange)?;
            let minimum = amount_sat
                .checked_add(signed_fee(count, 1)?)
                .ok_or(Error::MoneyRange)?;
            if selected_value < minimum {
                continue;
            }
            if count > MAX_INPUTS {
                return Err(Error::FragmentedFunds);
            }

            let remainder = selected_value
                .checked_sub(amount_sat)
                .ok_or(Error::MoneyRange)?;
            let change = remainder
                .checked_sub(signed_fee(count, 2)?)
                .filter(|change| *change >= P2PKH_DUST_SAT);
            let mut outputs = vec![Output {
                amount_sat,
                script_pubkey: cashaddr::p2pkh_script(&recipient_hash).to_vec(),
            }];
            if let Some(amount_sat) = change {
                outputs.push(Output {
                    amount_sat,
                    script_pubkey: cashaddr::p2pkh_script(&cashaddr::hash160(change_public_key))
                        .to_vec(),
                });
            }
            let transaction = Transaction::new(
                ordered[..count]
                    .iter()
                    .map(|input| (**input).clone())
                    .collect(),
                outputs,
            )
            .map_err(Error::Transaction)?;
            return Ok(Self {
                transaction,
                recipient: cashaddr::encode(network, &recipient_hash),
            });
        }
        Err(Error::InsufficientFunds)
    }

    pub fn transaction(&self) -> &Transaction {
        &self.transaction
    }

    pub const fn fee_sat(&self) -> u64 {
        self.transaction.fee_sat()
    }

    pub fn change_sat(&self) -> Option<u64> {
        self.transaction
            .outputs()
            .get(1)
            .map(|output| output.amount_sat)
    }

    pub fn recipient(&self) -> &str {
        &self.recipient
    }
}

fn signed_fee(inputs: usize, outputs: usize) -> Result<u64, Error> {
    transaction::signed_size_for_counts(inputs, outputs)
        .and_then(|size| size.try_into().ok())
        .ok_or(Error::SizeOverflow)
}

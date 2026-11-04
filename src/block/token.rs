//! CashToken output prefixes for the fixed post-upgrade-12 block profile.
//! The full wrapped script remains with the parent output; only its token
//! fields and locking-bytecode boundary are decoded here.

use super::{Error, Reader};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NftCapability {
    Immutable,
    Mutable,
    Minting,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TokenData<'a> {
    /// Category bytes in their original internal/wire order.
    pub category: [u8; 32],
    /// Zero when the prefix contains an NFT but no fungible amount.
    pub amount: u64,
    /// An immutable NFT is distinct from the absence of an NFT.
    pub nft: Option<NftCapability>,
    pub commitment: &'a [u8],
}

pub(crate) fn decode(wrapped: &[u8]) -> Result<(Option<TokenData<'_>>, &[u8]), Error> {
    if wrapped.first() != Some(&0xef) {
        return Ok((None, wrapped));
    }
    let mut reader = Reader::new(&wrapped[1..]);
    let token = (|| {
        let category = reader
            .take(32)?
            .try_into()
            .map_err(|_| Error::TokenPrefix)?;
        let bitfield = reader.byte()?;
        // At least one token kind; no reserved bits or unknown capability;
        // a commitment or capability requires an NFT. These are exactly the
        // permitted combinations for the selected upgrade interval.
        if !matches!(
            bitfield,
            0x10 | 0x20..=0x22 | 0x30..=0x32 | 0x60..=0x62 | 0x70..=0x72
        ) {
            return Err(Error::TokenPrefix);
        }
        let nft = if bitfield & 0x20 != 0 {
            Some(match bitfield & 0x0f {
                0 => NftCapability::Immutable,
                1 => NftCapability::Mutable,
                2 => NftCapability::Minting,
                _ => return Err(Error::TokenPrefix),
            })
        } else {
            None
        };
        let commitment = if bitfield & 0x40 != 0 {
            let length = reader.compact_size()?;
            // Upgrade 12 raises the earlier 40-byte bound to 128 bytes.
            // An empty commitment is represented by an absent flag/field.
            if !(1..=128).contains(&length) {
                return Err(Error::TokenPrefix);
            }
            reader.take(length as usize)?
        } else {
            &[]
        };
        let amount = if bitfield & 0x10 != 0 {
            let amount = reader.compact_size()?;
            if amount == 0 || amount > i64::MAX as u64 {
                return Err(Error::TokenPrefix);
            }
            amount
        } else {
            0
        };
        Ok(TokenData {
            category,
            amount,
            nft,
            commitment,
        })
    })()
    // A leading prefix is never downgraded to plain BCH on truncation or
    // noncanonical quantity/length encoding, irrespective of reader errors.
    .map_err(|_| Error::TokenPrefix)?;
    Ok((Some(token), reader.tail()))
}

//! Borrowed complete-body syntax and commitment integrity for the fixed BCH interval.
//!
//! The caller owns an already available, resource-budgeted body and supplies its
//! exact accepted header. Success does not establish header admission, Script
//! execution, funding/token conservation, wallet scan coverage or spend authority.

use std::{cmp::Ordering, fmt};

use crate::{
    hash::sha256d,
    transaction::{MAX_MONEY, Outpoint},
};

mod token;
pub(crate) use token::decode as decode_output_script;
pub use token::{NftCapability, TokenData};

const HARD_BLOCK_BYTES: usize = 2_000_000_000;
const MIN_TRANSACTION_BYTES: usize = 65;
pub(crate) const MAX_TRANSACTION_BYTES: usize = 1_000_000;

/// Trusted local resource budgets, independent of consensus or ABLA limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub max_block_bytes: usize,
    pub max_records: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_block_bytes: 32_000_000,
            max_records: 262_144,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    ResourceLimit,
    BlockSize,
    HeaderMismatch,
    Truncated,
    NoncanonicalCompactSize,
    TransactionCount,
    TransactionSize,
    TransactionVersion,
    InputCount,
    OutputCount,
    MoneyRange,
    Coinbase,
    CoinbaseShape,
    NullOutpoint,
    DuplicateInput,
    DuplicateTransaction,
    TransactionOrder,
    MerkleRoot,
    MerkleMutation,
    TrailingData,
    TokenPrefix,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ResourceLimit => "block parsing exceeds local resources",
            Self::BlockSize => "block body exceeds the absolute payload ceiling",
            Self::HeaderMismatch => "block header differs from the expected accepted header",
            Self::Truncated => "truncated block or transaction encoding",
            Self::NoncanonicalCompactSize => "noncanonical CompactSize encoding",
            Self::TransactionCount => "block requires at least one transaction",
            Self::TransactionSize => "transaction size is outside 65 through 1000000 bytes",
            Self::TransactionVersion => "unsupported transaction version; expected 1 or 2",
            Self::InputCount => "transaction requires at least one input",
            Self::OutputCount => "transaction requires at least one output",
            Self::MoneyRange => "native output value or transaction sum exceeds BCH money range",
            Self::Coinbase => "invalid first coinbase input, script length or token output",
            Self::CoinbaseShape => "forbidden Faster Blocks Chipnet coinbase shape",
            Self::NullOutpoint => "non-coinbase transaction contains a null outpoint",
            Self::DuplicateInput => "transaction repeats an input outpoint",
            Self::DuplicateTransaction => "block repeats a transaction ID",
            Self::TransactionOrder => "non-coinbase transaction IDs violate strict CTOR order",
            Self::MerkleRoot => "complete transaction list differs from the header Merkle root",
            Self::MerkleMutation => "Merkle tree contains equal real sibling nodes",
            Self::TrailingData => "trailing block payload bytes",
            Self::TokenPrefix => "malformed token prefix",
        })
    }
}
impl std::error::Error for Error {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParsedInput<'a> {
    pub previous_output: Outpoint,
    pub unlocking_script: &'a [u8],
    pub sequence: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParsedOutput<'a> {
    pub amount_sat: u64,
    pub serialized_script: &'a [u8],
    pub locking_script: &'a [u8],
    pub token: Option<TokenData<'a>>,
}

#[derive(Debug)]
pub struct ParsedTransaction<'a> {
    txid: [u8; 32],
    version: i32,
    lock_time: u32,
    inputs: Vec<ParsedInput<'a>>,
    outputs: Vec<ParsedOutput<'a>>,
    raw: &'a [u8],
}

impl<'a> ParsedTransaction<'a> {
    pub(crate) fn parse(bytes: &'a [u8], mut max_records: usize) -> Result<Self, Error> {
        if !(MIN_TRANSACTION_BYTES..=MAX_TRANSACTION_BYTES).contains(&bytes.len()) {
            return Err(Error::TransactionSize);
        }
        let transaction = decode_transaction(bytes, &mut max_records, false)?;
        if transaction.raw.len() != bytes.len() {
            return Err(Error::TrailingData);
        }
        Ok(transaction)
    }

    pub const fn txid(&self) -> [u8; 32] {
        self.txid
    }
    pub const fn version(&self) -> i32 {
        self.version
    }
    pub const fn lock_time(&self) -> u32 {
        self.lock_time
    }
    pub fn inputs(&self) -> &[ParsedInput<'a>] {
        &self.inputs
    }
    pub fn outputs(&self) -> &[ParsedOutput<'a>] {
        &self.outputs
    }
    pub const fn raw_bytes(&self) -> &'a [u8] {
        self.raw
    }
    pub fn is_coinbase(&self) -> bool {
        self.inputs.len() == 1 && null_outpoint(self.inputs[0].previous_output)
    }
}

#[derive(Debug)]
pub struct Block<'a> {
    header: &'a [u8; 80],
    transactions: Vec<ParsedTransaction<'a>>,
    raw: &'a [u8],
}

impl<'a> Block<'a> {
    pub fn parse(
        bytes: &'a [u8],
        expected_header: &[u8; 80],
        limits: Limits,
    ) -> Result<Self, Error> {
        if bytes.len() > HARD_BLOCK_BYTES {
            return Err(Error::BlockSize);
        }
        if bytes.len() > limits.max_block_bytes {
            return Err(Error::ResourceLimit);
        }
        let mut reader = Reader::new(bytes);
        let header: &[u8; 80] = reader.take(80)?.try_into().unwrap();
        if header != expected_header {
            return Err(Error::HeaderMismatch);
        }
        let count = container_count(&mut reader, MIN_TRANSACTION_BYTES, Error::TransactionCount)?;
        let mut records = limits.max_records;
        claim_records(&mut records, count)?;
        let mut transactions = Vec::new();
        transactions
            .try_reserve_exact(count)
            .map_err(|_| Error::ResourceLimit)?;
        for index in 0..count {
            transactions.push(parse_transaction(&mut reader, &mut records, index == 0)?);
        }
        if !reader.tail().is_empty() {
            return Err(Error::TrailingData);
        }

        // One fallibly allocated scratch vector serves duplicate detection and
        // then the in-place Merkle reduction; transaction order stays intact.
        let mut hashes = Vec::new();
        hashes
            .try_reserve_exact(count)
            .map_err(|_| Error::ResourceLimit)?;
        hashes.extend(transactions.iter().map(ParsedTransaction::txid));
        hashes.sort_unstable();
        if hashes.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(Error::DuplicateTransaction);
        }
        for pair in transactions[1..].windows(2) {
            if pair[0].txid.iter().rev().cmp(pair[1].txid.iter().rev()) != Ordering::Less {
                return Err(Error::TransactionOrder);
            }
        }
        hashes.clear();
        hashes.extend(transactions.iter().map(ParsedTransaction::txid));
        if merkle_root(&mut hashes)? != header[36..68] {
            return Err(Error::MerkleRoot);
        }
        Ok(Self {
            header,
            transactions,
            raw: bytes,
        })
    }

    pub const fn header(&self) -> &[u8; 80] {
        self.header
    }
    pub fn hash(&self) -> [u8; 32] {
        sha256d(self.header)
    }
    pub const fn raw_bytes(&self) -> &'a [u8] {
        self.raw
    }
    pub fn transactions(&self) -> &[ParsedTransaction<'a>] {
        &self.transactions
    }

    /// Called for a selected Chipnet block strictly after its activation ancestor.
    pub(crate) fn check_faster_chipnet_coinbase(&self) -> Result<(), Error> {
        let coinbase = &self.transactions[0];
        if coinbase.version == 1
            && coinbase.lock_time == 0
            && coinbase.inputs[0].sequence == u32::MAX
            && coinbase
                .outputs
                .iter()
                .map(|output| output.amount_sat)
                .sum::<u64>()
                >= 2_500_000_000
        {
            return Err(Error::CoinbaseShape);
        }
        Ok(())
    }
}

fn parse_transaction<'a>(
    reader: &mut Reader<'a>,
    records: &mut usize,
    first: bool,
) -> Result<ParsedTransaction<'a>, Error> {
    let tail = reader.tail();
    let window = &tail[..tail.len().min(MAX_TRANSACTION_BYTES)];
    let transaction = decode_transaction(window, records, first).map_err(|error| {
        if error == Error::Truncated && tail.len() > MAX_TRANSACTION_BYTES {
            Error::TransactionSize
        } else {
            error
        }
    })?;
    reader.take(transaction.raw.len())?;
    Ok(transaction)
}

fn decode_transaction<'a>(
    bytes: &'a [u8],
    records: &mut usize,
    first: bool,
) -> Result<ParsedTransaction<'a>, Error> {
    let mut reader = Reader::new(bytes);
    let version = i32::from_le_bytes(reader.take(4)?.try_into().unwrap());
    if !matches!(version, 1 | 2) {
        return Err(Error::TransactionVersion);
    }
    let count = container_count(&mut reader, 41, Error::InputCount)?;
    claim_records(records, count)?;
    let mut inputs = Vec::new();
    inputs
        .try_reserve_exact(count)
        .map_err(|_| Error::ResourceLimit)?;
    for _ in 0..count {
        let txid = reader.take(32)?.try_into().unwrap();
        let index = u32::from_le_bytes(reader.take(4)?.try_into().unwrap());
        let length = slice_length(&mut reader)?;
        let unlocking_script = reader.take(length)?;
        let sequence = u32::from_le_bytes(reader.take(4)?.try_into().unwrap());
        inputs.push(ParsedInput {
            previous_output: Outpoint { txid, index },
            unlocking_script,
            sequence,
        });
    }
    if first {
        if inputs.len() != 1
            || !null_outpoint(inputs[0].previous_output)
            || !(2..=100).contains(&inputs[0].unlocking_script.len())
        {
            return Err(Error::Coinbase);
        }
    } else {
        let mut outpoints = Vec::new();
        outpoints
            .try_reserve_exact(count)
            .map_err(|_| Error::ResourceLimit)?;
        for input in &inputs {
            if null_outpoint(input.previous_output) {
                return Err(Error::NullOutpoint);
            }
            outpoints.push(input.previous_output);
        }
        outpoints.sort_unstable();
        if outpoints.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(Error::DuplicateInput);
        }
    }

    let count = container_count(&mut reader, 9, Error::OutputCount)?;
    claim_records(records, count)?;
    let mut outputs = Vec::new();
    outputs
        .try_reserve_exact(count)
        .map_err(|_| Error::ResourceLimit)?;
    let mut total = 0_u64;
    for _ in 0..count {
        let amount_sat = u64::from_le_bytes(reader.take(8)?.try_into().unwrap());
        total = total
            .checked_add(amount_sat)
            .filter(|sum| *sum <= MAX_MONEY)
            .ok_or(Error::MoneyRange)?;
        let length = slice_length(&mut reader)?;
        let serialized_script = reader.take(length)?;
        let (token, locking_script) = token::decode(serialized_script)?;
        if first && token.is_some() {
            return Err(Error::Coinbase);
        }
        outputs.push(ParsedOutput {
            amount_sat,
            serialized_script,
            locking_script,
            token,
        });
    }
    let lock_time = u32::from_le_bytes(reader.take(4)?.try_into().unwrap());
    let length = bytes.len() - reader.tail().len();
    if length < MIN_TRANSACTION_BYTES {
        return Err(Error::TransactionSize);
    }
    let raw = &bytes[..length];
    Ok(ParsedTransaction {
        txid: sha256d(raw),
        version,
        lock_time,
        inputs,
        outputs,
        raw,
    })
}

fn null_outpoint(point: Outpoint) -> bool {
    point.txid == [0; 32] && point.index == u32::MAX
}

fn claim_records(remaining: &mut usize, count: usize) -> Result<(), Error> {
    *remaining = remaining.checked_sub(count).ok_or(Error::ResourceLimit)?;
    Ok(())
}

fn container_count(
    reader: &mut Reader<'_>,
    minimum_bytes: usize,
    empty: Error,
) -> Result<usize, Error> {
    let count = reader.compact_size()?;
    if count == 0 {
        return Err(empty);
    }
    if count > (reader.tail().len() / minimum_bytes) as u64 {
        return Err(Error::Truncated);
    }
    usize::try_from(count).map_err(|_| Error::ResourceLimit)
}

fn slice_length(reader: &mut Reader<'_>) -> Result<usize, Error> {
    let length = reader.compact_size()?;
    if length > reader.tail().len() as u64 {
        return Err(Error::Truncated);
    }
    usize::try_from(length).map_err(|_| Error::ResourceLimit)
}

fn merkle_root(hashes: &mut [[u8; 32]]) -> Result<[u8; 32], Error> {
    let mut count = hashes.len();
    if count == 0 {
        return Err(Error::TransactionCount);
    }
    while count > 1 {
        // Check real pairs before adding an odd node's implicit self sibling.
        if hashes[..count]
            .as_chunks::<2>()
            .0
            .iter()
            .any(|pair| pair[0] == pair[1])
        {
            return Err(Error::MerkleMutation);
        }
        for index in 0..count.div_ceil(2) {
            let mut pair = [0; 64];
            pair[..32].copy_from_slice(&hashes[2 * index]);
            pair[32..].copy_from_slice(&hashes[(2 * index + 1).min(count - 1)]);
            hashes[index] = sha256d(&pair);
        }
        count = count.div_ceil(2);
    }
    Ok(hashes[0])
}

struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }
    fn take(&mut self, length: usize) -> Result<&'a [u8], Error> {
        let end = self.position.checked_add(length).ok_or(Error::Truncated)?;
        let out = self.bytes.get(self.position..end).ok_or(Error::Truncated)?;
        self.position = end;
        Ok(out)
    }
    fn byte(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }
    fn tail(&self) -> &'a [u8] {
        &self.bytes[self.position..]
    }
    fn compact_size(&mut self) -> Result<u64, Error> {
        let (value, minimum) = match self.byte()? {
            0xfd => (
                u16::from_le_bytes(self.take(2)?.try_into().unwrap()) as u64,
                0xfd,
            ),
            0xfe => (
                u32::from_le_bytes(self.take(4)?.try_into().unwrap()) as u64,
                0x1_0000,
            ),
            0xff => (
                u64::from_le_bytes(self.take(8)?.try_into().unwrap()),
                0x1_0000_0000,
            ),
            byte => return Ok(u64::from(byte)),
        };
        if value < minimum {
            return Err(Error::NoncanonicalCompactSize);
        }
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex<const N: usize>(text: &str) -> [u8; N] {
        assert_eq!(text.len(), 2 * N);
        std::array::from_fn(|index| {
            u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).unwrap()
        })
    }

    #[test]
    fn faster_chipnet_coinbase_requires_all_four_forbidden_fields() {
        // CHIP-2025-03 BIP34 grid at 2b15bb825adf84d82aab2100fc1cc38479d59666.
        // The two outputs deliberately put the boundary in their sum.
        for (version, lock_time, value_out, sequence, expected) in [
            (1_i32, 0_u32, 2_499_999_999_u64, u32::MAX, Ok(())),
            (1, 0, 2_500_000_000, u32::MAX, Err(Error::CoinbaseShape)),
            (1, 0, 2_500_000_000, u32::MAX - 1, Ok(())),
            (1, 1, 2_500_000_000, u32::MAX, Ok(())),
            (2, 0, 2_500_000_000, u32::MAX, Ok(())),
        ] {
            let mut tx = version.to_le_bytes().to_vec();
            tx.push(1);
            tx.extend([0; 32]);
            tx.extend(u32::MAX.to_le_bytes());
            tx.extend([2, 1, 1]);
            tx.extend(sequence.to_le_bytes());
            tx.push(2);
            for amount in [value_out - 1, 1] {
                tx.extend(amount.to_le_bytes());
                tx.extend([1, 0x51]);
            }
            tx.extend(lock_time.to_le_bytes());
            let mut header = [0; 80];
            header[36..68].copy_from_slice(&sha256d(&tx));
            let mut body = header.to_vec();
            body.push(1);
            body.extend(tx);
            let block = Block::parse(&body, &header, Limits::default()).unwrap();
            assert_eq!(block.check_faster_chipnet_coinbase(), expected);
        }
    }

    #[test]
    fn real_merkle_sibling_equality_is_distinct_from_odd_padding() {
        // Independent Python hashlib SHA256d("a"/"b"/"c") and complete root.
        // No runtime reference tool or synthetic accepted header is involved.
        let a = hex("bf5d3affb73efd2ec6c36ad3112dd933efed63c4e1cbffcfa88e2759c144f2d8");
        let b = hex("39361160903c6695c6804b7157c7bd10013e9ba89b1f954243bc8e3990b08db9");
        let c = hex("6632753d6ca30fea890f37fc150eaed8d068acf596acb2251b8fafd72db977d3");
        let root = hex("74449b8328cb6e97d305adb2fca5e90993fdf9c667fa40cb625f40508da40cbf");
        assert_eq!(merkle_root(&mut [a, b, c]), Ok(root));
        assert_eq!(merkle_root(&mut [a, b, c, c]), Err(Error::MerkleMutation));
        // The first level has no equal siblings; the next level does.
        assert_eq!(merkle_root(&mut [a, b, a, b]), Err(Error::MerkleMutation));
    }

    #[test]
    fn compact_size_quantities_have_no_container_cap_and_failed_take_does_not_advance() {
        for (bytes, expected) in [
            (vec![0xfc], 252),
            (vec![0xfd, 0xfd, 0], 253),
            (vec![0xfd, 0xff, 0xff], 65_535),
            (vec![0xfe, 0, 0, 1, 0], 65_536),
            (vec![0xff, 0, 0, 0, 0, 1, 0, 0, 0], 0x1_0000_0000),
            (vec![0xff; 9], u64::MAX),
        ] {
            let mut reader = Reader::new(&bytes);
            assert_eq!(reader.compact_size(), Ok(expected));
            assert!(reader.tail().is_empty());
        }
        for bytes in [
            vec![0xfd, 0xfc, 0],
            vec![0xfe, 0xff, 0xff, 0, 0],
            vec![0xff, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0],
        ] {
            assert_eq!(
                Reader::new(&bytes).compact_size(),
                Err(Error::NoncanonicalCompactSize)
            );
        }
        let mut reader = Reader::new(&[1, 2]);
        assert_eq!(reader.byte(), Ok(1));
        assert_eq!(reader.take(usize::MAX), Err(Error::Truncated));
        assert_eq!(reader.tail(), &[2]);
        assert_eq!(reader.byte(), Ok(2));
    }
}

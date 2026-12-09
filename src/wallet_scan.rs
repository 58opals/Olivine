//! Canonical, chain-derived wallet accounting. The owner publishes candidates;
//! this module does not own disk state, admission, synchronization or authority.

use std::{cmp::Ordering, collections::BTreeMap, fmt};

use crate::{
    block::{Block, ParsedTransaction},
    chain::Chain,
    contextual::{self, Profile},
    transaction::{AssetKind, MAX_MONEY, Outpoint},
};

mod receipts;
pub(crate) use receipts::{IncomingReceipt, ReceiptBook, ReceiptEvidence};

pub(crate) const MAX_WATCHES: usize = 65_536;
pub(crate) const RECOVERY_BRANCH_LIMIT: u32 = MAX_WATCHES as u32;
pub(crate) const MAX_RETAINED_RECORDS: usize = 65_536;
pub(crate) const MAX_BLOCK_RECORDS: usize = 262_144;
const MAX_OWNED_SCRIPT_BYTES: usize = 197;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ChainPoint {
    pub height: u32,
    pub hash: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DerivationChain {
    Receive,
    Change,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Utxo {
    pub outpoint: Outpoint,
    pub amount_sat: u64,
    pub asset_kind: AssetKind,
    pub script: Vec<u8>,
    pub chain: DerivationChain,
    pub child_index: u32,
    pub creation_point: ChainPoint,
    pub coinbase: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransactionRecord {
    pub txid: [u8; 32],
    pub chain_point: ChainPoint,
    pub incoming_sat: u64,
    pub outgoing_sat: u64,
    pub fee_sat: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct OwnedOutpoint {
    pub(crate) outpoint: Outpoint,
    pub(crate) satoshis: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct TransactionOwnership {
    pub(crate) inputs: Vec<OwnedOutpoint>,
    pub(crate) outputs: Vec<OwnedOutpoint>,
    pub(crate) input_count: usize,
    pub(crate) output_total: u64,
}

impl TransactionOwnership {
    fn record_count(&self) -> usize {
        self.inputs.len() + self.outputs.len()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Totals {
    pub confirmed_sat: u64,
    pub immature_sat: u64,
    pub eligible_plain_sat: u64,
    pub unsupported_token_sat: u64,
    pub unsupported_token_output_count: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    ProfileMismatch,
    ChainMismatch,
    MissingHeader,
    MissingUndo,
    OutOfOrder,
    InvalidState,
    DuplicateOutpoint,
    InvalidValue,
    ResourceUnavailable,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ProfileMismatch => "scan profile differs from its fixed birthday",
            Self::ChainMismatch => "block or retained scan differs from the selected chain",
            Self::MissingHeader => "retained scan header is absent from the chain graph",
            Self::MissingUndo => "retained scan lacks contiguous birthday-inclusive undo",
            Self::OutOfOrder => "block is not the next contiguous selected scan point",
            Self::InvalidState => "inconsistent canonical scan records",
            Self::DuplicateOutpoint => "scan repeats a transaction or output identity",
            Self::InvalidValue => "scan native value is inconsistent or outside money range",
            Self::ResourceUnavailable => "scan exceeds local record or allocation resources",
        })
    }
}
impl std::error::Error for Error {}

type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Watch {
    pub(crate) chain: DerivationChain,
    pub(crate) child_index: u32,
    pub(crate) script: [u8; 25],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PriorObservation {
    Confirmed {
        point: ChainPoint,
        transaction_id: [u8; 32],
    },
    Conflicted {
        point: ChainPoint,
        transaction_id: [u8; 32],
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct OperationObservation {
    pub(crate) operation_id: [u8; 16],
    pub(crate) prior: Option<PriorObservation>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct AppliedBlock {
    pub(crate) detached: Vec<OperationObservation>,
    pub(crate) address_use: AddressUse,
}

#[derive(Default, Debug, PartialEq, Eq)]
pub(crate) struct AddressUse {
    pub(crate) receive: Option<u32>,
    pub(crate) change: Option<u32>,
}

impl AddressUse {
    fn record(&mut self, chain: DerivationChain, index: u32) {
        let last = match chain {
            DerivationChain::Receive => &mut self.receive,
            DerivationChain::Change => &mut self.change,
        };
        *last = (*last).max(Some(index));
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Undo {
    pub(crate) block: ChainPoint,
    pub(crate) created_outpoints: Vec<Outpoint>,
    pub(crate) spent_utxos: Vec<Utxo>,
    pub(crate) operation_observations: Vec<OperationObservation>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ScanStart {
    Checkpoint,
    Pending,
    Bound {
        original: ChainPoint,
        first: ChainPoint,
    },
}

impl ScanStart {
    pub(crate) fn preserves(self, next: Self) -> bool {
        match (self, next) {
            (Self::Pending, Self::Bound { original, first }) => first == original,
            (
                Self::Bound { original, first },
                Self::Bound {
                    original: retained,
                    first: replacement,
                },
            ) => {
                original == retained && (first == replacement || replacement.height < first.height)
            }
            _ => self == next,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ScanState {
    pub(crate) start: ScanStart,
    pub(crate) selected_tip: ChainPoint,
    pub(crate) chipnet_activation_height: Option<u32>,
    pub(crate) scan_tip: Option<ChainPoint>,
    pub(crate) utxos: Vec<Utxo>,
    pub(crate) transaction_history: Vec<TransactionRecord>,
    pub(crate) undo: Vec<Undo>,
    pub(crate) receipts: Option<ReceiptBook>,
    // Only immutable monitors retain this projection, reconstructed from the
    // verified block journal alongside ordinary history.
    pub(crate) ownership: Option<BTreeMap<[u8; 32], TransactionOwnership>>,
}

/// Transient index for a sequence of applications on one admitted path.
pub(crate) struct BatchIndex {
    transactions: std::collections::BTreeSet<[u8; 32]>,
    satoshis: u64,
    records: usize,
}

fn birthday(profile: Profile) -> ChainPoint {
    ChainPoint {
        height: profile.checkpoint_height(),
        hash: profile.checkpoint_hash(),
    }
}

fn profile_for(point: ChainPoint) -> Result<Profile> {
    [Profile::Mainnet, Profile::Chipnet]
        .into_iter()
        .find(|profile| birthday(*profile) == point)
        .ok_or(Error::ProfileMismatch)
}

fn point_on_path(path: &[ChainPoint], point: ChainPoint) -> Option<usize> {
    let offset = point.height.checked_sub(path.first()?.height)? as usize;
    (path.get(offset) == Some(&point)).then_some(offset)
}

fn reserve<T>(vec: &mut Vec<T>, additional: usize) -> Result<()> {
    vec.try_reserve_exact(additional)
        .map_err(|_| Error::ResourceUnavailable)
}

fn amount_add(left: u64, right: u64) -> Result<u64> {
    left.checked_add(right)
        .filter(|sum| *sum <= MAX_MONEY)
        .ok_or(Error::InvalidValue)
}

fn history_order(left: &TransactionRecord, right: &TransactionRecord) -> Ordering {
    right
        .chain_point
        .height
        .cmp(&left.chain_point.height)
        .then_with(|| left.txid.cmp(&right.txid))
}

fn strictly_sorted<T>(rows: &[T], compare: impl Fn(&T, &T) -> Ordering) -> bool {
    rows.windows(2)
        .all(|pair| compare(&pair[0], &pair[1]) == Ordering::Less)
}

fn clone_utxo(row: &Utxo) -> Result<Utxo> {
    let mut script = Vec::new();
    reserve(&mut script, row.script.len())?;
    script.extend_from_slice(&row.script);
    Ok(Utxo {
        outpoint: row.outpoint,
        amount_sat: row.amount_sat,
        asset_kind: row.asset_kind,
        script,
        chain: row.chain,
        child_index: row.child_index,
        creation_point: row.creation_point,
        coinbase: row.coinbase,
    })
}

/// Match a complete parsed block to the immutable admitted selection.
pub(crate) fn selected_block_point(
    chain: &Chain,
    block: &Block<'_>,
    selected_path: &[[u8; 32]],
) -> Result<ChainPoint> {
    let hash = block.hash();
    let tip = chain.tip(&hash).ok_or(Error::MissingHeader)?;
    if chain.header(&hash) != Some(block.header()) {
        return Err(Error::ChainMismatch);
    }
    let offset = tip
        .height
        .checked_sub(chain.profile().checkpoint_height())
        .ok_or(Error::ChainMismatch)? as usize;
    if selected_path.get(offset) != Some(&hash) {
        return Err(Error::ChainMismatch);
    }
    if chain
        .chipnet_activation_height(&hash)
        .is_some_and(|activation| tip.height > activation)
    {
        block
            .check_faster_chipnet_coinbase()
            .map_err(|_| Error::InvalidState)?;
    }
    Ok(ChainPoint {
        height: tip.height,
        hash,
    })
}

pub(crate) fn block_record_count(block: &Block<'_>) -> Result<usize> {
    let mut records = block.transactions().len();
    for tx in block.transactions() {
        records = records
            .checked_add(tx.inputs().len())
            .and_then(|n| n.checked_add(tx.outputs().len()))
            .ok_or(Error::ResourceUnavailable)?;
    }
    Ok(records)
}

impl ScanState {
    pub(crate) fn new(profile: Profile) -> Self {
        Self {
            start: ScanStart::Checkpoint,
            selected_tip: birthday(profile),
            chipnet_activation_height: None,
            scan_tip: None,
            utxos: Vec::new(),
            transaction_history: Vec::new(),
            undo: Vec::new(),
            receipts: None,
            ownership: None,
        }
    }

    pub(crate) fn first(&self, profile: Profile) -> Option<ChainPoint> {
        match self.start {
            ScanStart::Checkpoint => Some(birthday(profile)),
            ScanStart::Pending => None,
            ScanStart::Bound { first, .. } => Some(first),
        }
    }

    pub(crate) fn reset(&mut self) {
        self.scan_tip = None;
        self.utxos.clear();
        self.transaction_history.clear();
        self.undo.clear();
        if let Some(ownership) = &mut self.ownership {
            ownership.clear();
        }
        if let Some(receipts) = &mut self.receipts {
            receipts.rebuilding = true;
            receipts.replay_pending = false;
        }
    }

    pub(crate) fn complete(&self) -> bool {
        self.scan_tip == Some(self.selected_tip)
    }

    pub(crate) fn same_accounting(&self, other: &Self) -> bool {
        self.start == other.start
            && self.selected_tip == other.selected_tip
            && self.chipnet_activation_height == other.chipnet_activation_height
            && self.scan_tip == other.scan_tip
            && self.utxos == other.utxos
            && self.transaction_history == other.transaction_history
            && self.undo == other.undo
    }

    pub(crate) fn matches_selected_chain(&self, chain: &Chain) -> bool {
        let tip = chain.selected_tip();
        self.selected_tip.height == tip.height
            && self.selected_tip.hash == tip.hash
            && self.chipnet_activation_height == chain.selected_chipnet_activation_height()
    }

    pub(crate) fn coinbase_mature(&self, creation_height: u32) -> bool {
        contextual::coinbase_mature(
            self.selected_tip.height,
            creation_height,
            self.chipnet_activation_height,
        )
    }

    pub(crate) fn record_count(&self) -> Result<usize> {
        let mut count = self.utxos.len() + self.transaction_history.len() + self.undo.len();
        for row in &self.undo {
            count = count
                .checked_add(row.created_outpoints.len())
                .and_then(|n| n.checked_add(row.spent_utxos.len()))
                .and_then(|n| n.checked_add(row.operation_observations.len()))
                .ok_or(Error::ResourceUnavailable)?;
        }
        Ok(count)
    }

    pub(crate) fn totals(&self) -> Result<Totals> {
        if !self.complete() {
            return Err(Error::InvalidState);
        }
        let mut totals = Totals {
            confirmed_sat: 0,
            immature_sat: 0,
            eligible_plain_sat: 0,
            unsupported_token_sat: 0,
            unsupported_token_output_count: 0,
        };
        for row in &self.utxos {
            if row.creation_point.height > self.selected_tip.height {
                return Err(Error::InvalidState);
            }
            let immature = row.coinbase && !self.coinbase_mature(row.creation_point.height);
            totals.confirmed_sat = amount_add(totals.confirmed_sat, row.amount_sat)?;
            if immature {
                totals.immature_sat = amount_add(totals.immature_sat, row.amount_sat)?;
            }
            if row.asset_kind == AssetKind::TokenBearing {
                totals.unsupported_token_sat =
                    amount_add(totals.unsupported_token_sat, row.amount_sat)?;
                totals.unsupported_token_output_count = totals
                    .unsupported_token_output_count
                    .checked_add(1)
                    .ok_or(Error::ResourceUnavailable)?;
            } else if !immature {
                totals.eligible_plain_sat = amount_add(totals.eligible_plain_sat, row.amount_sat)?;
            }
        }
        Ok(totals)
    }

    pub(crate) fn reconcile(&mut self, chain: &Chain) -> Result<Vec<OperationObservation>> {
        let anchor_points = match self.start {
            ScanStart::Bound { original, first } => Some([original, first]),
            _ => None,
        };
        for point in std::iter::once(self.selected_tip)
            .chain(self.undo.iter().map(|row| row.block))
            .chain(anchor_points.into_iter().flatten())
        {
            if chain
                .tip(&point.hash)
                .is_none_or(|tip| tip.height != point.height)
                || chain.header(&point.hash).is_none()
            {
                return Err(Error::MissingHeader);
            }
        }
        let retained_activation = chain.chipnet_activation_height(&self.selected_tip.hash);
        // Older releases could admit the final 600-second block without the
        // marker, but never a descendant subject to the faster rules.
        if self.chipnet_activation_height != retained_activation
            && !(self.chipnet_activation_height.is_none()
                && retained_activation == Some(self.selected_tip.height))
        {
            return Err(Error::ChainMismatch);
        }
        let hashes = chain.selected_path();
        let mut path = Vec::new();
        reserve(&mut path, hashes.len())?;
        for hash in hashes {
            let tip = chain.tip(&hash).ok_or(Error::MissingHeader)?;
            path.push(ChainPoint {
                height: tip.height,
                hash,
            });
        }
        let replacement = match self.start {
            ScanStart::Bound { original, first } if point_on_path(&path, first).is_none() => {
                let old_path = chain.path_to(&first.hash).ok_or(Error::MissingHeader)?;
                let common = old_path
                    .iter()
                    .zip(&path)
                    .take_while(|(old, new)| **old == new.hash)
                    .last()
                    .map(|(_, point)| *point)
                    .ok_or(Error::ChainMismatch)?;
                ScanStart::Bound {
                    original,
                    first: common,
                }
            }
            _ => self.start,
        };
        let observations = self.reconcile_path(&path, replacement)?;
        self.chipnet_activation_height = chain.selected_chipnet_activation_height();
        Ok(observations)
    }

    /// Internal transition over an already validated checkpoint-first path.
    /// Production callers obtain it exclusively from the concrete Chain graph.
    #[cfg(test)]
    fn reconcile_validated(&mut self, path: &[ChainPoint]) -> Result<Vec<OperationObservation>> {
        self.reconcile_path(path, self.start)
    }

    fn reconcile_path(
        &mut self,
        path: &[ChainPoint],
        replacement: ScanStart,
    ) -> Result<Vec<OperationObservation>> {
        let checkpoint = *path.first().ok_or(Error::MissingHeader)?;
        let profile = profile_for(checkpoint)?;
        self.validate_structural(profile)?;
        if path.len() > MAX_BLOCK_RECORDS {
            return Err(Error::ResourceUnavailable);
        }
        if path
            .windows(2)
            .any(|pair| pair[0].height.checked_add(1) != Some(pair[1].height))
        {
            return Err(Error::ChainMismatch);
        }
        let common = match self.first(profile) {
            Some(first) if replacement == self.start => {
                let offset = point_on_path(path, first).ok_or(Error::ChainMismatch)?;
                self.undo
                    .iter()
                    .zip(&path[offset..])
                    .take_while(|(undo, point)| undo.block == **point)
                    .count()
            }
            _ => 0,
        };
        let count = self.undo[common..].iter().try_fold(0usize, |sum, row| {
            sum.checked_add(row.operation_observations.len())
                .ok_or(Error::ResourceUnavailable)
        })?;
        let mut observations = Vec::new();
        reserve(&mut observations, count)?;
        while self.undo.len() > common {
            observations.extend(self.undo_last()?);
        }
        self.start = replacement;
        self.selected_tip = *path.last().ok_or(Error::MissingHeader)?;
        let complete = self.complete();
        if let Some(receipts) = &mut self.receipts {
            receipts.reconcile(path)?;
            if complete && !receipts.replay_pending {
                receipts.rebuilding = false;
            }
        }
        Ok(observations)
    }

    fn undo_last(&mut self) -> Result<Vec<OperationObservation>> {
        let row = self.undo.last().ok_or(Error::MissingUndo)?;
        for created in &row.created_outpoints {
            let index = self
                .utxos
                .binary_search_by_key(created, |coin| coin.outpoint)
                .map_err(|_| Error::MissingUndo)?;
            if self.utxos[index].creation_point != row.block {
                return Err(Error::InvalidState);
            }
        }
        for spent in &row.spent_utxos {
            if self
                .utxos
                .binary_search_by_key(&spent.outpoint, |coin| coin.outpoint)
                .is_ok()
            {
                return Err(Error::DuplicateOutpoint);
            }
        }
        reserve(&mut self.utxos, row.spent_utxos.len())?;
        let row = self.undo.pop().ok_or(Error::MissingUndo)?;
        self.utxos
            .retain(|coin| row.created_outpoints.binary_search(&coin.outpoint).is_err());
        self.utxos.extend(row.spent_utxos);
        self.utxos.sort_unstable_by_key(|coin| coin.outpoint);
        if let Some(ownership) = &mut self.ownership {
            for tx in self
                .transaction_history
                .iter()
                .take_while(|tx| tx.chain_point == row.block)
            {
                ownership.remove(&tx.txid);
            }
        }
        self.transaction_history
            .retain(|tx| tx.chain_point != row.block);
        self.scan_tip = self.undo.last().map(|row| row.block);
        Ok(row.operation_observations)
    }

    pub(crate) fn apply(
        &mut self,
        chain: &Chain,
        block: &Block<'_>,
        watches: &[Watch],
    ) -> Result<AppliedBlock> {
        self.apply_selected(chain, block, watches, false)
    }

    /// The wallet validates and sorts the recovery watch set once before use.
    pub(crate) fn apply_recovery(
        &mut self,
        chain: &Chain,
        block: &Block<'_>,
        watches: &[Watch],
    ) -> Result<AppliedBlock> {
        self.apply_selected(chain, block, watches, true)
    }

    fn apply_selected(
        &mut self,
        chain: &Chain,
        block: &Block<'_>,
        watches: &[Watch],
        recovery: bool,
    ) -> Result<AppliedBlock> {
        let detached = self.reconcile(chain)?;
        let point = selected_block_point(chain, block, &chain.selected_path())?;
        let address_use = self.apply_indexed(point, block, watches, None, recovery)?;
        Ok(AppliedBlock {
            detached,
            address_use,
        })
    }

    pub(crate) fn retained_address_use(&self) -> AddressUse {
        let mut used = AddressUse::default();
        for coin in self
            .utxos
            .iter()
            .chain(self.undo.iter().flat_map(|undo| &undo.spent_utxos))
        {
            used.record(coin.chain, coin.child_index);
        }
        used
    }

    pub(crate) fn batch_index(&self) -> Result<BatchIndex> {
        let satoshis = self
            .utxos
            .iter()
            .try_fold(0, |total, row| amount_add(total, row.amount_sat))?;
        Ok(BatchIndex {
            transactions: self
                .transaction_history
                .iter()
                .map(|row| row.txid)
                .collect(),
            satoshis,
            records: self.record_count()?,
        })
    }

    /// Apply the next body after reconciling once to this exact selected path.
    /// A pre-sorted watch set must already have been validated by its owner.
    pub(crate) fn apply_reconciled(
        &mut self,
        chain: &Chain,
        path: &[[u8; 32]],
        block: &Block<'_>,
        watches: &[Watch],
        index: &mut BatchIndex,
        sorted_watches: bool,
    ) -> Result<usize> {
        let tip = chain.selected_tip();
        if !self.matches_selected_chain(chain) || path.last() != Some(&tip.hash) {
            return Err(Error::ChainMismatch);
        }
        let point = selected_block_point(chain, block, path)?;
        self.apply_indexed(point, block, watches, Some(index), sorted_watches)?;
        Ok(index.records)
    }

    /// Actual accounting transition. Its point is already selected/admitted by
    /// the production caller; private synthetic tests do not constitute PoW.
    #[cfg(test)]
    fn apply_validated(
        &mut self,
        point: ChainPoint,
        block: &Block<'_>,
        watches: &[Watch],
    ) -> Result<AddressUse> {
        self.apply_indexed(point, block, watches, None, false)
    }

    fn apply_indexed(
        &mut self,
        point: ChainPoint,
        block: &Block<'_>,
        watches: &[Watch],
        mut index: Option<&mut BatchIndex>,
        recovery: bool,
    ) -> Result<AddressUse> {
        if block.hash() != point.hash {
            return Err(Error::ChainMismatch);
        }
        if self.scan_tip.is_some_and(|tip| point.height <= tip.height)
            && self.undo.iter().any(|row| row.block == point)
        {
            return Ok(AddressUse::default());
        }
        if point.height > self.selected_tip.height
            || (point.height == self.selected_tip.height && point.hash != self.selected_tip.hash)
        {
            return Err(Error::ChainMismatch);
        }
        match self.scan_tip {
            Some(previous) => {
                if previous.height.checked_add(1) != Some(point.height) {
                    return Err(Error::OutOfOrder);
                }
                if block.header()[4..36] != previous.hash {
                    return Err(Error::ChainMismatch);
                }
            }
            None => match self.start {
                ScanStart::Checkpoint => {
                    profile_for(point).map_err(|_| Error::OutOfOrder)?;
                }
                ScanStart::Bound { first, .. } if point == first => (),
                _ => return Err(Error::OutOfOrder),
            },
        }
        let changes = account(self, block, point, watches, index.as_deref(), recovery)?;
        let old_count = match index.as_ref() {
            Some(index) => index.records,
            None => self.record_count()?,
        };
        let next_count = old_count
            .checked_sub(changes.spent_utxos.len())
            .and_then(|n| n.checked_add(changes.created.len() * 2))
            .and_then(|n| n.checked_add(changes.spent_utxos.len()))
            .and_then(|n| n.checked_add(changes.history.len()))
            .and_then(|n| n.checked_add(1))
            .ok_or(Error::ResourceUnavailable)?;
        if next_count > MAX_RETAINED_RECORDS {
            return Err(Error::ResourceUnavailable);
        }
        reserve(&mut self.utxos, changes.created.len())?;
        reserve(&mut self.transaction_history, changes.history.len())?;
        reserve(&mut self.undo, 1)?;
        let mut created_outpoints = Vec::new();
        reserve(&mut created_outpoints, changes.created.len())?;
        created_outpoints.extend(changes.created.iter().map(|coin| coin.outpoint));
        if let Some(receipts) = &mut self.receipts {
            receipts.apply_block(
                point,
                block.transactions(),
                &changes.spends,
                &changes.wallet_transfers,
                changes.deposits,
            )?;
            if point == self.selected_tip && !receipts.replay_pending {
                receipts.rebuilding = false;
            }
        }
        if !changes.spent_utxos.is_empty() {
            self.utxos.retain(|coin| {
                changes
                    .spent_utxos
                    .binary_search_by_key(&coin.outpoint, |row| row.outpoint)
                    .is_err()
            });
        }
        if !changes.created.is_empty() {
            self.utxos.extend(changes.created);
            self.utxos.sort_unstable_by_key(|coin| coin.outpoint);
        }
        if let Some(index) = index.as_mut() {
            index.records = next_count;
            index.satoshis = changes.total;
            index
                .transactions
                .extend(changes.history.iter().map(|row| row.txid));
        }
        if !changes.history.is_empty() {
            // A contiguous next block precedes every earlier height in the
            // canonical descending-height history. Account sorted its new rows.
            self.transaction_history.splice(..0, changes.history);
        }
        if let Some(ownership) = &mut self.ownership
            && !changes.ownership.is_empty()
        {
            let records = ownership
                .values()
                .chain(changes.ownership.iter().map(|(_, row)| row))
                .try_fold(0_usize, |total, row| total.checked_add(row.record_count()));
            if records.is_some_and(|count| count <= 4 * MAX_RETAINED_RECORDS) {
                ownership.extend(changes.ownership);
            } else {
                // Keep the established per-account scan usable even when
                // exact multi-account activity exceeds its projection limit.
                self.ownership = None;
            }
        }
        self.undo.push(Undo {
            block: point,
            created_outpoints,
            spent_utxos: changes.spent_utxos,
            operation_observations: Vec::new(),
        });
        self.scan_tip = Some(point);
        Ok(changes.address_use)
    }

    pub(crate) fn validate_structural(&self, profile: Profile) -> Result<()> {
        let checkpoint = birthday(profile);
        let first = self.first(profile);
        if self.record_count()? > MAX_RETAINED_RECORDS {
            return Err(Error::ResourceUnavailable);
        }
        if self.selected_tip.height < checkpoint.height
            || (self.selected_tip.height == checkpoint.height && self.selected_tip != checkpoint)
        {
            return Err(Error::ProfileMismatch);
        }
        if self.chipnet_activation_height.is_some_and(|activation| {
            profile != Profile::Chipnet
                || activation <= checkpoint.height
                || activation > self.selected_tip.height
        }) {
            return Err(Error::InvalidState);
        }
        if let ScanStart::Bound { original, first } = self.start
            && (original.height > i32::MAX as u32
                || first.height < checkpoint.height
                || first.height == checkpoint.height && first != checkpoint
                || first.height > original.height
                || first.height == original.height && first != original
                || first.height > self.selected_tip.height
                || first.height == self.selected_tip.height && first != self.selected_tip)
        {
            return Err(Error::InvalidState);
        }
        if let Some(receipts) = &self.receipts {
            receipts.validate(self, first.unwrap_or(checkpoint))?;
        }
        if self.scan_tip.is_none() {
            return if self.utxos.is_empty()
                && self.transaction_history.is_empty()
                && self.undo.is_empty()
            {
                Ok(())
            } else {
                Err(Error::MissingUndo)
            };
        }
        let first = first.ok_or(Error::MissingUndo)?;
        if self.undo.first().map(|row| row.block) != Some(first)
            || self.undo.last().map(|row| row.block) != self.scan_tip
            || self
                .undo
                .windows(2)
                .any(|pair| pair[0].block.height.checked_add(1) != Some(pair[1].block.height))
        {
            return Err(Error::MissingUndo);
        }
        let scan = self.scan_tip.ok_or(Error::MissingUndo)?;
        if scan.height > self.selected_tip.height
            || (scan.height == self.selected_tip.height && scan != self.selected_tip)
        {
            return Err(Error::ChainMismatch);
        }
        if !strictly_sorted(&self.utxos, |a, b| a.outpoint.cmp(&b.outpoint))
            || !strictly_sorted(&self.transaction_history, history_order)
        {
            return Err(Error::InvalidState);
        }
        self.validate_accounting(first)
    }

    fn point_index(&self, point: ChainPoint, first: ChainPoint) -> Result<usize> {
        let index = point
            .height
            .checked_sub(first.height)
            .ok_or(Error::InvalidState)? as usize;
        if self.undo.get(index).map(|row| row.block) != Some(point) {
            return Err(Error::InvalidState);
        }
        Ok(index)
    }

    fn validate_accounting(&self, first: ChainPoint) -> Result<()> {
        // Gross recycling across a block can exceed MAX_MONEY. Each aggregate
        // contains at most MAX_RETAINED_RECORDS u64 values (< 2^80), so u128
        // also safely holds both sides of the net equation. MoneyRange applies
        // separately to each transaction and to the final live native supply.
        #[derive(Default)]
        struct Net {
            incoming: u128,
            outgoing: u128,
            created: u128,
            spent: u128,
        }
        let mut net = Vec::new();
        reserve(&mut net, self.undo.len())?;
        net.resize_with(self.undo.len(), Net::default);
        let mut origins = Vec::new();
        let mut coins = Vec::new();
        reserve(&mut origins, self.record_count()?)?;
        reserve(&mut coins, self.record_count()?)?;
        for coin in &self.utxos {
            coins.push(coin);
        }
        for (index, row) in self.undo.iter().enumerate() {
            if !strictly_sorted(&row.created_outpoints, Ord::cmp)
                || !strictly_sorted(&row.spent_utxos, |a, b| a.outpoint.cmp(&b.outpoint))
                || !strictly_sorted(&row.operation_observations, |a, b| {
                    a.operation_id.cmp(&b.operation_id)
                })
            {
                return Err(Error::InvalidState);
            }
            for outpoint in &row.created_outpoints {
                origins.push((*outpoint, row.block));
            }
            for coin in &row.spent_utxos {
                if coin.creation_point.height >= row.block.height {
                    return Err(Error::InvalidState);
                }
                net[index].spent += u128::from(coin.amount_sat);
                coins.push(coin);
            }
        }
        origins.sort_unstable_by_key(|row| row.0);
        coins.sort_unstable_by_key(|row| row.outpoint);
        if origins.len() != coins.len()
            || !strictly_sorted(&origins, |a, b| a.0.cmp(&b.0))
            || !strictly_sorted(&coins, |a, b| a.outpoint.cmp(&b.outpoint))
        {
            return Err(Error::InvalidState);
        }
        let mut histories = Vec::new();
        reserve(&mut histories, self.transaction_history.len())?;
        histories.extend(self.transaction_history.iter());
        histories.sort_unstable_by_key(|row| row.txid);
        if !strictly_sorted(&histories, |a, b| a.txid.cmp(&b.txid)) {
            return Err(Error::InvalidState);
        }
        let mut created_per_tx = Vec::new();
        reserve(&mut created_per_tx, histories.len())?;
        created_per_tx.resize(histories.len(), 0_u128);
        for ((outpoint, point), coin) in origins.iter().zip(coins) {
            if *outpoint != coin.outpoint
                || *point != coin.creation_point
                || (coin.outpoint.txid == [0; 32] && coin.outpoint.index == u32::MAX)
                || coin.amount_sat > MAX_MONEY
                || coin.child_index >= 0x8000_0000
                || coin.script.is_empty()
                || coin.script.len() > MAX_OWNED_SCRIPT_BYTES
            {
                return Err(Error::InvalidState);
            }
            let index = self.point_index(*point, first)?;
            net[index].created += u128::from(coin.amount_sat);
            let tx_index = histories
                .binary_search_by_key(&coin.outpoint.txid, |row| row.txid)
                .map_err(|_| Error::InvalidState)?;
            if histories[tx_index].chain_point != *point
                || (coin.coinbase && histories[tx_index].fee_sat.is_some())
            {
                return Err(Error::InvalidState);
            }
            created_per_tx[tx_index] += u128::from(coin.amount_sat);
        }
        for (index, row) in histories.iter().enumerate() {
            if row.incoming_sat > MAX_MONEY
                || row.outgoing_sat > MAX_MONEY
                || row.fee_sat.is_some_and(|fee| fee > MAX_MONEY)
                || created_per_tx[index] > u128::from(row.incoming_sat)
            {
                return Err(Error::InvalidValue);
            }
            let block = self.point_index(row.chain_point, first)?;
            net[block].incoming += u128::from(row.incoming_sat);
            net[block].outgoing += u128::from(row.outgoing_sat);
        }
        if net
            .iter()
            .any(|row| row.incoming + row.spent != row.outgoing + row.created)
        {
            return Err(Error::InvalidValue);
        }
        let mut total = 0;
        for coin in &self.utxos {
            total = amount_add(total, coin.amount_sat)?;
        }
        Ok(())
    }
}

struct Changes {
    created: Vec<Utxo>,
    address_use: AddressUse,
    spent_utxos: Vec<Utxo>,
    history: Vec<TransactionRecord>,
    total: u64,
    deposits: Vec<receipts::Deposit>,
    wallet_transfers: Vec<[u8; 32]>,
    spends: Vec<(Outpoint, usize)>,
    ownership: Vec<([u8; 32], TransactionOwnership)>,
}

struct Creation<'a> {
    outpoint: Outpoint,
    amount: u64,
    script: &'a [u8],
    watch: Option<&'a Watch>,
    coinbase: bool,
    tx: usize,
}

#[derive(Default)]
struct Effect {
    incoming: u64,
    outgoing: u64,
    input_total: u64,
    output_total: u64,
    unknown_input: bool,
    relevant: bool,
    owned_input: bool,
    ownership: Option<TransactionOwnership>,
}

fn remember_owned(coins: &mut Vec<OwnedOutpoint>, outpoint: Outpoint, satoshis: u64) -> Result<()> {
    coins
        .try_reserve(1)
        .map_err(|_| Error::ResourceUnavailable)?;
    coins.push(OwnedOutpoint { outpoint, satoshis });
    Ok(())
}

fn account(
    state: &ScanState,
    block: &Block<'_>,
    point: ChainPoint,
    watches: &[Watch],
    index: Option<&BatchIndex>,
    recovery: bool,
) -> Result<Changes> {
    let max_watches = if recovery {
        2 * RECOVERY_BRANCH_LIMIT as usize
    } else {
        MAX_WATCHES
    };
    if watches.len() > max_watches {
        return Err(Error::ResourceUnavailable);
    }
    let records = block_record_count(block)?;
    if records > MAX_BLOCK_RECORDS {
        return Err(Error::ResourceUnavailable);
    }
    let mut watched = Vec::new();
    if !recovery {
        reserve(&mut watched, watches.len())?;
        watched.extend(watches.iter());
        watched.sort_unstable_by_key(|row| row.script);
        if !strictly_sorted(&watched, |a, b| a.script.cmp(&b.script))
            || watches.iter().any(|row| row.child_index >= 0x8000_0000)
        {
            return Err(Error::InvalidState);
        }
    }
    let mut creations = Vec::new();
    reserve(&mut creations, records)?;
    let mut spends = Vec::new();
    reserve(&mut spends, records)?;
    let mut effects = Vec::new();
    reserve(&mut effects, block.transactions().len())?;
    effects.resize_with(block.transactions().len(), Effect::default);
    let mut prior_transactions = Vec::new();
    if index.is_none() {
        reserve(&mut prior_transactions, state.transaction_history.len())?;
        prior_transactions.extend(state.transaction_history.iter().map(|row| row.txid));
        prior_transactions.sort_unstable();
    }
    for (tx_index, tx) in block.transactions().iter().enumerate() {
        let duplicate = match index {
            Some(index) => index.transactions.contains(&tx.txid()),
            None => prior_transactions.binary_search(&tx.txid()).is_ok(),
        };
        if duplicate {
            return Err(Error::DuplicateOutpoint);
        }
        let effect = &mut effects[tx_index];
        if state.ownership.is_some() {
            effect.ownership = Some(TransactionOwnership {
                input_count: if tx.is_coinbase() {
                    0
                } else {
                    tx.inputs().len()
                },
                ..TransactionOwnership::default()
            });
        }
        for (index, output) in tx.outputs().iter().enumerate() {
            let outpoint = Outpoint {
                txid: tx.txid(),
                index: u32::try_from(index).map_err(|_| Error::ResourceUnavailable)?,
            };
            if state
                .utxos
                .binary_search_by_key(&outpoint, |coin| coin.outpoint)
                .is_ok()
            {
                return Err(Error::DuplicateOutpoint);
            }
            let watch = if recovery {
                watches
                    .binary_search_by(|row| row.script.as_slice().cmp(output.locking_script))
                    .ok()
                    .map(|index| &watches[index])
            } else {
                watched
                    .binary_search_by(|row| row.script.as_slice().cmp(output.locking_script))
                    .ok()
                    .map(|index| watched[index])
            };
            effect.output_total = amount_add(effect.output_total, output.amount_sat)?;
            if watch.is_some() {
                effect.incoming = amount_add(effect.incoming, output.amount_sat)?;
                effect.relevant = true;
                if let Some(ownership) = &mut effect.ownership {
                    remember_owned(&mut ownership.outputs, outpoint, output.amount_sat)?;
                }
            }
            creations.push(Creation {
                outpoint,
                amount: output.amount_sat,
                script: output.serialized_script,
                watch,
                coinbase: tx.is_coinbase(),
                tx: tx_index,
            });
        }
        if !tx.is_coinbase() {
            for input in tx.inputs() {
                spends.push((input.previous_output, tx_index));
            }
        }
    }
    creations.sort_unstable_by_key(|row| row.outpoint);
    spends.sort_unstable_by_key(|row| row.0);
    if !strictly_sorted(&creations, |a, b| a.outpoint.cmp(&b.outpoint))
        || !strictly_sorted(&spends, |a, b| a.0.cmp(&b.0))
    {
        return Err(Error::DuplicateOutpoint);
    }
    let mut spent_utxos = Vec::new();
    reserve(&mut spent_utxos, state.utxos.len().min(spends.len()))?;
    for (outpoint, tx_index) in &spends {
        let effect = &mut effects[*tx_index];
        if let Ok(index) = creations.binary_search_by_key(outpoint, |row| row.outpoint) {
            let creation = &creations[index];
            if creation.tx == *tx_index {
                return Err(Error::InvalidState);
            }
            effect.input_total = amount_add(effect.input_total, creation.amount)?;
            if creation.watch.is_some() {
                effect.outgoing = amount_add(effect.outgoing, creation.amount)?;
                effect.relevant = true;
                effect.owned_input = true;
                if let Some(ownership) = &mut effect.ownership {
                    remember_owned(&mut ownership.inputs, *outpoint, creation.amount)?;
                }
            }
        } else if let Ok(index) = state
            .utxos
            .binary_search_by_key(outpoint, |coin| coin.outpoint)
        {
            let coin = &state.utxos[index];
            effect.input_total = amount_add(effect.input_total, coin.amount_sat)?;
            effect.outgoing = amount_add(effect.outgoing, coin.amount_sat)?;
            effect.relevant = true;
            effect.owned_input = true;
            if let Some(ownership) = &mut effect.ownership {
                remember_owned(&mut ownership.inputs, *outpoint, coin.amount_sat)?;
            }
            spent_utxos.push(clone_utxo(coin)?);
        } else {
            effect.unknown_input = true;
        }
    }
    let mut created = Vec::new();
    let mut address_use = AddressUse::default();
    let mut deposits = Vec::new();
    reserve(
        &mut created,
        creations.iter().filter(|row| row.watch.is_some()).count(),
    )?;
    for row in creations {
        if let Some(watch) = row.watch {
            if row.script.len() > MAX_OWNED_SCRIPT_BYTES {
                return Err(Error::InvalidState);
            }
            let asset_kind = if row.script.first() == Some(&0xef) {
                AssetKind::TokenBearing
            } else {
                AssetKind::PlainBch
            };
            if state.receipts.is_some() && !effects[row.tx].owned_input {
                if deposits.len() == MAX_RETAINED_RECORDS {
                    return Err(Error::ResourceUnavailable);
                }
                deposits
                    .try_reserve(1)
                    .map_err(|_| Error::ResourceUnavailable)?;
                deposits.push(receipts::Deposit {
                    outpoint: row.outpoint,
                    amount_sat: row.amount,
                    asset_kind,
                    chain: watch.chain,
                    child_index: watch.child_index,
                });
            }
            // Address use includes a creation spent within the same block.
            address_use.record(watch.chain, watch.child_index);
            if spends
                .binary_search_by_key(&row.outpoint, |spent| spent.0)
                .is_ok()
            {
                continue;
            }
            let mut script = Vec::new();
            reserve(&mut script, row.script.len())?;
            script.extend_from_slice(row.script);
            created.push(Utxo {
                outpoint: row.outpoint,
                amount_sat: row.amount,
                asset_kind,
                script,
                chain: watch.chain,
                child_index: watch.child_index,
                creation_point: point,
                coinbase: row.coinbase,
            });
        }
    }
    let mut history = Vec::new();
    let mut ownership = Vec::new();
    let mut wallet_transfers = Vec::new();
    reserve(
        &mut history,
        effects.iter().filter(|row| row.relevant).count(),
    )?;
    for (tx, effect) in block.transactions().iter().zip(effects) {
        if state.receipts.is_some() && effect.owned_input {
            wallet_transfers
                .try_reserve(1)
                .map_err(|_| Error::ResourceUnavailable)?;
            wallet_transfers.push(tx.txid());
        }
        let fee = if tx.is_coinbase() || effect.unknown_input {
            None
        } else {
            Some(
                effect
                    .input_total
                    .checked_sub(effect.output_total)
                    .ok_or(Error::InvalidValue)?,
            )
        };
        if effect.relevant {
            history.push(TransactionRecord {
                txid: tx.txid(),
                chain_point: point,
                incoming_sat: effect.incoming,
                outgoing_sat: effect.outgoing,
                fee_sat: fee,
            });
            if let Some(mut detail) = effect.ownership {
                detail.output_total = effect.output_total;
                ownership
                    .try_reserve(1)
                    .map_err(|_| Error::ResourceUnavailable)?;
                ownership.push((tx.txid(), detail));
            }
        }
    }
    history.sort_unstable_by(history_order);
    wallet_transfers.sort_unstable();
    let total = match index {
        Some(index) => {
            let after_spend = spent_utxos.iter().try_fold(index.satoshis, |total, row| {
                total.checked_sub(row.amount_sat).ok_or(Error::InvalidState)
            })?;
            created
                .iter()
                .try_fold(after_spend, |total, row| amount_add(total, row.amount_sat))?
        }
        None => state
            .utxos
            .iter()
            .filter(|coin| {
                spent_utxos
                    .binary_search_by_key(&coin.outpoint, |row| row.outpoint)
                    .is_err()
            })
            .chain(&created)
            .try_fold(0, |total, row| amount_add(total, row.amount_sat))?,
    };
    Ok(Changes {
        created,
        address_use,
        spent_utxos,
        history,
        total,
        deposits,
        wallet_transfers,
        spends,
        ownership,
    })
}

#[cfg(test)]
mod coverage_conformance;

#[cfg(test)]
mod tests;

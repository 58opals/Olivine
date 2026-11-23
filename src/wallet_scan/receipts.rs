//! Durable per-output receipt evidence. Only applied block bodies promote an
//! observation or establish a conflict. Receipts are separate from live UTXOs.

use std::collections::{BTreeMap, BTreeSet};

use super::{
    AssetKind, ChainPoint, DerivationChain, Error, MAX_MONEY, MAX_RETAINED_RECORDS, Outpoint,
    ParsedTransaction, Result, ScanState, Watch,
};

const MAX_PROVISIONAL_RECEIPTS: usize = 1_024;
const MAX_TRACKED_INPUTS: usize = 4_096;

type TrackedInputs = BTreeMap<[u8; 32], Vec<Outpoint>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReceiptEvidence {
    Unconfirmed,
    Confirmed(ChainPoint),
    ConfirmationRemoved,
    Conflicted {
        point: ChainPoint,
        transaction_id: [u8; 32],
        confirmation_removed: bool,
    },
    WalletTransfer {
        point: ChainPoint,
    },
}

impl ReceiptEvidence {
    fn point(self) -> Option<ChainPoint> {
        match self {
            Self::Confirmed(point) | Self::Conflicted { point, .. } => Some(point),
            Self::Unconfirmed | Self::ConfirmationRemoved | Self::WalletTransfer { .. } => None,
        }
    }

    fn confirmation_removed(self) -> bool {
        matches!(
            self,
            Self::Confirmed(_)
                | Self::ConfirmationRemoved
                | Self::Conflicted {
                    confirmation_removed: true,
                    ..
                }
        )
    }

    fn without_block(self) -> Self {
        if self.confirmation_removed() {
            Self::ConfirmationRemoved
        } else {
            Self::Unconfirmed
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct IncomingReceipt {
    pub(crate) outpoint: Outpoint,
    pub(crate) amount_sat: u64,
    pub(crate) asset_kind: AssetKind,
    pub(crate) chain: DerivationChain,
    pub(crate) child_index: u32,
    pub(crate) revision: u64,
    pub(crate) evidence: ReceiptEvidence,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ReceiptBook {
    pub(crate) rows: BTreeMap<Outpoint, IncomingReceipt>,
    pub(crate) position: u64,
    pub(crate) floor: u64,
    pub(crate) rebuilding: bool,
    pub(crate) observation_gap: bool,
    pub(crate) replay_pending: bool,
    pub(crate) tracked_inputs: TrackedInputs,
}

pub(super) struct Deposit {
    pub(super) outpoint: Outpoint,
    pub(super) amount_sat: u64,
    pub(super) asset_kind: AssetKind,
    pub(super) chain: DerivationChain,
    pub(super) child_index: u32,
}

impl Deposit {
    fn receipt(self, revision: u64, evidence: ReceiptEvidence) -> IncomingReceipt {
        IncomingReceipt {
            outpoint: self.outpoint,
            amount_sat: self.amount_sat,
            asset_kind: self.asset_kind,
            chain: self.chain,
            child_index: self.child_index,
            revision,
            evidence,
        }
    }

    fn matches(&self, row: &IncomingReceipt) -> bool {
        self.amount_sat == row.amount_sat
            && self.asset_kind == row.asset_kind
            && self.chain == row.chain
            && self.child_index == row.child_index
    }
}

impl ScanState {
    pub(crate) fn enable_receipts(&mut self) -> bool {
        if self.receipts.is_some() {
            return false;
        }
        // Amount-only history omits creations spent within one block and
        // cannot identify which transaction spent a zero-value owned output.
        let replay_pending = !self.transaction_history.is_empty();
        self.receipts = Some(ReceiptBook {
            replay_pending,
            rebuilding: replay_pending,
            ..ReceiptBook::default()
        });
        true
    }

    pub(crate) fn observe_receipts(
        &mut self,
        tx: &ParsedTransaction<'_>,
        watches: &[Watch],
    ) -> Result<bool> {
        if !self.would_observe_receipts(tx, watches) {
            return Ok(false);
        }
        let book = self.receipts.as_mut().ok_or(Error::InvalidState)?;
        let txid = tx.txid();
        let mut deposits = Vec::new();
        for (index, output) in tx.outputs().iter().enumerate() {
            let outpoint = Outpoint {
                txid,
                index: u32::try_from(index).map_err(|_| Error::ResourceUnavailable)?,
            };
            if book.rows.contains_key(&outpoint) {
                continue;
            }
            let Ok(watch) = watches
                .binary_search_by(|watch| watch.script.as_slice().cmp(output.locking_script))
            else {
                continue;
            };
            if deposits.len() == MAX_PROVISIONAL_RECEIPTS {
                book.note_gap()?;
                return Ok(false);
            }
            deposits
                .try_reserve(1)
                .map_err(|_| Error::ResourceUnavailable)?;
            deposits.push(Deposit {
                outpoint,
                amount_sat: output.amount_sat,
                asset_kind: if output.token.is_some() {
                    AssetKind::TokenBearing
                } else {
                    AssetKind::PlainBch
                },
                chain: watches[watch].chain,
                child_index: watches[watch].child_index,
            });
        }
        if deposits.is_empty() {
            return Ok(false);
        }
        book.observe(tx, deposits)
    }

    pub(crate) fn would_observe_receipts(
        &self,
        tx: &ParsedTransaction<'_>,
        watches: &[Watch],
    ) -> bool {
        let Some(book) = &self.receipts else {
            return false;
        };
        if tx.is_coinbase()
            || book
                .first_receipt(tx.txid())
                .is_some_and(|row| matches!(row.evidence, ReceiptEvidence::WalletTransfer { .. }))
            || tx.inputs().iter().any(|input| {
                let spent = input.previous_output;
                self.utxos
                    .binary_search_by_key(&spent, |coin| coin.outpoint)
                    .is_ok()
                    || book.rows.contains_key(&spent)
            })
        {
            return false;
        }
        tx.outputs().iter().enumerate().any(|(index, output)| {
            let Ok(index) = u32::try_from(index) else {
                return false;
            };
            !book.rows.contains_key(&Outpoint {
                txid: tx.txid(),
                index,
            }) && watches
                .binary_search_by(|watch| watch.script.as_slice().cmp(output.locking_script))
                .is_ok()
        })
    }
}

impl ReceiptBook {
    pub(crate) fn note_gap(&mut self) -> Result<()> {
        if !self.observation_gap {
            self.check_positions(1)?;
            self.position += 1;
            self.observation_gap = true;
        }
        Ok(())
    }

    fn check_positions(&self, updates: usize) -> Result<()> {
        self.position
            .checked_add(u64::try_from(updates).map_err(|_| Error::ResourceUnavailable)?)
            .ok_or(Error::ResourceUnavailable)?;
        Ok(())
    }

    fn observe(&mut self, tx: &ParsedTransaction<'_>, deposits: Vec<Deposit>) -> Result<bool> {
        if self.provisional_count() + deposits.len() > MAX_PROVISIONAL_RECEIPTS
            || self.rows.len() + deposits.len() > MAX_RETAINED_RECORDS - MAX_PROVISIONAL_RECEIPTS
        {
            self.note_gap()?;
            return Ok(false);
        }
        let (tracking, gap) = self.stage_tracking(std::iter::once(tx))?;
        self.check_positions(deposits.len() + usize::from(gap && !self.observation_gap))?;
        if gap {
            self.note_gap()?;
        }
        for deposit in deposits {
            self.position += 1;
            self.rows.insert(
                deposit.outpoint,
                deposit.receipt(self.position, ReceiptEvidence::Unconfirmed),
            );
        }
        if let Some(tracking) = tracking {
            self.tracked_inputs = tracking;
        }
        Ok(true)
    }

    fn provisional_count(&self) -> usize {
        self.rows
            .values()
            .filter(|row| {
                matches!(
                    row.evidence,
                    ReceiptEvidence::Unconfirmed
                        | ReceiptEvidence::Conflicted {
                            confirmation_removed: false,
                            ..
                        }
                )
            })
            .count()
    }

    fn first_receipt(&self, txid: [u8; 32]) -> Option<&IncomingReceipt> {
        self.rows
            .range(Outpoint { txid, index: 0 }..)
            .next()
            .filter(|(outpoint, _)| outpoint.txid == txid)
            .map(|(_, receipt)| receipt)
    }

    /// Reserve space for current observations before dropping covered older
    /// inputs. A receipt remains readable even if conflict tracking is full.
    fn stage_tracking<'a>(
        &self,
        transactions: impl IntoIterator<Item = &'a ParsedTransaction<'a>>,
    ) -> Result<(Option<TrackedInputs>, bool)> {
        let mut staged = None;
        let mut gap = false;
        for tx in transactions {
            if tx.is_coinbase()
                || staged
                    .as_ref()
                    .unwrap_or(&self.tracked_inputs)
                    .contains_key(&tx.txid())
            {
                continue;
            }
            let needed = tx.inputs().len();
            if needed > MAX_TRACKED_INPUTS {
                gap = true;
                continue;
            }
            let tracking = staged.get_or_insert_with(|| self.tracked_inputs.clone());
            let total: usize = tracking.values().map(Vec::len).sum();
            let overflow = (total + needed).saturating_sub(MAX_TRACKED_INPUTS);
            if overflow > 0 {
                gap = true;
                let mut settled = Vec::new();
                settled
                    .try_reserve_exact(tracking.len())
                    .map_err(|_| Error::ResourceUnavailable)?;
                for (id, inputs) in &*tracking {
                    if let Some(row) = self.first_receipt(*id)
                        && matches!(row.evidence, ReceiptEvidence::Confirmed(_))
                    {
                        settled.push((row.revision, *id, inputs.len()));
                    }
                }
                if settled.iter().map(|(_, _, len)| len).sum::<usize>() < overflow {
                    continue;
                }
                settled.sort_unstable();
                let mut remaining = overflow;
                for (_, id, len) in settled {
                    if remaining == 0 {
                        break;
                    }
                    remaining = remaining.saturating_sub(len);
                    tracking.remove(&id);
                }
            }
            let mut inputs = Vec::new();
            inputs
                .try_reserve_exact(needed)
                .map_err(|_| Error::ResourceUnavailable)?;
            inputs.extend(tx.inputs().iter().map(|input| input.previous_output));
            inputs.sort_unstable();
            tracking.insert(tx.txid(), inputs);
        }
        Ok((staged, gap))
    }

    pub(super) fn apply_block(
        &mut self,
        point: ChainPoint,
        transactions: &[ParsedTransaction<'_>],
        spends: &[(Outpoint, usize)],
        wallet_transfers: &[[u8; 32]],
        mut deposits: Vec<Deposit>,
    ) -> Result<()> {
        let mut updates = Vec::new();
        let mut conflicts = BTreeMap::new();
        for (txid, inputs) in &self.tracked_inputs {
            let competing = inputs.iter().find_map(|input| {
                let index = spends.binary_search_by_key(input, |spent| spent.0).ok()?;
                let spender = transactions[spends[index].1].txid();
                (spender != *txid).then_some(spender)
            });
            if let Some(spender) = competing {
                conflicts.insert(*txid, spender);
            }
        }
        if !wallet_transfers.is_empty() || !conflicts.is_empty() {
            for row in self.rows.values() {
                if matches!(row.evidence, ReceiptEvidence::WalletTransfer { .. }) {
                    continue;
                }
                let evidence = if wallet_transfers.binary_search(&row.outpoint.txid).is_ok() {
                    ReceiptEvidence::WalletTransfer { point }
                } else if matches!(
                    row.evidence,
                    ReceiptEvidence::Unconfirmed | ReceiptEvidence::ConfirmationRemoved
                ) && let Some(transaction_id) = conflicts.get(&row.outpoint.txid)
                {
                    ReceiptEvidence::Conflicted {
                        point,
                        transaction_id: *transaction_id,
                        confirmation_removed: row.evidence.confirmation_removed(),
                    }
                } else {
                    continue;
                };
                updates
                    .try_reserve(1)
                    .map_err(|_| Error::ResourceUnavailable)?;
                updates.push((row.outpoint, evidence));
            }
        }
        deposits.retain(|deposit| {
            self.first_receipt(deposit.outpoint.txid)
                .is_none_or(|row| !matches!(row.evidence, ReceiptEvidence::WalletTransfer { .. }))
        });
        let mut new = 0;
        for deposit in &deposits {
            if let Some(row) = self.rows.get(&deposit.outpoint) {
                if !deposit.matches(row) {
                    return Err(Error::InvalidState);
                }
            } else {
                new += 1;
            }
        }
        if self.rows.len() + new > MAX_RETAINED_RECORDS {
            return Err(Error::ResourceUnavailable);
        }
        let (tracking, gap) = self.stage_tracking(transactions.iter().filter(|tx| {
            deposits
                .binary_search_by_key(&tx.txid(), |deposit| deposit.outpoint.txid)
                .is_ok()
        }))?;
        self.check_positions(
            updates.len() + deposits.len() + usize::from(gap && !self.observation_gap),
        )?;
        if gap {
            self.note_gap()?;
        }
        for (outpoint, evidence) in updates {
            self.change(outpoint, evidence);
        }
        for deposit in deposits {
            let evidence = ReceiptEvidence::Confirmed(point);
            if let Some(row) = self.rows.get(&deposit.outpoint) {
                if row.evidence != evidence {
                    self.change(deposit.outpoint, evidence);
                }
                continue;
            }
            self.position += 1;
            self.rows
                .insert(deposit.outpoint, deposit.receipt(self.position, evidence));
        }
        if let Some(tracking) = tracking {
            self.tracked_inputs = tracking;
        }
        for txid in wallet_transfers {
            self.tracked_inputs.remove(txid);
        }
        Ok(())
    }

    fn change(&mut self, outpoint: Outpoint, evidence: ReceiptEvidence) {
        self.position += 1;
        let receipt = self.rows.get_mut(&outpoint).expect("existing receipt");
        // Readers that missed a superseded revision need a fresh snapshot.
        self.floor = self.floor.max(receipt.revision);
        receipt.evidence = evidence;
        receipt.revision = self.position;
    }

    pub(super) fn reconcile(&mut self, path: &[ChainPoint]) -> Result<()> {
        let first = path.first().ok_or(Error::MissingHeader)?.height;
        let mut detached = Vec::new();
        for row in self.rows.values() {
            if let Some(point) = row.evidence.point()
                && point
                    .height
                    .checked_sub(first)
                    .and_then(|index| path.get(index as usize))
                    != Some(&point)
            {
                detached
                    .try_reserve(1)
                    .map_err(|_| Error::ResourceUnavailable)?;
                detached.push((row.outpoint, row.evidence.without_block()));
            }
        }
        self.check_positions(detached.len())?;
        for (outpoint, evidence) in detached {
            self.change(outpoint, evidence);
        }
        Ok(())
    }

    pub(super) fn validate(&self, scan: &ScanState, first: ChainPoint) -> Result<()> {
        if self.floor > self.position
            || self.rows.len() > MAX_RETAINED_RECORDS
            || self.provisional_count() > MAX_PROVISIONAL_RECEIPTS
            || self.tracked_inputs.values().map(Vec::len).sum::<usize>() > MAX_TRACKED_INPUTS
            || self.replay_pending && !self.rebuilding
            || self.rebuilding && !self.replay_pending && scan.complete()
        {
            return Err(Error::InvalidState);
        }
        let mut revisions = BTreeSet::new();
        let mut confirmed_amounts = BTreeMap::<([u8; 32], ChainPoint), u64>::new();
        for (outpoint, row) in &self.rows {
            if *outpoint != row.outpoint
                || row.revision == 0
                || row.revision > self.position
                || !revisions.insert(row.revision)
                || row.amount_sat > MAX_MONEY
                || row.child_index >= 0x8000_0000
                || outpoint.index == u32::MAX
            {
                return Err(Error::InvalidState);
            }
            if let Some(point) = row.evidence.point() {
                if point.height < first.height
                    || point.height > scan.selected_tip.height
                    || point.height == scan.selected_tip.height && point != scan.selected_tip
                {
                    return Err(Error::InvalidState);
                }
                let index = (point.height - first.height) as usize;
                match scan.undo.get(index) {
                    Some(undo) if undo.block == point => {
                        if matches!(row.evidence, ReceiptEvidence::Confirmed(_)) {
                            let total =
                                confirmed_amounts.entry((outpoint.txid, point)).or_default();
                            *total = total
                                .checked_add(row.amount_sat)
                                .ok_or(Error::InvalidValue)?;
                        }
                    }
                    None if self.rebuilding => (),
                    _ => return Err(Error::InvalidState),
                }
            }
            if let ReceiptEvidence::Conflicted { transaction_id, .. } = row.evidence
                && transaction_id == outpoint.txid
            {
                return Err(Error::InvalidState);
            }
            // Ownership of an immutable input outpoint survives chain undo.
            // This point names the historical body that established it.
            if let ReceiptEvidence::WalletTransfer { point } = row.evidence
                && (point.height < first.height
                    || point.height > i32::MAX as u32
                    || point.height == first.height && point != first)
            {
                return Err(Error::InvalidState);
            }
        }
        for row in &scan.transaction_history {
            let key = (row.txid, row.chain_point);
            if row.outgoing_sat == 0
                && let Some(amount) = confirmed_amounts.remove(&key)
                && amount != row.incoming_sat
            {
                return Err(Error::InvalidValue);
            }
        }
        if !confirmed_amounts.is_empty() {
            return Err(Error::InvalidState);
        }
        for (txid, inputs) in &self.tracked_inputs {
            if inputs.is_empty()
                || !inputs.windows(2).all(|pair| pair[0] < pair[1])
                || inputs
                    .iter()
                    .any(|input| input.index == u32::MAX && input.txid == [0; 32])
                || self.first_receipt(*txid).is_none_or(|row| {
                    matches!(row.evidence, ReceiptEvidence::WalletTransfer { .. })
                })
            {
                return Err(Error::InvalidState);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{cashaddr, contextual::Profile};

    #[test]
    fn bounded_observation_keeps_already_published_unconfirmed_evidence() {
        let watch = Watch {
            chain: DerivationChain::Receive,
            child_index: 0,
            script: cashaddr::p2pkh_script(&[0x66; 20]),
        };
        let mut wire = vec![2, 0, 0, 0, 1];
        wire.extend_from_slice(&[0x44; 32]);
        wire.extend_from_slice(&[0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 1]);
        wire.extend_from_slice(&546_u64.to_le_bytes());
        wire.push(25);
        wire.extend_from_slice(&watch.script);
        let lock_time = wire.len();
        wire.extend_from_slice(&[0; 4]);

        let mut state = ScanState::new(Profile::Chipnet);
        state.enable_receipts();
        for i in 0..MAX_PROVISIONAL_RECEIPTS {
            wire[lock_time..].copy_from_slice(&(i as u32).to_le_bytes());
            let transaction = ParsedTransaction::parse(&wire, 32).unwrap();
            assert!(
                state
                    .observe_receipts(&transaction, std::slice::from_ref(&watch))
                    .unwrap()
            );
        }
        let retained = state.receipts.as_ref().unwrap().clone();
        wire[lock_time..].copy_from_slice(&(MAX_PROVISIONAL_RECEIPTS as u32).to_le_bytes());
        let extra = ParsedTransaction::parse(&wire, 32).unwrap();
        assert!(!state.observe_receipts(&extra, &[watch]).unwrap());
        let book = state.receipts.as_ref().unwrap();
        assert!(book.observation_gap);
        assert!(book.position > retained.position);
        assert_eq!(book.rows, retained.rows);
        state.validate_structural(Profile::Chipnet).unwrap();
    }
}

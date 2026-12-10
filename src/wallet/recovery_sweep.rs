//! Local owner recovery of verified plain BCH to an independently seeded wallet.
//! Ordinary payment authority and integration grants do not participate.

use std::{
    net::SocketAddr,
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::Duration,
};

use crate::{
    authority::{PaymentPreview, PublicErrorCode, SelectedInput},
    chain_store::ChainStore,
    peer,
    runtime_clock::{ClockMonitor, Sample},
    synchronization::RecoveryTip,
    transaction::{self, AssetKind},
    wallet_scan::ChainPoint,
    wallet_state::{MAX_RECOVERY_SWEEP_ATTEMPTS, MAX_RECOVERY_SWEEPS, RecoverySweep},
};

use super::{
    Clock, Error, OsEntropy, Profile, Result, State, Wallet, identity, ordinary_publish, payments,
};
use crate::payment_plan;

const QUOTE_LIFETIME: u64 = 300;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Status {
    Prepared,
    Expired,
    ChainChanged,
    SubmissionUncertain,
    Confirmed(ChainPoint),
    Conflicted(ChainPoint),
}

impl Status {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Prepared => "prepared",
            Self::Expired => "expired",
            Self::ChainChanged => "chainChanged",
            Self::SubmissionUncertain => "submissionUncertain",
            Self::Confirmed(_) => "confirmed",
            Self::Conflicted(_) => "conflicted",
        }
    }

    fn resolved(self) -> bool {
        matches!(self, Self::Confirmed(_) | Self::Conflicted(_))
    }
}

pub(crate) struct Report {
    pub(crate) preview: PaymentPreview,
    pub(crate) txid: Option<[u8; 32]>,
    pub(crate) attempts: u8,
    pub(crate) status: Status,
    pub(crate) tip: ChainPoint,
    pub(crate) first_height: u32,
    pub(crate) receive_end: u32,
    pub(crate) change_end: u32,
    pub(crate) immature_sat: u64,
    pub(crate) token_sat: u64,
}

/// Local approval distinguishes a newly reviewed quote from a retained send.
pub(crate) enum Approval<'a> {
    Cli,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    Reviewed(&'a Wallet, &'a AtomicBool),
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    Retry(&'a AtomicBool),
}

impl Approval<'_> {
    fn closed(&self) -> bool {
        match self {
            Self::Cli => false,
            Self::Reviewed(_, closed) | Self::Retry(closed) => closed.load(Ordering::Acquire),
        }
    }

    fn check(&self, state: &State, record: &RecoverySweep, status: Status) -> Result<()> {
        if self.closed() {
            return Err(Error::StaleState);
        }
        match self {
            Self::Cli => Ok(()),
            Self::Reviewed(destination, _) if status == Status::Prepared => {
                destination.current_bytes()?;
                let dest = &destination.authority()?.state;
                let (key, script) = check_destination(state, dest, true)?;
                if record.preview.recipient_script != script
                    || dest
                        .authority
                        .find_binding(&[0; 16], crate::authority::EffectTag::Receive, &key)
                        .is_none()
                {
                    return Err(Error::InvalidArguments);
                }
                Ok(())
            }
            Self::Retry(_) if status == Status::SubmissionUncertain => Ok(()),
            _ => Err(Error::InvalidArguments),
        }
    }
}

fn check_source(state: &State) -> Result<()> {
    if state.profile != Profile::Mainnet
        || !state.recovery_scan_is_limited()
        || state.restore.is_some()
        || !state.authority.integrations.is_empty()
        || !state.authority.grants.is_empty()
    {
        return Err(Error::Restricted);
    }
    Ok(())
}

fn destination_key(source: &State, dest: &State) -> [u8; 32] {
    let mut allocation = crate::hash::Sha256::new();
    allocation.update(b"olivine/recovery-sweep/destination/v1\0");
    allocation.update(&source.wallet_id);
    allocation.update(&source.generation);
    allocation.update(&dest.wallet_id);
    allocation.finalize()
}

fn check_destination(
    source: &State,
    dest: &State,
    owner_only: bool,
) -> Result<([u8; 32], [u8; 25])> {
    let prior_destination = source
        .recovery_sweeps
        .first()
        .map(|sweep| sweep.preview.recipient_script);
    if source.profile != dest.profile
        || source.seed == dest.seed
        || (source.seed.is_words()
            && dest.seed.is_words()
            && source.seed.bytes() == dest.seed.bytes())
        || source.wallet_id == dest.wallet_id
        || dest.restricted
        || !dest.seed.is_words()
        || ((owner_only || prior_destination.is_none())
            && (!dest.authority.integrations.is_empty() || !dest.authority.grants.is_empty()))
        || (prior_destination.is_none() && (dest.receive_next > 1 || dest.change_next != 0))
    {
        return Err(Error::InvalidArguments);
    }
    let key = destination_key(source, dest);
    if dest.receive_next != 0
        && dest
            .authority
            .find_binding(&[0; 16], crate::authority::EffectTag::Receive, &key)
            .is_none()
    {
        return Err(Error::InvalidArguments);
    }
    let child = dest
        .seed
        .account(false, false)
        .and_then(|branch| branch.child(0))
        .map_err(|_| Error::Derivation)?;
    let script = crate::cashaddr::p2pkh_script(&crate::cashaddr::hash160(&child.public_key()));
    if prior_destination.is_some_and(|prior| prior != script) {
        return Err(Error::RequestConflict);
    }
    Ok((key, script))
}

// Ordinary wallet mutations must never discard an admitted transaction or
// replace any quoted terms. Confirmation is a projection of selected blocks.
pub(super) fn preserves(before: &[RecoverySweep], after: &[RecoverySweep]) -> bool {
    if let (Some(old), Some(new)) = (before.first(), after.first())
        && old.preview.recipient_script != new.preview.recipient_script
    {
        return false;
    }
    let mut retained = before;
    if let Some(last) = before.last()
        && last.signed.is_none()
        && after
            .get(before.len() - 1)
            .is_some_and(|next| next.preview != last.preview)
    {
        if after.len() != before.len() {
            return false;
        }
        retained = &before[..before.len() - 1];
    }
    after.len() >= before.len()
        && after.len() <= before.len() + 1
        && retained.iter().zip(after).all(|(old, new)| {
            old.preview == new.preview
                && old
                    .signed
                    .as_ref()
                    .is_none_or(|signed| new.signed.as_ref() == Some(signed))
                && new.attempts >= old.attempts
                && new.attempts <= old.attempts.saturating_add(1)
        })
}

fn selected_input_current(state: &State, input: &SelectedInput) -> bool {
    state
        .scan
        .utxos
        .iter()
        .any(|coin| payments::matches_input(coin, input))
        && (!input.coinbase || state.scan.coinbase_mature(input.creation_point.height))
}

fn status(state: &State, record: &RecoverySweep, now: u64) -> Status {
    if let Some(signed) = &record.signed
        && let Some(row) = state
            .scan
            .transaction_history
            .iter()
            .find(|row| row.txid == signed.txid)
    {
        return Status::Confirmed(row.chain_point);
    }
    for undo in &state.scan.undo {
        if undo.spent_utxos.iter().any(|coin| {
            record
                .preview
                .inputs
                .iter()
                .any(|input| payments::matches_input(coin, input))
        }) {
            return Status::Conflicted(undo.block);
        }
    }
    if !record
        .preview
        .inputs
        .iter()
        .all(|input| selected_input_current(state, input))
    {
        return Status::ChainChanged;
    }
    if record.signed.is_some() {
        return Status::SubmissionUncertain;
    }
    if now >= record.preview.expires_at_utc {
        return Status::Expired;
    }
    Status::Prepared
}

fn report(state: &State, record: &RecoverySweep, now: &Sample, tip: ChainPoint) -> Result<Report> {
    let totals = state.scan.totals()?;
    Ok(Report {
        status: status(state, record, now.utc()),
        preview: record.preview.clone(),
        txid: record.signed.as_ref().map(|signed| signed.txid),
        attempts: record.attempts,
        tip,
        first_height: state
            .scan
            .undo
            .first()
            .ok_or(Error::StaleState)?
            .block
            .height,
        receive_end: state.receive_watch_end(),
        change_end: state.change_watch_end(),
        immature_sat: totals.immature_sat,
        token_sat: totals.unsupported_token_sat,
    })
}

impl Wallet {
    pub(crate) fn check_recovery_sweep_source(&self) -> Result<()> {
        self.current_bytes()?;
        check_source(&self.authority()?.state)
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn authenticate_sweep_wallet(
        path: &std::path::Path,
        phrase: &[u8],
        source: bool,
    ) -> Result<([u8; 16], [u8; 16], [u8; 16])> {
        let state = Self::authenticate_owner_state(path, Profile::Mainnet, phrase)?;
        if source {
            check_source(&state)?;
        } else if state.restricted
            || !state.seed.is_words()
            || !state.authority.integrations.is_empty()
            || !state.authority.grants.is_empty()
        {
            return Err(Error::Restricted);
        }
        Ok((state.wallet_id, state.generation, state.account))
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn sweep_identity(&self) -> Result<([u8; 16], [u8; 16], [u8; 16])> {
        let state = &self.authority()?.state;
        Ok((state.wallet_id, state.generation, state.account))
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn recovery_destination_backup(
        &self,
        destination: &Wallet,
    ) -> Result<super::MnemonicBackup> {
        super::mnemonic_backup(self.reserved_recovery_destination(destination)?)
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn reserved_recovery_destination<'a>(
        &self,
        destination: &'a Wallet,
    ) -> Result<&'a State> {
        self.check_recovery_sweep_source()?;
        destination.current_bytes()?;
        let dest = &destination.authority()?.state;
        let (key, _) = check_destination(&self.authority()?.state, dest, true)?;
        if dest
            .authority
            .find_binding(&[0; 16], crate::authority::EffectTag::Receive, &key)
            .is_none()
        {
            return Err(Error::InvalidArguments);
        }
        Ok(dest)
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn can_reserve_recovery_destination(&self) -> Result<()> {
        self.check_recovery_sweep_source()?;
        if !self.authority()?.state.recovery_sweeps.is_empty() {
            return Err(Error::RequestConflict);
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn reserve_recovery_destination(&self, destination: &mut Wallet) -> Result<()> {
        self.can_reserve_recovery_destination()?;
        destination.current_bytes()?;
        let state = &self.authority()?.state;
        let dest = &destination.authority()?.state;
        let (key, script) = check_destination(state, dest, true)?;
        if dest.receive_next != 0 {
            return Err(Error::InvalidArguments);
        }
        let mut clock = ClockMonitor::new(dest.last_effect).map_err(|_| Error::ClockUnavailable)?;
        let now = clock
            .sample(dest.last_effect)
            .map_err(|_| Error::ClockUnavailable)?;
        let receive =
            destination.receive(dest.account, dest.profile, key, Clock::Healthy(now.utc()))?;
        if receive.script != script {
            return Err(Error::InvalidState);
        }
        Ok(())
    }

    pub(crate) fn recovery_sweep_progress(&self) -> Result<(super::ScanView, u32, u32)> {
        self.check_recovery_sweep_source()?;
        let state = &self.authority()?.state;
        Ok((
            self.scan_view()?,
            state.receive_watch_end(),
            state.change_watch_end(),
        ))
    }

    fn sweep_view(
        &self,
        store: &ChainStore,
        live: &RecoveryTip,
        clock: &mut ClockMonitor,
    ) -> Result<(&State, Sample, ChainPoint)> {
        self.check_recovery_sweep_source()?;
        let state = &self.authority()?.state;
        let now = clock
            .sample(state.last_effect)
            .map_err(|_| Error::ClockUnavailable)?;
        let tip = live.check(store, &now).map_err(|_| Error::StaleState)?;
        if !state.scan.complete()
            || state.scan.scan_tip != Some(tip)
            || !state.scan.matches_selected_chain(store.chain())
            || state.can_expand_recovery_scope()
        {
            return Err(Error::StaleState);
        }
        Ok((state, now, tip))
    }

    pub(crate) fn read_recovery_sweep(
        &self,
        store: &ChainStore,
        live: &RecoveryTip,
        clock: &mut ClockMonitor,
        operation: [u8; 16],
    ) -> Result<Report> {
        let (state, now, tip) = self.sweep_view(store, live, clock)?;
        let record = state
            .recovery_sweeps
            .iter()
            .find(|sweep| sweep.preview.operation_id == operation)
            .ok_or(Error::InvalidArguments)?;
        report(state, record, &now, tip)
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn list_recovery_sweeps(
        &self,
        store: &ChainStore,
        live: &RecoveryTip,
        clock: &mut ClockMonitor,
    ) -> Result<Vec<Report>> {
        let (state, now, tip) = self.sweep_view(store, live, clock)?;
        state
            .recovery_sweeps
            .iter()
            .map(|record| report(state, record, &now, tip))
            .collect()
    }

    pub(crate) fn prepare_recovery_sweep(
        &mut self,
        destination: &mut Wallet,
        store: &ChainStore,
        live: &RecoveryTip,
        clock: &mut ClockMonitor,
        owner_only: bool,
    ) -> Result<Report> {
        let (state, now, tip) = self.sweep_view(store, live, clock)?;
        destination.current_bytes()?;
        let dest = &destination.authority()?.state;
        let (key, script) = check_destination(state, dest, owner_only)?;
        for previous in &state.recovery_sweeps {
            let previous_status = status(state, previous, now.utc());
            if previous_status == Status::Prepared {
                return report(state, previous, &now, tip);
            }
            if previous.signed.is_some() && !previous_status.resolved() {
                return Err(Error::Busy);
            }
        }
        let replacing_quote = state
            .recovery_sweeps
            .last()
            .is_some_and(|sweep| sweep.signed.is_none());
        if state.recovery_sweeps.len() == MAX_RECOVERY_SWEEPS && !replacing_quote {
            return Err(Error::ResourceUnavailable);
        }
        let mut inputs = state
            .scan
            .utxos
            .iter()
            .filter(|coin| {
                coin.asset_kind == AssetKind::PlainBch
                    && (!coin.coinbase || state.scan.coinbase_mature(coin.creation_point.height))
            })
            .map(|coin| {
                Ok(SelectedInput {
                    outpoint: coin.outpoint,
                    amount_sat: coin.amount_sat,
                    script: coin
                        .script
                        .as_slice()
                        .try_into()
                        .map_err(|_| Error::InvalidState)?,
                    chain: coin.chain,
                    child_index: coin.child_index,
                    creation_point: coin.creation_point,
                    coinbase: coin.coinbase,
                })
            })
            .take(transaction::MAX_INPUTS + 1)
            .collect::<Result<Vec<_>>>()?;
        if inputs.len() > transaction::MAX_INPUTS {
            return Err(Error::PaymentBlocked(PublicErrorCode::FragmentedFunds));
        }
        inputs.sort_unstable_by_key(|coin| {
            (coin.amount_sat, coin.outpoint.txid, coin.outpoint.index)
        });
        let total = inputs
            .iter()
            .try_fold(0u64, |sum, coin| sum.checked_add(coin.amount_sat))
            .ok_or(Error::InvalidState)?;
        let size =
            transaction::signed_size_for_counts(inputs.len(), 1).ok_or(Error::InvalidState)?;
        let fee = size as u64;
        let amount = total
            .checked_sub(fee)
            .filter(|amount| *amount >= payment_plan::P2PKH_DUST_SAT)
            .ok_or(Error::PaymentBlocked(PublicErrorCode::InsufficientFunds))?;
        let receive =
            destination.receive(dest.account, dest.profile, key, Clock::Healthy(now.utc()))?;
        if receive.script != script {
            return Err(Error::InvalidState);
        }
        let (state, now, _) = self.sweep_view(store, live, clock)?;
        let preview = PaymentPreview {
            wallet_id: state.wallet_id,
            account_id: state.account,
            operation_id: identity(&mut OsEntropy, |id| {
                state
                    .recovery_sweeps
                    .iter()
                    .any(|sweep| &sweep.preview.operation_id == id)
                    || state
                        .authority
                        .operations
                        .iter()
                        .any(|operation| &operation.operation_id == id)
            })?,
            network: state.profile,
            origin_principal_id: [0; 16],
            origin_credential_generation: 1,
            recovery_generation: state.generation,
            recipient: receive.address,
            recipient_script: receive.script,
            amount_sat: amount,
            inputs,
            change: None,
            fee_sat: fee,
            serialized_size: size as u32,
            created_at_utc: now.utc(),
            expires_at_utc: now
                .utc()
                .checked_add(QUOTE_LIFETIME)
                .ok_or(Error::ClockUnavailable)?,
            policy_revision: state.policy_revision,
        };
        let mut candidate = state.clone();
        if replacing_quote {
            candidate.recovery_sweeps.pop();
        }
        candidate.recovery_sweeps.push(RecoverySweep {
            preview,
            signed: None,
            attempts: 0,
        });
        self.commit_payment_candidate(
            candidate,
            Some(now.utc()),
            &mut OsEntropy,
            ordinary_publish,
        )?;
        let state = &self.authority()?.state;
        report(
            state,
            state.recovery_sweeps.last().ok_or(Error::InvalidState)?,
            &now,
            tip,
        )
    }

    pub(crate) fn approve_recovery_sweep(
        &mut self,
        store: &ChainStore,
        live: &RecoveryTip,
        clock: &mut ClockMonitor,
        peer_address: SocketAddr,
        digest: [u8; 32],
        approval: Approval<'_>,
    ) -> Result<Report> {
        let (state, now, tip) = self.sweep_view(store, live, clock)?;
        let index = state
            .recovery_sweeps
            .iter()
            .position(|record| record.preview.digest() == Ok(digest))
            .ok_or(Error::InvalidArguments)?;
        let record = &state.recovery_sweeps[index];
        let prior = status(state, record, now.utc());
        if !matches!(prior, Status::Prepared | Status::SubmissionUncertain)
            || record.attempts >= MAX_RECOVERY_SWEEP_ATTEMPTS
        {
            return report(state, record, &now, tip);
        }
        approval.check(state, record, prior)?;
        if record.signed.is_none()
            && state
                .recovery_sweeps
                .iter()
                .any(|sweep| sweep.signed.is_some() && !status(state, sweep, now.utc()).resolved())
        {
            return Err(Error::Busy);
        }
        let connection = peer::Connection::open(
            peer_address,
            state.profile,
            Duration::from_secs(30),
            2 * 1024 * 1024,
        )
        .map_err(|_| Error::AuthorityUnavailable)?;
        let (state, now, _) = self.sweep_view(store, live, clock)?;
        let record = &state.recovery_sweeps[index];
        if status(state, record, now.utc()) != prior {
            return report(state, record, &now, tip);
        }
        approval.check(state, record, prior)?;
        let signed = match &record.signed {
            Some(signed) => signed.clone(),
            None => {
                payments::sign_preview(state, &record.preview).map_err(Error::PaymentBlocked)?
            }
        };
        let frame = peer::relay::TxFrame::new(state.profile, &signed.bytes)
            .map_err(|_| Error::InvalidState)?;
        let mut sender = connection
            .into_relay(frame)
            .map_err(|_| Error::AuthorityUnavailable)?;
        let (state, now, _) = self.sweep_view(store, live, clock)?;
        let record = &state.recovery_sweeps[index];
        if status(state, record, now.utc()) != prior {
            return report(state, record, &now, tip);
        }
        approval.check(state, record, prior)?;
        sender
            .check_prepared()
            .map_err(|_| Error::AuthorityUnavailable)?;
        let mut candidate = state.clone();
        candidate.recovery_sweeps[index].signed = Some(signed);
        candidate.recovery_sweeps[index].attempts += 1;
        // An interruption after this point can leave a live signed transaction.
        // A new owner call can only retry these bytes under the same digest.
        self.commit_payment_candidate(
            candidate,
            Some(now.utc()),
            &mut OsEntropy,
            ordinary_publish,
        )?;
        loop {
            if approval.closed() || self.sweep_view(store, live, clock).is_err() {
                break;
            }
            match sender.write_once() {
                peer::relay::Step::Waiting => thread::sleep(Duration::from_millis(10)),
                peer::relay::Step::Progress => (),
                peer::relay::Step::Ended(_, connection) => {
                    if let Some(connection) = connection {
                        let _ = connection.finish_transaction_delivery();
                    }
                    break;
                }
            }
        }
        let state = &self.authority()?.state;
        report(state, &state.recovery_sweeps[index], &now, tip)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        bip32::Seed, bip39::Entropy, test_fixture::ScratchDirectory, transaction::Outpoint,
        wallet_scan::Utxo,
    };

    #[test]
    fn rejects_the_recovery_words_on_another_account_path() {
        let scratch = ScratchDirectory::new("recovery-seed-identity");
        let vault = b"disposable recovery sweep fixture";
        let (mut source, _) = Wallet::recover_bip39_after_validation(
            || Ok(scratch.path("source")),
            Profile::Mainnet,
            &[87; 32],
            vault,
        )
        .unwrap();
        let mut dest =
            Wallet::create(&scratch.path("destination"), Profile::Mainnet, vault).unwrap();
        source.unlock(vault).unwrap();
        dest.unlock(vault).unwrap();
        let source = &source.authority().unwrap().state;
        let mut changed = dest.authority().unwrap().state.clone();
        assert!(check_destination(source, &changed, true).is_ok());
        for passphrase in ["", "another seed passphrase"] {
            changed.seed = Seed::from_mnemonic(
                Entropy::from_slice(&[87; 32]).unwrap(),
                passphrase,
                Some("m/44'/145'/3'".parse().unwrap()),
                false,
            );
            assert!(matches!(
                check_destination(source, &changed, true),
                Err(Error::InvalidArguments)
            ));
        }
    }

    #[test]
    fn sibling_outputs_are_distinct_even_with_identical_creation_and_value() {
        let original = Outpoint {
            txid: [1; 32],
            index: 0,
        };
        let survivor = Outpoint {
            txid: [1; 32],
            index: 1,
        };
        let script = crate::cashaddr::p2pkh_script(&[3; 20]);
        let creation_point = ChainPoint {
            height: Profile::Mainnet.checkpoint_height() + 1,
            hash: [4; 32],
        };
        let selected = SelectedInput {
            outpoint: survivor,
            amount_sat: 10_000,
            script,
            chain: crate::wallet_scan::DerivationChain::Receive,
            child_index: 0,
            creation_point,
            coinbase: false,
        };
        let mut row = Utxo {
            outpoint: original,
            amount_sat: selected.amount_sat,
            script: script.to_vec(),
            asset_kind: AssetKind::PlainBch,
            chain: selected.chain,
            child_index: 0,
            creation_point,
            coinbase: false,
        };
        assert!(!payments::matches_input(&row, &selected));
        row.outpoint = survivor;
        assert!(payments::matches_input(&row, &selected));
    }
}

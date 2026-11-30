//! Exact confirmed accounting and conservative retained-support transitions.
use super::*;
use crate::{
    authority::{Resolution, ResolutionKind},
    wallet_scan::{OperationObservation, Watch},
};

pub(super) fn liability_blocker(payment: &PaymentDetail) -> BlockerCode {
    if payment.ordinary_admissions() == 3 {
        BlockerCode::RelayBudgetExhausted
    } else {
        BlockerCode::PendingReconciliation
    }
}
pub(super) fn retained_point(state: &State, point: ChainPoint) -> bool {
    state
        .scan
        .first(state.profile)
        .and_then(|first| point.height.checked_sub(first.height))
        .and_then(|index| state.scan.undo.get(index as usize))
        .is_some_and(|undo| undo.block == point)
}
pub(super) fn selected_point(chain: &Chain, point: ChainPoint) -> bool {
    point
        .height
        .checked_sub(chain.profile().checkpoint_height())
        .and_then(|index| chain.selected_path().get(index as usize).copied())
        == Some(point.hash)
}
fn retained_accounting(state: &State, payment: &PaymentDetail, point: ChainPoint) -> bool {
    let (Some(preview), Some(signed)) = (&payment.preview, &payment.signed) else {
        return false;
    };
    let Some(row) = state
        .scan
        .transaction_history
        .iter()
        .find(|row| row.txid == signed.txid)
    else {
        return false;
    };
    let total = preview
        .inputs
        .iter()
        .try_fold(0u64, |sum, input| sum.checked_add(input.amount_sat));
    if row.chain_point != point
        || row.outgoing_sat != total.unwrap_or(u64::MAX)
        || row.fee_sat != Some(preview.fee_sat)
        || preview.inputs.iter().any(|input| {
            state
                .scan
                .utxos
                .iter()
                .any(|coin| coin.outpoint == input.outpoint)
        })
    {
        return false;
    }
    // Exact signed bytes already fix every output. A consumed output need not
    // remain as a UTXO or spent copy (including same-block CTOR children).
    state
        .scan
        .utxos
        .iter()
        .filter(|coin| coin.outpoint.txid == signed.txid)
        .all(|coin| {
            let expected = match coin.outpoint.index {
                0 => Some((preview.amount_sat, preview.recipient_script)),
                1 => preview
                    .change
                    .as_ref()
                    .map(|change| (change.amount_sat, change.script)),
                _ => None,
            };
            expected.is_some_and(|(amount, script)| {
                coin.amount_sat == amount
                    && coin.script == script
                    && coin.creation_point == point
                    && coin.asset_kind == AssetKind::PlainBch
                    && !coin.coinbase
            })
        })
}
/// Original immutable identity/facts survive re-mining; current creation height
/// and maturity do not make a positively spent original transaction possible.
pub(super) fn matches_original(row: &Utxo, input: &SelectedInput) -> bool {
    row.asset_kind == AssetKind::PlainBch
        && row.amount_sat == input.amount_sat
        && row.script == input.script
        && row.chain == input.chain
        && row.child_index == input.child_index
        && row.coinbase == input.coinbase
}
pub(super) fn conflict_accounting(
    state: &State,
    payment: &PaymentDetail,
    transaction_id: [u8; 32],
    point: ChainPoint,
    chosen: Outpoint,
) -> bool {
    let (Some(preview), Some(signed)) = (&payment.preview, &payment.signed) else {
        return false;
    };
    transaction_id != signed.txid
        && preview.inputs.iter().any(|input| input.outpoint == chosen)
        && !state
            .scan
            .transaction_history
            .iter()
            .any(|row| row.txid == signed.txid)
        && state
            .scan
            .transaction_history
            .iter()
            .any(|row| row.txid == transaction_id && row.chain_point == point)
        && !state.scan.utxos.iter().any(|coin| coin.outpoint == chosen)
        && preview.inputs.iter().all(|input| {
            state
                .scan
                .utxos
                .iter()
                .find(|coin| coin.outpoint == input.outpoint)
                .is_none_or(|coin| matches_original(coin, input))
        })
}
/// Structural retained support, also used by decoding/common publication.
/// Current proof and actual selected-source checks belong to the effect barrier.
pub(crate) fn resolution_supported(state: &State, operation_id: [u8; 16]) -> bool {
    let Some(operation) = state
        .authority
        .operations
        .iter()
        .find(|operation| operation.operation_id == operation_id)
    else {
        return false;
    };
    let OperationDetail::Payment(payment) = &operation.detail else {
        return false;
    };
    let Some(resolution) = payment.valid_resolution() else {
        return false;
    };
    let accounting = match resolution.kind {
        ResolutionKind::Confirmed => {
            Some(resolution.transaction_id) == payment.signed.as_ref().map(|signed| signed.txid)
                && retained_accounting(state, payment, resolution.supporting_point)
        }
        ResolutionKind::Conflicted(input) => conflict_accounting(
            state,
            payment,
            resolution.transaction_id,
            resolution.supporting_point,
            input,
        ),
    };
    accounting
        && resolution.supporting_point.height <= resolution.account_scan_tip.height
        && retained_point(state, resolution.supporting_point)
        && retained_point(state, resolution.account_scan_tip)
        && state
            .scan
            .undo
            .iter()
            .find(|undo| undo.block == resolution.account_scan_tip)
            .is_some_and(|undo| {
                undo.operation_observations
                    .iter()
                    .any(|entry| entry.operation_id == operation_id && entry.prior.is_none())
            })
}
pub(super) fn invalidate(state: &mut State, operation_id: [u8; 16]) -> Result<()> {
    let view = state.scan.selected_tip;
    let payment = detail_mut(state, operation_id)?;
    // Startup normalizes before this sub-transition; the actor checkpoints a
    // confirmed sender before allowing another independent mutation.
    if payment
        .attempts
        .last()
        .is_none_or(|attempt| attempt.phase != AttemptPhase::Ended)
    {
        return Err(Error::InvalidState);
    }
    let resolution = payment
        .resolution_history
        .last_mut()
        .filter(|row| row.valid())
        .ok_or(Error::InvalidState)?;
    resolution.invalidated_at_view = Some(view);
    payment.state = PaymentState::Uncertain;
    payment.blocker = Some(liability_blocker(payment));
    bump(state)
}
pub(super) fn invalidate_missing_support(state: &mut State) -> Result<bool> {
    let ids: Vec<_> = state.authority.operations.iter().filter_map(|operation| {
        matches!(&operation.detail, OperationDetail::Payment(payment) if matches!(payment.state, PaymentState::Confirmed | PaymentState::Conflicted))
            .then_some(operation.operation_id)
    }).filter(|id| !resolution_supported(state, *id)).collect();
    for id in &ids {
        invalidate(state, *id)?;
    }
    Ok(!ids.is_empty())
}
pub(super) fn invalidate_all_support(state: &mut State) -> Result<bool> {
    let ids: Vec<_> = state.authority.operations.iter().filter_map(|operation| {
        matches!(&operation.detail, OperationDetail::Payment(payment) if matches!(payment.state, PaymentState::Confirmed | PaymentState::Conflicted))
            .then_some(operation.operation_id)
    }).collect();
    for id in &ids {
        invalidate(state, *id)?;
    }
    Ok(!ids.is_empty())
}
pub(super) fn check_settlement_view(state: &State, chain: &Chain, now: &Sample) -> Result<()> {
    let selected = chain.selected_tip();
    if chain.profile() != state.profile
        || !state.scan.complete()
        || state.scan.selected_tip
            != (ChainPoint {
                height: selected.height,
                hash: selected.hash,
            })
        || now.utc() < state.last_effect
    {
        return Err(Error::StaleState);
    }
    Ok(())
}

pub(super) fn resolution_has_capacity(state: &State, payment: &PaymentDetail) -> Result<bool> {
    Ok(
        payment.resolution_history.len() < crate::json::Limits::SNAPSHOT.array
            && state.scan.record_count().map_err(|_| Error::InvalidState)?
                < wallet_scan::MAX_RETAINED_RECORDS,
    )
}

/// Stage the resolution and its undo anchor together. Capacity failure leaves
/// the caller's candidate and its liability intact.
pub(super) fn try_settle_resolution(
    state: &mut State,
    id: [u8; 16],
    kind: ResolutionKind,
    point: ChainPoint,
    transaction_id: [u8; 32],
    now: &Sample,
) -> Result<bool> {
    let mut candidate = state.clone();
    let view = candidate.scan.selected_tip;
    let payment = detail_mut(&mut candidate, id)?;
    payment.resolution_history.push(Resolution {
        kind,
        supporting_point: point,
        transaction_id,
        account_scan_tip: view,
        observed_at_utc: now.utc(),
        invalidated_at_view: None,
    });
    payment.state = match kind {
        ResolutionKind::Confirmed => PaymentState::Confirmed,
        ResolutionKind::Conflicted(_) => PaymentState::Conflicted,
    };
    payment.blocker = None;
    let undo = candidate
        .scan
        .undo
        .iter_mut()
        .find(|undo| undo.block == view)
        .ok_or(Error::InvalidState)?;
    if undo
        .operation_observations
        .iter()
        .any(|entry| entry.operation_id == id)
    {
        return Err(Error::InvalidState);
    }
    undo.operation_observations.push(OperationObservation {
        operation_id: id,
        prior: None,
    });
    undo.operation_observations
        .sort_unstable_by_key(|entry| entry.operation_id);
    candidate.last_effect = candidate.last_effect.max(now.utc());
    if bump(&mut candidate).is_err() || !candidate.payment_publication_fits() {
        return Ok(false);
    }
    *state = candidate;
    Ok(true)
}

/// Caller evaluates this exact candidate with its newly minted Current proof.
/// This helper owns accounting/transition/capacity, and never publishes or grants
/// spending authority. An optional resolution that cannot fit leaves liability.
pub(crate) fn settle_confirmed_at(
    state: &mut State,
    chain: &Chain,
    watches: &[Watch],
    now: &Sample,
) -> Result<bool> {
    check_settlement_view(state, chain, now)?;
    let mut changed = false;
    for id in liability_ids(state) {
        let OperationDetail::Payment(payment) = &state
            .authority
            .operations
            .iter()
            .find(|operation| operation.operation_id == id)
            .ok_or(Error::InvalidState)?
            .detail
        else {
            unreachable!()
        };
        let (Some(signed), Some(preview)) = (&payment.signed, &payment.preview) else {
            return Err(Error::InvalidState);
        };
        let Some(row) = state
            .scan
            .transaction_history
            .iter()
            .find(|row| row.txid == signed.txid)
        else {
            continue;
        };
        let point = row.chain_point;
        if !selected_point(chain, point)
            || !retained_point(state, point)
            || !retained_accounting(state, payment, point)
        {
            continue;
        }
        let mut incoming = if watches
            .iter()
            .any(|watch| watch.script == preview.recipient_script)
        {
            preview.amount_sat
        } else {
            0
        };
        if let Some(change) = &preview.change
            && watches.iter().any(|watch| watch.script == change.script)
        {
            incoming = incoming
                .checked_add(change.amount_sat)
                .ok_or(Error::InvalidState)?;
        }
        if incoming != row.incoming_sat || !resolution_has_capacity(state, payment)? {
            continue;
        }
        let txid = signed.txid;
        changed |= try_settle_resolution(state, id, ResolutionKind::Confirmed, point, txid, now)?;
    }
    Ok(changed)
}

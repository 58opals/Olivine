//! Fresh complete-body evidence; retained writer-authenticated support is separate.
use super::*;
use crate::{
    authority::{Resolution, ResolutionKind},
    wallet_scan::OperationObservation,
};

/// Caller mints Current for this exact complete candidate immediately before
/// this optional reducer. No grant or spend-readiness requirement is added.
pub(crate) fn settle_conflicts_at(
    state: &mut State,
    chain: &Chain,
    body: &Block<'_>,
    now: &Sample,
) -> Result<bool> {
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
    let hash = body.hash();
    let Some(index) = chain
        .selected_path()
        .iter()
        .position(|entry| *entry == hash)
    else {
        return Err(Error::StaleState);
    };
    let height = u32::try_from(index)
        .ok()
        .and_then(|index| state.profile.checkpoint_height().checked_add(index))
        .ok_or(Error::InvalidState)?;
    let point = ChainPoint { height, hash };
    if chain.header(&hash) != Some(body.header()) || !confirmation::retained_point(state, point) {
        return Err(Error::StaleState);
    }
    let mut ids: Vec<_> = state.authority.operations.iter().filter_map(|operation| {
        matches!(&operation.detail, OperationDetail::Payment(payment) if payment.liability_held()).then_some(operation.operation_id)
    }).collect();
    ids.sort_unstable();
    let mut changed = false;
    for id in ids {
        let OperationDetail::Payment(payment) = &state
            .authority
            .operations
            .iter()
            .find(|operation| operation.operation_id == id)
            .ok_or(Error::InvalidState)?
            .detail
        else {
            return Err(Error::InvalidState);
        };
        let choice = choose_conflict(state, payment, body, point);
        let Some((transaction_id, _, input)) = choice else {
            continue;
        };
        if payment.resolution_history.len() >= crate::json::Limits::SNAPSHOT.array
            || state.scan.record_count().map_err(|_| Error::InvalidState)?
                >= wallet_scan::MAX_RETAINED_RECORDS
        {
            continue;
        }
        let mut candidate = state.clone();
        let view = candidate.scan.selected_tip;
        let payment = detail_mut(&mut candidate, id)?;
        payment.resolution_history.push(Resolution {
            kind: ResolutionKind::Conflicted(input),
            supporting_point: point,
            transaction_id,
            account_scan_tip: view,
            observed_at_utc: now.utc(),
            invalidated_at_view: None,
        });
        payment.state = PaymentState::Conflicted;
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
            continue;
        }
        *state = candidate;
        changed = true;
    }
    Ok(changed)
}

fn choose_conflict(
    state: &State,
    payment: &PaymentDetail,
    body: &Block<'_>,
    point: ChainPoint,
) -> Option<([u8; 32], usize, Outpoint)> {
    let (Some(signed), Some(preview)) = (&payment.signed, &payment.preview) else {
        return None;
    };
    if state
        .scan
        .transaction_history
        .iter()
        .any(|row| row.txid == signed.txid)
        || body
            .transactions()
            .iter()
            .any(|transaction| transaction.txid() == signed.txid)
    {
        return None;
    }
    body.transactions()
        .iter()
        .filter(|transaction| !transaction.is_coinbase())
        .flat_map(|transaction| {
            preview
                .inputs
                .iter()
                .enumerate()
                .filter_map(move |(ordinal, input)| {
                    transaction
                        .inputs()
                        .iter()
                        .any(|spent| spent.previous_output == input.outpoint)
                        .then_some((transaction.txid(), ordinal, input.outpoint))
                })
        })
        .filter(|(txid, _, input)| {
            confirmation::conflict_accounting(state, payment, *txid, point, *input)
        })
        .min_by_key(|(txid, ordinal, _)| (*txid, *ordinal))
}

#[cfg(test)]
mod conformance;

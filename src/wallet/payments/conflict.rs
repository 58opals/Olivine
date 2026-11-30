//! Fresh complete-body evidence; retained writer-authenticated support is separate.
use super::*;
use crate::authority::ResolutionKind;

use super::confirmation::{check_settlement_view, resolution_has_capacity, try_settle_resolution};

/// Caller mints Current for this exact complete candidate immediately before
/// this optional reducer. No grant or spend-readiness requirement is added.
pub(crate) fn settle_conflicts_at(
    state: &mut State,
    chain: &Chain,
    body: &Block<'_>,
    now: &Sample,
) -> Result<bool> {
    check_settlement_view(state, chain, now)?;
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
            return Err(Error::InvalidState);
        };
        let choice = choose_conflict(state, payment, body, point);
        let Some((transaction_id, _, input)) = choice else {
            continue;
        };
        if !resolution_has_capacity(state, payment)? {
            continue;
        }
        changed |= try_settle_resolution(
            state,
            id,
            ResolutionKind::Conflicted(input),
            point,
            transaction_id,
            now,
        )?;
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

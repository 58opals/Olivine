//! Meaningful pre-block Resolution checkpoints, never restoration authority.
use super::*;
use crate::{
    authority::{Resolution, ResolutionKind},
    wallet_scan::{OperationObservation, PriorObservation, Undo},
};

fn prior(resolution: &Resolution) -> PriorObservation {
    match resolution.kind {
        ResolutionKind::Confirmed => PriorObservation::Confirmed {
            point: resolution.supporting_point,
            transaction_id: resolution.transaction_id,
        },
        ResolutionKind::Conflicted(_) => PriorObservation::Conflicted {
            point: resolution.supporting_point,
            transaction_id: resolution.transaction_id,
        },
    }
}
fn confirmed_output(payment: &PaymentDetail, resolution: &Resolution, coin: &Utxo) -> bool {
    let (Some(preview), Some(signed)) = (&payment.preview, &payment.signed) else {
        return false;
    };
    if coin.outpoint.txid != signed.txid
        || coin.creation_point != resolution.supporting_point
        || coin.asset_kind != AssetKind::PlainBch
        || coin.coinbase
    {
        return false;
    }
    match coin.outpoint.index {
        0 => coin.amount_sat == preview.amount_sat && coin.script == preview.recipient_script,
        1 => preview.change.as_ref().is_some_and(|change| {
            coin.amount_sat == change.amount_sat
                && coin.script == change.script
                && coin.chain == DerivationChain::Change
                && coin.child_index == change.child_index
        }),
        _ => false,
    }
}
fn spent_witness(payment: &PaymentDetail, resolution: &Resolution, coin: &Utxo) -> bool {
    match resolution.kind {
        ResolutionKind::Confirmed => confirmed_output(payment, resolution, coin),
        ResolutionKind::Conflicted(chosen) => {
            coin.outpoint != chosen
                && payment.preview.as_ref().is_some_and(|preview| {
                    preview.inputs.iter().any(|input| {
                        input.outpoint == coin.outpoint
                            && confirmation::matches_original(coin, input)
                    })
                })
        }
    }
}
/// Historical graph metadata may name an invalidated immutable row. It never
/// makes that row current again or replaces the distinct null settlement anchor.
pub(crate) fn observation_matches(
    payment: &PaymentDetail,
    resolution: &Resolution,
    undo: &Undo,
    observation: &OperationObservation,
) -> bool {
    match observation.prior {
        None => resolution.account_scan_tip == undo.block,
        Some(recorded) => {
            recorded == prior(resolution)
                && undo.block.height > resolution.account_scan_tip.height
                && undo
                    .spent_utxos
                    .iter()
                    .any(|coin| spent_witness(payment, resolution, coin))
        }
    }
}
/// Capture from canonical current support before accounting consumes any coin.
/// Same-block-created outputs are absent here and cannot fabricate a checkpoint.
pub(crate) fn capture_block_priors(
    state: &State,
    body: &Block<'_>,
) -> Result<Vec<OperationObservation>> {
    let height = match state.scan.scan_tip {
        Some(point) => point.height.checked_add(1).ok_or(Error::InvalidState)?,
        None => {
            state
                .scan
                .first(state.profile)
                .ok_or(Error::StaleState)?
                .height
        }
    };
    let mut observations = Vec::new();
    for operation in &state.authority.operations {
        let OperationDetail::Payment(payment) = &operation.detail else {
            continue;
        };
        let Some(resolution) = payment.valid_resolution() else {
            continue;
        };
        if height <= resolution.account_scan_tip.height
            || !resolution_supported(state, operation.operation_id)
        {
            continue;
        }
        if state.scan.utxos.iter().any(|coin| {
            spent_witness(payment, resolution, coin)
                && body
                    .transactions()
                    .iter()
                    .filter(|transaction| !transaction.is_coinbase())
                    .any(|transaction| {
                        transaction
                            .inputs()
                            .iter()
                            .any(|input| input.previous_output == coin.outpoint)
                    })
        }) {
            observations.push(OperationObservation {
                operation_id: operation.operation_id,
                prior: Some(prior(resolution)),
            });
        }
    }
    observations.sort_unstable_by_key(|entry| entry.operation_id);
    if observations.len() > crate::json::Limits::SNAPSHOT.array
        || observations
            .windows(2)
            .any(|pair| pair[0].operation_id == pair[1].operation_id)
    {
        return Err(Error::ResourceUnavailable);
    }
    Ok(observations)
}
/// Attach only against the actual new Undo spent rows. The whole accounting
/// candidate remains optional and atomic at its owning publication boundary.
pub(crate) fn attach_block_priors(
    state: &mut State,
    point: ChainPoint,
    observations: Vec<OperationObservation>,
) -> Result<()> {
    let undo = state
        .scan
        .undo
        .iter()
        .find(|undo| undo.block == point)
        .ok_or(Error::InvalidState)?;
    if observations
        .windows(2)
        .any(|pair| pair[0].operation_id >= pair[1].operation_id)
        || undo
            .operation_observations
            .len()
            .checked_add(observations.len())
            .is_none_or(|count| count > crate::json::Limits::SNAPSHOT.array)
        || state
            .scan
            .record_count()
            .map_err(|_| Error::InvalidState)?
            .checked_add(observations.len())
            .is_none_or(|count| count > wallet_scan::MAX_RETAINED_RECORDS)
    {
        return Err(Error::ResourceUnavailable);
    }
    for observation in &observations {
        let operation = state
            .authority
            .operations
            .iter()
            .find(|operation| operation.operation_id == observation.operation_id)
            .ok_or(Error::InvalidState)?;
        let OperationDetail::Payment(payment) = &operation.detail else {
            return Err(Error::InvalidState);
        };
        if observation.prior.is_none()
            || undo
                .operation_observations
                .iter()
                .any(|entry| entry.operation_id == observation.operation_id)
            || !payment.valid_resolution().is_some_and(|resolution| {
                observation_matches(payment, resolution, undo, observation)
            })
        {
            return Err(Error::InvalidState);
        }
    }
    let undo = state
        .scan
        .undo
        .iter_mut()
        .find(|undo| undo.block == point)
        .ok_or(Error::InvalidState)?;
    undo.operation_observations.extend(observations);
    undo.operation_observations
        .sort_unstable_by_key(|entry| entry.operation_id);
    Ok(())
}
/// Detached tuples only select affected known operations for canonical support
/// revalidation. No historical fact can reactivate support or alter admission.
pub(crate) fn reconcile_detached_observations(
    state: &mut State,
    observations: Vec<OperationObservation>,
) -> Result<bool> {
    let mut ids = Vec::new();
    for observation in observations {
        let operation = state
            .authority
            .operations
            .iter()
            .find(|operation| operation.operation_id == observation.operation_id)
            .ok_or(Error::InvalidState)?;
        let OperationDetail::Payment(payment) = &operation.detail else {
            return Err(Error::InvalidState);
        };
        if observation.prior.is_some_and(|recorded| {
            !payment
                .resolution_history
                .iter()
                .any(|resolution| prior(resolution) == recorded)
        }) {
            return Err(Error::InvalidState);
        }
        if payment.valid_resolution().is_some()
            && !resolution_supported(state, operation.operation_id)
        {
            ids.push(operation.operation_id);
        }
    }
    ids.sort_unstable();
    ids.dedup();
    for id in &ids {
        confirmation::invalidate(state, *id)?;
    }
    Ok(!ids.is_empty())
}

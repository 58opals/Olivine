//! Canonical payment intent, signing, admission and confirmed reconciliation.
use super::*;
use crate::runtime_clock::ClockMonitor;
use crate::{
    authority::{
        Approval, ApprovalStatus, Attempt, AttemptAuthority, AttemptKind, AttemptPhase,
        BlockerCode, ClosureReason, PaymentChange, PaymentDetail, PaymentLimits, PaymentPreview,
        PaymentState, PublicErrorCode, SelectedInput, SignedEvidence, TransportOutcome,
    },
    payment_plan::{self, Plan},
    transaction::{self, AssetKind, Outpoint},
    wallet_scan::DerivationChain,
};
use std::time::Duration;
mod confirmation;
mod conflict;
mod priors;
mod relay;
pub(crate) use confirmation::{resolution_supported, settle_confirmed_at};
pub(crate) use conflict::settle_conflicts_at;
pub(crate) use priors::{
    attach_block_priors, capture_block_priors, observation_matches, reconcile_detached_observations,
};
pub(super) use relay::RelayWait;
pub(crate) use relay::{AdmissionTicket, RelayCandidate, RelayCheckpoint, RelayWriteStage};
pub(crate) use relay::{OwnerRelayOutcome, OwnerRelayReceipt, RelayRunTarget};

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PrepareRequest {
    pub wallet_id: [u8; 16],
    pub account_id: [u8; 16],
    pub profile: Profile,
    pub request_key: [u8; 32],
    pub recipient_script: [u8; 25],
    pub amount_sat: u64,
    pub limits: PaymentLimits,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct OperationRequest {
    pub wallet_id: [u8; 16],
    pub operation_id: [u8; 16],
    pub request_key: [u8; 32],
}
impl fmt::Debug for PrepareRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PrepareRequest(..)")
    }
}
impl fmt::Debug for OperationRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OperationRequest(..)")
    }
}

pub(crate) enum PrepareAdmission {
    Retained([u8; 16]),
    Planned(PrepareWork),
}
pub(crate) struct PrepareWork {
    operation_id: [u8; 16],
    planned: std::result::Result<Planned, PublicErrorCode>,
    receive_next: u32,
    change_next: u32,
}
/// The result of owned synchronous signing, never a caller-controlled signer.
/// No seed, scalar, private derivation key or authority borrow survives here.
pub(crate) struct SignWork {
    operation_id: [u8; 16],
    preview_digest: [u8; 32],
    approval_binding_digest: Option<authority::Digest>,
    signed: std::result::Result<SignedEvidence, PublicErrorCode>,
}
impl fmt::Debug for SignWork {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SignWork(..)")
    }
}
struct Planned {
    plan: Plan,
    inputs: Vec<SelectedInput>,
    change_index: u32,
    change_next: u32,
    change_public: [u8; 33],
}

/// Find a real valid child only inside the requested scan scope. The returned
/// private key is temporary planning material, never a cached permission.
pub(crate) fn next_watched_change(state: &State) -> Result<Option<(bip32::Key, u32, u32)>> {
    let end = state.change_watch_end();
    if state.change_next > end || end > bip32::EXHAUSTED {
        return Err(Error::InvalidState);
    }
    if u64::from(state.receive_watch_end()) + u64::from(end) > wallet_scan::MAX_WATCHES as u64 {
        return Err(Error::ResourceUnavailable);
    }
    if state.change_next == end {
        return Ok(None);
    }
    let branch = state
        .seed
        .account(state.profile == Profile::Chipnet, true)
        .map_err(|_| Error::Derivation)?;
    for index in state.change_next..end {
        match branch.child(index) {
            Ok(key) => return Ok(Some((key, index, index + 1))),
            Err(bip32::Error::InvalidChild) => {}
            Err(_) => return Err(Error::Derivation),
        }
    }
    Ok(None)
}

/// Legacy snapshots retain their original preparation policy. New schema3
/// coverage is a derived prerequisite, never a persisted readiness claim.
pub(crate) fn change_covered(state: &State) -> bool {
    state.change_watch_next.is_none()
        || next_watched_change(state).is_ok_and(|child| child.is_some())
}

fn active(detail: &PaymentDetail) -> bool {
    matches!(
        detail.state,
        PaymentState::Preparing
            | PaymentState::Prepared
            | PaymentState::PendingApproval
            | PaymentState::Ready
    )
}
pub(crate) fn active_id(state: &State) -> Option<[u8; 16]> {
    state
        .authority
        .operations
        .iter()
        .find_map(|op| match &op.detail {
            OperationDetail::Payment(p) if active(p) => Some(op.operation_id),
            _ => None,
        })
}
pub(crate) fn liability_ids(state: &State) -> Vec<[u8; 16]> {
    let mut ids: Vec<_> = state
        .authority
        .operations
        .iter()
        .filter_map(|operation| match &operation.detail {
            OperationDetail::Payment(payment) if payment.liability_held() => {
                Some(operation.operation_id)
            }
            _ => None,
        })
        .collect();
    ids.sort_unstable();
    ids
}
pub(crate) fn spending_gate_clear(state: &State) -> bool {
    active_id(state).is_none() && !state.authority.operations.iter().any(|operation| {
        matches!(&operation.detail, OperationDetail::Payment(payment) if payment.liability_held())
    })
}
pub(crate) fn owns_sole_hold(state: &State, id: [u8; 16]) -> bool {
    let mut found = false;
    for operation in &state.authority.operations {
        if matches!(&operation.detail, OperationDetail::Payment(payment) if active(payment) || payment.liability_held())
        {
            if operation.operation_id != id {
                return false;
            }
            found = true;
        }
    }
    found
}
pub(crate) fn claims_input(state: &State, id: [u8; 16], point: &Outpoint) -> bool {
    state.authority.operations.iter().any(|operation| operation.operation_id == id
        && matches!(&operation.detail, OperationDetail::Payment(payment) if (active(payment) || payment.liability_held())
            && payment.preview.as_ref().is_some_and(|preview| preview.inputs.iter().any(|input| &input.outpoint == point))))
}
pub(crate) fn reserved_outpoint(state: &State, point: &Outpoint) -> Option<[u8; 16]> {
    state
        .authority
        .operations
        .iter()
        .filter_map(|op| match &op.detail {
            OperationDetail::Payment(p)
                if (active(p) || p.liability_held())
                    && p.preview
                        .as_ref()
                        .is_some_and(|p| p.inputs.iter().any(|i| &i.outpoint == point)) =>
            {
                Some(op.operation_id)
            }
            _ => None,
        })
        .min()
}
pub(crate) fn reserved_sat(state: &State) -> Result<u64> {
    state
        .scan
        .utxos
        .iter()
        .filter(|r| reserved_outpoint(state, &r.outpoint).is_some())
        .try_fold(0u64, |sum, r| {
            sum.checked_add(r.amount_sat)
                .filter(|v| *v <= transaction::MAX_MONEY)
                .ok_or(Error::InvalidState)
        })
}
fn detail_mut(state: &mut State, id: [u8; 16]) -> Result<&mut PaymentDetail> {
    match &mut state
        .authority
        .operations
        .iter_mut()
        .find(|o| o.operation_id == id)
        .ok_or(Error::InvalidState)?
        .detail
    {
        OperationDetail::Payment(p) => Ok(p),
        _ => Err(Error::InvalidState),
    }
}

/// The exact current permission, independent of observation, clocks and effect
/// stage. None is successful autonomous authority, never missing Required
/// authority. Historical approvals and Attempt captures remain immutable.
pub(in crate::wallet) fn payment_authorization(
    state: &State,
    operation: &authority::Operation,
    expected_generation: u64,
    expected_policy_revision: u64,
) -> Result<Option<authority::Digest>> {
    if state.restricted
        || !state.authority_complete
        || !state.discovery_complete
        || state.policy_revision != expected_policy_revision
        || operation.origin_recovery_generation != state.generation
        || operation.account_id != state.account
        || operation.origin_grant_id != Some(operation.origin_principal_id)
    {
        return Err(Error::AuthorityUnavailable);
    }
    auth::current_integration_grant(
        state,
        operation.origin_principal_id,
        expected_generation,
        16,
    )?;
    let OperationDetail::Payment(payment) = &operation.detail else {
        return Err(Error::AuthorityUnavailable);
    };
    if state.default_policy == authority::Policy::Autonomous {
        return Ok(None);
    }
    let approval = payment
        .approval
        .as_ref()
        .ok_or(Error::AuthorityUnavailable)?;
    let preview = payment
        .preview
        .as_ref()
        .ok_or(Error::AuthorityUnavailable)?;
    if approval.status != ApprovalStatus::Active
        || payment.preview_digest != Some(approval.preview_digest)
        || preview.operation_id != operation.operation_id
        || preview.wallet_id != state.wallet_id
        || preview.account_id != state.account
        || preview.network != state.profile
        || preview.origin_principal_id != operation.origin_principal_id
        || preview.origin_credential_generation != operation.origin_credential_generation
        || preview.recovery_generation != operation.origin_recovery_generation
        || approval.policy_revision != expected_policy_revision
        || approval.recovery_generation != state.generation
        || approval.origin_principal_id != operation.origin_principal_id
        || approval.origin_credential_generation != expected_generation
    {
        return Err(Error::AuthorityUnavailable);
    }
    let binding = state
        .authority
        .request_bindings
        .iter()
        .find(|binding| {
            binding.principal_id == [0; 16]
                && binding.effect_tag == EffectTag::ApprovePayment
                && binding.payload_digest == approval.owner_request_binding_digest
                && binding.result
                    == (BindingResult::Operation {
                        operation_id: operation.operation_id,
                    })
        })
        .ok_or(Error::AuthorityUnavailable)?;
    if !matches!(authority::parse_payload(binding.effect_tag, &binding.canonical_payload),
        Ok(authority::Payload::Approval {
            operation_id, preview_digest, expected_policy_revision: revision,
            expected_recovery_generation: generation,
        }) if operation_id == operation.operation_id
            && preview_digest == approval.preview_digest
            && revision == expected_policy_revision
            && generation == state.generation)
    {
        return Err(Error::AuthorityUnavailable);
    }
    Ok(Some(approval.owner_request_binding_digest))
}

fn invalidate_approval(payment: &mut PaymentDetail) -> bool {
    if let Some(approval) = &mut payment.approval
        && approval.status == ApprovalStatus::Active
    {
        approval.status = ApprovalStatus::Invalidated;
        true
    } else {
        false
    }
}
fn bump(state: &mut State) -> Result<()> {
    state.restriction_revision = state
        .restriction_revision
        .checked_add(1)
        .ok_or(Error::SequenceExhausted)?;
    Ok(())
}
fn stale() -> Option<BlockerCode> {
    Some(BlockerCode::Error(PublicErrorCode::StaleState))
}
pub(crate) fn close_active(
    state: &mut State,
    reason: ClosureReason,
    blocker: Option<BlockerCode>,
) -> Result<bool> {
    let Some(id) = active_id(state) else {
        return Ok(false);
    };
    let p = detail_mut(state, id)?;
    p.state = PaymentState::ClosedUnsubmitted;
    p.closure_reason = Some(reason);
    p.blocker = blocker;
    invalidate_approval(p);
    bump(state)?;
    Ok(true)
}
pub(crate) fn invalidate_authority(state: &mut State) -> Result<bool> {
    let invalid: Vec<_> = state
        .authority
        .operations
        .iter()
        .filter_map(|operation| {
            let OperationDetail::Payment(payment) = &operation.detail else {
                return None;
            };
            let approval = payment.approval.as_ref()?;
            ((active(payment)
                || (payment.liability_held() && !payment.ordinary_eligibility_retired()))
                && approval.status == ApprovalStatus::Active
                && (state.default_policy != authority::Policy::ApprovalRequired
                    || payment_authorization(
                        state,
                        operation,
                        approval.origin_credential_generation,
                        state.policy_revision,
                    )
                    .is_err()))
            .then_some(operation.operation_id)
        })
        .collect();
    let mut changed = false;
    for id in invalid {
        changed |= invalidate_approval(detail_mut(state, id)?);
    }
    let Some(id) = active_id(state) else {
        return Ok(changed);
    };
    let op = state
        .authority
        .operations
        .iter()
        .find(|o| o.operation_id == id)
        .ok_or(Error::InvalidState)?;
    let integration = state
        .authority
        .integrations
        .iter()
        .find(|i| i.integration_id == op.origin_principal_id);
    let grant = state
        .authority
        .grants
        .iter()
        .find(|g| g.integration_id == op.origin_principal_id);
    if state.restricted
        || !state.authority_complete
        || !state.discovery_complete
        || matches!(&op.detail, OperationDetail::Payment(p) if p.policy_revision != state.policy_revision)
        || integration.is_none_or(|i| {
            i.status != crate::authority::IntegrationStatus::Active
                || i.mac_key.is_none()
                || i.credential_generation != op.origin_credential_generation
                || i.recovery_generation != state.generation
        })
        || grant.is_none_or(|g| {
            g.revoked
                || g.expired
                || g.capabilities & 8 == 0
                || (matches!(&op.detail, OperationDetail::Payment(p) if p.submission_requested)
                    && g.capabilities & 16 == 0)
                || g.recovery_generation != state.generation
        })
    {
        Ok(close_active(
            state,
            ClosureReason::AuthorizationInvalidated,
            Some(BlockerCode::Error(
                PublicErrorCode::AuthorizationInvalidated,
            )),
        )? || changed)
    } else {
        Ok(changed)
    }
}
pub(crate) fn reconcile_startup(state: &mut State, now: Option<&Sample>) -> Result<bool> {
    let mut changed = false;
    if let Some(id) = active_id(state) {
        let deadline = detail_mut(state, id)?.preparation_expires_at_utc;
        let due =
            state.last_effect >= deadline || now.is_some_and(|sample| sample.utc() >= deadline);
        changed |= close_active(
            state,
            if due {
                ClosureReason::Expired
            } else {
                ClosureReason::RestartInvalidated
            },
            stale(),
        )?;
    }
    for operation in &mut state.authority.operations {
        if let OperationDetail::Payment(payment) = &mut operation.detail
            && let Some(attempt) = payment.attempts.last_mut()
            && attempt.phase != AttemptPhase::Ended
        {
            attempt.phase = AttemptPhase::Ended;
            attempt.transport_outcome = TransportOutcome::Unknown;
            if !matches!(
                payment.state,
                PaymentState::Confirmed | PaymentState::Conflicted
            ) {
                payment.state = PaymentState::Uncertain;
                payment.blocker = Some(confirmation::liability_blocker(payment));
            }
            changed = true;
        }
    }
    changed |= confirmation::invalidate_missing_support(state)?;
    Ok(changed)
}

fn expiry_reason(
    state: &State,
    live: Option<&([u8; 16], Sample)>,
    now: Option<&Sample>,
) -> Option<ClosureReason> {
    let id = active_id(state)?;
    let op = state
        .authority
        .operations
        .iter()
        .find(|o| o.operation_id == id)?;
    let OperationDetail::Payment(detail) = &op.detail else {
        return None;
    };
    let deadline = detail.preparation_expires_at_utc;
    if state.last_effect >= deadline || now.is_some_and(|s| s.utc() >= deadline) {
        return Some(ClosureReason::Expired);
    }
    let Some((_, original)) = live.filter(|(live_id, _)| *live_id == id) else {
        return Some(ClosureReason::RestartInvalidated);
    };
    if let Some(now) = now {
        match now.elapsed_since(original) {
            Some((_, mono)) if mono >= Duration::from_secs(300) => {
                return Some(ClosureReason::Expired);
            }
            None => return Some(ClosureReason::RestartInvalidated),
            _ => {}
        }
    }
    None
}
pub(crate) fn expire_active(
    state: &mut State,
    live: Option<&([u8; 16], Sample)>,
    now: Option<&Sample>,
) -> Result<bool> {
    if let Some(reason) = expiry_reason(state, live, now) {
        close_active(state, reason, stale())
    } else {
        Ok(false)
    }
}
pub(crate) fn invalidate_watch(state: &mut State) -> Result<bool> {
    let changed = close_active(state, ClosureReason::FailedUnsubmitted, stale())?;
    Ok(confirmation::invalidate_all_support(state)? || changed)
}
pub(crate) fn invalidate_spent(state: &mut State, block: &Block<'_>) -> Result<bool> {
    if block
        .transactions()
        .iter()
        .flat_map(|t| t.inputs())
        .any(|i| active_id(state).is_some_and(|id| claims_input(state, id, &i.previous_output)))
    {
        close_active(state, ClosureReason::FailedUnsubmitted, stale())
    } else {
        Ok(false)
    }
}
pub(crate) fn invalidate_chain(state: &mut State, chain: &Chain) -> Result<bool> {
    let changed = confirmation::invalidate_missing_support(state)?;
    let Some(id) = active_id(state) else {
        return Ok(changed);
    };
    let preview = detail_mut(state, id)?.preview.clone();
    let Some(preview) = preview else {
        return Ok(changed);
    };
    let path = chain.selected_path();
    let selected_height = chain.selected_tip().height;
    let activation_height = chain.selected_chipnet_activation_height();
    let invalid = preview.inputs.iter().any(|i| {
        let selected = i
            .creation_point
            .height
            .checked_sub(state.profile.checkpoint_height())
            .and_then(|n| path.get(n as usize))
            .is_some_and(|h| *h == i.creation_point.hash);
        let mature = !i.coinbase
            || crate::contextual::coinbase_mature(
                selected_height,
                i.creation_point.height,
                activation_height,
            );
        let row = state.scan.utxos.iter().find(|r| r.outpoint == i.outpoint);
        !selected
            || !mature
            || row.is_some_and(|r| !matches_input(r, i))
            || (state.scan.complete() && row.is_none())
    });
    if invalid {
        return Ok(close_active(state, ClosureReason::FailedUnsubmitted, stale())? || changed);
    }
    if state.scan.complete() {
        let p = detail_mut(state, id)?;
        if p.blocker == Some(BlockerCode::Error(PublicErrorCode::ScanIncomplete)) {
            p.blocker = None;
            return Ok(true);
        }
    }
    Ok(changed)
}
pub(super) fn matches_input(row: &Utxo, input: &SelectedInput) -> bool {
    row.outpoint == input.outpoint
        && row.asset_kind == AssetKind::PlainBch
        && row.amount_sat == input.amount_sat
        && row.script == input.script
        && row.chain == input.chain
        && row.child_index == input.child_index
        && row.creation_point == input.creation_point
        && row.coinbase == input.coinbase
}
/// Prove the exact owned hold and fixed paths before deriving an
/// operation-relative view. This cannot select or reserve replacement coins.
fn selected_inputs_current(state: &State, id: [u8; 16], chain: &Chain) -> Result<()> {
    if !state.authority.operations.iter().any(|operation| operation.operation_id == id
        && matches!(&operation.detail, OperationDetail::Payment(payment) if active(payment) || payment.liability_held())) {
        return Err(Error::StaleState);
    }
    let op = state
        .authority
        .operations
        .iter()
        .find(|op| op.operation_id == id)
        .ok_or(Error::InvalidState)?;
    let OperationDetail::Payment(payment) = &op.detail else {
        return Err(Error::InvalidState);
    };
    let preview = payment.preview.as_ref().ok_or(Error::InvalidState)?;
    if !state.scan.complete() {
        return Err(Error::PaymentBlocked(PublicErrorCode::ScanIncomplete));
    }
    let selected = chain.selected_tip();
    if state.scan.selected_tip
        != (ChainPoint {
            height: selected.height,
            hash: selected.hash,
        })
    {
        return Err(Error::PaymentBlocked(PublicErrorCode::StaleState));
    }
    let path = chain.selected_path();
    let activation_height = chain.selected_chipnet_activation_height();
    for input in &preview.inputs {
        let frontier = match input.chain {
            DerivationChain::Receive => state.receive_watch_end(),
            DerivationChain::Change => state.change_watch_end(),
        };
        let on_path = input
            .creation_point
            .height
            .checked_sub(state.profile.checkpoint_height())
            .and_then(|height| path.get(height as usize))
            == Some(&input.creation_point.hash);
        let mature = !input.coinbase
            || crate::contextual::coinbase_mature(
                selected.height,
                input.creation_point.height,
                activation_height,
            );
        if input.child_index >= frontier
            || !on_path
            || !mature
            || !claims_input(state, id, &input.outpoint)
            || !state.scan.utxos.iter().any(|row| matches_input(row, input))
        {
            return Err(Error::PaymentBlocked(PublicErrorCode::StaleState));
        }
    }
    if let Some(change) = &preview.change
        && (change.child_index >= state.change_next
            || change.child_index >= state.change_watch_end()
            || !state.allocations.iter().any(|allocation| {
                allocation.id == change.allocation_id
                    && allocation.chain == DerivationChain::Change
                    && allocation.index == change.child_index
                    && allocation.public_key == change.public_key
                    && allocation.script == change.script
                    && allocation.binding_digest == op.request_binding_digest
            }))
    {
        return Err(Error::PaymentBlocked(PublicErrorCode::StaleState));
    }
    Ok(())
}

pub(super) fn sign_preview(
    state: &State,
    preview: &PaymentPreview,
) -> std::result::Result<SignedEvidence, PublicErrorCode> {
    let transaction = preview
        .transaction()
        .map_err(|_| PublicErrorCode::Internal)?;
    if transaction.fee_sat() != preview.fee_sat
        || transaction.signed_size() != preview.serialized_size as usize
    {
        return Err(PublicErrorCode::Internal);
    }
    let receive = state
        .seed
        .account(state.profile == Profile::Chipnet, false)
        .map_err(|_| PublicErrorCode::KeyUnavailable)?;
    let change = state
        .seed
        .account(state.profile == Profile::Chipnet, true)
        .map_err(|_| PublicErrorCode::KeyUnavailable)?;
    let mut signatures = Vec::with_capacity(preview.inputs.len());
    for (index, input) in preview.inputs.iter().enumerate() {
        let branch = match input.chain {
            DerivationChain::Receive => &receive,
            DerivationChain::Change => &change,
        };
        let key = branch
            .child(input.child_index)
            .map_err(|_| PublicErrorCode::KeyUnavailable)?;
        let digest = transaction
            .signature_digest(index)
            .map_err(|_| PublicErrorCode::Internal)?;
        let signature = key
            .sign_digest(&digest)
            .map_err(|_| PublicErrorCode::KeyUnavailable)?;
        signatures.push((signature, key.public_key()));
    }
    let signed = transaction
        .finalize(&signatures)
        .map_err(|_| PublicErrorCode::Internal)?;
    Ok(SignedEvidence {
        bytes: signed.bytes().to_vec(),
        digest: sha256(signed.bytes()),
        txid: signed.txid(),
    })
}
fn receipt(
    state: &State,
    principal: [u8; 16],
    tag: EffectTag,
    key: &[u8; 32],
    payload: &[u8],
) -> Result<Option<[u8; 16]>> {
    let Some(binding) = state.authority.find_binding(&principal, tag, key) else {
        return Ok(None);
    };
    if binding.canonical_payload != payload {
        return Err(Error::RequestConflict);
    }
    match binding.result {
        BindingResult::Operation { operation_id } => Ok(Some(operation_id)),
        BindingResult::Refused { code } => Err(Error::RetainedRefusal(code)),
        _ => Err(Error::InvalidState),
    }
}
fn available_coins(state: &State) -> Vec<transaction::Input> {
    state
        .scan
        .utxos
        .iter()
        .filter(|r| {
            r.asset_kind == AssetKind::PlainBch
                && (!r.coinbase || state.scan.coinbase_mature(r.creation_point.height))
                && reserved_outpoint(state, &r.outpoint).is_none()
        })
        .map(|r| transaction::Input {
            previous_output: r.outpoint,
            amount_sat: r.amount_sat,
            script_pubkey: r.script.clone(),
            asset: r.asset_kind,
        })
        .collect()
}
fn planning(
    state: &State,
    command: PrepareRequest,
) -> std::result::Result<Planned, PublicErrorCode> {
    let (child, index, next) = if state.change_watch_next.is_some() {
        next_watched_change(state)
            .map_err(|error| match error {
                Error::Derivation => PublicErrorCode::KeyUnavailable,
                _ => PublicErrorCode::Internal,
            })?
            .ok_or(PublicErrorCode::StaleState)?
    } else {
        let branch = state
            .seed
            .account(state.profile == Profile::Chipnet, true)
            .map_err(|_| PublicErrorCode::KeyUnavailable)?;
        branch
            .next(state.change_next)
            .map_err(|_| PublicErrorCode::AllocationExhausted)?
    };
    let public = child.public_key();
    let recipient = cashaddr::encode(
        wallet_state::address_network(state.profile),
        &command.recipient_script[3..23]
            .try_into()
            .map_err(|_| PublicErrorCode::InvalidArguments)?,
    );
    let plan = Plan::build(
        state.profile,
        &available_coins(state),
        &recipient,
        command.amount_sat,
        &public,
    )
    .map_err(|e| match e {
        payment_plan::Error::InsufficientFunds => PublicErrorCode::InsufficientFunds,
        payment_plan::Error::FragmentedFunds => PublicErrorCode::FragmentedFunds,
        // Valid scan state already caps the entire retained record set at the
        // planner's candidate bound. Exceeding it is an internal inconsistency.
        payment_plan::Error::CandidateLimit => PublicErrorCode::Internal,
        _ => PublicErrorCode::InvalidArguments,
    })?;
    if !command.limits.permits(command.amount_sat, plan.fee_sat()) {
        return Err(PublicErrorCode::PaymentLimitExceeded);
    }
    let inputs = plan
        .transaction()
        .inputs()
        .iter()
        .map(|input| {
            let row = state
                .scan
                .utxos
                .iter()
                .find(|r| r.outpoint == input.previous_output)
                .ok_or(PublicErrorCode::Internal)?;
            Ok(SelectedInput {
                outpoint: row.outpoint,
                amount_sat: row.amount_sat,
                script: row
                    .script
                    .as_slice()
                    .try_into()
                    .map_err(|_| PublicErrorCode::Internal)?,
                chain: row.chain,
                child_index: row.child_index,
                creation_point: row.creation_point,
                coinbase: row.coinbase,
            })
        })
        .collect::<std::result::Result<Vec<_>, PublicErrorCode>>()?;
    Ok(Planned {
        plan,
        inputs,
        change_index: index,
        change_next: next,
        change_public: public,
    })
}
impl Wallet {
    pub(super) fn preparation_due(&self, now: Option<&Sample>) -> bool {
        self.unlocked
            .as_ref()
            .is_some_and(|u| expiry_reason(&u.state, u.live_preparation.as_ref(), now).is_some())
    }
    pub(super) fn maintain_preparation_with(
        &mut self,
        now: Option<&Sample>,
        entropy: &mut dyn Entropy,
        publish: Publisher,
    ) -> Result<()> {
        let mut candidate = self.authority()?.state.clone();
        if expire_active(
            &mut candidate,
            self.authority()?.live_preparation.as_ref(),
            now,
        )? {
            self.commit_payment_candidate(candidate, now.map(Sample::utc), entropy, publish)?;
        }
        Ok(())
    }
    pub(super) fn prepare_start_with(
        &mut self,
        session: &IntegrationSession,
        command: PrepareRequest,
        store: &ChainStore,
        now: &Sample,
        entropy: &mut dyn Entropy,
        publish: Publisher,
    ) -> Result<PrepareAdmission> {
        self.maintain_expiry_with(now, entropy, publish)?;
        auth::validate_integration(self, store, session, now, 8)?;
        let state = &self.authority()?.state;
        if command.wallet_id != state.wallet_id
            || command.account_id != state.account
            || command.profile != state.profile
        {
            return Err(Error::AuthorityUnavailable);
        }
        let payload = crate::local_protocol::Command::PreparePayment(command)
            .normalized()
            .map_err(|_| Error::InvalidArguments)?
            .ok_or(Error::InvalidArguments)?
            .payload()
            .to_vec();
        if let Some(id) = receipt(
            state,
            session.principal_id(),
            EffectTag::Prepare,
            &command.request_key,
            &payload,
        )? {
            return Ok(PrepareAdmission::Retained(id));
        }
        if !spending_gate_clear(state) {
            return Err(Error::Busy);
        }
        if command.amount_sat < payment_plan::P2PKH_DUST_SAT {
            return Err(Error::InvalidArguments);
        }
        if state.change_watch_next.is_some() {
            if state.change_next == bip32::EXHAUSTED {
                return Err(Error::PaymentBlocked(PublicErrorCode::AllocationExhausted));
            }
            if next_watched_change(state)?.is_none() {
                if u64::from(state.receive_watch_end()) + u64::from(state.change_watch_end())
                    >= wallet_scan::MAX_WATCHES as u64
                {
                    return Err(Error::ResourceUnavailable);
                }
                return Err(Error::PaymentBlocked(PublicErrorCode::ScanIncomplete));
            }
        }
        let view = self.sync_view_sampled(store, now)?;
        if !view.spend_ready {
            return Err(Error::PaymentBlocked(match view.blocker {
                Some(Blocker::InsufficientFunds) => PublicErrorCode::InsufficientFunds,
                Some(Blocker::ScanIncomplete) => PublicErrorCode::ScanIncomplete,
                Some(Blocker::ClockUncertain) => PublicErrorCode::ClockUncertain,
                _ => PublicErrorCode::StaleState,
            }));
        }
        let now_utc = effect_time(Clock::Healthy(now.utc()), state.last_effect)?;
        let expires = now_utc.checked_add(300).ok_or(Error::InvalidArguments)?;
        let id = identity(entropy, |id| {
            [state.wallet_id, state.account, state.generation].contains(id)
                || state.allocations.iter().any(|a| a.id == *id)
                || state
                    .authority
                    .integrations
                    .iter()
                    .any(|i| i.integration_id == *id)
                || state
                    .authority
                    .operations
                    .iter()
                    .any(|o| o.operation_id == *id)
        })?;
        let digest = authority::binding_digest(
            &state.wallet_id,
            &session.principal_id(),
            EffectTag::Prepare,
            &command.request_key,
            1,
            &payload,
        )
        .map_err(|_| Error::InvalidArguments)?;
        let mut candidate = state.clone();
        candidate.authority.request_bindings.push(RequestBinding {
            principal_id: session.principal_id(),
            effect_tag: EffectTag::Prepare,
            request_key: command.request_key,
            request_format: 1,
            canonical_payload: payload,
            payload_digest: digest,
            result: BindingResult::Operation { operation_id: id },
        });
        candidate.authority.operations.push(Operation {
            operation_id: id,
            origin_principal_id: session.principal_id(),
            origin_grant_id: Some(session.principal_id()),
            origin_credential_generation: session.credential_generation(),
            origin_recovery_generation: state.generation,
            account_id: state.account,
            request_binding_digest: digest,
            detail: OperationDetail::Payment(PaymentDetail {
                state: PaymentState::Preparing,
                closure_reason: None,
                preview: None,
                preview_digest: None,
                preparation_created_at_utc: now_utc,
                preparation_expires_at_utc: expires,
                policy_revision: state.policy_revision,
                submission_requested: false,
                approval: None,
                signed: None,
                attempts: Vec::new(),
                resolution_history: Vec::new(),
                blocker: None,
            }),
        });
        bump(&mut candidate)?;
        self.commit_payment_candidate(candidate, Some(now_utc), entropy, publish)?;
        self.unlocked
            .as_mut()
            .ok_or(Error::Locked)?
            .live_preparation = Some((id, now.clone()));
        let state = &self.authority()?.state;
        Ok(PrepareAdmission::Planned(PrepareWork {
            operation_id: id,
            planned: planning(state, command),
            receive_next: state.receive_watch_end(),
            change_next: state.change_next,
        }))
    }
    pub(super) fn finish_prepare_with(
        &mut self,
        session: &IntegrationSession,
        work: PrepareWork,
        store: &ChainStore,
        now: &Sample,
        entropy: &mut dyn Entropy,
        publish: Publisher,
    ) -> Result<[u8; 16]> {
        self.maintain_expiry_with(now, entropy, publish)?;
        auth::validate_integration(self, store, session, now, 8)?;
        let mut state = self.authority()?.state.clone();
        let op = state
            .authority
            .operations
            .iter()
            .find(|o| o.operation_id == work.operation_id)
            .ok_or(Error::AuthorityUnavailable)?;
        if op.origin_principal_id != session.principal_id() {
            return Err(Error::AuthorityUnavailable);
        }
        let OperationDetail::Payment(detail) = &op.detail else {
            return Err(Error::InvalidState);
        };
        if detail.state == PaymentState::ClosedUnsubmitted {
            return Ok(work.operation_id);
        }
        if detail.state != PaymentState::Preparing {
            return Err(Error::StaleState);
        }
        if expire_active(
            &mut state,
            self.authority()?.live_preparation.as_ref(),
            Some(now),
        )? {
            self.commit_payment_candidate(state, Some(now.utc()), entropy, publish)?;
            return Ok(work.operation_id);
        }
        let failure = if state.receive_watch_end() != work.receive_next
            || state.change_next != work.change_next
            || !state.scan.complete()
            || self.sync_view_sampled(store, now)?.availability != Availability::Current
        {
            Some(PublicErrorCode::StaleState)
        } else {
            None
        };
        match work.planned {
            Err(code) => {
                close_active(
                    &mut state,
                    ClosureReason::FailedUnsubmitted,
                    Some(BlockerCode::Error(code)),
                )?;
            }
            Ok(planned)
                if failure.is_none()
                    && planned
                        .inputs
                        .iter()
                        .all(|i| state.scan.utxos.iter().any(|r| matches_input(r, i))) =>
            {
                let op = state
                    .authority
                    .operations
                    .iter()
                    .find(|o| o.operation_id == work.operation_id)
                    .ok_or(Error::InvalidState)?;
                let OperationDetail::Payment(old) = &op.detail else {
                    return Err(Error::InvalidState);
                };
                let change = if let Some(amount_sat) = planned.plan.change_sat() {
                    let id = identity(entropy, |id| {
                        [state.wallet_id, state.account, state.generation].contains(id)
                            || state.allocations.iter().any(|a| a.id == *id)
                            || state
                                .authority
                                .integrations
                                .iter()
                                .any(|i| i.integration_id == *id)
                            || state
                                .authority
                                .operations
                                .iter()
                                .any(|o| o.operation_id == *id)
                    })?;
                    Some(PaymentChange {
                        allocation_id: id,
                        child_index: planned.change_index,
                        public_key: planned.change_public,
                        script: cashaddr::p2pkh_script(&cashaddr::hash160(&planned.change_public)),
                        amount_sat,
                    })
                } else {
                    None
                };
                let preview = PaymentPreview {
                    wallet_id: state.wallet_id,
                    account_id: state.account,
                    operation_id: work.operation_id,
                    network: state.profile,
                    origin_principal_id: op.origin_principal_id,
                    origin_credential_generation: op.origin_credential_generation,
                    recovery_generation: state.generation,
                    recipient: planned.plan.recipient().into(),
                    recipient_script: planned.plan.transaction().outputs()[0]
                        .script_pubkey
                        .as_slice()
                        .try_into()
                        .map_err(|_| Error::InvalidState)?,
                    amount_sat: planned.plan.transaction().outputs()[0].amount_sat,
                    inputs: planned.inputs,
                    change: change.clone(),
                    fee_sat: planned.plan.fee_sat(),
                    serialized_size: planned
                        .plan
                        .transaction()
                        .signed_size()
                        .try_into()
                        .map_err(|_| Error::InvalidState)?,
                    created_at_utc: old.preparation_created_at_utc,
                    expires_at_utc: old.preparation_expires_at_utc,
                    policy_revision: old.policy_revision,
                };
                let digest = preview.digest().map_err(|_| Error::InvalidState)?;
                let binding_digest = op.request_binding_digest;
                let p = detail_mut(&mut state, work.operation_id)?;
                p.state = PaymentState::Prepared;
                p.preview = Some(Box::new(preview));
                p.preview_digest = Some(digest);
                if let Some(change) = change {
                    state.allocations.push(Allocation {
                        id: change.allocation_id,
                        chain: DerivationChain::Change,
                        index: change.child_index,
                        public_key: change.public_key,
                        script: change.script,
                        binding_digest,
                    });
                    state.change_next = planned.change_next;
                    if state.change_watch_next.is_none() {
                        // This legacy allocation expands the watched scope.
                        // Restore older liabilities while retaining this newly
                        // prepared preview and its original lifetime.
                        confirmation::invalidate_all_support(&mut state)?;
                        state.scan.reset();
                        state.availability = Availability::Unavailable;
                        detail_mut(&mut state, work.operation_id)?.blocker =
                            Some(BlockerCode::Error(PublicErrorCode::ScanIncomplete));
                    }
                }
                bump(&mut state)?;
            }
            Ok(_) => {
                close_active(&mut state, ClosureReason::FailedUnsubmitted, stale())?;
            }
        }
        self.commit_payment_candidate(state, Some(now.utc()), entropy, publish)?;
        Ok(work.operation_id)
    }
    pub(super) fn payment_current_with(
        &self,
        store: &ChainStore,
        id: [u8; 16],
        now: &Sample,
    ) -> Result<()> {
        auth::validate_sources(self, store)?;
        self.payment_current_at(store.chain(), id, now)
    }

    /// Pure recheck after the owning source barrier, including final output
    /// time. No source read or private derivation can stale that final sample.
    pub(super) fn payment_current_at(
        &self,
        chain: &Chain,
        id: [u8; 16],
        now: &Sample,
    ) -> Result<()> {
        let state = &self.authority()?.state;
        let operation = state
            .authority
            .operations
            .iter()
            .find(|op| op.operation_id == id)
            .ok_or(Error::AuthorityUnavailable)?;
        if operation.origin_recovery_generation != state.generation
            || operation.account_id != state.account
            || matches!(&operation.detail, OperationDetail::Payment(p) if p.policy_revision != state.policy_revision)
            || expiry_reason(
                state,
                self.authority()?.live_preparation.as_ref(),
                Some(now),
            )
            .is_some()
        {
            return Err(Error::StaleState);
        }
        auth::validate_current_integration(
            state,
            operation.origin_principal_id,
            operation.origin_credential_generation,
            now,
            16,
        )?;
        selected_inputs_current(state, id, chain)?;
        let view = self.scan_view_at(chain, Some(now), Some(id))?;
        if !view.spend_ready {
            return Err(Error::PaymentBlocked(match view.blocker {
                Some(Blocker::ScanIncomplete) => PublicErrorCode::ScanIncomplete,
                Some(Blocker::ClockUncertain) => PublicErrorCode::ClockUncertain,
                Some(Blocker::InsufficientFunds) => PublicErrorCode::InsufficientFunds,
                _ => PublicErrorCode::StaleState,
            }));
        }
        Ok(())
    }

    /// Persist intent and return its stable operation before private signing.
    pub(super) fn submit_intent_with(
        &mut self,
        session: &IntegrationSession,
        command: OperationRequest,
        store: &ChainStore,
        now: &Sample,
        entropy: &mut dyn Entropy,
        publish: Publisher,
    ) -> Result<[u8; 16]> {
        self.maintain_expiry_with(now, entropy, publish)?;
        auth::validate_integration(self, store, session, now, 16)?;
        let state = &self.authority()?.state;
        if command.wallet_id != state.wallet_id {
            return Err(Error::AuthorityUnavailable);
        }
        let principal = session.principal_id();
        if let Some(id) = receipt(
            state,
            principal,
            EffectTag::Submit,
            &command.request_key,
            &command.operation_id,
        )? {
            return Ok(id);
        }
        let operation = state
            .authority
            .operations
            .iter()
            .find(|op| {
                op.operation_id == command.operation_id && op.origin_principal_id == principal
            })
            .ok_or(Error::AuthorityUnavailable)?;
        let OperationDetail::Payment(payment) = &operation.detail else {
            return Err(Error::AuthorityUnavailable);
        };
        let target = payment.state;
        if target == PaymentState::Preparing {
            return Err(Error::Busy);
        }
        if target == PaymentState::Prepared {
            self.payment_current_with(store, command.operation_id, now)?;
        }
        let digest = authority::binding_digest(
            &state.wallet_id,
            &principal,
            EffectTag::Submit,
            &command.request_key,
            1,
            &command.operation_id,
        )
        .map_err(|_| Error::InvalidState)?;
        let mut candidate = state.clone();
        let result = if matches!(
            target,
            PaymentState::ClosedUnsubmitted | PaymentState::Confirmed | PaymentState::Conflicted
        ) {
            BindingResult::Refused {
                code: PublicErrorCode::StaleState,
            }
        } else {
            if target == PaymentState::Prepared {
                let policy = candidate.default_policy;
                let detail = detail_mut(&mut candidate, command.operation_id)?;
                detail.state = if policy == authority::Policy::Autonomous {
                    PaymentState::Ready
                } else {
                    PaymentState::PendingApproval
                };
                detail.submission_requested = true;
                if policy == authority::Policy::ApprovalRequired {
                    detail.blocker = Some(BlockerCode::ApprovalNeeded);
                }
                bump(&mut candidate)?;
            }
            BindingResult::Operation {
                operation_id: command.operation_id,
            }
        };
        candidate.authority.request_bindings.push(RequestBinding {
            principal_id: principal,
            effect_tag: EffectTag::Submit,
            request_key: command.request_key,
            request_format: 1,
            canonical_payload: command.operation_id.to_vec(),
            payload_digest: digest,
            result,
        });
        self.commit_payment_candidate(candidate, Some(now.utc()), entropy, publish)?;
        if matches!(
            target,
            PaymentState::ClosedUnsubmitted | PaymentState::Confirmed | PaymentState::Conflicted
        ) {
            return Err(Error::RetainedRefusal(PublicErrorCode::StaleState));
        }
        Ok(command.operation_id)
    }

    /// One retained owner intention over the immutable preview. The runtime
    /// owns source/session disclosure and disarming work after publication.
    pub(super) fn approval_command_with(
        &mut self,
        owner: &OwnerSession,
        command: &crate::local_protocol::NormalizedEffect,
        now: Option<&Sample>,
        entropy: &mut dyn Entropy,
        publish: Publisher,
    ) -> Result<[u8; 16]> {
        auth::validate_owner(self, owner)?;
        auth::validate_cancellation_time(self, ReadSession::Owner(owner), now)?;
        self.current_bytes()?;
        let tag = EffectTag::try_from(command.effect_tag()).map_err(|_| Error::InvalidArguments)?;
        if !matches!(tag, EffectTag::ApprovePayment | EffectTag::RejectPayment) {
            return Err(Error::InvalidArguments);
        }
        let authority::Payload::Approval {
            operation_id,
            preview_digest,
            expected_policy_revision,
            expected_recovery_generation,
        } = authority::parse_payload(tag, command.payload())
            .map_err(|_| Error::InvalidArguments)?
        else {
            return Err(Error::InvalidArguments);
        };
        let state = &self.authority()?.state;
        if command.wallet_id() != state.wallet_id {
            return Err(Error::AuthorityUnavailable);
        }
        if let Some(id) = receipt(
            state,
            [0; 16],
            tag,
            &command.request_key(),
            command.payload(),
        )? {
            return Ok(id);
        }
        let approving = tag == EffectTag::ApprovePayment;
        if approving {
            if state.restricted || !state.authority_complete || !state.discovery_complete {
                return Err(Error::AuthorityUnavailable);
            }
            let sample = now.ok_or(Error::AuthorityUnavailable)?;
            effect_time(Clock::Healthy(sample.utc()), state.last_effect)?;
            // This maintains the original marker and deadline. No new proof,
            // preparation or lifetime is created by the metadata decision.
            self.maintain_expiry_with(sample, entropy, publish)?;
        }
        let state = &self.authority()?.state;
        let operation = state
            .authority
            .operations
            .iter()
            .find(|operation| operation.operation_id == operation_id)
            .ok_or(Error::AuthorityUnavailable)?;
        let OperationDetail::Payment(payment) = &operation.detail else {
            return Err(Error::AuthorityUnavailable);
        };
        let context_matches = payment.preview.is_some()
            && payment.preview_digest == Some(preview_digest)
            && expected_policy_revision == state.policy_revision
            && expected_recovery_generation == state.generation
            && operation.origin_recovery_generation == state.generation
            && operation.account_id == state.account;
        let admitted = payment.liability_held() && !payment.ordinary_eligibility_retired();
        let unsubmitted = payment.attempts.is_empty()
            && matches!(
                payment.state,
                PaymentState::Prepared | PaymentState::PendingApproval | PaymentState::Ready
            );
        let rejected = payment.state == PaymentState::ClosedUnsubmitted
            && payment.closure_reason == Some(ClosureReason::Rejected);
        // Exhausted/retired work is rejected before an applicable-approval
        // alias check, so a fresh owner key cannot restore ordinary allowance.
        let allowed = context_matches
            && if approving {
                state.default_policy == authority::Policy::ApprovalRequired
                    && ((unsubmitted
                        && payment.submission_requested
                        && matches!(
                            payment.state,
                            PaymentState::PendingApproval | PaymentState::Ready
                        ))
                        || (admitted && payment.ordinary_admissions() < 3))
            } else {
                unsubmitted
                    || rejected
                    || (admitted && state.default_policy == authority::Policy::ApprovalRequired)
            };
        let digest = command
            .binding_digest(&[0; 16])
            .map_err(|_| Error::InvalidArguments)?;
        let mut candidate = state.clone();
        let result = if allowed {
            if approving {
                let sample = now.ok_or(Error::AuthorityUnavailable)?;
                let generation = state
                    .authority
                    .integrations
                    .iter()
                    .find(|integration| integration.integration_id == operation.origin_principal_id)
                    .ok_or(Error::AuthorityUnavailable)?
                    .credential_generation;
                auth::validate_current_integration(
                    state,
                    operation.origin_principal_id,
                    generation,
                    sample,
                    16,
                )?;
                let current =
                    payment_authorization(state, operation, generation, state.policy_revision);
                if payment.state == PaymentState::Ready && !matches!(current, Ok(Some(_))) {
                    return Err(Error::AuthorityUnavailable);
                }
                if !matches!(current, Ok(Some(_))) {
                    let detail = detail_mut(&mut candidate, operation_id)?;
                    detail.approval = Some(Box::new(Approval {
                        owner_request_binding_digest: digest,
                        preview_digest,
                        policy_revision: state.policy_revision,
                        recovery_generation: state.generation,
                        origin_principal_id: operation.origin_principal_id,
                        origin_credential_generation: generation,
                        approved_at_utc: sample.utc(),
                        status: ApprovalStatus::Active,
                    }));
                    if detail.state == PaymentState::PendingApproval {
                        detail.state = PaymentState::Ready;
                        detail.blocker = None;
                        bump(&mut candidate)?;
                    }
                }
            } else if unsubmitted {
                // The retained zero-admission state proves no handoff. This
                // reduction needs neither a live grant nor a healthy clock.
                close_active(&mut candidate, ClosureReason::Rejected, None)?;
            } else if admitted {
                invalidate_approval(detail_mut(&mut candidate, operation_id)?);
            }
            BindingResult::Operation { operation_id }
        } else {
            BindingResult::Refused {
                code: PublicErrorCode::StaleState,
            }
        };
        candidate.authority.request_bindings.push(RequestBinding {
            principal_id: [0; 16],
            effect_tag: tag,
            request_key: command.request_key(),
            request_format: command.request_format(),
            canonical_payload: command.payload().to_vec(),
            payload_digest: digest,
            result,
        });
        let accepted = now
            .filter(|sample| sample.utc() >= state.last_effect)
            .map(Sample::utc);
        self.commit_payment_candidate(candidate, accepted, entropy, publish)?;
        auth::validate_owner(self, owner)?;
        if !allowed {
            return Err(Error::RetainedRefusal(PublicErrorCode::StaleState));
        }
        Ok(operation_id)
    }

    /// Select only canonical stored intent, independently of any connection.
    pub(super) fn sign_ready_start(
        &self,
        store: &ChainStore,
        now: &Sample,
    ) -> Result<Option<SignWork>> {
        let state = &self.authority()?.state;
        let Some(id) = active_id(state) else {
            return Ok(None);
        };
        let operation = state
            .authority
            .operations
            .iter()
            .find(|op| op.operation_id == id)
            .ok_or(Error::InvalidState)?;
        let OperationDetail::Payment(payment) = &operation.detail else {
            return Err(Error::InvalidState);
        };
        if payment.state != PaymentState::Ready
            || !payment.submission_requested
            || payment.signed.is_some()
        {
            return Ok(None);
        }
        let approval_binding_digest = match payment_authorization(
            state,
            operation,
            operation.origin_credential_generation,
            state.policy_revision,
        ) {
            Ok(approval) => approval,
            Err(Error::AuthorityUnavailable) => return Ok(None),
            Err(error) => return Err(error),
        };
        auth::validate_sources(self, store)?;
        match self.payment_current_with(store, id, now) {
            Ok(()) => {}
            Err(Error::PaymentBlocked(_) | Error::StaleState | Error::AuthorityUnavailable) => {
                return Ok(None);
            }
            Err(error) => return Err(error),
        }
        let preview = payment.preview.as_ref().ok_or(Error::InvalidState)?;
        Ok(Some(SignWork {
            operation_id: id,
            preview_digest: payment.preview_digest.ok_or(Error::InvalidState)?,
            approval_binding_digest,
            signed: sign_preview(state, preview),
        }))
    }

    /// Publish only after a new real clock sample following all signing work.
    pub(super) fn finish_sign_ready_with(
        &mut self,
        work: SignWork,
        store: &ChainStore,
        now: &Sample,
        entropy: &mut dyn Entropy,
        publish: Publisher,
    ) -> Result<()> {
        self.maintain_expiry_with(now, entropy, publish)?;
        let state = &self.authority()?.state;
        let operation = state
            .authority
            .operations
            .iter()
            .find(|op| op.operation_id == work.operation_id)
            .ok_or(Error::AuthorityUnavailable)?;
        let OperationDetail::Payment(payment) = &operation.detail else {
            return Err(Error::InvalidState);
        };
        if payment.state == PaymentState::ClosedUnsubmitted || payment.signed.is_some() {
            return Ok(());
        }
        if payment.state != PaymentState::Ready
            || !payment.submission_requested
            || payment.preview_digest != Some(work.preview_digest)
        {
            return Err(Error::StaleState);
        }
        if payment_authorization(
            state,
            operation,
            operation.origin_credential_generation,
            state.policy_revision,
        )? != work.approval_binding_digest
        {
            return Err(Error::StaleState);
        }
        auth::validate_sources(self, store)?;
        let mut candidate = state.clone();
        invalidate_chain(&mut candidate, store.chain())?;
        if active_id(&candidate) != Some(work.operation_id) {
            self.commit_payment_candidate(candidate, Some(now.utc()), entropy, publish)?;
            return Ok(());
        }
        match self.payment_current_with(store, work.operation_id, now) {
            Ok(()) => {}
            Err(Error::PaymentBlocked(_)) => return Ok(()),
            Err(error) => return Err(error),
        }
        match work.signed {
            Ok(signed) => {
                let payment = detail_mut(&mut candidate, work.operation_id)?;
                payment.signed = Some(signed);
                payment.blocker = None;
                bump(&mut candidate)?;
            }
            Err(code) => {
                close_active(
                    &mut candidate,
                    ClosureReason::FailedUnsubmitted,
                    Some(BlockerCode::Error(code)),
                )?;
            }
        }
        self.commit_payment_candidate(candidate, Some(now.utc()), entropy, publish)
    }

    pub(super) fn cancel_with(
        &mut self,
        actor: ReadSession<'_>,
        command: OperationRequest,
        store: Option<&ChainStore>,
        now: Option<&Sample>,
        entropy: &mut dyn Entropy,
        publish: Publisher,
    ) -> Result<[u8; 16]> {
        if let Err(error) = auth::validate_cancellation(self, store, actor, now) {
            if let Some(now) = now {
                self.maintain_expiry_with(now, entropy, publish)?;
            }
            return Err(error);
        }
        let principal = match actor {
            ReadSession::Owner(_) => [0; 16],
            ReadSession::Integration(s) => s.principal_id(),
        };
        let state = &self.authority()?.state;
        if command.wallet_id != state.wallet_id {
            return Err(Error::AuthorityUnavailable);
        }
        if let Some(id) = receipt(
            state,
            principal,
            EffectTag::Cancel,
            &command.request_key,
            &command.operation_id,
        )? {
            return Ok(id);
        }
        let op = state
            .authority
            .operations
            .iter()
            .find(|o| o.operation_id == command.operation_id)
            .filter(|o| principal == [0; 16] || o.origin_principal_id == principal)
            .ok_or(Error::AuthorityUnavailable)?;
        let OperationDetail::Payment(payment) = &op.detail else {
            return Err(Error::AuthorityUnavailable);
        };
        let admitted = payment.liability_held()
            || matches!(
                payment.state,
                PaymentState::Confirmed | PaymentState::Conflicted
            );
        let mut state = state.clone();
        expire_active(&mut state, self.authority()?.live_preparation.as_ref(), now)?;
        if active_id(&state) == Some(command.operation_id) {
            close_active(&mut state, ClosureReason::Cancelled, None)?;
        }
        let digest = authority::binding_digest(
            &state.wallet_id,
            &principal,
            EffectTag::Cancel,
            &command.request_key,
            1,
            &command.operation_id,
        )
        .map_err(|_| Error::InvalidState)?;
        state.authority.request_bindings.push(RequestBinding {
            principal_id: principal,
            effect_tag: EffectTag::Cancel,
            request_key: command.request_key,
            request_format: 1,
            canonical_payload: command.operation_id.to_vec(),
            payload_digest: digest,
            result: if admitted {
                BindingResult::Refused {
                    code: PublicErrorCode::StaleState,
                }
            } else {
                BindingResult::Operation {
                    operation_id: command.operation_id,
                }
            },
        });
        self.commit_payment_candidate(state, now.map(Sample::utc), entropy, publish)?;
        if admitted {
            return Err(Error::RetainedRefusal(PublicErrorCode::StaleState));
        }
        Ok(command.operation_id)
    }
    pub fn prepare_payment_authenticated(
        &mut self,
        session: &IntegrationSession,
        command: PrepareRequest,
        store: &ChainStore,
        clock: &mut ClockMonitor,
    ) -> Result<[u8; 16]> {
        let before = clock
            .sample(self.effect_floor()?)
            .map_err(|_| Error::ClockUnavailable)?;
        let id = match self.prepare_start_with(
            session,
            command,
            store,
            &before,
            &mut OsEntropy,
            ordinary_publish,
        )? {
            PrepareAdmission::Retained(id) => id,
            PrepareAdmission::Planned(work) => {
                let after = clock
                    .sample(self.effect_floor()?)
                    .map_err(|_| Error::ClockUnavailable)?;
                self.finish_prepare_with(
                    session,
                    work,
                    store,
                    &after,
                    &mut OsEntropy,
                    ordinary_publish,
                )?
            }
        };
        let checked = clock
            .sample(self.effect_floor()?)
            .map_err(|_| Error::ClockUnavailable)?;
        self.maintain_expiry_with(&checked, &mut OsEntropy, ordinary_publish)?;
        auth::validate_integration(self, store, session, &checked, 8)?;
        let final_time = clock
            .sample(self.effect_floor()?)
            .map_err(|_| Error::ClockUnavailable)?;
        if self.preparation_due(Some(&final_time)) {
            self.maintain_preparation_with(Some(&final_time), &mut OsEntropy, ordinary_publish)?;
            return Err(Error::AuthorityUnavailable);
        }
        if let Err(error) =
            auth::current_session_time(self, ReadSession::Integration(session), Some(&final_time))
        {
            self.maintain_expiry_with(&final_time, &mut OsEntropy, ordinary_publish)?;
            return Err(error);
        }
        Ok(id)
    }
    /// Record submit intent only. The foreground authority owns later private
    /// signing maintenance; this SDK result never admits or hands off bytes.
    pub fn submit_payment_authenticated(
        &mut self,
        session: &IntegrationSession,
        command: OperationRequest,
        store: &ChainStore,
        clock: &mut ClockMonitor,
    ) -> Result<[u8; 16]> {
        let before = clock
            .sample(self.effect_floor()?)
            .map_err(|_| Error::ClockUnavailable)?;
        let id = self.submit_intent_with(
            session,
            command,
            store,
            &before,
            &mut OsEntropy,
            ordinary_publish,
        )?;
        let checked = clock
            .sample(self.effect_floor()?)
            .map_err(|_| Error::ClockUnavailable)?;
        self.maintain_expiry_with(&checked, &mut OsEntropy, ordinary_publish)?;
        auth::validate_integration(self, store, session, &checked, 16)?;
        let final_time = clock
            .sample(self.effect_floor()?)
            .map_err(|_| Error::ClockUnavailable)?;
        if self.preparation_due(Some(&final_time)) {
            self.maintain_preparation_with(Some(&final_time), &mut OsEntropy, ordinary_publish)?;
            return Err(Error::AuthorityUnavailable);
        }
        if let Err(error) =
            auth::current_session_time(self, ReadSession::Integration(session), Some(&final_time))
        {
            self.maintain_expiry_with(&final_time, &mut OsEntropy, ordinary_publish)?;
            return Err(error);
        }
        Ok(id)
    }

    pub fn cancel_operation(
        &mut self,
        owner: &OwnerSession,
        command: OperationRequest,
        mut clock: Option<&mut ClockMonitor>,
    ) -> Result<[u8; 16]> {
        self.cancel_sdk(ReadSession::Owner(owner), command, None, &mut clock)
    }
    pub fn cancel_operation_authenticated(
        &mut self,
        session: &IntegrationSession,
        command: OperationRequest,
        store: &ChainStore,
        mut clock: Option<&mut ClockMonitor>,
    ) -> Result<[u8; 16]> {
        self.cancel_sdk(
            ReadSession::Integration(session),
            command,
            Some(store),
            &mut clock,
        )
    }
    fn cancel_sdk(
        &mut self,
        actor: ReadSession<'_>,
        command: OperationRequest,
        store: Option<&ChainStore>,
        clock: &mut Option<&mut ClockMonitor>,
    ) -> Result<[u8; 16]> {
        let before = clock
            .as_deref_mut()
            .and_then(|c| c.sample(self.effect_floor().ok()?).ok());
        let id = self.cancel_with(
            actor,
            command,
            store,
            before.as_ref(),
            &mut OsEntropy,
            ordinary_publish,
        )?;
        auth::validate_cancellation(self, store, actor, before.as_ref())?;
        let final_time = clock
            .as_deref_mut()
            .and_then(|c| c.sample(self.effect_floor().ok()?).ok());
        if let Err(error) = auth::validate_cancellation_time(self, actor, final_time.as_ref()) {
            if let Some(sample) = final_time.as_ref() {
                self.maintain_expiry_with(sample, &mut OsEntropy, ordinary_publish)?;
            }
            return Err(error);
        }
        Ok(id)
    }
}

#[cfg(test)]
pub(crate) mod conformance;

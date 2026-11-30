//! Ordered ordinary/owner admissions and their one owned sender invocation.
use super::*;
use crate::peer::relay::{FrameIdentity, TxFrame};

#[derive(Clone)]
pub(crate) struct RelayCandidate {
    wallet_id: [u8; 16],
    account_id: [u8; 16],
    profile: Profile,
    recovery_generation: [u8; 16],
    operation_id: [u8; 16],
    preview_digest: [u8; 32],
    signed_digest: [u8; 32],
    origin_principal: [u8; 16],
    origin_generation: u64,
    policy_revision: u64,
    approval_binding_digest: Option<authority::Digest>,
    purpose: RelayPurpose,
}
#[derive(Clone)]
enum RelayPurpose {
    First,
    Ordinary(Box<RetryScope>),
    Owner(Box<FactualScope>),
}
/// Keyless causality captured at the actual Start, before reconciliation can
/// change its target. It contains no owner credential, command or permission.
#[derive(Clone)]
pub(crate) struct RelayRunTarget {
    wallet_id: [u8; 16],
    account_id: [u8; 16],
    profile: Profile,
    recovery_generation: [u8; 16],
    operation_id: [u8; 16],
    previous_global_attempt: [u8; 16],
    material: u64,
    runtime: RuntimeContext,
    receive_next: u32,
    change_next: u32,
    change_watch_next: Option<u32>,
    watches: Vec<Watch>,
}
#[derive(Clone)]
struct FactualScope {
    target: RelayRunTarget,
    original: Sample,
}
/// Ordinary elapsed permission is separate from the latest GLOBAL ended
/// target of the actual bounded run. Owners never replace this wait anchor.
#[derive(Clone)]
struct RetryScope {
    previous_ordinary_attempt: [u8; 16],
    previous_count: u32,
    current_generation: u64,
    grant: authority::Grant,
    wait: Sample,
    factual: FactualScope,
}
impl RelayCandidate {
    pub(crate) fn is_owner(&self) -> bool {
        matches!(self.purpose, RelayPurpose::Owner(_))
    }
    pub(crate) fn operation_id(&self) -> [u8; 16] {
        self.operation_id
    }
    fn retry(&self) -> Option<&RetryScope> {
        match &self.purpose {
            RelayPurpose::Ordinary(retry) => Some(retry),
            _ => None,
        }
    }
    fn factual(&self) -> Option<&FactualScope> {
        match &self.purpose {
            RelayPurpose::Ordinary(retry) => Some(&retry.factual),
            RelayPurpose::Owner(factual) => Some(factual),
            RelayPurpose::First => None,
        }
    }
}
#[derive(Clone, Copy)]
pub(crate) struct OwnerRelayReceipt {
    pub(crate) wallet_id: [u8; 16],
    pub(crate) operation_id: [u8; 16],
    pub(crate) attempt_id: [u8; 16],
}
pub(crate) enum OwnerRelayOutcome {
    Retained(OwnerRelayReceipt),
    Pending {
        operation_id: [u8; 16],
    },
    Admitted {
        receipt: OwnerRelayReceipt,
        ticket: Box<AdmissionTicket>,
    },
}
/// One elapsed anchor for the sole retained hold, including its pending phase.
/// The accepted admission sample is installed only after publication succeeds.
pub(in crate::wallet) struct RelayWait {
    operation_id: [u8; 16],
    attempt_id: [u8; 16],
    count: u32,
    accepted: Sample,
}
impl RelayWait {
    fn matches(&self, state: &State, id: [u8; 16]) -> bool {
        wait_target(state).is_some_and(|(operation, attempt, count)| {
            operation == id
                && operation == self.operation_id
                && attempt == self.attempt_id
                && count == self.count
        })
    }

    fn due(&self, state: &State, id: [u8; 16], now: &Sample) -> bool {
        if !self.matches(state, id) {
            return false;
        }
        let delay = Duration::from_secs(if self.count == 1 { 30 } else { 120 });
        let Some(OperationDetail::Payment(payment)) = state
            .authority
            .operations
            .iter()
            .find(|operation| operation.operation_id == id)
            .map(|operation| &operation.detail)
        else {
            return false;
        };
        payment
            .next_ordinary_relay_at_utc()
            .ok()
            .flatten()
            .is_some_and(|utc| now.utc() >= utc)
            && now
                .elapsed_since(&self.accepted)
                .is_some_and(|(_, mono)| mono >= delay)
    }
}
fn wait_target(state: &State) -> Option<([u8; 16], [u8; 16], u32)> {
    let operation = state.authority.operations.iter().find(|operation| {
        matches!(&operation.detail, OperationDetail::Payment(payment)
            if payment.liability_held() && payment.submission_requested
                && payment.signed.is_some() && !payment.ordinary_eligibility_retired()
                && (1..=2).contains(&payment.ordinary_admissions()))
    })?;
    if !owns_sole_hold(state, operation.operation_id) {
        return None;
    }
    let OperationDetail::Payment(payment) = &operation.detail else {
        return None;
    };
    Some((
        operation.operation_id,
        payment.last_ordinary_attempt()?.attempt_id,
        payment.ordinary_admissions(),
    ))
}
pub(crate) struct AdmissionTicket {
    candidate: RelayCandidate,
    attempt_id: [u8; 16],
    original: Sample,
    deadline_utc: Option<u64>,
    context: RuntimeContext,
    owner: Option<auth::OwnerCapture>,
    owner_binding_digest: Option<authority::Digest>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RelayWriteStage {
    FirstByte,
    Continuation,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RelayCheckpoint {
    HandedOff,
    Ended(TransportOutcome),
}
impl fmt::Debug for RelayCandidate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RelayCandidate(..)")
    }
}
impl fmt::Debug for AdmissionTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AdmissionTicket(..)")
    }
}
fn candidate(state: &State) -> Option<RelayCandidate> {
    let operation = state.authority.operations.iter().find(|operation| {
        matches!(&operation.detail, OperationDetail::Payment(payment)
            if payment.state == PaymentState::Ready && payment.submission_requested && payment.signed.is_some() && payment.attempts.is_empty())
    })?;
    let OperationDetail::Payment(payment) = &operation.detail else {
        return None;
    };
    Some(RelayCandidate {
        wallet_id: state.wallet_id,
        account_id: state.account,
        profile: state.profile,
        recovery_generation: state.generation,
        operation_id: operation.operation_id,
        preview_digest: payment.preview_digest?,
        signed_digest: payment.signed.as_ref()?.digest,
        origin_principal: operation.origin_principal_id,
        origin_generation: operation.origin_credential_generation,
        policy_revision: state.policy_revision,
        approval_binding_digest: payment_authorization(
            state,
            operation,
            operation.origin_credential_generation,
            state.policy_revision,
        )
        .ok()?,
        purpose: RelayPurpose::First,
    })
}
fn scoped<'a>(state: &'a State, candidate: &RelayCandidate) -> Result<&'a PaymentDetail> {
    if state.wallet_id != candidate.wallet_id
        || state.account != candidate.account_id
        || state.profile != candidate.profile
        || state.generation != candidate.recovery_generation
    {
        return Err(Error::StaleState);
    }
    let operation = state
        .authority
        .operations
        .iter()
        .find(|operation| operation.operation_id == candidate.operation_id)
        .ok_or(Error::StaleState)?;
    let OperationDetail::Payment(payment) = &operation.detail else {
        return Err(Error::StaleState);
    };
    if operation.origin_principal_id != candidate.origin_principal
        || operation.origin_credential_generation != candidate.origin_generation
        || payment.preview_digest != Some(candidate.preview_digest)
        || payment
            .signed
            .as_ref()
            .is_none_or(|signed| signed.digest != candidate.signed_digest)
    {
        return Err(Error::StaleState);
    }
    Ok(payment)
}
/// Current permission is separate from immutable ticket/history matching.
/// None is the exact autonomous capture, never a wildcard or failed approval.
fn authorization_matches(state: &State, candidate: &RelayCandidate) -> Result<()> {
    if state.policy_revision != candidate.policy_revision {
        return Err(Error::StaleState);
    }
    // Owner preparation has no authority capture. Its current owner is checked
    // by the consuming command and admitted ticket, never the origin grant.
    if candidate.is_owner() {
        return Ok(());
    }
    let operation = state
        .authority
        .operations
        .iter()
        .find(|operation| operation.operation_id == candidate.operation_id)
        .ok_or(Error::StaleState)?;
    let generation = candidate
        .retry()
        .map_or(candidate.origin_generation, |r| r.current_generation);
    if payment_authorization(state, operation, generation, candidate.policy_revision)?
        != candidate.approval_binding_digest
    {
        return Err(Error::StaleState);
    }
    Ok(())
}

/// The historical End path uses the immutable admitted authority even when a
/// replacement, rejection, policy edit or credential change removed permission.
fn attempt_matches(attempt: &Attempt, ticket: &AdmissionTicket) -> bool {
    let candidate = &ticket.candidate;
    let (kind, principal, generation, grant, approval) = if candidate.is_owner() {
        (AttemptKind::Owner, [0; 16], 1, None, None)
    } else {
        (
            AttemptKind::Ordinary,
            candidate.origin_principal,
            candidate
                .retry()
                .map_or(candidate.origin_generation, |r| r.current_generation),
            Some(candidate.origin_principal),
            candidate.approval_binding_digest,
        )
    };
    attempt.kind == kind
        && attempt.owner_request_binding_digest == ticket.owner_binding_digest
        && attempt.signed_transaction_digest == candidate.signed_digest
        && attempt.authority.principal_id == principal
        && attempt.authority.grant_id == grant
        && attempt.authority.credential_generation == generation
        && attempt.authority.policy_revision == candidate.policy_revision
        && attempt.authority.recovery_generation == candidate.recovery_generation
        && attempt.authority.approval_binding_digest == approval
}

/// An unresolved own row is contradictory or incomplete evidence. A coherent
/// positive row is settled by reconciliation before a retry can be offered.
fn own_transaction_recorded(state: &State, payment: &PaymentDetail) -> bool {
    payment.signed.as_ref().is_some_and(|signed| {
        state
            .scan
            .transaction_history
            .iter()
            .any(|row| row.txid == signed.txid)
    })
}

/// Lifecycle matching must work before a clock is sampled, including directly
/// after an owner rotation/revocation acknowledgment. Capturing one public grant
/// binds the opportunity; it does not retain a caller credential or permission.
fn retry_authority_matches(state: &State, retry: &RetryScope) -> bool {
    let grant = &retry.grant;
    !state.restricted
        && state.authority_complete
        && state.discovery_complete
        && !grant.expired
        && !grant.revoked
        && grant.capabilities & 16 == 16
        && grant.grant_id == grant.integration_id
        && grant.account_id == state.account
        && grant.network == state.profile
        && grant.recovery_generation == state.generation
        && state
            .authority
            .grants
            .iter()
            .any(|current| current == grant)
        && state.authority.integrations.iter().any(|integration| {
            integration.integration_id == grant.integration_id
                && integration.credential_generation == retry.current_generation
                && integration.status == authority::IntegrationStatus::Active
                && integration.mac_key.is_some()
                && integration.recovery_generation == state.generation
        })
}

fn owner_target(state: &State, id: [u8; 16]) -> bool {
    !state.restricted
        && state.authority_complete
        && state.discovery_complete
        && owns_sole_hold(state, id)
        && state.authority.operations.iter().any(|operation| {
            operation.operation_id == id
                && operation.account_id == state.account
                && operation.origin_recovery_generation == state.generation
                && matches!(&operation.detail, OperationDetail::Payment(payment)
                    if payment.state == PaymentState::Uncertain && payment.liability_held()
                        && (1..=3).contains(&payment.ordinary_admissions())
                        && payment.preview.is_some() && payment.signed.is_some()
                        && !own_transaction_recorded(state, payment)
                        && payment.attempts.last().is_some_and(|attempt|
                            attempt.phase == AttemptPhase::Ended
                                && attempt.transport_outcome != TransportOutcome::Pending))
        })
}

fn frame_matches(state: &State, payment: &PaymentDetail, identity: &FrameIdentity) -> bool {
    payment
        .signed
        .as_ref()
        .is_some_and(|signed| identity.matches(state.profile, signed.digest, signed.bytes.len()))
}
impl Wallet {
    /// Pure lifecycle matching for cancellation/owner safety and stale public
    /// connection completions. It confers no admission or write permission.
    pub(in crate::wallet) fn relay_candidate_is_current(&self, expected: &RelayCandidate) -> bool {
        let Ok(unlocked) = self.authority() else {
            return false;
        };
        let Ok(payment) = scoped(&unlocked.state, expected) else {
            return false;
        };
        if authorization_matches(&unlocked.state, expected).is_err() {
            return false;
        }
        match &expected.purpose {
            RelayPurpose::First => {
                payment.state == PaymentState::Ready
                    && payment.submission_requested
                    && payment.attempts.is_empty()
            }
            RelayPurpose::Ordinary(retry) => {
                payment.state == PaymentState::Uncertain
                    && payment.liability_held()
                    && !payment.ordinary_eligibility_retired()
                    && !own_transaction_recorded(&unlocked.state, payment)
                    && payment.ordinary_admissions() == retry.previous_count
                    && payment
                        .last_ordinary_attempt()
                        .is_some_and(|a| a.attempt_id == retry.previous_ordinary_attempt)
                    && self.retry_scope_current(retry, false).is_ok()
            }
            RelayPurpose::Owner(factual) => {
                owner_target(&unlocked.state, expected.operation_id)
                    && self.factual_scope_current(factual, false).is_ok()
            }
        }
    }
    pub(in crate::wallet) fn relay_run_target(
        &mut self,
        operation_id: Option<[u8; 16]>,
    ) -> Result<Option<RelayRunTarget>> {
        let state = self.authority()?.state.clone();
        let id = match operation_id {
            Some(id) => id,
            None => match wait_target(&state) {
                Some((id, _, _)) => id,
                None => return Ok(None),
            },
        };
        if !owner_target(&state, id) {
            return Ok(None);
        }
        let operation = state
            .authority
            .operations
            .iter()
            .find(|o| o.operation_id == id)
            .ok_or(Error::InvalidState)?;
        let OperationDetail::Payment(payment) = &operation.detail else {
            return Ok(None);
        };
        let watches = self.ensure_watch_cache(&state)?.watches.clone();
        let (
            wallet_id,
            account_id,
            profile,
            recovery_generation,
            previous_global_attempt,
            material,
            receive_next,
            change_next,
            change_watch_next,
        ) = (
            state.wallet_id,
            state.account,
            state.profile,
            state.generation,
            payment
                .attempts
                .last()
                .ok_or(Error::InvalidState)?
                .attempt_id,
            state.restriction_revision,
            state.receive_next,
            state.change_next,
            state.change_watch_next,
        );
        let runtime = self.capture_runtime_context()?;
        Ok(Some(RelayRunTarget {
            wallet_id,
            account_id,
            profile,
            recovery_generation,
            operation_id: id,
            previous_global_attempt,
            material,
            runtime,
            receive_next,
            change_next,
            change_watch_next,
            watches,
        }))
    }

    pub(in crate::wallet) fn relay_run_target_current(&self, target: &RelayRunTarget) -> bool {
        self.target_scope_current(target, false).is_ok()
            && self
                .authority()
                .is_ok_and(|u| owner_target(&u.state, target.operation_id))
    }

    fn target_scope_current(&self, target: &RelayRunTarget, admitted: bool) -> Result<()> {
        self.validate_runtime_context(&target.runtime)?;
        let unlocked = self.authority()?;
        let state = &unlocked.state;
        let material = if admitted {
            target.material.checked_add(1)
        } else {
            Some(target.material)
        };
        if state.restricted
            || !state.authority_complete
            || !state.discovery_complete
            || state.wallet_id != target.wallet_id
            || state.account != target.account_id
            || state.profile != target.profile
            || state.generation != target.recovery_generation
            || material != Some(state.restriction_revision)
            || state.receive_next != target.receive_next
            || state.change_next != target.change_next
            || state.change_watch_next != target.change_watch_next
            || unlocked
                .watch_cache
                .as_ref()
                .is_none_or(|c| c.watches != target.watches)
            || !owns_sole_hold(state, target.operation_id)
        {
            return Err(Error::StaleState);
        }
        let operation = state
            .authority
            .operations
            .iter()
            .find(|o| o.operation_id == target.operation_id)
            .ok_or(Error::StaleState)?;
        let OperationDetail::Payment(payment) = &operation.detail else {
            return Err(Error::StaleState);
        };
        let offset = if admitted { 2 } else { 1 };
        if payment.attempts.len() < offset
            || payment
                .attempts
                .get(payment.attempts.len() - offset)
                .is_none_or(|a| {
                    a.attempt_id != target.previous_global_attempt
                        || a.phase != AttemptPhase::Ended
                        || a.transport_outcome == TransportOutcome::Pending
                })
        {
            return Err(Error::StaleState);
        }
        Ok(())
    }

    fn factual_scope_current(&self, factual: &FactualScope, admitted: bool) -> Result<()> {
        self.target_scope_current(&factual.target, admitted)?;
        if self
            .authority()?
            .proof
            .as_ref()
            .is_none_or(|p| !p.matches_sample(&factual.original))
        {
            return Err(Error::StaleState);
        }
        Ok(())
    }

    pub(in crate::wallet) fn owner_relay_candidate(
        &mut self,
        evidence: crate::synchronization::ReconciliationEvidence,
        store: &ChainStore,
        now: &Sample,
    ) -> Result<Option<RelayCandidate>> {
        auth::validate_sources(self, store)?;
        let target = evidence.relay_target().cloned();
        let (started, terminal_tip, original) = evidence.into_parts();
        let Some(target) = target.filter(|t| self.relay_run_target_current(t)) else {
            return Ok(None);
        };
        let state = &self.authority()?.state;
        if original.elapsed_since(&started).is_none()
            || now.elapsed_since(&original).is_none()
            || state.scan.selected_tip != terminal_tip
        {
            return Ok(None);
        }
        let operation = state
            .authority
            .operations
            .iter()
            .find(|o| o.operation_id == target.operation_id)
            .ok_or(Error::InvalidState)?;
        let OperationDetail::Payment(payment) = &operation.detail else {
            return Ok(None);
        };
        let candidate = RelayCandidate {
            wallet_id: state.wallet_id,
            account_id: state.account,
            profile: state.profile,
            recovery_generation: state.generation,
            operation_id: target.operation_id,
            preview_digest: payment.preview_digest.ok_or(Error::InvalidState)?,
            signed_digest: payment.signed.as_ref().ok_or(Error::InvalidState)?.digest,
            origin_principal: operation.origin_principal_id,
            origin_generation: operation.origin_credential_generation,
            policy_revision: state.policy_revision,
            approval_binding_digest: None,
            purpose: RelayPurpose::Owner(Box::new(FactualScope { target, original })),
        };
        match self.owner_candidate_current_at(&candidate, store.chain(), now) {
            Ok(()) => Ok(Some(candidate)),
            Err(Error::PaymentBlocked(_) | Error::StaleState | Error::AuthorityUnavailable) => {
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    fn owner_candidate_current_at(
        &self,
        candidate: &RelayCandidate,
        chain: &Chain,
        now: &Sample,
    ) -> Result<()> {
        if !candidate.is_owner() || !self.relay_candidate_is_current(candidate) {
            return Err(Error::StaleState);
        }
        selected_inputs_current(&self.authority()?.state, candidate.operation_id, chain)?;
        if !self
            .scan_view_at(chain, Some(now), Some(candidate.operation_id))?
            .spend_ready
        {
            return Err(Error::PaymentBlocked(PublicErrorCode::StaleState));
        }
        Ok(())
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "ordered owner admission keeps explicit current evidence, entropy and the test publisher at the publication boundary"
    )]
    pub(in crate::wallet) fn owner_relay_with(
        &mut self,
        owner: &OwnerSession,
        command: &crate::local_protocol::NormalizedEffect,
        ready: Option<(&RelayCandidate, &FrameIdentity)>,
        store: Option<&ChainStore>,
        now: Option<&Sample>,
        entropy: &mut dyn Entropy,
        publish: Publisher,
    ) -> Result<OwnerRelayOutcome> {
        auth::validate_owner(self, owner)?;
        if command.effect_tag() != EffectTag::AuthorizePaymentRelay.as_u16() {
            return Err(Error::InvalidArguments);
        }
        let authority::Payload::OwnerRelay {
            operation_id,
            transaction_digest,
            expected_policy_revision,
            expected_recovery_generation,
            expected_account_restriction_revision,
        } = authority::parse_payload(EffectTag::AuthorizePaymentRelay, command.payload())
            .map_err(|_| Error::InvalidArguments)?
        else {
            return Err(Error::InvalidArguments);
        };
        let state = &self.authority()?.state;
        if command.wallet_id() != state.wallet_id {
            return Err(Error::AuthorityUnavailable);
        }
        // Retained outcomes use the ORIGINAL payload, before checking the
        // current material/policy. They never create another sender invocation.
        if let Some(binding) = state.authority.find_binding(
            &[0; 16],
            EffectTag::AuthorizePaymentRelay,
            &command.request_key(),
        ) {
            if binding.canonical_payload != command.payload() {
                return Err(Error::RequestConflict);
            }
            return match binding.result {
                BindingResult::OwnerRelay {
                    operation_id,
                    attempt_id,
                } => Ok(OwnerRelayOutcome::Retained(OwnerRelayReceipt {
                    wallet_id: state.wallet_id,
                    operation_id,
                    attempt_id,
                })),
                BindingResult::Refused { code } => Err(Error::RetainedRefusal(code)),
                _ => Err(Error::InvalidState),
            };
        }
        // Missing/nonpayment targets are undisclosed and create no tombstone,
        // time publication or keyless work request.
        let operation = state
            .authority
            .operations
            .iter()
            .find(|o| o.operation_id == operation_id)
            .ok_or(Error::AuthorityUnavailable)?;
        if !matches!(operation.detail, OperationDetail::Payment(_)) {
            return Err(Error::AuthorityUnavailable);
        }
        let pending = || OwnerRelayOutcome::Pending { operation_id };
        let (Some(store), Some(now)) = (store, now) else {
            return Ok(pending());
        };
        if effect_time(Clock::Healthy(now.utc()), state.last_effect).is_err()
            || auth::validate_sources(self, store).is_err()
        {
            return Ok(pending());
        }
        self.maintain_expiry_with(now, entropy, publish)?;
        auth::validate_owner(self, owner)?;
        let state = &self.authority()?.state;
        let operation = state
            .authority
            .operations
            .iter()
            .find(|o| o.operation_id == operation_id)
            .ok_or(Error::AuthorityUnavailable)?;
        let OperationDetail::Payment(payment) = &operation.detail else {
            return Err(Error::AuthorityUnavailable);
        };
        let context_matches = expected_policy_revision == state.policy_revision
            && expected_recovery_generation == state.generation
            && expected_account_restriction_revision == state.restriction_revision
            && operation.origin_recovery_generation == state.generation
            && operation.account_id == state.account
            && payment
                .signed
                .as_ref()
                .is_some_and(|signed| signed.digest == transaction_digest);
        let digest = command
            .binding_digest(&[0; 16])
            .map_err(|_| Error::InvalidArguments)?;
        if !context_matches {
            let mut candidate = state.clone();
            candidate.authority.request_bindings.push(RequestBinding {
                principal_id: [0; 16],
                effect_tag: EffectTag::AuthorizePaymentRelay,
                request_key: command.request_key(),
                request_format: command.request_format(),
                canonical_payload: command.payload().to_vec(),
                payload_digest: digest,
                result: BindingResult::Refused {
                    code: PublicErrorCode::StaleState,
                },
            });
            self.commit_payment_candidate(candidate, Some(now.utc()), entropy, publish)?;
            return Err(Error::RetainedRefusal(PublicErrorCode::StaleState));
        }
        if !owner_target(state, operation_id) {
            return Ok(pending());
        }
        let Some((expected, identity)) = ready else {
            return Ok(pending());
        };
        if !expected.is_owner()
            || expected.operation_id != operation_id
            || self
                .owner_candidate_current_at(expected, store.chain(), now)
                .is_err()
            || !frame_matches(state, payment, identity)
        {
            return Ok(pending());
        }
        let owner_capture = auth::capture_owner(self, owner)?;
        let context = self.capture_runtime_context_with(entropy)?;
        let state = &self.authority()?.state;
        let attempt_id = identity_id(state, entropy)?;
        let mut candidate = state.clone();
        candidate.authority.request_bindings.push(RequestBinding {
            principal_id: [0; 16],
            effect_tag: EffectTag::AuthorizePaymentRelay,
            request_key: command.request_key(),
            request_format: command.request_format(),
            canonical_payload: command.payload().to_vec(),
            payload_digest: digest,
            result: BindingResult::OwnerRelay {
                operation_id,
                attempt_id,
            },
        });
        let candidate = append_admission(candidate, expected, now, attempt_id, Some(digest))?;
        if !candidate.first_admission_fits(operation_id) {
            return Ok(pending());
        }
        let receipt = OwnerRelayReceipt {
            wallet_id: state.wallet_id,
            operation_id,
            attempt_id,
        };
        let original = expected
            .factual()
            .ok_or(Error::InvalidState)?
            .original
            .clone();
        self.commit_payment_candidate(candidate, Some(now.utc()), entropy, publish)?;
        // Owner admission deliberately preserves the last ORDINARY wait.
        Ok(OwnerRelayOutcome::Admitted {
            receipt,
            ticket: Box::new(AdmissionTicket {
                candidate: expected.clone(),
                attempt_id,
                original,
                deadline_utc: None,
                context,
                owner: Some(owner_capture),
                owner_binding_digest: Some(digest),
            }),
        })
    }

    pub(in crate::wallet) fn maintain_relay_wait(&mut self, now: Option<&Sample>) -> Result<()> {
        let unlocked = self.authority()?;
        let target = wait_target(&unlocked.state);
        let healthy = now.filter(|sample| sample.utc() >= unlocked.state.last_effect);
        let keep = target.zip(healthy).is_some_and(|((id, _, _), now)| {
            unlocked.relay_wait.as_ref().is_some_and(|wait| {
                wait.matches(&unlocked.state, id) && now.elapsed_since(&wait.accepted).is_some()
            })
        });
        if !keep {
            let next = target
                .zip(healthy)
                .map(|((operation_id, attempt_id, count), now)| RelayWait {
                    operation_id,
                    attempt_id,
                    count,
                    accepted: now.clone(),
                });
            self.unlocked.as_mut().ok_or(Error::Locked)?.relay_wait = next;
        }
        Ok(())
    }

    pub(in crate::wallet) fn retry_relay_candidate(
        &mut self,
        evidence: crate::synchronization::ReconciliationEvidence,
        store: &ChainStore,
        now: &Sample,
    ) -> Result<Option<RelayCandidate>> {
        self.maintain_relay_wait(Some(now))?;
        auth::validate_sources(self, store)?;
        let target = evidence.relay_target().cloned();
        let (started, terminal_tip, original) = evidence.into_parts();
        let Some(target) = target.filter(|target| self.relay_run_target_current(target)) else {
            return Ok(None);
        };
        let state = &self.authority()?.state;
        let Some((id, ordinary_attempt, count)) = wait_target(state) else {
            return Ok(None);
        };
        if target.operation_id != id
            || !self
                .authority()?
                .relay_wait
                .as_ref()
                .is_some_and(|wait| wait.due(state, id, &started))
            || original.elapsed_since(&started).is_none()
            || now.elapsed_since(&original).is_none()
            || state.scan.selected_tip != terminal_tip
        {
            return Ok(None);
        }
        let operation = state
            .authority
            .operations
            .iter()
            .find(|o| o.operation_id == id)
            .ok_or(Error::InvalidState)?;
        let OperationDetail::Payment(payment) = &operation.detail else {
            return Ok(None);
        };
        if payment.state != PaymentState::Uncertain
            || payment.policy_revision > state.policy_revision
            || payment.ordinary_eligibility_retired()
            || own_transaction_recorded(state, payment)
            || operation.account_id != state.account
            || operation.origin_recovery_generation != state.generation
        {
            return Ok(None);
        }
        let Some(current_generation) = state
            .authority
            .integrations
            .iter()
            .find(|i| i.integration_id == operation.origin_principal_id)
            .map(|i| i.credential_generation)
        else {
            return Ok(None);
        };
        let Some(grant) = state
            .authority
            .grants
            .iter()
            .find(|g| g.grant_id == operation.origin_principal_id)
            .cloned()
        else {
            return Ok(None);
        };
        let approval_binding_digest = match payment_authorization(
            state,
            operation,
            current_generation,
            state.policy_revision,
        ) {
            Ok(value) => value,
            Err(_) => return Ok(None),
        };
        let wait = self
            .authority()?
            .relay_wait
            .as_ref()
            .ok_or(Error::StaleState)?
            .accepted
            .clone();
        let candidate = RelayCandidate {
            wallet_id: state.wallet_id,
            account_id: state.account,
            profile: state.profile,
            recovery_generation: state.generation,
            operation_id: id,
            preview_digest: payment.preview_digest.ok_or(Error::InvalidState)?,
            signed_digest: payment.signed.as_ref().ok_or(Error::InvalidState)?.digest,
            origin_principal: operation.origin_principal_id,
            origin_generation: operation.origin_credential_generation,
            policy_revision: state.policy_revision,
            approval_binding_digest,
            purpose: RelayPurpose::Ordinary(Box::new(RetryScope {
                previous_ordinary_attempt: ordinary_attempt,
                previous_count: count,
                current_generation,
                grant,
                wait,
                factual: FactualScope { target, original },
            })),
        };
        match self.retry_current_at(&candidate, store.chain(), now) {
            Ok(()) => {
                let proposed =
                    admission_candidate(&self.authority()?.state, &candidate, now, [1; 16])?;
                Ok(proposed.first_admission_fits(id).then_some(candidate))
            }
            Err(Error::PaymentBlocked(_) | Error::StaleState | Error::AuthorityUnavailable) => {
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    /// Pure context binding. An actual new scan drops/replaces Proof; exact
    /// original Sample identity also rejects change/back within the same second.
    fn retry_scope_current(&self, retry: &RetryScope, admitted: bool) -> Result<()> {
        self.factual_scope_current(&retry.factual, admitted)?;
        let unlocked = self.authority()?;
        if !retry_authority_matches(&unlocked.state, retry)
            || (!admitted
                && unlocked.relay_wait.as_ref().is_none_or(|wait| {
                    wait.attempt_id != retry.previous_ordinary_attempt
                        || wait.count != retry.previous_count
                        || wait.accepted.elapsed_since(&retry.wait)
                            != Some((Duration::ZERO, Duration::ZERO))
                }))
        {
            return Err(Error::StaleState);
        }
        Ok(())
    }

    fn retry_current_at(
        &self,
        candidate: &RelayCandidate,
        chain: &Chain,
        now: &Sample,
    ) -> Result<()> {
        if !self.relay_candidate_is_current(candidate) {
            return Err(Error::StaleState);
        }
        let retry = candidate.retry().ok_or(Error::InvalidState)?;
        let state = &self.authority()?.state;
        if !self
            .authority()?
            .relay_wait
            .as_ref()
            .is_some_and(|wait| wait.due(state, candidate.operation_id, now))
        {
            return Err(Error::StaleState);
        }
        auth::validate_current_integration(
            state,
            candidate.origin_principal,
            retry.current_generation,
            now,
            16,
        )?;
        selected_inputs_current(state, candidate.operation_id, chain)?;
        if !self
            .scan_view_at(chain, Some(now), Some(candidate.operation_id))?
            .spend_ready
        {
            return Err(Error::PaymentBlocked(PublicErrorCode::StaleState));
        }
        Ok(())
    }

    pub(in crate::wallet) fn first_relay_candidate(
        &self,
        store: &ChainStore,
        now: &Sample,
    ) -> Result<Option<RelayCandidate>> {
        let Some(candidate) = candidate(&self.authority()?.state) else {
            return Ok(None);
        };
        match self.payment_current_with(store, candidate.operation_id, now) {
            Ok(()) => {
                // Identity bytes have fixed canonical width. This transient
                // sizing candidate is never published or returned as authority.
                let proposed =
                    admission_candidate(&self.authority()?.state, &candidate, now, [1; 16])?;
                Ok(proposed
                    .first_admission_fits(candidate.operation_id)
                    .then_some(candidate))
            }
            Err(Error::PaymentBlocked(_) | Error::StaleState | Error::AuthorityUnavailable) => {
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }
    /// Return only a private complete fixed peer frame, never a raw signed
    /// payload or arbitrary writer. Call before admission/final clock sampling.
    pub(in crate::wallet) fn prepare_relay_frame(
        &self,
        expected: &RelayCandidate,
    ) -> Result<TxFrame> {
        if !self.relay_candidate_is_current(expected) {
            return Err(Error::StaleState);
        }
        let state = &self.authority()?.state;
        let payment = scoped(state, expected)?;
        TxFrame::new(
            state.profile,
            &payment.signed.as_ref().ok_or(Error::InvalidState)?.bytes,
        )
        .map_err(|error| match error {
            crate::peer::AcquireError::ResourceLimit => Error::ResourceUnavailable,
            _ => Error::PaymentBlocked(PublicErrorCode::Internal),
        })
    }
    pub(in crate::wallet) fn admit_first_relay_with(
        &mut self,
        expected: &RelayCandidate,
        identity: &FrameIdentity,
        store: &ChainStore,
        now: &Sample,
        entropy: &mut dyn Entropy,
        publish: Publisher,
    ) -> Result<AdmissionTicket> {
        if expected.is_owner() {
            return Err(Error::AuthorityUnavailable);
        }
        self.maintain_expiry_with(now, entropy, publish)?;
        if !self.relay_candidate_is_current(expected) {
            return Err(Error::StaleState);
        }
        auth::validate_sources(self, store)?;
        let (original, deadline_utc) = if let Some(retry) = expected.retry() {
            self.retry_current_at(expected, store.chain(), now)?;
            (retry.factual.original.clone(), None)
        } else {
            self.payment_current_at(store.chain(), expected.operation_id, now)?;
            let original = self
                .authority()?
                .live_preparation
                .as_ref()
                .filter(|(id, _)| *id == expected.operation_id)
                .map(|(_, s)| s.clone())
                .ok_or(Error::StaleState)?;
            (
                original,
                Some(scoped(&self.authority()?.state, expected)?.preparation_expires_at_utc),
            )
        };
        let context = self.capture_runtime_context_with(entropy)?;
        let state = &self.authority()?.state;
        let payment = scoped(state, expected)?;
        if !frame_matches(state, payment, identity) {
            return Err(Error::StaleState);
        }
        let attempt_id = identity_id(state, entropy)?;
        let candidate = admission_candidate(state, expected, now, attempt_id)?;
        if !candidate.first_admission_fits(expected.operation_id) {
            return Err(Error::ResourceUnavailable);
        }
        let count = scoped(&candidate, expected)?.ordinary_admissions();
        self.commit_payment_candidate(candidate, Some(now.utc()), entropy, publish)?;
        self.unlocked.as_mut().ok_or(Error::Locked)?.relay_wait = Some(RelayWait {
            operation_id: expected.operation_id,
            attempt_id,
            count,
            accepted: now.clone(),
        });
        Ok(AdmissionTicket {
            candidate: expected.clone(),
            attempt_id,
            original,
            deadline_utc,
            context,
            owner: None,
            owner_binding_digest: None,
        })
    }
    /// The actual source barrier precedes the caller's final accepted sample.
    /// This check does no IO, hashing, derivation or frame construction.
    pub(in crate::wallet) fn check_relay_handoff_at(
        &self,
        ticket: &AdmissionTicket,
        identity: &FrameIdentity,
        chain: &Chain,
        now: &Sample,
        stage: RelayWriteStage,
    ) -> Result<()> {
        self.validate_runtime_context(&ticket.context)?;
        let state = &self.authority()?.state;
        let payment = scoped(state, &ticket.candidate)?;
        authorization_matches(state, &ticket.candidate)?;
        let attempt = payment
            .attempts
            .last()
            .filter(|a| a.attempt_id == ticket.attempt_id && attempt_matches(a, ticket))
            .ok_or(Error::StaleState)?;
        let expected_phase = match stage {
            RelayWriteStage::FirstByte => AttemptPhase::Admitted,
            RelayWriteStage::Continuation => AttemptPhase::HandedOff,
        };
        if payment.state != PaymentState::Submitting
            || attempt.phase != expected_phase
            || attempt.transport_outcome != TransportOutcome::Pending
            || !frame_matches(state, payment, identity)
        {
            return Err(Error::StaleState);
        }
        if stage == RelayWriteStage::FirstByte
            && ticket.deadline_utc.is_some_and(|deadline| {
                now.utc() >= deadline
                    || now
                        .elapsed_since(&ticket.original)
                        .is_none_or(|(_, mono)| mono >= Duration::from_secs(300))
            })
        {
            return Err(Error::StaleState);
        }
        if let Some(retry) = ticket.candidate.retry() {
            self.retry_scope_current(retry, true)?;
            if payment.ordinary_eligibility_retired()
                || own_transaction_recorded(state, payment)
                || payment.ordinary_admissions() != retry.previous_count + 1
                || payment
                    .attempts
                    .iter()
                    .filter(|a| a.kind == AttemptKind::Ordinary)
                    .nth(retry.previous_count as usize - 1)
                    .is_none_or(|a| a.attempt_id != retry.previous_ordinary_attempt)
                || attempt.authority.credential_generation != retry.current_generation
            {
                return Err(Error::StaleState);
            }
        }
        if ticket.candidate.is_owner() {
            auth::validate_owner_capture(
                self,
                ticket.owner.as_ref().ok_or(Error::StaleState)?,
                now,
            )?;
            self.factual_scope_current(ticket.candidate.factual().ok_or(Error::StaleState)?, true)?;
            if own_transaction_recorded(state, payment) {
                return Err(Error::StaleState);
            }
        } else {
            auth::validate_current_integration(
                state,
                attempt.authority.principal_id,
                attempt.authority.credential_generation,
                now,
                16,
            )?;
        }
        selected_inputs_current(state, ticket.candidate.operation_id, chain)?;
        if !self
            .scan_view_at(chain, Some(now), Some(ticket.candidate.operation_id))?
            .spend_ready
        {
            return Err(Error::PaymentBlocked(PublicErrorCode::StaleState));
        }
        Ok(())
    }
    /// Conservative progress/end recording needs no current grant or healthy
    /// clock. Exact matching attempt identity remains mandatory.
    pub(in crate::wallet) fn checkpoint_relay_with(
        &mut self,
        ticket: &AdmissionTicket,
        checkpoint: RelayCheckpoint,
        now: Option<&Sample>,
        entropy: &mut dyn Entropy,
        publish: Publisher,
    ) -> Result<()> {
        let state = &self.authority()?.state;
        let payment = scoped(state, &ticket.candidate)?;
        let attempt = payment
            .attempts
            .last()
            .filter(|attempt| {
                attempt.attempt_id == ticket.attempt_id && attempt_matches(attempt, ticket)
            })
            .ok_or(Error::StaleState)?;
        let (phase, outcome) = match checkpoint {
            RelayCheckpoint::HandedOff => (AttemptPhase::HandedOff, TransportOutcome::Pending),
            RelayCheckpoint::Ended(TransportOutcome::Pending) => {
                return Err(Error::InvalidArguments);
            }
            RelayCheckpoint::Ended(outcome) => (AttemptPhase::Ended, outcome),
        };
        if attempt.phase == phase && attempt.transport_outcome == outcome {
            return Ok(());
        }
        if (matches!(
            payment.state,
            PaymentState::Confirmed | PaymentState::Conflicted
        ) && phase == AttemptPhase::HandedOff)
            || attempt.phase == AttemptPhase::Ended
            || (attempt.phase == AttemptPhase::HandedOff
                && (phase != AttemptPhase::Ended || outcome == TransportOutcome::NoHandoffProven))
        {
            return Err(Error::StaleState);
        }
        let mut candidate = state.clone();
        let payment = detail_mut(&mut candidate, ticket.candidate.operation_id)?;
        let attempt = payment.attempts.last_mut().ok_or(Error::InvalidState)?;
        attempt.phase = phase;
        attempt.transport_outcome = outcome;
        if phase == AttemptPhase::Ended
            && !matches!(
                payment.state,
                PaymentState::Confirmed | PaymentState::Conflicted
            )
        {
            payment.state = PaymentState::Uncertain;
            payment.blocker = Some(super::confirmation::liability_blocker(payment));
        }
        self.commit_payment_candidate(candidate, now.map(Sample::utc), entropy, publish)
    }
    pub(in crate::wallet) fn fail_relay_preparation_with(
        &mut self,
        expected: &RelayCandidate,
        code: PublicErrorCode,
        now: Option<&Sample>,
        entropy: &mut dyn Entropy,
        publish: Publisher,
    ) -> Result<()> {
        if !matches!(expected.purpose, RelayPurpose::First)
            || !self.relay_candidate_is_current(expected)
        {
            return Ok(());
        }
        let mut candidate = self.authority()?.state.clone();
        close_active(
            &mut candidate,
            ClosureReason::FailedUnsubmitted,
            Some(BlockerCode::Error(code)),
        )?;
        self.commit_payment_candidate(candidate, now.map(Sample::utc), entropy, publish)
    }
}
fn admission_candidate(
    state: &State,
    expected: &RelayCandidate,
    now: &Sample,
    attempt_id: [u8; 16],
) -> Result<State> {
    if expected.is_owner() {
        return Err(Error::AuthorityUnavailable);
    }
    append_admission(state.clone(), expected, now, attempt_id, None)
}
fn append_admission(
    mut candidate: State,
    expected: &RelayCandidate,
    now: &Sample,
    attempt_id: [u8; 16],
    owner_binding_digest: Option<authority::Digest>,
) -> Result<State> {
    authorization_matches(&candidate, expected)?;
    let payment = detail_mut(&mut candidate, expected.operation_id)?;
    let number = payment
        .next_attempt_number()
        .map_err(|_| Error::ResourceUnavailable)?;
    let ordinary_next = payment
        .ordinary_admissions()
        .checked_add(if expected.is_owner() { 0 } else { 1 })
        .filter(|count| *count <= 3)
        .ok_or(Error::ResourceUnavailable)?;
    if !expected.is_owner() {
        match ordinary_next {
            1 => {
                now.utc()
                    .checked_add(30)
                    .ok_or(Error::ResourceUnavailable)?;
            }
            2 => {
                now.utc()
                    .checked_add(120)
                    .ok_or(Error::ResourceUnavailable)?;
            }
            _ => {}
        }
    }
    let (kind, principal_id, credential_generation, grant_id, approval_binding_digest) =
        if expected.is_owner() {
            if owner_binding_digest.is_none() {
                return Err(Error::InvalidState);
            }
            (AttemptKind::Owner, [0; 16], 1, None, None)
        } else {
            if owner_binding_digest.is_some() {
                return Err(Error::InvalidState);
            }
            (
                AttemptKind::Ordinary,
                expected.origin_principal,
                expected
                    .retry()
                    .map_or(expected.origin_generation, |r| r.current_generation),
                Some(expected.origin_principal),
                expected.approval_binding_digest,
            )
        };
    payment.attempts.push(Attempt {
        attempt_id,
        number,
        kind,
        owner_request_binding_digest: owner_binding_digest,
        signed_transaction_digest: expected.signed_digest,
        admitted_at_utc: now.utc(),
        authority: AttemptAuthority {
            principal_id,
            credential_generation,
            grant_id,
            policy_revision: expected.policy_revision,
            recovery_generation: expected.recovery_generation,
            approval_binding_digest,
        },
        phase: AttemptPhase::Admitted,
        transport_outcome: TransportOutcome::Pending,
    });
    payment.state = PaymentState::Submitting;
    payment.blocker = Some(BlockerCode::PendingReconciliation);
    candidate.last_effect = candidate.last_effect.max(now.utc());
    bump(&mut candidate)?;
    Ok(candidate)
}
fn identity_id(state: &State, entropy: &mut dyn Entropy) -> Result<[u8; 16]> {
    identity(entropy, |id| {
        [state.wallet_id, state.account, state.generation].contains(id)
        || state.allocations.iter().any(|allocation| allocation.id == *id)
        || state.authority.integrations.iter().any(|integration| integration.integration_id == *id)
        || state.authority.operations.iter().any(|operation| operation.operation_id == *id
            || matches!(&operation.detail, OperationDetail::Payment(payment) if payment.attempts.iter().any(|attempt| attempt.attempt_id == *id)))
    })
}

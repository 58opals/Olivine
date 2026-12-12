//! Crate-private actual-authority bridges. No state, key or permission is
//! exported to clients; the runtime retains real opaque SDK sessions.
use super::*;
use crate::{
    authority::{BindingResult, EffectTag, Payload},
    local_protocol::{Command, NormalizedEffect},
};

pub(crate) use super::auth::{ControlStamp, OwnerControl};

pub(crate) enum EffectResult {
    Operation {
        wallet_id: [u8; 16],
        operation_id: [u8; 16],
    },
    Credential(CredentialIssue),
    Acknowledged,
}

fn principal(actor: ReadSession<'_>) -> [u8; 16] {
    match actor {
        ReadSession::Owner(_) => [0; 16],
        ReadSession::Integration(session) => session.principal_id(),
    }
}

impl Wallet {
    /// The owning actor supplies its verified selected chain before startup's
    /// single normalization publication. Public unlock remains chain-agnostic.
    pub(crate) fn runtime_unlock(
        &mut self,
        phrase: &[u8],
        chain: Option<&crate::chain::Chain>,
        entropy: &mut dyn Entropy,
    ) -> Result<()> {
        self.unlock_with_chain(phrase, chain, entropy, ordinary_publish, |_| Ok(()))
    }

    pub(crate) fn runtime_unlock_local(
        &mut self,
        phrase: &[u8],
        chain: Option<&crate::chain::Chain>,
        entropy: &mut dyn Entropy,
    ) -> Result<()> {
        self.unlock_with_chain(phrase, chain, entropy, ordinary_publish, |state| {
            effect_time(system_clock(), state.last_effect).map(|_| ())
        })
    }

    /// Maintain only volatile elapsed evidence; this creates no spend authority.
    pub(crate) fn runtime_relay_wait(&mut self, sample: Option<&Sample>) -> Result<()> {
        self.maintain_relay_wait(sample)
    }

    pub(crate) fn runtime_payment_idle(&self) -> bool {
        self.authority()
            .is_ok_and(|unlocked| payments::active_id(&unlocked.state).is_none())
    }

    pub(crate) fn runtime_relay_run_target(
        &mut self,
        operation_id: Option<[u8; 16]>,
    ) -> Result<Option<payments::RelayRunTarget>> {
        self.relay_run_target(operation_id)
    }

    pub(crate) fn runtime_relay_run_target_current(
        &self,
        target: &payments::RelayRunTarget,
    ) -> bool {
        self.relay_run_target_current(target)
    }

    pub(crate) fn runtime_owner_relay_candidate(
        &mut self,
        evidence: crate::synchronization::ReconciliationEvidence,
        store: &ChainStore,
        sample: &Sample,
    ) -> Result<Option<payments::RelayCandidate>> {
        self.owner_relay_candidate(evidence, store, sample)
    }

    pub(crate) fn runtime_owner_relay(
        &mut self,
        owner: &OwnerSession,
        command: &Command,
        ready: Option<(
            &payments::RelayCandidate,
            &crate::peer::relay::FrameIdentity,
        )>,
        store: Option<&ChainStore>,
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
    ) -> Result<payments::OwnerRelayOutcome> {
        let normalized = command
            .normalized()
            .map_err(|_| Error::InvalidArguments)?
            .ok_or(Error::InvalidArguments)?;
        self.runtime_scope(
            ReadSession::Owner(owner),
            store,
            &normalized,
            sample,
            entropy,
        )?;
        self.owner_relay_with(
            owner,
            &normalized,
            ready,
            store,
            sample,
            entropy,
            ordinary_publish,
        )
    }

    pub(crate) fn runtime_owner_relay_result(
        &mut self,
        owner: &OwnerSession,
        store: Option<&ChainStore>,
        before: &ReadContext,
        receipt: payments::OwnerRelayReceipt,
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
    ) -> Result<ReadResponse> {
        let request = ReadRequest::GetOperation {
            wallet_id: receipt.wallet_id,
            selector: OperationSelector::ById(receipt.operation_id),
        };
        let response = self.runtime_read_finish(
            ReadSession::Owner(owner),
            store,
            before,
            &request,
            sample,
            entropy,
        )?;
        self.owner_relay_response(receipt, response)
    }

    pub(crate) fn runtime_retry_relay_candidate(
        &mut self,
        evidence: crate::synchronization::ReconciliationEvidence,
        store: &ChainStore,
        sample: &Sample,
    ) -> Result<Option<payments::RelayCandidate>> {
        self.retry_relay_candidate(evidence, store, sample)
    }

    pub(crate) fn runtime_relay_candidate(
        &self,
        store: &ChainStore,
        sample: &Sample,
    ) -> Result<Option<payments::RelayCandidate>> {
        self.first_relay_candidate(store, sample)
    }

    pub(crate) fn runtime_relay_candidate_current(
        &self,
        candidate: &payments::RelayCandidate,
    ) -> bool {
        self.relay_candidate_is_current(candidate)
    }

    pub(crate) fn runtime_relay_frame(
        &self,
        candidate: &payments::RelayCandidate,
    ) -> Result<crate::peer::relay::TxFrame> {
        self.prepare_relay_frame(candidate)
    }

    pub(crate) fn runtime_relay_admit(
        &mut self,
        candidate: &payments::RelayCandidate,
        identity: &crate::peer::relay::FrameIdentity,
        store: &ChainStore,
        sample: &Sample,
        entropy: &mut dyn Entropy,
    ) -> Result<payments::AdmissionTicket> {
        self.admit_first_relay_with(
            candidate,
            identity,
            store,
            sample,
            entropy,
            ordinary_publish,
        )
    }

    pub(crate) fn runtime_relay_guard(
        &self,
        ticket: &payments::AdmissionTicket,
        identity: &crate::peer::relay::FrameIdentity,
        chain: &crate::chain::Chain,
        sample: &Sample,
        stage: payments::RelayWriteStage,
    ) -> Result<()> {
        self.check_relay_handoff_at(ticket, identity, chain, sample, stage)
    }

    pub(crate) fn runtime_relay_checkpoint(
        &mut self,
        ticket: &payments::AdmissionTicket,
        checkpoint: payments::RelayCheckpoint,
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
    ) -> Result<()> {
        self.checkpoint_relay_with(ticket, checkpoint, sample, entropy, ordinary_publish)
    }

    pub(crate) fn runtime_relay_preparation_failed(
        &mut self,
        candidate: &payments::RelayCandidate,
        code: crate::authority::PublicErrorCode,
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
    ) -> Result<()> {
        self.fail_relay_preparation_with(candidate, code, sample, entropy, ordinary_publish)
    }

    pub(crate) fn runtime_prepare_start(
        &mut self,
        session: &IntegrationSession,
        request: PrepareRequest,
        store: &ChainStore,
        sample: &Sample,
        entropy: &mut dyn Entropy,
    ) -> Result<payments::PrepareAdmission> {
        self.prepare_start_with(session, request, store, sample, entropy, ordinary_publish)
    }

    pub(crate) fn runtime_prepare_finish(
        &mut self,
        session: &IntegrationSession,
        work: payments::PrepareWork,
        store: &ChainStore,
        sample: &Sample,
        entropy: &mut dyn Entropy,
    ) -> Result<[u8; 16]> {
        self.finish_prepare_with(session, work, store, sample, entropy, ordinary_publish)
    }

    pub(crate) fn runtime_submit_intent(
        &mut self,
        session: &IntegrationSession,
        request: OperationRequest,
        store: &ChainStore,
        sample: &Sample,
        entropy: &mut dyn Entropy,
    ) -> Result<[u8; 16]> {
        self.check_local_payment_target(session, &request)?;
        self.submit_intent_with(session, request, store, sample, entropy, ordinary_publish)
    }

    pub(crate) fn runtime_sign_ready_start(
        &self,
        store: &ChainStore,
        sample: &Sample,
    ) -> Result<Option<payments::SignWork>> {
        self.sign_ready_start(store, sample)
    }

    pub(crate) fn runtime_sign_ready_finish(
        &mut self,
        work: payments::SignWork,
        store: &ChainStore,
        sample: &Sample,
        entropy: &mut dyn Entropy,
    ) -> Result<()> {
        self.finish_sign_ready_with(work, store, sample, entropy, ordinary_publish)
    }

    pub(crate) fn runtime_cancel(
        &mut self,
        actor: ReadSession<'_>,
        request: OperationRequest,
        store: Option<&ChainStore>,
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
    ) -> Result<[u8; 16]> {
        if let ReadSession::Integration(session) = actor {
            self.check_local_payment_target(session, &request)?;
        }
        self.cancel_with(actor, request, store, sample, entropy, ordinary_publish)
    }

    fn check_local_payment_target(
        &self,
        session: &IntegrationSession,
        request: &OperationRequest,
    ) -> Result<()> {
        if !self.has_local_receive() {
            return Ok(());
        }
        let state = &self.authority()?.state;
        let operation = state
            .authority
            .find_operation(&request.operation_id)
            .filter(|operation| {
                operation.origin_principal_id == session.principal_id()
                    && operation.account_id == state.account
                    && operation.origin_recovery_generation == state.generation
                    && operation.origin_credential_generation == session.credential_generation()
                    && matches!(operation.detail, OperationDetail::Payment(_))
            })
            .ok_or(Error::AuthorityUnavailable)?;
        let prepared = state
            .authority
            .find_binding_by_digest(&operation.request_binding_digest)
            .ok_or(Error::AuthorityUnavailable)?;
        if request.wallet_id != state.wallet_id
            || prepared.effect_tag != EffectTag::Prepare
            || prepared.request_key[..16] != request.request_key[..16]
        {
            return Err(Error::AuthorityUnavailable);
        }
        Ok(())
    }

    pub(crate) fn runtime_cancel_guard(
        &self,
        actor: ReadSession<'_>,
        store: Option<&ChainStore>,
        sample: Option<&Sample>,
    ) -> Result<()> {
        auth::validate_cancellation(self, store, actor, sample)
    }

    pub(crate) fn runtime_cancel_time(
        &self,
        actor: ReadSession<'_>,
        sample: Option<&Sample>,
    ) -> Result<()> {
        auth::validate_cancellation_time(self, actor, sample)
    }

    pub(crate) fn runtime_profile(&self) -> Profile {
        self.profile
    }

    pub(crate) fn runtime_owner_commitment(&self) -> Result<[u8; 32]> {
        auth::runtime_commitment(self)
    }
    pub(crate) fn runtime_time_floor(&self) -> Option<u64> {
        self.unlocked
            .as_ref()
            .map(|unlocked| unlocked.state.last_effect)
    }

    pub(crate) fn runtime_control(
        &self,
        owner: &OwnerSession,
        control: OwnerControl,
    ) -> Result<()> {
        auth::validate_owner_control(self, owner, control)
    }

    pub(crate) fn runtime_control_stamp(&mut self, owner: &OwnerSession) -> Result<ControlStamp> {
        auth::control_stamp(self, owner)
    }

    pub(crate) fn runtime_check_control_stamp(
        &self,
        owner: &OwnerSession,
        stamp: &ControlStamp,
    ) -> Result<()> {
        auth::check_control_stamp(self, owner, stamp)
    }

    pub(crate) fn runtime_pending(
        &mut self,
        pending: &PendingChallenge,
        store: Option<&ChainStore>,
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
    ) -> Result<()> {
        auth::check_pending(self, pending, store, sample, entropy)
    }

    pub(crate) fn runtime_integration_challenge(
        &mut self,
        attempt: AuthAttempt,
        store: &ChainStore,
        hello: IntegrationHello,
        sample: &Sample,
        entropy: &mut dyn Entropy,
    ) -> Result<PendingChallenge> {
        self.integration_challenge_with(attempt, store, hello, sample, entropy, ordinary_publish)
    }

    pub(crate) fn runtime_owner_challenge(
        &mut self,
        attempt: AuthAttempt,
        nonce: [u8; 32],
        entropy: &mut dyn Entropy,
    ) -> Result<PendingChallenge> {
        self.owner_challenge_with(attempt, nonce, entropy)
    }

    pub(crate) fn runtime_authenticate_integration(
        &mut self,
        pending: PendingChallenge,
        proof: [u8; 32],
        store: &ChainStore,
        sample: &Sample,
        entropy: &mut dyn Entropy,
    ) -> Result<IntegrationSession> {
        self.authenticate_integration_with(pending, proof, store, sample, entropy, ordinary_publish)
    }

    pub(crate) fn runtime_session(
        &mut self,
        actor: ReadSession<'_>,
        store: Option<&ChainStore>,
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
    ) -> Result<()> {
        match actor {
            ReadSession::Owner(owner) => self.runtime_control(owner, OwnerControl::Status),
            ReadSession::Integration(session) => {
                let sample = sample.ok_or(Error::AuthorityUnavailable)?;
                self.maintain_expiry_with(sample, entropy, ordinary_publish)?;
                auth::validate_integration(
                    self,
                    store.ok_or(Error::AuthorityUnavailable)?,
                    session,
                    sample,
                    0,
                )
            }
        }
    }

    pub(crate) fn runtime_session_time(
        &self,
        actor: ReadSession<'_>,
        sample: Option<&Sample>,
    ) -> Result<()> {
        auth::current_session_time(self, actor, sample)
    }

    pub(crate) fn runtime_export_recovery(
        &mut self,
        actor: ReadSession<'_>,
        filename: &str,
        phrase: &[u8],
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
    ) -> Result<RecoveryReceipt> {
        let now = self.owner_effect_time(actor, sample)?;
        let ReadSession::Owner(owner) = actor else {
            return Err(Error::AuthorityUnavailable);
        };
        auth::validate_owner(self, owner)?;
        self.export_with(filename, phrase, Clock::Healthy(now), entropy)
    }

    /// Only memory and the latest accepted sample are consulted at the actual
    /// descriptor handoff. Export never inherits owner's inspection exemption.
    pub(crate) fn runtime_export_time(
        &self,
        actor: ReadSession<'_>,
        receipt: &RecoveryReceipt,
        sample: Option<&Sample>,
    ) -> Result<()> {
        self.owner_effect_time(actor, sample)?;
        if self.authority()?.state.sequence != receipt.source_sequence
            || self.disk_hash != receipt.source_snapshot_hash
        {
            return Err(Error::AuthorityUnavailable);
        }
        Ok(())
    }

    pub(crate) fn runtime_rotate_passphrase(
        &mut self,
        actor: ReadSession<'_>,
        phrase: &[u8],
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
    ) -> Result<(u64, [u8; 32])> {
        let now = self.owner_effect_time(actor, sample)?;
        let ReadSession::Owner(owner) = actor else {
            return Err(Error::AuthorityUnavailable);
        };
        auth::validate_owner(self, owner)?;
        self.rotate_with(phrase, Clock::Healthy(now), entropy, ordinary_publish)?;
        auth::validate_owner(self, owner)?;
        Ok((self.authority()?.state.sequence, self.disk_hash))
    }

    /// A successful rekey keeps sessions alive. Its acknowledgment instead
    /// remains bound to the exact committed encryption epoch and healthy time.
    pub(crate) fn runtime_rotation_time(
        &self,
        actor: ReadSession<'_>,
        sequence: u64,
        snapshot_hash: [u8; 32],
        sample: Option<&Sample>,
    ) -> Result<()> {
        self.owner_effect_time(actor, sample)?;
        if self.authority()?.state.sequence != sequence || self.disk_hash != snapshot_hash {
            return Err(Error::AuthorityUnavailable);
        }
        Ok(())
    }

    fn owner_effect_time(&self, actor: ReadSession<'_>, sample: Option<&Sample>) -> Result<u64> {
        if !matches!(actor, ReadSession::Owner(_)) {
            return Err(Error::AuthorityUnavailable);
        }
        auth::current_session_time(self, actor, sample)?;
        let sample = sample.ok_or(Error::ClockUnavailable)?;
        effect_time(
            Clock::Healthy(sample.utc()),
            self.authority()?.state.last_effect,
        )
    }
    pub(crate) fn runtime_pending_time(
        &self,
        pending: &PendingChallenge,
        sample: Option<&Sample>,
    ) -> Result<()> {
        auth::current_pending_time(self, pending, sample)
    }
    pub(crate) fn runtime_expiry_due(&self, sample: Option<&Sample>) -> bool {
        self.preparation_due(sample)
            || sample.is_some_and(|sample| {
                self.unlocked.as_ref().is_some_and(|unlocked| {
                    unlocked.state.authority.grants.iter().any(|grant| {
                        !grant.expired
                            && grant
                                .expires_at
                                .is_some_and(|expiry| expiry <= sample.utc())
                    })
                })
            })
    }
    pub(crate) fn runtime_expire(
        &mut self,
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
    ) -> Result<()> {
        match sample {
            Some(sample) => self.maintain_expiry_with(sample, entropy, ordinary_publish),
            None => self.maintain_preparation_with(None, entropy, ordinary_publish),
        }
    }
    pub(crate) fn runtime_read_time(
        &self,
        store: Option<&ChainStore>,
        context: &ReadContext,
        request: &ReadRequest,
        sample: Option<&Sample>,
    ) -> Result<()> {
        self.current_read_time(store, context, request, sample)
    }
    pub(crate) fn runtime_issue_time(
        &self,
        issue: &CredentialIssue,
        sample: Option<&Sample>,
    ) -> Result<()> {
        self.current_issue_time(issue, sample)
    }

    pub(crate) fn runtime_read_begin(
        &mut self,
        actor: ReadSession<'_>,
        store: Option<&ChainStore>,
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
    ) -> Result<ReadContext> {
        self.read_barrier_with(actor, store, sample, entropy, ordinary_publish)
    }

    pub(crate) fn runtime_read_finish(
        &mut self,
        actor: ReadSession<'_>,
        store: Option<&ChainStore>,
        before: &ReadContext,
        request: &ReadRequest,
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
    ) -> Result<ReadResponse> {
        let after = self.read_barrier_with(actor, store, sample, entropy, ordinary_publish)?;
        self.finish_read_context(actor, store, before, &after, request)
    }

    pub(crate) fn runtime_issue(
        &mut self,
        owner: &OwnerSession,
        issue: CredentialIssue,
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
    ) -> Result<CredentialIssue> {
        if let Some(sample) = sample {
            self.maintain_expiry_with(sample, entropy, ordinary_publish)?;
        }
        self.final_issue(owner, issue, sample)
    }

    fn runtime_scope(
        &mut self,
        actor: ReadSession<'_>,
        store: Option<&ChainStore>,
        normalized: &NormalizedEffect,
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
    ) -> Result<Payload> {
        let tag =
            EffectTag::try_from(normalized.effect_tag()).map_err(|_| Error::InvalidArguments)?;
        match actor {
            ReadSession::Owner(owner) => auth::validate_owner(self, owner)?,
            ReadSession::Integration(session) => {
                let capabilities = match tag {
                    EffectTag::Synchronize => 2,
                    EffectTag::Receive => 4,
                    EffectTag::Prepare => 8,
                    EffectTag::Submit => 16,
                    EffectTag::Cancel => 32,
                    _ => return Err(Error::AuthorityUnavailable),
                };
                let sample = sample.ok_or(Error::AuthorityUnavailable)?;
                self.maintain_expiry_with(sample, entropy, ordinary_publish)?;
                auth::validate_integration(
                    self,
                    store.ok_or(Error::AuthorityUnavailable)?,
                    session,
                    sample,
                    capabilities,
                )?;
            }
        }
        let state = &self.authority()?.state;
        if normalized.wallet_id() != state.wallet_id {
            return Err(Error::AuthorityUnavailable);
        }
        let payload = authority::parse_payload(tag, normalized.payload())
            .map_err(|_| Error::InvalidArguments)?;
        match &payload {
            Payload::Account {
                account_id,
                network,
            }
            | Payload::Prepare {
                account_id,
                network,
                ..
            }
            | Payload::Enroll {
                account_id,
                network,
                ..
            } if *account_id != state.account || *network != state.profile => {
                return Err(Error::AuthorityUnavailable);
            }
            _ => {}
        }
        Ok(payload)
    }

    pub(crate) fn runtime_check_effect_scope(
        &mut self,
        actor: ReadSession<'_>,
        command: &Command,
        store: Option<&ChainStore>,
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
    ) -> Result<()> {
        let normalized = command
            .normalized()
            .map_err(|_| Error::InvalidArguments)?
            .ok_or(Error::InvalidArguments)?;
        self.runtime_scope(actor, store, &normalized, sample, entropy)
            .map(|_| ())
    }

    pub(crate) fn runtime_effect(
        &mut self,
        actor: ReadSession<'_>,
        command: &Command,
        store: Option<&ChainStore>,
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
    ) -> Result<EffectResult> {
        let normalized = command
            .normalized()
            .map_err(|_| Error::InvalidArguments)?
            .ok_or(Error::InvalidArguments)?;
        self.runtime_scope(actor, store, &normalized, sample, entropy)?;
        match (actor, command) {
            (ReadSession::Owner(owner), Command::EnrollIntegration(command)) => self
                .enroll_integration_with(owner, *command, sample, entropy, ordinary_publish)
                .map(EffectResult::Credential),
            (ReadSession::Owner(owner), Command::RotateIntegration(command)) => self
                .rotate_integration_with(owner, *command, sample, entropy, ordinary_publish)
                .map(EffectResult::Credential),
            (ReadSession::Owner(owner), Command::RevokeIntegration(command)) => self
                .revoke_integration_with(owner, *command, sample, entropy, ordinary_publish)
                .map(|_| EffectResult::Acknowledged),
            (
                ReadSession::Owner(owner),
                Command::SetPaymentPolicy(_) | Command::EnableClientSpending(_),
            ) => self
                .policy_command_with(owner, &normalized, sample, entropy, ordinary_publish)
                .map(|_| EffectResult::Acknowledged),
            (ReadSession::Owner(owner), Command::EnableWallet(_)) => self
                .enable_command_with(owner, &normalized, sample, entropy, ordinary_publish)
                .map(|_| EffectResult::Acknowledged),
            (ReadSession::Owner(owner), Command::ActivateRecovery(restore)) => {
                auth::validate_sources(self, store.ok_or(Error::AuthorityUnavailable)?)?;
                self.activate_restore_with(
                    owner,
                    &normalized,
                    (restore.point, restore.instance),
                    sample,
                    entropy,
                    ordinary_publish,
                )
                .map(|_| EffectResult::Acknowledged)
            }
            (
                ReadSession::Owner(owner),
                Command::ApprovePayment(command) | Command::RejectPayment(command),
            ) => self
                .approval_command_with(owner, &normalized, sample, entropy, ordinary_publish)
                .map(|operation_id| EffectResult::Operation {
                    wallet_id: command.wallet_id,
                    operation_id,
                }),
            (ReadSession::Owner(_), Command::Receive(command)) => {
                let store = store.ok_or(Error::AuthorityUnavailable)?;
                auth::validate_sources(self, store)?;
                self.receive_principal_with(
                    EffectOrigin::Owner,
                    *command,
                    sample.map_or(Clock::Unavailable, |s| Clock::Healthy(s.utc())),
                    sample.map_or(ReceiveFreshness::Offline, |sample| {
                        ReceiveFreshness::Chain(store.chain(), sample)
                    }),
                    entropy,
                    ordinary_publish,
                )
                .map(|r| EffectResult::Operation {
                    wallet_id: command.wallet_id,
                    operation_id: r.operation_id,
                })
            }
            (ReadSession::Integration(session), Command::Receive(command)) => self
                .receive_authenticated_with(
                    session,
                    *command,
                    store.ok_or(Error::AuthorityUnavailable)?,
                    sample.ok_or(Error::AuthorityUnavailable)?,
                    entropy,
                    ordinary_publish,
                )
                .map(|r| EffectResult::Operation {
                    wallet_id: command.wallet_id,
                    operation_id: r.operation_id,
                }),
            (ReadSession::Owner(owner), Command::Synchronize(command)) => self
                .synchronize_owner_with(
                    owner,
                    *command,
                    store.ok_or(Error::AuthorityUnavailable)?,
                    sample,
                    entropy,
                    ordinary_publish,
                )
                .map(|r| EffectResult::Operation {
                    wallet_id: command.wallet_id,
                    operation_id: r.operation_id,
                }),
            (ReadSession::Integration(session), Command::Synchronize(command)) => self
                .synchronize_authenticated_with(
                    session,
                    *command,
                    store.ok_or(Error::AuthorityUnavailable)?,
                    sample.ok_or(Error::AuthorityUnavailable)?,
                    entropy,
                    ordinary_publish,
                )
                .map(|r| EffectResult::Operation {
                    wallet_id: command.wallet_id,
                    operation_id: r.operation_id,
                }),
            _ => Err(Error::InvalidArguments),
        }
    }

    /// Existing canonical receipt lookup is ahead of all NEW target/version
    /// rules. Only this initial dispatch may publish a definitive tombstone.
    pub(crate) fn runtime_unsupported(
        &mut self,
        actor: ReadSession<'_>,
        command: &Command,
        store: Option<&ChainStore>,
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
        admit_new: bool,
    ) -> Result<()> {
        let normalized = command
            .normalized()
            .map_err(|_| Error::InvalidArguments)?
            .ok_or(Error::InvalidArguments)?;
        let payload = self.runtime_scope(actor, store, &normalized, sample, entropy)?;
        let principal = principal(actor);
        let tag =
            EffectTag::try_from(normalized.effect_tag()).map_err(|_| Error::InvalidArguments)?;
        let state = &self.authority()?.state;
        if let Some(binding) =
            state
                .authority
                .find_binding(&principal, tag, &normalized.request_key())
        {
            if binding.canonical_payload != normalized.payload() {
                return Err(Error::RequestConflict);
            }
            return match binding.result {
                BindingResult::Refused { code } => Err(Error::RetainedRefusal(code)),
                _ => Err(Error::InvalidState),
            };
        }
        if !admit_new {
            return Err(Error::AuthorityUnavailable);
        }
        match payload {
            Payload::Prepare { .. } => {}
            Payload::Policy {
                expected_policy_revision,
                ..
            } if expected_policy_revision == state.policy_revision => {}
            Payload::Enable {
                expected_recovery_generation,
                ..
            } if expected_recovery_generation == state.generation => {}
            Payload::Policy { .. } | Payload::Enable { .. } => return Err(Error::StaleState),
            Payload::Operation { operation_id } => {
                visible_payment(state, actor, operation_id)?;
            }
            Payload::Approval {
                operation_id,
                expected_policy_revision,
                expected_recovery_generation,
                ..
            } => {
                if expected_policy_revision != state.policy_revision
                    || expected_recovery_generation != state.generation
                {
                    return Err(Error::StaleState);
                }
                visible_payment(state, actor, operation_id)?;
            }
            Payload::OwnerRelay {
                operation_id,
                expected_policy_revision,
                expected_recovery_generation,
                expected_account_restriction_revision,
                ..
            } => {
                if expected_policy_revision != state.policy_revision
                    || expected_recovery_generation != state.generation
                    || expected_account_restriction_revision != state.restriction_revision
                {
                    return Err(Error::StaleState);
                }
                visible_payment(state, actor, operation_id)?;
            }
            _ => return Err(Error::AuthorityUnavailable),
        }
        let now = effect_time(
            sample.map_or(Clock::Unavailable, |s| Clock::Healthy(s.utc())),
            state.last_effect,
        )?;
        let digest = normalized
            .binding_digest(&principal)
            .map_err(|_| Error::InvalidArguments)?;
        let mut authority = state.authority.clone();
        authority.request_bindings.push(RequestBinding {
            principal_id: principal,
            effect_tag: tag,
            request_key: normalized.request_key(),
            request_format: normalized.request_format(),
            canonical_payload: normalized.payload().to_vec(),
            payload_digest: digest,
            result: BindingResult::Refused {
                code: RefusalCode::UnsupportedData,
            },
        });
        self.commit_authority_candidate(authority, Some(now), entropy, ordinary_publish)?;
        Err(Error::RetainedRefusal(RefusalCode::UnsupportedData))
    }

    pub(crate) fn runtime_acknowledgment(
        &mut self,
        owner: &OwnerSession,
        command: &Command,
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
    ) -> Result<OwnerAcknowledged> {
        let normalized = command
            .normalized()
            .map_err(|_| Error::InvalidArguments)?
            .ok_or(Error::InvalidArguments)?;
        self.runtime_scope(
            ReadSession::Owner(owner),
            None,
            &normalized,
            sample,
            entropy,
        )?;
        let tag =
            EffectTag::try_from(normalized.effect_tag()).map_err(|_| Error::InvalidArguments)?;
        let state = &self.authority()?.state;
        let binding = state
            .authority
            .find_binding(&[0; 16], tag, &normalized.request_key())
            .ok_or(Error::AuthorityUnavailable)?;
        if binding.canonical_payload != normalized.payload() {
            return Err(Error::RequestConflict);
        }
        match binding.result {
            BindingResult::Acknowledged {
                target_id,
                resulting_revision: Some(resulting_revision),
            } if resulting_revision != 0
                && matches!(
                    (tag, target_id),
                    (EffectTag::RevokeIntegration, Some(_))
                        | (EffectTag::SetPaymentPolicy | EffectTag::EnableWallet, None)
                ) =>
            {
                Ok(OwnerAcknowledged {
                    target_id,
                    resulting_revision,
                })
            }
            BindingResult::Refused { code } => Err(Error::RetainedRefusal(code)),
            _ => Err(Error::InvalidState),
        }
    }
}

fn visible_payment(state: &State, actor: ReadSession<'_>, id: [u8; 16]) -> Result<()> {
    let operation = state
        .authority
        .find_operation(&id)
        .ok_or(Error::AuthorityUnavailable)?;
    if !matches!(operation.detail, OperationDetail::Payment(_))
        || matches!(actor, ReadSession::Integration(_))
            && operation.origin_principal_id != principal(actor)
    {
        return Err(Error::AuthorityUnavailable);
    }
    Ok(())
}

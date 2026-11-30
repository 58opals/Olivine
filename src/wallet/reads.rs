//! Authorized, immutable public projections with explicit disclosure barriers.
//!
//! Trusted dispatch uses read_barrier, project_read, and finish_read. The last
//! step rechecks the current authority and snapshot and evaluates freshness at
//! its new accepted sample. These library methods do not implement a wire
//! service or transfer authorization to their response/cursor bytes.

use super::*;
use crate::{
    authority::{
        BlockerCode, PaymentDetail, PaymentPreview, PaymentState, PublicErrorCode, SyncState,
    },
    json::{self, Limits, Value},
    local_protocol::PeerError,
    peer::observe::ConnectionFailure,
    runtime_clock::ClockMonitor,
    wallet_freshness::{Blocker as FreshnessBlocker, Evaluation},
};

const PAGE_SIZE: usize = 40;

mod incoming;

#[derive(Clone, Copy, Debug)]
pub enum ReadSession<'a> {
    Owner(&'a OwnerSession),
    Integration(&'a IntegrationSession),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EffectKind {
    SynchronizeAccount,
    CreateReceiveRequest,
    PreparePayment,
    SubmitPayment,
    CancelOperation,
}
impl EffectKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SynchronizeAccount => "synchronize_account",
            Self::CreateReceiveRequest => "create_receive_request",
            Self::PreparePayment => "prepare_payment",
            Self::SubmitPayment => "submit_payment",
            Self::CancelOperation => "cancel_operation",
        }
    }
    fn tag(self) -> EffectTag {
        match self {
            Self::SynchronizeAccount => EffectTag::Synchronize,
            Self::CreateReceiveRequest => EffectTag::Receive,
            Self::PreparePayment => EffectTag::Prepare,
            Self::SubmitPayment => EffectTag::Submit,
            Self::CancelOperation => EffectTag::Cancel,
        }
    }
    fn capability(self) -> u32 {
        match self {
            Self::SynchronizeAccount => 2,
            Self::CreateReceiveRequest => 4,
            Self::PreparePayment => 8,
            Self::SubmitPayment => 16,
            Self::CancelOperation => 32,
        }
    }
}
impl TryFrom<&str> for EffectKind {
    type Error = Error;
    fn try_from(value: &str) -> Result<Self> {
        match value {
            "synchronize_account" => Ok(Self::SynchronizeAccount),
            "create_receive_request" => Ok(Self::CreateReceiveRequest),
            "prepare_payment" => Ok(Self::PreparePayment),
            "submit_payment" => Ok(Self::SubmitPayment),
            "cancel_operation" => Ok(Self::CancelOperation),
            _ => Err(Error::InvalidArguments),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OperationSelector {
    ById([u8; 16]),
    ByRequest {
        effect_kind: EffectKind,
        request_key: [u8; 32],
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReadRequest {
    ListWallets,
    ListAccounts {
        wallet_id: [u8; 16],
    },
    GetBalance {
        wallet_id: [u8; 16],
        account_id: [u8; 16],
    },
    ListTransactions {
        wallet_id: [u8; 16],
        account_id: [u8; 16],
        cursor: Option<String>,
    },
    ListUtxos {
        wallet_id: [u8; 16],
        account_id: [u8; 16],
        cursor: Option<String>,
    },
    ListIncomingPayments {
        wallet_id: [u8; 16],
        account_id: [u8; 16],
        receive_operation_id: Option<[u8; 16]>,
        cursor: Option<[u8; 41]>,
    },
    GetSyncStatus {
        wallet_id: [u8; 16],
        account_id: [u8; 16],
    },
    GetOperation {
        wallet_id: [u8; 16],
        selector: OperationSelector,
    },
    FundingAddress {
        wallet_id: [u8; 16],
        account_id: [u8; 16],
        operation_id: [u8; 16],
    },
    FirstFundingAddress {
        wallet_id: [u8; 16],
        account_id: [u8; 16],
    },
    GetWordsReceiveOperation {
        wallet_id: [u8; 16],
        operation_id: [u8; 16],
    },
    ListPayments {
        wallet_id: [u8; 16],
        cursor: Option<String>,
    },
    GetPaymentRelayContext {
        wallet_id: [u8; 16],
        operation_id: [u8; 16],
    },
    ListIntegrations {
        wallet_id: [u8; 16],
    },
    GetRecoveryStatus {
        wallet_id: [u8; 16],
    },
    GetAllocationFrontiers {
        wallet_id: [u8; 16],
    },
    VerifyRecoveredReceiveAddress {
        wallet_id: [u8; 16],
        account_id: [u8; 16],
        child_index: u32,
        expected_address: String,
    },
    GetPaymentPolicy {
        wallet_id: [u8; 16],
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Actor {
    Owner,
    Integration([u8; 16], u64),
}
impl ReadSession<'_> {
    fn actor(self) -> Actor {
        match self {
            Self::Owner(_) => Actor::Owner,
            Self::Integration(session) => {
                Actor::Integration(session.principal_id(), session.credential_generation())
            }
        }
    }
    fn principal(self) -> [u8; 16] {
        match self {
            Self::Owner(_) => [0; 16],
            Self::Integration(session) => session.principal_id(),
        }
    }
}

/// Opaque evidence for one accepted snapshot, not a reusable authority token.
pub struct ReadContext {
    sample: Option<Sample>,
    sequence: u64,
    runtime: RuntimeContext,
    actor: Actor,
}
impl fmt::Debug for ReadContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ReadContext(..)")
    }
}

/// A closed projection and its typed request, retained for final reprojection.
pub struct ReadResponse {
    request: ReadRequest,
    data: Value,
}
impl fmt::Debug for ReadResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ReadResponse(..)")
    }
}
impl ReadResponse {
    pub(crate) fn into_data(self) -> crate::json::Value {
        self.data
    }

    pub fn to_json(&self) -> Result<Vec<u8>> {
        json::encode(
            &object([("ok", Value::Bool(true)), ("data", self.data.clone())]),
            Limits::WIRE,
        )
        .map_err(|_| Error::ResourceUnavailable)
    }

    pub fn from_sync_operation(wallet_id: [u8; 16], view: SyncOperationView) -> Self {
        let request = ReadRequest::GetOperation {
            wallet_id,
            selector: OperationSelector::ById(view.operation_id),
        };
        Self {
            request,
            data: object([("operation", sync_json(&view))]),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncOperationView {
    pub operation_id: [u8; 16],
    pub account_id: [u8; 16],
    pub network: Profile,
    pub request_key: [u8; 32],
    pub state: SyncState,
    pub requested_from: Option<ChainPoint>,
    pub target_tip: Option<ChainPoint>,
    pub completed_tip: Option<ChainPoint>,
    pub blocker: Option<BlockerCode>,
}

pub(super) fn sync_operation_view(
    state: &State,
    operation: &Operation,
) -> Result<SyncOperationView> {
    let binding = state
        .authority
        .request_bindings
        .iter()
        .find(|binding| binding.payload_digest == operation.request_binding_digest)
        .ok_or(Error::InvalidState)?;
    let OperationDetail::Synchronize {
        state: sync_state,
        requested_from,
        target_tip,
        completed_tip,
        blocker,
    } = operation.detail
    else {
        return Err(Error::UnsupportedData);
    };
    if binding.effect_tag != EffectTag::Synchronize
        || binding.result
            != (BindingResult::Operation {
                operation_id: operation.operation_id,
            })
    {
        return Err(Error::InvalidState);
    }
    Ok(SyncOperationView {
        operation_id: operation.operation_id,
        account_id: operation.account_id,
        network: state.profile,
        request_key: binding.request_key,
        state: sync_state,
        requested_from,
        target_tip,
        completed_tip,
        blocker,
    })
}

impl Wallet {
    /// Receipt-only cancellation disclosure, including the safety path with no
    /// healthy UTC. This never executes/retries cancellation or requires read.
    pub(crate) fn cancellation_response(
        &self,
        actor: ReadSession<'_>,
        command: &OperationRequest,
        store: Option<&ChainStore>,
        sample: Option<&Sample>,
    ) -> Result<ReadResponse> {
        auth::validate_cancellation(self, store, actor, sample)?;
        let state = &self.authority()?.state;
        check_scope(state, &command.wallet_id, None)?;
        let binding = state
            .authority
            .find_binding(&actor.principal(), EffectTag::Cancel, &command.request_key)
            .ok_or(Error::AuthorityUnavailable)?;
        if binding.canonical_payload.as_slice() != command.operation_id.as_slice() {
            return Err(Error::RequestConflict);
        }
        let id = match binding.result {
            BindingResult::Operation { operation_id } => operation_id,
            BindingResult::Refused { code } => return Err(Error::RetainedRefusal(code)),
            _ => return Err(Error::InvalidState),
        };
        let operation = state
            .authority
            .operations
            .iter()
            .find(|operation| operation.operation_id == id)
            .ok_or(Error::InvalidState)?;
        if id != command.operation_id
            || matches!(actor, ReadSession::Integration(_))
                && operation.origin_principal_id != actor.principal()
        {
            return Err(Error::AuthorityUnavailable);
        }
        let OperationDetail::Payment(detail) = &operation.detail else {
            return Err(Error::AuthorityUnavailable);
        };
        Ok(ReadResponse {
            request: ReadRequest::GetOperation {
                wallet_id: command.wallet_id,
                selector: OperationSelector::ByRequest {
                    effect_kind: EffectKind::CancelOperation,
                    request_key: command.request_key,
                },
            },
            data: object([(
                "operation",
                payment_json(state, operation, detail, detail.blocker)?,
            )]),
        })
    }

    /// Explicit serialized maintenance/admission. Pure projectors never call it.
    /// A missing header store permits only owner metadata/operation inspection;
    /// account views and every integration read require a current store.
    pub fn read_barrier(
        &mut self,
        session: ReadSession<'_>,
        store: Option<&ChainStore>,
        monitor: Option<&mut ClockMonitor>,
    ) -> Result<ReadContext> {
        let sample = match monitor {
            Some(monitor) => monitor
                .sample(
                    self.effect_floor()
                        .map_err(|_| Error::AuthorityUnavailable)?,
                )
                .ok(),
            None => None,
        };
        self.read_barrier_with(
            session,
            store,
            sample.as_ref(),
            &mut OsEntropy,
            Directory::publish,
        )
    }

    pub(super) fn read_barrier_with(
        &mut self,
        session: ReadSession<'_>,
        store: Option<&ChainStore>,
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
        publish: Publisher,
    ) -> Result<ReadContext> {
        match session {
            ReadSession::Owner(owner) => auth::validate_owner(self, owner)?,
            ReadSession::Integration(_) => {
                auth::validate_sources(self, store.ok_or(Error::AuthorityUnavailable)?)?
            }
        }
        if let Some(sample) = sample {
            self.maintain_expiry_with(sample, entropy, publish)
                .map_err(authority_maintenance_error)?;
        }
        validate_session(self, session, store, sample, 0)?;
        let runtime = self.capture_runtime_context_with(entropy)?;
        Ok(ReadContext {
            sample: sample.cloned(),
            sequence: self.authority()?.state.sequence,
            runtime,
            actor: session.actor(),
        })
    }

    /// Immutable projection at the accepted barrier evidence. This does not
    /// refresh the clock, publish expiry, repair selection or synchronize.
    pub fn project_read(
        &self,
        session: ReadSession<'_>,
        store: Option<&ChainStore>,
        context: &ReadContext,
        request: &ReadRequest,
    ) -> Result<ReadResponse> {
        self.check_read_context(session, store, context)?;
        let unlocked = self.authority()?;
        let state = &unlocked.state;
        let data = match request {
            ReadRequest::GetOperation {
                wallet_id,
                selector,
            } => {
                check_scope(state, wallet_id, None)?;
                operation_json(self, session, store, context, selector, false)?
            }
            ReadRequest::FundingAddress {
                wallet_id,
                account_id,
                operation_id,
            } => {
                check_scope(state, wallet_id, Some(account_id))?;
                let store = store.ok_or(Error::AuthorityUnavailable)?;
                self.funding_address(session, store, context, *operation_id)?
            }
            ReadRequest::FirstFundingAddress {
                wallet_id,
                account_id,
            } => {
                let ReadSession::Integration(_) = session else {
                    return Err(Error::AuthorityUnavailable);
                };
                check_scope(state, wallet_id, Some(account_id))?;
                let store = store.ok_or(Error::AuthorityUnavailable)?;
                validate_session(self, session, Some(store), context.sample.as_ref(), 4)?;
                match incoming::first_receive_request(state, session) {
                    Some(operation_id) => {
                        self.funding_address(session, store, context, operation_id)?
                    }
                    None => crate::funding::FundingStatus::default().reply(
                        state.profile,
                        None,
                        Err("receiveRequestUnavailable"),
                    ),
                }
            }
            ReadRequest::GetWordsReceiveOperation {
                wallet_id,
                operation_id,
            } => {
                owner_only(session)?;
                check_scope(state, wallet_id, None)?;
                if state.restricted || !matches!(state.seed, crate::bip32::Seed::Words(_)) {
                    return Err(Error::AuthorityUnavailable);
                }
                operation_json(
                    self,
                    session,
                    store,
                    context,
                    &OperationSelector::ById(*operation_id),
                    true,
                )?
            }
            ReadRequest::ListPayments { wallet_id, cursor } => {
                owner_only(session)?;
                check_scope(state, wallet_id, None)?;
                super::payment_attention::payments_json(state, cursor.as_deref())?
            }
            ReadRequest::GetPaymentRelayContext {
                wallet_id,
                operation_id,
            } => {
                owner_only(session)?;
                check_scope(state, wallet_id, None)?;
                payment_relay_context(state, operation_id)?
            }
            ReadRequest::ListIntegrations { wallet_id } => {
                owner_only(session)?;
                check_scope(state, wallet_id, None)?;
                integrations_json(state)?
            }
            ReadRequest::GetRecoveryStatus { wallet_id } => {
                owner_only(session)?;
                check_scope(state, wallet_id, None)?;
                recovery_json(state)
            }
            ReadRequest::GetAllocationFrontiers { wallet_id } => {
                owner_only(session)?;
                check_scope(state, wallet_id, None)?;
                let info = self.info()?;
                object([
                    ("wallet_id", hex(&info.wallet_id)),
                    ("account_id", hex(&info.account_id)),
                    ("network", network(info.profile)),
                    ("receive_next", uint(info.receive_next.into())),
                    ("change_next", uint(info.change_next.into())),
                    ("discovery_complete", Value::Bool(info.discovery_complete)),
                ])
            }
            ReadRequest::VerifyRecoveredReceiveAddress {
                wallet_id,
                account_id,
                child_index,
                expected_address,
            } => {
                owner_only(session)?;
                check_scope(state, wallet_id, Some(account_id))?;
                if !state.restricted || state.authority_complete || !state.discovery_complete {
                    return Err(Error::AuthorityUnavailable);
                }
                let address = super::match_saved_receive_address(
                    &state.seed,
                    state.profile,
                    state.receive_next,
                    *child_index,
                    expected_address,
                )?;
                object([
                    ("wallet_id", hex(wallet_id)),
                    ("account_id", hex(account_id)),
                    ("network", network(state.profile)),
                    ("child_index", uint(u64::from(*child_index))),
                    ("address", string(&address)),
                ])
            }
            ReadRequest::GetPaymentPolicy { wallet_id } => {
                owner_only(session)?;
                check_scope(state, wallet_id, None)?;
                object([
                    ("wallet_id", hex(wallet_id)),
                    ("policy", string(state.default_policy.as_str())),
                    ("policy_revision", uint(state.policy_revision)),
                ])
            }
            _ => {
                validate_session(self, session, store, context.sample.as_ref(), 1)?;
                let store = store.ok_or(Error::AuthorityUnavailable)?;
                if matches!(session, ReadSession::Owner(_)) {
                    auth::validate_sources(self, store)?;
                }
                let evaluation = evaluate(self, store, context)?;
                match request {
                    ReadRequest::ListWallets => object([(
                        "wallets",
                        Value::Array(vec![account_json(state, &evaluation, true)]),
                    )]),
                    ReadRequest::ListAccounts { wallet_id } => {
                        check_scope(state, wallet_id, None)?;
                        object([(
                            "accounts",
                            Value::Array(vec![account_json(state, &evaluation, false)]),
                        )])
                    }
                    ReadRequest::GetBalance {
                        wallet_id,
                        account_id,
                    } => {
                        check_scope(state, wallet_id, Some(account_id))?;
                        balance_json(state, &evaluation, matches!(session, ReadSession::Owner(_)))?
                    }
                    ReadRequest::ListTransactions {
                        wallet_id,
                        account_id,
                        cursor,
                    } => {
                        check_scope(state, wallet_id, Some(account_id))?;
                        transactions_json(state, &evaluation, cursor.as_deref())?
                    }
                    ReadRequest::ListUtxos {
                        wallet_id,
                        account_id,
                        cursor,
                    } => {
                        check_scope(state, wallet_id, Some(account_id))?;
                        utxos_json(state, &evaluation, cursor.as_deref())?
                    }
                    ReadRequest::ListIncomingPayments {
                        wallet_id,
                        account_id,
                        receive_operation_id,
                        cursor,
                    } => {
                        check_scope(state, wallet_id, Some(account_id))?;
                        incoming::payments(
                            self,
                            state,
                            store.chain(),
                            session,
                            &context.runtime,
                            *receive_operation_id,
                            *cursor,
                        )?
                    }
                    ReadRequest::GetSyncStatus {
                        wallet_id,
                        account_id,
                    } => {
                        check_scope(state, wallet_id, Some(account_id))?;
                        identity_view(state, &evaluation, self.sync_peer_error()?)
                    }
                    _ => unreachable!("owner/operation requests handled above"),
                }
            }
        };
        Ok(ReadResponse {
            request: request.clone(),
            data,
        })
    }

    fn sync_peer_error(&self) -> Result<Option<PeerError>> {
        let unlocked = self.authority()?;
        Ok(match unlocked.receive_confirmed_source {
            Some(status) => status.failure,
            None => unlocked
                .receive_peer_status
                .connection_failure()
                .map(|reason| match reason {
                    ConnectionFailure::NetworkUnreachable => PeerError::NetworkUnreachable,
                    ConnectionFailure::ConnectionRefused => PeerError::NativeConnectionRefused,
                }),
        })
    }

    fn funding_address(
        &self,
        session: ReadSession<'_>,
        store: &ChainStore,
        context: &ReadContext,
        operation_id: [u8; 16],
    ) -> Result<Value> {
        use crate::{backup_handoff, funding::FundingStatus, local_protocol::FundingSync};
        const PAYMENT_CAPABILITIES: u32 = 1 | 4 | 8 | 16 | 32;
        if !matches!(session, ReadSession::Integration(_)) {
            return Err(Error::AuthorityUnavailable);
        }
        let state = &self.authority()?.state;
        let profile = state.profile;
        let operation = operation_json(
            self,
            session,
            Some(store),
            context,
            &OperationSelector::ById(operation_id),
            false,
        )?;
        let address_hash = backup_handoff::operation_address_from_reply(
            &object([("data", operation)]),
            profile,
            state.account,
            operation_id,
        )
        .map_err(|_| Error::AuthorityUnavailable)?;

        let sample = context.sample.as_ref();
        let evaluation = evaluate(self, store, context)?;
        let status = FundingStatus {
            grant: Some(
                validate_session(self, session, Some(store), sample, PAYMENT_CAPABILITIES).is_ok(),
            ),
            monitor: Some(incoming::monitor(self, state, store.chain())?),
            sync: Some(FundingSync {
                selected: (state.scan.selected_tip.height, state.scan.selected_tip.hash),
                scanned: state.scan.scan_tip.map(|point| (point.height, point.hash)),
                complete: state.scan.complete(),
                spend_ready: evaluation.spend_ready,
                spend_blocker: evaluation.blocker,
                peer_error: self.sync_peer_error()?,
            }),
        };
        let address = status.check(profile).and_then(|()| {
            backup_handoff::verify_retained_funding_evidence(
                &self.directory.path,
                profile,
                state.wallet_id,
                state.account,
                state.generation,
                operation_id,
                address_hash,
            )
            .map_err(|_| "ownerEvidenceUnverified")?;
            Ok(crate::cashaddr::encode(
                crate::wallet_state::address_network(profile),
                &address_hash,
            ))
        });
        Ok(status.reply(profile, Some(operation_id), address))
    }

    /// Final disclosure rechecks authority/time and reprojects the typed request.
    pub fn finish_read(
        &mut self,
        session: ReadSession<'_>,
        store: Option<&ChainStore>,
        monitor: Option<&mut ClockMonitor>,
        context: &ReadContext,
        response: ReadResponse,
    ) -> Result<ReadResponse> {
        let sample = match monitor {
            Some(monitor) => monitor
                .sample(
                    self.effect_floor()
                        .map_err(|_| Error::AuthorityUnavailable)?,
                )
                .ok(),
            None => None,
        };
        self.finish_read_with(
            session,
            store,
            (context, response),
            sample.as_ref(),
            &mut OsEntropy,
            Directory::publish,
        )
    }

    pub(super) fn finish_read_with(
        &mut self,
        session: ReadSession<'_>,
        store: Option<&ChainStore>,
        prior: (&ReadContext, ReadResponse),
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
        publish: Publisher,
    ) -> Result<ReadResponse> {
        let current = self.read_barrier_with(session, store, sample, entropy, publish)?;
        self.finish_read_context(session, store, prior.0, &current, &prior.1.request)
    }

    /// Complete trusted SDK dispatch, including a final barrier for errors that
    /// can disclose a retained result. A later wire adapter must preserve this
    /// ordering at its actual response handoff.
    pub fn read(
        &mut self,
        session: ReadSession<'_>,
        store: Option<&ChainStore>,
        mut monitor: Option<&mut ClockMonitor>,
        request: &ReadRequest,
    ) -> Result<ReadResponse> {
        let before = self.read_barrier(session, store, monitor.as_deref_mut())?;
        let projected = self.project_read(session, store, &before, request);
        if let Ok(response) = projected {
            return self.finish_read(session, store, monitor, &before, response);
        }
        let after = self.read_barrier(session, store, monitor)?;
        self.finish_read_context(session, store, &before, &after, request)
    }

    pub(super) fn finish_read_context(
        &self,
        session: ReadSession<'_>,
        store: Option<&ChainStore>,
        before: &ReadContext,
        after: &ReadContext,
        request: &ReadRequest,
    ) -> Result<ReadResponse> {
        self.validate_runtime_context(&before.runtime)?;
        if before.actor != after.actor || before.sequence != after.sequence {
            return Err(Error::StaleState);
        }
        self.project_read(session, store, after, request)
    }

    pub(super) fn current_read_time(
        &self,
        store: Option<&ChainStore>,
        context: &ReadContext,
        request: &ReadRequest,
        sample: Option<&Sample>,
    ) -> Result<()> {
        if let ReadRequest::GetOperation { selector, .. } = request {
            let state = &self.authority()?.state;
            let id = match selector {
                OperationSelector::ById(id) => Some(*id),
                OperationSelector::ByRequest {
                    effect_kind,
                    request_key,
                } => {
                    let principal = match context.actor {
                        Actor::Owner => [0; 16],
                        Actor::Integration(id, _) => id,
                    };
                    state
                        .authority
                        .find_binding(&principal, effect_kind.tag(), request_key)
                        .and_then(|binding| match binding.result {
                            BindingResult::Operation { operation_id } => Some(operation_id),
                            _ => None,
                        })
                }
            };
            if let Some(operation) = state
                .authority
                .operations
                .iter()
                .find(|op| Some(op.operation_id) == id)
                && let OperationDetail::Payment(detail) = &operation.detail
                && detail.state == PaymentState::Ready
                && ready_blocker(
                    self,
                    store,
                    operation.operation_id,
                    detail,
                    context.sample.as_ref(),
                )? != ready_blocker(self, store, operation.operation_id, detail, sample)?
            {
                return Err(Error::StaleState);
            }
            return Ok(());
        }
        // These historical/owner projections contain no live View. Their
        // current source, identity and method scope were checked by reprojection.
        if matches!(
            request,
            ReadRequest::ListIntegrations { .. }
                | ReadRequest::GetRecoveryStatus { .. }
                | ReadRequest::GetWordsReceiveOperation { .. }
                | ReadRequest::GetAllocationFrontiers { .. }
                | ReadRequest::VerifyRecoveredReceiveAddress { .. }
                | ReadRequest::GetPaymentPolicy { .. }
                | ReadRequest::ListPayments { .. }
                | ReadRequest::GetPaymentRelayContext { .. }
        ) {
            return Ok(());
        }
        let store = store.ok_or(Error::AuthorityUnavailable)?;
        let current = ReadContext {
            sample: sample.cloned(),
            sequence: context.sequence,
            runtime: context.runtime.clone(),
            actor: context.actor,
        };
        if evaluate(self, store, context)? != evaluate(self, store, &current)? {
            return Err(Error::StaleState);
        }
        Ok(())
    }

    fn check_read_context(
        &self,
        session: ReadSession<'_>,
        store: Option<&ChainStore>,
        context: &ReadContext,
    ) -> Result<()> {
        self.validate_runtime_context(&context.runtime)?;
        if context.actor != session.actor() {
            return Err(Error::AuthorityUnavailable);
        }
        validate_session(self, session, store, context.sample.as_ref(), 0)?;
        if self.authority()?.state.sequence != context.sequence {
            return Err(Error::StaleState);
        }
        Ok(())
    }
}

fn validate_session(
    wallet: &Wallet,
    session: ReadSession<'_>,
    store: Option<&ChainStore>,
    sample: Option<&Sample>,
    capability: u32,
) -> Result<()> {
    match session {
        ReadSession::Owner(session) => auth::validate_owner(wallet, session),
        ReadSession::Integration(session) => auth::validate_integration(
            wallet,
            store.ok_or(Error::AuthorityUnavailable)?,
            session,
            sample.ok_or(Error::AuthorityUnavailable)?,
            capability,
        ),
    }
}
fn owner_only(session: ReadSession<'_>) -> Result<()> {
    match session {
        ReadSession::Owner(_) => Ok(()),
        ReadSession::Integration(_) => Err(Error::AuthorityUnavailable),
    }
}
fn check_scope(state: &State, wallet: &[u8; 16], account: Option<&[u8; 16]>) -> Result<()> {
    if state.wallet_id != *wallet || account.is_some_and(|account| *account != state.account) {
        return Err(Error::AuthorityUnavailable);
    }
    Ok(())
}
fn evaluate(wallet: &Wallet, store: &ChainStore, context: &ReadContext) -> Result<Evaluation> {
    let unlocked = wallet.authority()?;
    let state = &unlocked.state;
    let eligible = if state.scan.complete() {
        state.scan.totals().map_err(Error::from)?.eligible_plain_sat
    } else {
        0
    };
    let facts = freshness_context(state, eligible, unlocked.watch_cache.as_ref());
    Ok(match context.sample.as_ref() {
        Some(sample) => {
            wallet_freshness::evaluate_at(store.chain(), facts, unlocked.proof.as_ref(), sample)
        }
        None => {
            wallet_freshness::evaluate_unavailable(store.chain(), facts, unlocked.proof.as_ref())
        }
    })
}

fn operation_json(
    wallet: &Wallet,
    session: ReadSession<'_>,
    store: Option<&ChainStore>,
    context: &ReadContext,
    selector: &OperationSelector,
    words_only: bool,
) -> Result<Value> {
    let state = &wallet.authority()?.state;
    let mut requested_capability = None;
    let operation = match selector {
        OperationSelector::ById(id) => state
            .authority
            .operations
            .iter()
            .find(|operation| operation.operation_id == *id)
            .ok_or(Error::AuthorityUnavailable)?,
        OperationSelector::ByRequest {
            effect_kind,
            request_key,
        } => {
            requested_capability = Some(effect_kind.capability());
            validate_session(
                wallet,
                session,
                store,
                context.sample.as_ref(),
                effect_kind.capability(),
            )?;
            let binding =
                state
                    .authority
                    .find_binding(&session.principal(), effect_kind.tag(), request_key);
            if let Some(RequestBinding {
                result: BindingResult::Refused { code },
                ..
            }) = binding
            {
                return Err(Error::RetainedRefusal(*code));
            }
            let Some(RequestBinding {
                result: BindingResult::Operation { operation_id },
                ..
            }) = binding
            else {
                return Err(Error::AuthorityUnavailable);
            };
            state
                .authority
                .operations
                .iter()
                .find(|operation| operation.operation_id == *operation_id)
                .ok_or(Error::InvalidState)?
        }
    };
    if matches!(session, ReadSession::Integration(_))
        && operation.origin_principal_id != session.principal()
    {
        return Err(Error::AuthorityUnavailable);
    }
    if words_only && !matches!(operation.detail, OperationDetail::Receive { .. }) {
        return Err(Error::AuthorityUnavailable);
    }
    let capability = requested_capability.unwrap_or(match operation.detail {
        OperationDetail::Receive { .. } => 4,
        OperationDetail::Synchronize { .. } => 2,
        OperationDetail::Payment(_) => 8,
    });
    validate_session(wallet, session, store, context.sample.as_ref(), capability)?;
    let value = match &operation.detail {
        OperationDetail::Payment(detail) => {
            let blocker = if detail.state == PaymentState::Ready {
                ready_blocker(
                    wallet,
                    store,
                    operation.operation_id,
                    detail,
                    context.sample.as_ref(),
                )?
            } else {
                detail.blocker
            };
            payment_json(state, operation, detail, blocker)?
        }
        OperationDetail::Synchronize { .. } => sync_json(&sync_operation_view(state, operation)?),
        OperationDetail::Receive { allocation_id, .. } => {
            let allocation = state
                .allocations
                .iter()
                .find(|allocation| allocation.id == *allocation_id)
                .ok_or(Error::InvalidState)?;
            let receive = projection(state, allocation)?;
            let value = object([
                ("operation_id", hex(&receive.operation_id)),
                ("kind", string("receive")),
                ("account_id", hex(&state.account)),
                ("network", network(state.profile)),
                ("request_key", hex(&receive.request_key)),
                ("state", string("published")),
                ("address", string(&receive.address)),
                ("script_hex", hex(&receive.script)),
                ("allocation_id", hex(&receive.allocation_id)),
            ]);
            if words_only {
                return Ok(object([
                    ("operation", value),
                    (
                        "recovery_words_child_index",
                        uint(u64::from(allocation.index)),
                    ),
                ]));
            }
            value
        }
    };
    Ok(object([("operation", value)]))
}
/// All sources and disclosure authority have already been checked by the
/// owning read barrier. Keep this final-time derivation free of filesystem IO.
fn ready_blocker(
    wallet: &Wallet,
    store: Option<&ChainStore>,
    id: [u8; 16],
    detail: &PaymentDetail,
    sample: Option<&Sample>,
) -> Result<Option<BlockerCode>> {
    match (store, sample) {
        (Some(store), Some(sample)) => match wallet.payment_current_at(store.chain(), id, sample) {
            Ok(()) => Ok(detail.blocker),
            Err(Error::PaymentBlocked(code)) => Ok(Some(BlockerCode::Error(code))),
            Err(Error::ClockUnavailable | Error::ClockBackwards) => {
                Ok(Some(BlockerCode::Error(PublicErrorCode::ClockUncertain)))
            }
            Err(Error::StaleState | Error::AuthorityUnavailable) => {
                Ok(Some(BlockerCode::Error(PublicErrorCode::StaleState)))
            }
            Err(error) => Err(error),
        },
        (_, None) => Ok(Some(BlockerCode::Error(PublicErrorCode::ClockUncertain))),
        (None, _) => Ok(Some(BlockerCode::Error(PublicErrorCode::StaleState))),
    }
}
fn displayed_txid(mut txid: [u8; 32]) -> Value {
    txid.reverse();
    hex(&txid)
}

fn payment_relay_context(state: &State, operation_id: &[u8; 16]) -> Result<Value> {
    let operation = state
        .authority
        .operations
        .iter()
        .find(|operation| operation.operation_id == *operation_id)
        .ok_or(Error::AuthorityUnavailable)?;
    let OperationDetail::Payment(payment) = &operation.detail else {
        return Err(Error::AuthorityUnavailable);
    };
    if !payment.liability_held() {
        return Err(Error::AuthorityUnavailable);
    }
    let signed = payment.signed.as_ref().ok_or(Error::InvalidState)?;
    let attempt = payment.attempts.last().ok_or(Error::InvalidState)?;
    Ok(object([
        ("wallet_id", hex(&state.wallet_id)),
        ("operation_id", hex(operation_id)),
        ("network", network(state.profile)),
        ("txid", displayed_txid(signed.txid)),
        ("transaction_digest", hex(&signed.digest)),
        (
            "last_attempt",
            object([
                ("attempt_id", hex(&attempt.attempt_id)),
                ("number", uint(attempt.number.into())),
                ("kind", string(attempt.kind.as_str())),
                ("phase", string(attempt.phase.as_str())),
                (
                    "transport_outcome",
                    string(attempt.transport_outcome.as_str()),
                ),
            ]),
        ),
        ("expected_policy_revision", uint(state.policy_revision)),
        ("expected_recovery_generation", hex(&state.generation)),
        (
            "expected_account_restriction_revision",
            uint(state.restriction_revision),
        ),
    ]))
}

fn payment_json(
    state: &State,
    operation: &Operation,
    detail: &PaymentDetail,
    blocker: Option<BlockerCode>,
) -> Result<Value> {
    let binding = state
        .authority
        .request_bindings
        .iter()
        .find(|binding| binding.payload_digest == operation.request_binding_digest)
        .ok_or(Error::InvalidState)?;
    if binding.effect_tag != EffectTag::Prepare
        || binding.principal_id != operation.origin_principal_id
        || binding.result
            != (BindingResult::Operation {
                operation_id: operation.operation_id,
            })
    {
        return Err(Error::InvalidState);
    }
    Ok(object([
        ("operation_id", hex(&operation.operation_id)),
        ("kind", string("payment")),
        ("account_id", hex(&operation.account_id)),
        ("network", network(state.profile)),
        ("request_key", hex(&binding.request_key)),
        ("state", string(detail.state.as_str())),
        (
            "closure_reason",
            optional_string(detail.closure_reason.map(|reason| reason.as_str())),
        ),
        (
            "preview",
            detail
                .preview
                .as_ref()
                .map_or(Value::Null, |preview| public_preview(preview)),
        ),
        (
            "preview_digest",
            detail
                .preview_digest
                .as_ref()
                .map_or(Value::Null, |digest| hex(digest)),
        ),
        (
            "txid",
            detail
                .signed
                .as_ref()
                .map_or(Value::Null, |signed| displayed_txid(signed.txid)),
        ),
        (
            "ordinary_admissions",
            uint(u64::from(detail.ordinary_admissions())),
        ),
        (
            "owner_admissions",
            uint(u64::from(detail.owner_admissions())),
        ),
        (
            "next_ordinary_relay_at_utc",
            detail
                .next_ordinary_relay_at_utc()
                .map_err(|_| Error::InvalidState)?
                .map(uint)
                .unwrap_or(Value::Null),
        ),
        ("liability_held", Value::Bool(detail.liability_held())),
        ("blocker", optional_string(blocker.map(BlockerCode::as_str))),
    ]))
}

impl Wallet {
    /// The ordinary read boundary already checked the current owner and exact
    /// snapshot. Append only the immutable consumed identity to its freshly
    /// projected operation; the operation still uses the original Prepare key.
    pub(super) fn owner_relay_response(
        &self,
        receipt: payments::OwnerRelayReceipt,
        mut response: ReadResponse,
    ) -> Result<ReadResponse> {
        let state = &self.authority()?.state;
        if state.wallet_id != receipt.wallet_id
            || !matches!(&response.request,
                ReadRequest::GetOperation { wallet_id, selector: OperationSelector::ById(id) }
                    if *wallet_id == receipt.wallet_id && *id == receipt.operation_id)
        {
            return Err(Error::AuthorityUnavailable);
        }
        let operation = state
            .authority
            .operations
            .iter()
            .find(|operation| operation.operation_id == receipt.operation_id)
            .ok_or(Error::AuthorityUnavailable)?;
        let OperationDetail::Payment(payment) = &operation.detail else {
            return Err(Error::AuthorityUnavailable);
        };
        let attempt = payment
            .attempts
            .iter()
            .find(|attempt| {
                attempt.attempt_id == receipt.attempt_id
                    && attempt.kind == authority::AttemptKind::Owner
            })
            .ok_or(Error::InvalidState)?;
        let digest = attempt
            .owner_request_binding_digest
            .ok_or(Error::InvalidState)?;
        if !state.authority.request_bindings.iter().any(|binding| {
            binding.payload_digest == digest
                && binding.principal_id == [0; 16]
                && binding.effect_tag == EffectTag::AuthorizePaymentRelay
                && binding.result
                    == (BindingResult::OwnerRelay {
                        operation_id: receipt.operation_id,
                        attempt_id: receipt.attempt_id,
                    })
        }) {
            return Err(Error::InvalidState);
        }
        let Value::Object(fields) = &mut response.data else {
            return Err(Error::InvalidState);
        };
        fields.push(("attempt_id".into(), hex(&receipt.attempt_id)));
        Ok(response)
    }
}

fn public_preview(preview: &PaymentPreview) -> Value {
    let inputs = preview
        .inputs
        .iter()
        .map(|input| {
            object([
                (
                    "outpoint",
                    object([
                        ("txid", hex(&input.outpoint.txid)),
                        ("index", uint(u64::from(input.outpoint.index))),
                    ]),
                ),
                ("amount_sat", uint(input.amount_sat)),
                ("script_hex", hex(&input.script)),
                ("creation_point", optional_point(Some(input.creation_point))),
                ("coinbase", Value::Bool(input.coinbase)),
            ])
        })
        .collect();
    let change = preview.change.as_ref().map_or(Value::Null, |change| {
        object([
            ("script_hex", hex(&change.script)),
            ("amount_sat", uint(change.amount_sat)),
        ])
    });
    object([
        ("wallet_id", hex(&preview.wallet_id)),
        ("account_id", hex(&preview.account_id)),
        ("operation_id", hex(&preview.operation_id)),
        ("network", network(preview.network)),
        ("origin_principal_id", hex(&preview.origin_principal_id)),
        (
            "origin_credential_generation",
            uint(preview.origin_credential_generation),
        ),
        ("recovery_generation", hex(&preview.recovery_generation)),
        ("recipient", string(&preview.recipient)),
        ("recipient_script_hex", hex(&preview.recipient_script)),
        ("amount_sat", uint(preview.amount_sat)),
        ("inputs", Value::Array(inputs)),
        ("change", change),
        ("fee_sat", uint(preview.fee_sat)),
        ("serialized_size", uint(u64::from(preview.serialized_size))),
        ("target_fee_rate_sat_per_byte", uint(1u64)),
        ("created_at_utc", uint(preview.created_at_utc)),
        ("expires_at_utc", uint(preview.expires_at_utc)),
        ("policy_revision", uint(preview.policy_revision)),
    ])
}

fn sync_json(view: &SyncOperationView) -> Value {
    object([
        ("operation_id", hex(&view.operation_id)),
        ("kind", string("synchronize")),
        ("account_id", hex(&view.account_id)),
        ("network", network(view.network)),
        ("request_key", hex(&view.request_key)),
        ("state", string(view.state.as_str())),
        ("requested_from", optional_point(view.requested_from)),
        ("target_tip", optional_point(view.target_tip)),
        ("completed_tip", optional_point(view.completed_tip)),
        (
            "blocker",
            optional_string(view.blocker.map(BlockerCode::as_str)),
        ),
    ])
}

fn view_json(state: &State, evaluation: &Evaluation) -> Value {
    object([
        (
            "selected_tip",
            optional_point(Some(state.scan.selected_tip)),
        ),
        ("scan_tip", optional_point(state.scan.scan_tip)),
        (
            "observed_at_utc",
            optional_uint(state.observation.as_ref().map(|row| row.observed_utc)),
        ),
        ("scan_complete", Value::Bool(state.scan.complete())),
        ("spend_ready", Value::Bool(evaluation.spend_ready)),
        (
            "blocker",
            optional_string(evaluation.blocker.map(FreshnessBlocker::as_str)),
        ),
    ])
}
fn identity_view(state: &State, evaluation: &Evaluation, peer_error: Option<PeerError>) -> Value {
    let mut fields = vec![
        ("wallet_id".into(), hex(&state.wallet_id)),
        ("account_id".into(), hex(&state.account)),
        ("network".into(), network(state.profile)),
        ("view".into(), view_json(state, evaluation)),
    ];
    if let Some(error) = peer_error {
        fields.push(("peer_error".into(), string(error.as_str())));
    }
    Value::Object(fields)
}
fn account_json(state: &State, evaluation: &Evaluation, wallet: bool) -> Value {
    object([
        ("wallet_id", hex(&state.wallet_id)),
        (
            "account_id",
            if wallet {
                Value::Null
            } else {
                hex(&state.account)
            },
        ),
        ("network", network(state.profile)),
        ("policy", string(state.default_policy.as_str())),
        ("view", view_json(state, evaluation)),
    ])
}
fn balance_json(state: &State, evaluation: &Evaluation, owner: bool) -> Result<Value> {
    let limited = state.recovery_scan_is_limited();
    let scanned_totals = if state.scan.complete() && (state.discovery_complete || limited) {
        Some(state.scan.totals().map_err(Error::from)?)
    } else {
        None
    };
    let totals = scanned_totals.filter(|_| !limited);
    let spendable = totals.and_then(|totals| {
        if payments::active_id(state).is_some() {
            Some(0)
        } else {
            (evaluation.spend_ready
                || evaluation.blocker == Some(FreshnessBlocker::InsufficientFunds))
            .then_some(totals.eligible_plain_sat)
        }
    });
    let reserved = if totals.is_some() {
        Some(payments::reserved_sat(state)?)
    } else {
        None
    };
    let mut fields = vec![
        ("wallet_id", hex(&state.wallet_id)),
        ("account_id", hex(&state.account)),
        ("network", network(state.profile)),
        ("view", view_json(state, evaluation)),
        (
            "confirmed_sat",
            optional_uint(totals.map(|row| row.confirmed_sat)),
        ),
        (
            "immature_sat",
            optional_uint(totals.map(|row| row.immature_sat)),
        ),
        ("reserved_sat", optional_uint(reserved)),
        ("spendable_sat", optional_uint(spendable)),
        (
            "unsupported_token_sat",
            optional_uint(totals.map(|row| row.unsupported_token_sat)),
        ),
        (
            "unsupported_token_output_count",
            optional_uint(totals.map(|row| u64::from(row.unsupported_token_output_count))),
        ),
    ];
    if limited && owner {
        fields.push((
            "recovery_scan",
            object([
                (
                    "first_block",
                    optional_point(state.scan.first(state.profile)),
                ),
                (
                    "receive_end_exclusive",
                    uint(state.receive_watch_end().into()),
                ),
                (
                    "change_end_exclusive",
                    uint(state.change_watch_end().into()),
                ),
                (
                    "confirmed_in_range_sat",
                    optional_uint(scanned_totals.map(|row| row.confirmed_sat)),
                ),
            ]),
        ));
    }
    Ok(Value::Object(
        fields
            .into_iter()
            .map(|(name, value)| (name.into(), value))
            .collect(),
    ))
}
fn confirmations(state: &State, creation: ChainPoint) -> Result<u64> {
    state
        .scan
        .selected_tip
        .height
        .checked_sub(creation.height)
        .and_then(|difference| difference.checked_add(1))
        .map(u64::from)
        .ok_or(Error::InvalidState)
}
fn transactions_json(
    state: &State,
    evaluation: &Evaluation,
    cursor: Option<&str>,
) -> Result<Value> {
    let mut rows: Vec<_> = state.scan.transaction_history.iter().collect();
    rows.sort_by_key(|row| (std::cmp::Reverse(row.chain_point.height), row.txid));
    let start = page_start(state, 1, rows.len(), cursor)?;
    let end = start.saturating_add(PAGE_SIZE).min(rows.len());
    let mut values = Vec::with_capacity(end - start);
    for row in &rows[start..end] {
        let mut displayed = row.txid;
        displayed.reverse();
        values.push(object([
            ("txid", hex(&displayed)),
            ("chain_point", optional_point(Some(row.chain_point))),
            (
                "confirmations",
                uint(confirmations(state, row.chain_point)?),
            ),
            ("incoming_sat", uint(row.incoming_sat)),
            ("outgoing_sat", uint(row.outgoing_sat)),
            ("fee_sat", optional_uint(row.fee_sat)),
        ]));
    }
    Ok(object([
        ("wallet_id", hex(&state.wallet_id)),
        ("account_id", hex(&state.account)),
        ("network", network(state.profile)),
        ("view", view_json(state, evaluation)),
        ("transactions", Value::Array(values)),
        ("next_cursor", next_cursor(state, 1, end, rows.len())?),
    ]))
}
fn utxos_json(state: &State, evaluation: &Evaluation, cursor: Option<&str>) -> Result<Value> {
    let mut rows: Vec<_> = state
        .scan
        .utxos
        .iter()
        .filter(|row| row.asset_kind == crate::transaction::AssetKind::PlainBch)
        .collect();
    rows.sort_by_key(|row| row.outpoint);
    let start = page_start(state, 2, rows.len(), cursor)?;
    let end = start.saturating_add(PAGE_SIZE).min(rows.len());
    let mut values = Vec::with_capacity(end - start);
    for row in &rows[start..end] {
        let confirmations = confirmations(state, row.creation_point)?;
        values.push(object([
            (
                "outpoint",
                object([
                    ("txid", hex(&row.outpoint.txid)),
                    ("index", uint(u64::from(row.outpoint.index))),
                ]),
            ),
            ("amount_sat", uint(row.amount_sat)),
            ("script_hex", hex(&row.script)),
            ("creation_point", optional_point(Some(row.creation_point))),
            ("confirmations", uint(confirmations)),
            ("coinbase", Value::Bool(row.coinbase)),
            (
                "mature",
                Value::Bool(!row.coinbase || state.scan.coinbase_mature(row.creation_point.height)),
            ),
            (
                "reserved",
                Value::Bool(payments::reserved_outpoint(state, &row.outpoint).is_some()),
            ),
        ]));
    }
    Ok(object([
        ("wallet_id", hex(&state.wallet_id)),
        ("account_id", hex(&state.account)),
        ("network", network(state.profile)),
        ("view", view_json(state, evaluation)),
        ("utxos", Value::Array(values)),
        ("next_cursor", next_cursor(state, 2, end, rows.len())?),
    ]))
}
pub(super) fn page_start(
    state: &State,
    collection: u8,
    length: usize,
    cursor: Option<&str>,
) -> Result<usize> {
    let Some(cursor) = cursor else { return Ok(0) };
    let bytes = wallet_state::unhex::<45>(cursor).map_err(|_| Error::InvalidArguments)?;
    if bytes[..16] != state.wallet_id
        || bytes[16..32] != state.account
        || bytes[32] != collection
        || bytes[33..41] != state.sequence.to_le_bytes()
    {
        return Err(Error::StaleCursor);
    }
    let offset = u32::from_le_bytes(bytes[41..45].try_into().expect("fixed cursor width")) as usize;
    if offset >= length {
        return Err(Error::StaleCursor);
    }
    Ok(offset)
}
pub(super) fn next_cursor(
    state: &State,
    collection: u8,
    offset: usize,
    length: usize,
) -> Result<Value> {
    if offset == length {
        return Ok(Value::Null);
    }
    let offset = u32::try_from(offset).map_err(|_| Error::ResourceUnavailable)?;
    let mut bytes = [0; 45];
    bytes[..16].copy_from_slice(&state.wallet_id);
    bytes[16..32].copy_from_slice(&state.account);
    bytes[32] = collection;
    bytes[33..41].copy_from_slice(&state.sequence.to_le_bytes());
    bytes[41..].copy_from_slice(&offset.to_le_bytes());
    Ok(hex(&bytes))
}
fn integrations_json(state: &State) -> Result<Value> {
    const CAPABILITIES: [(&str, u32); 6] = [
        ("read", 1),
        ("synchronize", 2),
        ("receive", 4),
        ("prepare", 8),
        ("submit", 16),
        ("cancel", 32),
    ];
    let mut integrations: Vec<_> = state.authority.integrations.iter().collect();
    integrations.sort_by_key(|row| row.integration_id);
    let mut values = Vec::with_capacity(integrations.len());
    for integration in integrations {
        let grant = state
            .authority
            .grants
            .iter()
            .find(|row| row.integration_id == integration.integration_id)
            .ok_or(Error::InvalidState)?;
        values.push(object([
            ("integration_id", hex(&integration.integration_id)),
            ("grant_id", hex(&grant.grant_id)),
            (
                "credential_generation",
                uint(integration.credential_generation),
            ),
            ("account_id", hex(&grant.account_id)),
            ("network", network(grant.network)),
            (
                "capabilities",
                Value::Array(
                    CAPABILITIES
                        .iter()
                        .filter(|(_, bit)| grant.capabilities & bit != 0)
                        .map(|(name, _)| string(name))
                        .collect(),
                ),
            ),
            ("expires_at", optional_uint(grant.expires_at)),
            ("expired", Value::Bool(grant.expired)),
            ("revoked", Value::Bool(grant.revoked)),
        ]));
    }
    Ok(object([("integrations", Value::Array(values))]))
}
/// The existing recovery DATA projection, without snapshot or authority access.
/// Both live reads and decoded owner replies use its single canonical emitter.
pub(crate) struct RecoveryProjection {
    pub(crate) wallet_id: [u8; 16],
    pub(crate) account_id: [u8; 16],
    pub(crate) profile: Profile,
    pub(crate) restricted: bool,
    pub(crate) authority_complete: bool,
    pub(crate) discovery_complete: bool,
    pub(crate) generation: [u8; 16],
    pub(crate) liability_ids: Vec<[u8; 16]>,
    pub(crate) checkpoint: Option<CheckpointProjection>,
}
#[derive(Clone, Copy)]
pub(crate) struct CheckpointProjection {
    pub(crate) point: [u8; 32],
    pub(crate) instance: [u8; 16],
    pub(crate) activated: bool,
}
impl RecoveryProjection {
    fn from_state(state: &State) -> Self {
        Self {
            wallet_id: state.wallet_id,
            account_id: state.account,
            profile: state.profile,
            restricted: state.restricted,
            authority_complete: state.authority_complete,
            discovery_complete: state.discovery_complete,
            generation: state.generation,
            liability_ids: super::payments::liability_ids(state),
            checkpoint: state.restore.as_ref().map(|restore| CheckpointProjection {
                point: restore.point,
                instance: restore.instance,
                activated: restore.activation.is_some(),
            }),
        }
    }

    pub(crate) fn blocker(&self) -> Option<&'static str> {
        if !self.authority_complete || !self.discovery_complete {
            Some(PublicErrorCode::RecoveryRequired.as_str())
        } else if self.restricted {
            Some(PublicErrorCode::AccountRestricted.as_str())
        } else {
            None
        }
    }

    fn base_value(&self) -> Value {
        object([
            ("wallet_id", hex(&self.wallet_id)),
            ("account_id", hex(&self.account_id)),
            ("network", network(self.profile)),
            (
                "recovery_state",
                string(if self.restricted {
                    "restricted"
                } else {
                    "enabled"
                }),
            ),
            (
                "authority_history_complete",
                Value::Bool(self.authority_complete),
            ),
            ("discovery_complete", Value::Bool(self.discovery_complete)),
            ("recovery_generation", hex(&self.generation)),
            (
                "liability_operation_ids",
                Value::Array(self.liability_ids.iter().map(|id| hex(id)).collect()),
            ),
            ("blocker", optional_string(self.blocker())),
        ])
    }

    pub(crate) fn value(&self) -> Value {
        let mut value = self.base_value();
        if let Some(checkpoint) = self.checkpoint
            && let Value::Object(fields) = &mut value
        {
            fields.push((
                "checkpoint".into(),
                object([
                    ("point", hex(&checkpoint.point)),
                    ("instance", hex(&checkpoint.instance)),
                    ("activated", Value::Bool(checkpoint.activated)),
                ]),
            ));
        }
        value
    }

    fn preimage(&self) -> Result<Vec<u8>> {
        let data = json::encode(&self.base_value(), Limits::WIRE)
            .map_err(|_| Error::ResourceUnavailable)?;
        let length = u32::try_from(data.len()).map_err(|_| Error::ResourceUnavailable)?;
        let mut preimage = b"OLIVINE-RECOVERY-STATE-V1\0".to_vec();
        preimage.extend(length.to_le_bytes());
        preimage.extend(data);
        Ok(preimage)
    }

    pub(crate) fn base_commitment(&self) -> Result<[u8; 32]> {
        Ok(crate::hash::sha256(&self.preimage()?))
    }

    pub(crate) fn commitment(&self) -> Result<[u8; 32]> {
        let base = self.base_commitment()?;
        Ok(self.checkpoint.map_or(base, |checkpoint| {
            wallet_state::RestoreContext::bind_point(&checkpoint.point, &checkpoint.instance, base)
        }))
    }
}

pub(super) fn recovery_base_commitment(state: &State) -> Result<[u8; 32]> {
    RecoveryProjection::from_state(state).base_commitment()
}

pub(super) fn recovery_commitment(state: &State) -> Result<[u8; 32]> {
    RecoveryProjection::from_state(state).commitment()
}

fn recovery_json(state: &State) -> Value {
    RecoveryProjection::from_state(state).value()
}
pub(super) fn object<const N: usize>(fields: [(&str, Value); N]) -> Value {
    Value::Object(
        fields
            .into_iter()
            .map(|(key, value)| (key.into(), value))
            .collect(),
    )
}
pub(super) fn string(value: &str) -> Value {
    Value::String(value.into())
}
fn uint(value: u64) -> Value {
    Value::String(value.to_string())
}
pub(super) fn optional_uint(value: Option<u64>) -> Value {
    value.map_or(Value::Null, uint)
}
fn optional_string(value: Option<&str>) -> Value {
    value.map_or(Value::Null, string)
}
pub(super) fn hex(bytes: &[u8]) -> Value {
    Value::String(wallet_state::hex(bytes))
}
pub(super) fn network(profile: Profile) -> Value {
    Value::Number(
        match profile {
            Profile::Mainnet => "1",
            Profile::Chipnet => "2",
        }
        .into(),
    )
}
fn optional_point(point: Option<ChainPoint>) -> Value {
    point.map_or(Value::Null, |point| {
        object([
            ("height", uint(u64::from(point.height))),
            ("hash", hex(&point.hash)),
        ])
    })
}

#[cfg(test)]
mod conformance;

#[cfg(test)]
mod recovery_conformance;

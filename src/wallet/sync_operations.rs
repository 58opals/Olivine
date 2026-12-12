//! Durable synchronization identity with externally executed, keyless work.
use super::incoming::ConfirmedSource;
use super::*;
use crate::{
    authority::{BlockerCode, PublicErrorCode, SyncState},
    block::ParsedTransaction,
    local_protocol::PeerError,
    peer::{AcquireError, observe},
    runtime_clock::ClockMonitor,
    synchronization::{self, Completion, RunPurpose, Source, Step, SyncLimits, SyncRun, Work},
};
use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

type SyncResult<T> = std::result::Result<T, synchronization::Error>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SynchronizeRequest {
    pub wallet_id: [u8; 16],
    pub account_id: [u8; 16],
    pub profile: Profile,
    pub request_key: [u8; 32],
}

/// Runtime progress is for the trusted authority. Agent disclosure still uses
/// the authenticated operation read/replay path.
pub enum RetainedSyncStep {
    Acquire(Work),
    Waiting,
    Progress(SyncOperationView),
    Idle,
}
impl fmt::Debug for RetainedSyncStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Acquire(_) => f.write_str("Acquire(..)"),
            Self::Waiting => f.write_str("Waiting"),
            Self::Progress(view) => f.debug_tuple("Progress").field(view).finish(),
            Self::Idle => f.write_str("Idle"),
        }
    }
}

struct Active {
    purpose: RunPurpose,
    run: Option<SyncRun>,
}

const IDLE_SYNC_INTERVAL: Duration = Duration::from_secs(30);
const DIRECTORY_SYNC_INTERVAL: Duration = Duration::from_secs(1);

fn confirmed_source(source: &Source) -> Option<ConfirmedSource> {
    match source {
        Source::Directory(_) => Some(ConfirmedSource::Directory),
        Source::Https(..) => Some(ConfirmedSource::Https),
        Source::Peer(_) => None,
    }
}

struct ReceiveMonitor {
    peer: observe::Monitor,
    due: Instant,
    announced: bool,
}

/// Coordinates public acquisition without credentials or wallet/store borrows.
/// The optional observer worker owns its peer connection while unlocked.
pub struct RetainedSynchronizer {
    source: Source,
    spool: PathBuf,
    limits: SyncLimits,
    context: RuntimeContext,
    _lease: Arc<()>,
    active: Option<Active>,
    passive_due: Instant,
    evidence_cursor: Option<ChainPoint>,
    reconciliation: Option<synchronization::ReconciliationEvidence>,
    owner_relay_nudge: Option<[u8; 16]>,
    receiving: Option<ReceiveMonitor>,
    public_receipt_fallback: bool,
    recovery_watch_scan: bool,
    receive_start_due: Instant,
}

fn point(store: &ChainStore) -> ChainPoint {
    let tip = store.chain().selected_tip();
    ChainPoint {
        height: tip.height,
        hash: tip.hash,
    }
}

fn blocker(error: &synchronization::Error) -> BlockerCode {
    let code = match error {
        synchronization::Error::Clock(_) => PublicErrorCode::ClockUncertain,
        error if error.is_unsupported_interval() => PublicErrorCode::UnsupportedData,
        synchronization::Error::Body(_) => PublicErrorCode::UnsupportedData,
        synchronization::Error::InvalidView
        | synchronization::Error::InvalidWork
        | synchronization::Error::StaleWork
        | synchronization::Error::Wallet(Error::Freshness(Blocker::StaleState)) => {
            PublicErrorCode::StaleState
        }
        synchronization::Error::Wallet(Error::AuthorityUnavailable) => {
            PublicErrorCode::AuthorizationInvalidated
        }
        synchronization::Error::Store(_)
        | synchronization::Error::Wallet(Error::ExternalChange) => PublicErrorCode::StaleState,
        _ => PublicErrorCode::NetworkUnavailable,
    };
    BlockerCode::Error(code)
}

impl Wallet {
    pub(crate) fn bind_scan_start(
        &mut self,
        chain: &Chain,
        point: ChainPoint,
        observed: &Sample,
        now: &Sample,
    ) -> Result<()> {
        let mut state = self.sync_candidate(chain, now)?;
        if state.scan.start != wallet_scan::ScanStart::Pending
            || !state.authority_complete
            || !state.discovery_complete
            || state.restricted
            || state.receive_next != 0
            || state.change_next != 0
            || !state.allocations.is_empty()
            || state.scan.scan_tip.is_some()
            || !state.scan.matches_selected_chain(chain)
        {
            return Err(Error::InvalidState);
        }
        if !wallet_freshness::header_observation_current(chain, point, observed, now) {
            return Err(Error::Freshness(Blocker::StaleState));
        }
        state.scan.start = wallet_scan::ScanStart::Bound {
            original: point,
            first: point,
        };
        self.commit_scan(state, &mut OsEntropy, ordinary_publish)
    }

    pub(crate) fn receive_peer_status(&self) -> observe::Status {
        self.unlocked
            .as_ref()
            .map_or(observe::Status::Unconfigured, |unlocked| {
                unlocked.receive_peer_status
            })
    }

    pub(crate) fn receive_observation_gap(&self) -> bool {
        self.unlocked
            .as_ref()
            .is_some_and(|unlocked| unlocked.receive_observation_gap)
    }

    fn synchronization_view(&self, id: [u8; 16]) -> Result<SyncOperationView> {
        let state = &self.authority()?.state;
        let operation = state
            .authority
            .find_operation(&id)
            .ok_or(Error::AuthorityUnavailable)?;
        reads::sync_operation_view(state, operation)
    }

    fn request_sync_with(
        &mut self,
        origin: EffectOrigin,
        command: SynchronizeRequest,
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
        publish: Publisher,
    ) -> Result<SyncOperationView> {
        self.current_bytes()?;
        let state = &self.authority()?.state;
        if command.wallet_id != state.wallet_id
            || command.account_id != state.account
            || command.profile != state.profile
        {
            return Err(Error::AuthorityUnavailable);
        }
        let principal = origin.principal();
        let payload = authority::account_payload(&command.account_id, command.profile).to_vec();
        if let Some(binding) =
            state
                .authority
                .find_binding(&principal, EffectTag::Synchronize, &command.request_key)
        {
            if binding.canonical_payload != payload {
                return Err(Error::RequestConflict);
            }
            return match binding.result {
                BindingResult::Operation { operation_id } => {
                    self.synchronization_view(operation_id)
                }
                BindingResult::Refused { code } => Err(Error::RetainedRefusal(code)),
                _ => Err(Error::InvalidState),
            };
        }
        let now = effect_time(
            sample.map_or(Clock::Unavailable, |s| Clock::Healthy(s.utc())),
            state.last_effect,
        )?;
        let operation_id = identity(entropy, |id| retained_identity_in_use(state, id))?;
        let digest = authority::binding_digest(
            &state.wallet_id,
            &principal,
            EffectTag::Synchronize,
            &command.request_key,
            authority::REQUEST_FORMAT,
            &payload,
        )
        .map_err(|_| Error::InvalidArguments)?;
        let mut authority = state.authority.clone();
        authority.request_bindings.push(RequestBinding {
            principal_id: principal,
            effect_tag: EffectTag::Synchronize,
            request_key: command.request_key,
            request_format: authority::REQUEST_FORMAT,
            canonical_payload: payload,
            payload_digest: digest,
            result: BindingResult::Operation { operation_id },
        });
        authority.operations.push(Operation {
            operation_id,
            origin_principal_id: principal,
            origin_grant_id: (principal != [0; 16]).then_some(principal),
            origin_credential_generation: origin.credential_generation(),
            origin_recovery_generation: state.generation,
            account_id: state.account,
            request_binding_digest: digest,
            detail: OperationDetail::Synchronize {
                state: SyncState::Queued,
                requested_from: state.scan.scan_tip,
                target_tip: None,
                completed_tip: None,
                blocker: None,
            },
        });
        self.commit_authority_candidate(authority, Some(now), entropy, publish)?;
        self.synchronization_view(operation_id)
    }

    pub fn synchronize_authenticated(
        &mut self,
        session: &IntegrationSession,
        command: SynchronizeRequest,
        store: &ChainStore,
        clock: &mut ClockMonitor,
    ) -> Result<SyncOperationView> {
        let sample = clock
            .sample(
                self.effect_floor()
                    .map_err(|_| Error::AuthorityUnavailable)?,
            )
            .map_err(|_| Error::AuthorityUnavailable)?;
        let outcome = self.synchronize_authenticated_with(
            session,
            command,
            store,
            &sample,
            &mut OsEntropy,
            ordinary_publish,
        );
        if matches!(
            &outcome,
            Err(Error::Storage(_) | Error::DurabilityUncertain(_) | Error::ExternalChange)
        ) {
            return outcome;
        }
        let after = clock
            .sample(
                self.effect_floor()
                    .map_err(|_| Error::AuthorityUnavailable)?,
            )
            .map_err(|_| Error::AuthorityUnavailable)?;
        self.finish_sync_disclosure(session, store, &after, &mut OsEntropy, ordinary_publish)?;
        outcome
    }

    pub(super) fn synchronize_authenticated_with(
        &mut self,
        session: &IntegrationSession,
        command: SynchronizeRequest,
        store: &ChainStore,
        sample: &Sample,
        entropy: &mut dyn Entropy,
        publish: Publisher,
    ) -> Result<SyncOperationView> {
        self.maintain_expiry_with(sample, entropy, publish)
            .map_err(authority_maintenance_error)?;
        auth::validate_integration(self, store, session, sample, 2)?;
        self.request_sync_with(
            EffectOrigin::Integration {
                principal: session.principal_id(),
                credential_generation: session.credential_generation(),
            },
            command,
            Some(sample),
            entropy,
            publish,
        )
    }

    pub(super) fn finish_sync_disclosure(
        &mut self,
        session: &IntegrationSession,
        store: &ChainStore,
        sample: &Sample,
        entropy: &mut dyn Entropy,
        publish: Publisher,
    ) -> Result<()> {
        self.maintain_expiry_with(sample, entropy, publish)
            .map_err(authority_maintenance_error)?;
        auth::validate_integration(self, store, session, sample, 2)
    }

    pub fn synchronize_owner(
        &mut self,
        session: &OwnerSession,
        command: SynchronizeRequest,
        store: &ChainStore,
        clock: &mut ClockMonitor,
    ) -> Result<SyncOperationView> {
        let sample = clock.sample(self.effect_floor()?).ok();
        let outcome = self.synchronize_owner_with(
            session,
            command,
            store,
            sample.as_ref(),
            &mut OsEntropy,
            ordinary_publish,
        )?;
        auth::validate_owner(self, session)?;
        store.verify_current().map_err(Error::ChainStore)?;
        Ok(outcome)
    }

    pub(super) fn synchronize_owner_with(
        &mut self,
        session: &OwnerSession,
        command: SynchronizeRequest,
        store: &ChainStore,
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
        publish: Publisher,
    ) -> Result<SyncOperationView> {
        auth::validate_owner(self, session)?;
        store.verify_current().map_err(Error::ChainStore)?;
        if store.chain().profile() != self.profile {
            return Err(Error::ProfileMismatch);
        }
        self.request_sync_with(EffectOrigin::Owner, command, sample, entropy, publish)
    }

    fn sync_origin_valid(&self, id: [u8; 16], sample: &Sample) -> Result<bool> {
        self.current_bytes()?;
        let state = &self.authority()?.state;
        let operation = state
            .authority
            .find_operation(&id)
            .ok_or(Error::AuthorityUnavailable)?;
        if !matches!(
            operation.detail,
            OperationDetail::Synchronize {
                state: SyncState::Queued | SyncState::Running,
                ..
            }
        ) || operation.account_id != state.account
            || operation.origin_recovery_generation != state.generation
            || sample.utc() < state.last_effect
        {
            return Ok(false);
        }
        if operation.origin_principal_id == [0; 16] {
            let key = bootstrap(&self.directory)?;
            return Ok(operation.origin_grant_id.is_none()
                && operation.origin_credential_generation == 1
                && wallet_state::owner_commitment(&key.0) == state.owner_commitment);
        }
        if operation.origin_grant_id != Some(operation.origin_principal_id) {
            return Ok(false);
        }
        Ok(auth::validate_current_integration(
            state,
            operation.origin_principal_id,
            operation.origin_credential_generation,
            sample,
            2,
        )
        .is_ok())
    }

    /// Called by the engine at each actual effect sample for a bound operation.
    pub(crate) fn sync_operation_barrier(&mut self, id: [u8; 16], sample: &Sample) -> Result<()> {
        self.maintain_expiry_with(sample, &mut OsEntropy, ordinary_publish)?;
        let operation = self
            .authority()?
            .state
            .authority
            .find_operation(&id)
            .ok_or(Error::AuthorityUnavailable)?;
        if !matches!(
            operation.detail,
            OperationDetail::Synchronize {
                state: SyncState::Running,
                ..
            }
        ) || !self.sync_origin_valid(id, sample)?
        {
            return Err(Error::AuthorityUnavailable);
        }
        Ok(())
    }

    fn sync_transition_with(
        &mut self,
        id: [u8; 16],
        next: SyncState,
        target: Option<ChainPoint>,
        code: Option<BlockerCode>,
        sample: Option<&Sample>,
    ) -> Result<SyncOperationView> {
        let state = &self.authority()?.state;
        let mut authority = state.authority.clone();
        let op = authority
            .find_operation_mut(&id)
            .ok_or(Error::AuthorityUnavailable)?;
        let OperationDetail::Synchronize {
            state: previous,
            requested_from,
            target_tip,
            ..
        } = op.detail
        else {
            return Err(Error::UnsupportedData);
        };
        if matches!(previous, SyncState::Completed | SyncState::Failed) {
            return self.synchronization_view(id);
        }
        let target = target.or(target_tip);
        let detail = OperationDetail::Synchronize {
            state: next,
            requested_from,
            target_tip: target,
            completed_tip: (next == SyncState::Completed).then_some(target).flatten(),
            blocker: code,
        };
        if op.detail != detail {
            op.detail = detail;
            let accepted = sample
                .filter(|sample| sample.utc() >= state.last_effect)
                .map(Sample::utc);
            self.commit_authority_candidate(authority, accepted, &mut OsEntropy, ordinary_publish)?;
        }
        self.synchronization_view(id)
    }

    fn reconcile_unfinished_sync(&mut self) -> Result<()> {
        self.current_bytes()?;
        let state = &self.authority()?.state;
        let mut authority = state.authority.clone();
        let mut changed = false;
        for op in &mut authority.operations {
            if let OperationDetail::Synchronize {
                state,
                completed_tip,
                blocker,
                ..
            } = &mut op.detail
                && matches!(state, SyncState::Queued | SyncState::Running)
            {
                *state = SyncState::Failed;
                *completed_tip = None;
                *blocker = Some(BlockerCode::Error(PublicErrorCode::Unavailable));
                changed = true;
            }
        }
        if changed {
            self.commit_authority_candidate(authority, None, &mut OsEntropy, ordinary_publish)?;
        }
        Ok(())
    }
}

impl RetainedSynchronizer {
    #[cfg(target_os = "macos")]
    pub(crate) fn select_local_peer(&mut self, wallet: &mut Wallet, peer: SocketAddr) -> bool {
        let Source::Peer(previous) = self.source else {
            return false;
        };
        if self.active.is_some()
            || previous == peer
            || peer.port() == 0
            || wallet.unlocked.is_none()
        {
            return false;
        }
        wallet.clear_proof();
        let unlocked = wallet.unlocked.as_mut().expect("checked unlocked wallet");
        unlocked.receive_peer_status = observe::Status::Connecting;
        unlocked.receive_observation_gap = true;
        self.source = Source::Peer(peer);
        self.receiving = None;
        self.receive_start_due = Instant::now();
        true
    }

    pub fn open(
        wallet: &mut Wallet,
        peer: SocketAddr,
        spool: PathBuf,
        limits: SyncLimits,
    ) -> SyncResult<Self> {
        Self::open_source(wallet, Source::Peer(peer), spool, limits, false)
    }

    pub(crate) fn open_source(
        wallet: &mut Wallet,
        source: Source,
        spool: PathBuf,
        limits: SyncLimits,
        public_receipt_fallback: bool,
    ) -> SyncResult<Self> {
        if limits.max_blocks == 0 {
            return Err(synchronization::Error::InvalidLimits);
        }
        // Validate all old limits without any acquisition or wallet effects.
        drop(SyncRun::for_source(
            source.clone(),
            spool.clone(),
            limits,
            RunPurpose::Receive,
            None,
            None,
        )?);
        wallet.authority()?;
        wallet.current_bytes()?;
        if wallet.sync_controller_lease.upgrade().is_some()
            || wallet.sync_work_lease.upgrade().is_some()
        {
            return Err(Error::Busy.into());
        }
        wallet.reconcile_unfinished_sync()?;
        if let Some(confirmed) = confirmed_source(&source) {
            wallet.set_confirmed_source_status(
                confirmed,
                observe::Status::Connecting,
                None,
                None,
            )?;
        }
        let context = wallet.capture_runtime_context()?;
        let recovery_watch_scan = wallet.needs_recovery_watch_scan()?;
        let lease = Arc::new(());
        wallet.sync_controller_lease = Arc::downgrade(&lease);
        Ok(Self {
            source,
            spool,
            limits,
            context,
            _lease: lease,
            active: None,
            passive_due: Instant::now(),
            evidence_cursor: None,
            reconciliation: None,
            owner_relay_nudge: None,
            receiving: None,
            public_receipt_fallback,
            recovery_watch_scan,
            receive_start_due: Instant::now(),
        })
    }

    fn start_receiving(&mut self, wallet: &mut Wallet, endpoint: SocketAddr) -> SyncResult<()> {
        wallet.validate_runtime_context(&self.context)?;
        wallet.enable_incoming_receipts()?;
        let peer = observe::Monitor::start(endpoint, wallet.profile, self.public_receipt_fallback)
            .map_err(|error| {
                synchronization::Error::from(crate::peer::AcquireError::Network(error))
            })?;
        wallet
            .unlocked
            .as_mut()
            .ok_or(Error::Locked)?
            .receive_peer_status = observe::Status::Connecting;
        self.receiving = Some(ReceiveMonitor {
            peer,
            due: Instant::now(),
            announced: false,
        });
        Ok(())
    }

    pub(crate) fn poll_receiving(
        &mut self,
        wallet: &mut Wallet,
        store: &ChainStore,
        owner_commitment: [u8; 32],
    ) -> SyncResult<bool> {
        let Source::Peer(peer) = self.source else {
            return Ok(false);
        };
        if self.receiving.is_none()
            && peer.port() != 0
            && Instant::now() >= self.receive_start_due
            && wallet.authority()?.state.discovery_complete
            && !wallet.recovery_cache_pending()?
        {
            self.verify_receive_sources(wallet, store, owner_commitment)?;
            match self.start_receiving(wallet, peer) {
                Ok(()) => {}
                Err(synchronization::Error::Wallet(Error::ResourceUnavailable))
                | Err(synchronization::Error::Acquire(crate::peer::AcquireError::Network(_))) => {
                    let unlocked = wallet.unlocked.as_mut().ok_or(Error::Locked)?;
                    unlocked.receive_peer_status = observe::Status::Offline { reason: None };
                    unlocked.receive_observation_gap = true;
                    self.receive_start_due = Instant::now() + IDLE_SYNC_INTERVAL;
                    return Ok(false);
                }
                Err(error) => return Err(error),
            }
        }
        let Some(receiving) = &mut self.receiving else {
            return Ok(false);
        };
        let poll = receiving.peer.poll();
        receiving.announced |= poll.scan;
        wallet
            .unlocked
            .as_mut()
            .ok_or(Error::Locked)?
            .receive_peer_status = poll.status;
        if !poll.gap && poll.transaction.is_none() {
            return Ok(false);
        }
        self.verify_receive_sources(wallet, store, owner_commitment)?;
        match Self::apply_observation(wallet, poll) {
            Ok(progress) => Ok(progress),
            Err(Error::ResourceUnavailable) => {
                wallet
                    .unlocked
                    .as_mut()
                    .ok_or(Error::Locked)?
                    .receive_observation_gap = true;
                Ok(false)
            }
            Err(error) => Err(error.into()),
        }
    }

    fn verify_receive_sources(
        &self,
        wallet: &Wallet,
        store: &ChainStore,
        owner_commitment: [u8; 32],
    ) -> SyncResult<()> {
        if wallet.runtime_owner_commitment()? != owner_commitment {
            return Err(Error::ExternalChange.into());
        }
        wallet.validate_runtime_context(&self.context)?;
        self.current(wallet, store)
    }

    fn apply_observation(wallet: &mut Wallet, poll: observe::Poll) -> Result<bool> {
        if poll.gap {
            wallet.mark_incoming_observation_gap()?;
        }
        if let Some(bytes) = poll.transaction {
            match ParsedTransaction::parse(&bytes, 32_768) {
                Ok(transaction) => {
                    return Ok(wallet.observe_incoming_transaction(&transaction)? || poll.gap);
                }
                Err(_) => {
                    wallet.mark_incoming_observation_gap()?;
                    return Ok(true);
                }
            }
        }
        Ok(poll.gap)
    }

    fn failed(
        &mut self,
        wallet: &mut Wallet,
        error: synchronization::Error,
    ) -> synchronization::Error {
        let purpose = self.active.as_ref().map(|active| active.purpose);
        self.reconciliation = None;
        if purpose != Some(RunPurpose::Receive) {
            self.owner_relay_nudge = None;
        }
        self.remember_cursor();
        self.active = None;
        match purpose {
            Some(RunPurpose::Requested(Some(id))) => {
                if let Err(publication) = wallet.sync_transition_with(
                    id,
                    SyncState::Failed,
                    None,
                    Some(blocker(&error)),
                    None,
                ) {
                    return error.status_failure(publication);
                }
            }
            Some(RunPurpose::Passive { resume }) => {
                self.end_passive(wallet, resume, Instant::now())
            }
            _ => {}
        }
        self.finish_receive_check(false);
        let failure = match (&self.source, &error) {
            (Source::Https(..), synchronization::Error::Acquire(error)) => match error {
                AcquireError::Network(error) => {
                    crate::https::Failure::from_io(error).map(PeerError::from)
                }
                error if crate::chain_https::tip_disagreement(error) => {
                    Some(PeerError::HttpsSourceDisagreement)
                }
                _ => None,
            },
            _ => None,
        };
        if let Some(confirmed) = confirmed_source(&self.source)
            && let Err(publication) = wallet.set_confirmed_source_status(
                confirmed,
                observe::Status::Offline { reason: None },
                None,
                failure,
            )
        {
            return error.status_failure(publication);
        }
        error
    }

    fn remember_cursor(&mut self) {
        if let Some(run) = self.active.as_ref().and_then(|active| active.run.as_ref()) {
            self.evidence_cursor = run.evidence_cursor();
        }
    }

    fn running(wallet: &Wallet, id: [u8; 16]) -> bool {
        wallet.authority().is_ok_and(|unlocked| {
            unlocked.state.authority.operations.iter().any(|op| {
                op.operation_id == id
                    && matches!(
                        op.detail,
                        OperationDetail::Synchronize {
                            state: SyncState::Running,
                            ..
                        }
                    )
            })
        })
    }

    fn end_passive(&mut self, wallet: &Wallet, resume: Option<[u8; 16]>, ended: Instant) {
        self.passive_due = ended + IDLE_SYNC_INTERVAL;
        self.active = resume
            .filter(|id| Self::running(wallet, *id))
            .map(|id| Active {
                purpose: RunPurpose::Requested(Some(id)),
                run: None,
            });
    }

    fn passive_due(&self, wallet: &Wallet, now: Instant) -> SyncResult<bool> {
        Ok(now >= self.passive_due && wallet.has_reconciliation_history()?)
    }

    fn select(&mut self, wallet: &Wallet, now: Instant) -> SyncResult<()> {
        if self.active.is_some() || wallet.sync_work_lease.upgrade().is_some() {
            return Ok(());
        }
        self.active = self
            .due_purpose(wallet, now)?
            .map(|purpose| Active { purpose, run: None });
        if self.active.is_some()
            && let Some(receiving) = &mut self.receiving
        {
            receiving.announced = false;
        }
        Ok(())
    }

    fn due_purpose(&self, wallet: &Wallet, now: Instant) -> SyncResult<Option<RunPurpose>> {
        let discovery_complete = wallet.authority()?.state.discovery_complete;
        if self.source.receive_only() {
            return Ok((now >= self.receive_start_due
                && (discovery_complete || self.recovery_watch_scan))
                .then_some(RunPurpose::Receive));
        }
        if self.passive_due(wallet, now)? {
            return Ok(Some(RunPurpose::Passive { resume: None }));
        }
        let requested = wallet
            .authority()?
            .state
            .authority
            .operations
            .iter()
            .find_map(|op| {
                matches!(
                    op.detail,
                    OperationDetail::Synchronize {
                        state: SyncState::Queued,
                        ..
                    }
                )
                .then_some(RunPurpose::Requested(Some(op.operation_id)))
            });
        if requested.is_none()
            && now >= self.receive_start_due
            && match self.source {
                Source::Https(..) => discovery_complete || self.recovery_watch_scan,
                Source::Peer(peer) => self.recovery_watch_scan && peer.port() != 0,
                Source::Directory(_) => false,
            }
        {
            return Ok(Some(RunPurpose::Receive));
        }
        Ok(requested.or_else(|| {
            self.receiving
                .as_ref()
                .filter(|receiving| receiving.announced || now >= receiving.due)
                .map(|_| RunPurpose::Receive)
        }))
    }

    fn finish_receive_check(&mut self, continue_catch_up: bool) {
        let source = confirmed_source(&self.source);
        let delay = match (continue_catch_up, source) {
            (true, _) => Duration::ZERO,
            (false, Some(ConfirmedSource::Directory)) => DIRECTORY_SYNC_INTERVAL,
            (false, _) => IDLE_SYNC_INTERVAL,
        };
        let due = Instant::now() + delay;
        if source.is_some() || self.recovery_watch_scan {
            self.receive_start_due = due;
        } else if let Some(receiving) = &mut self.receiving {
            receiving.due = due;
        }
    }

    /// In-memory scheduling hint for the foreground owner. The public
    /// next/accept paths retain their own full checks.
    pub(crate) fn idle_without_work(&self, wallet: &Wallet) -> bool {
        self.active.is_none()
            && wallet.sync_work_lease.upgrade().is_none()
            && self.reconciliation.is_none()
            && self.owner_relay_nudge.is_none()
            && wallet.validate_runtime_context(&self.context).is_ok()
            && self
                .due_purpose(wallet, Instant::now())
                .is_ok_and(|purpose| purpose.is_none())
    }

    fn current(&self, wallet: &Wallet, store: &ChainStore) -> SyncResult<()> {
        wallet.current_bytes()?;
        store.verify_current()?;
        if store.chain().profile() != wallet.profile {
            return Err(synchronization::Error::ProfileMismatch);
        }
        Ok(())
    }

    fn sample(wallet: &Wallet, clock: &mut ClockMonitor) -> SyncResult<Sample> {
        Ok(clock.sample(wallet.effect_floor()?)?)
    }

    fn authorized(
        &mut self,
        wallet: &mut Wallet,
        id: [u8; 16],
        sample: &Sample,
    ) -> SyncResult<bool> {
        wallet.maintain_expiry_with(sample, &mut OsEntropy, ordinary_publish)?;
        if !wallet.sync_origin_valid(id, sample)? {
            self.remember_cursor();
            self.active = None;
            wallet.sync_transition_with(
                id,
                SyncState::Failed,
                None,
                Some(BlockerCode::Error(
                    PublicErrorCode::AuthorizationInvalidated,
                )),
                Some(sample),
            )?;
            return Ok(false);
        }
        Ok(true)
    }

    pub(crate) fn take_reconciliation(
        &mut self,
    ) -> Option<synchronization::ReconciliationEvidence> {
        self.reconciliation.take()
    }

    /// Select only public factual work. No command, request key or owner
    /// credential survives this temporary refusal.
    pub(crate) fn nudge_owner_relay(&mut self, operation: [u8; 16]) {
        self.owner_relay_nudge = Some(operation);
        self.passive_due = Instant::now();
    }

    pub(crate) fn take_owner_relay_nudge(&mut self) -> Option<[u8; 16]> {
        self.owner_relay_nudge.take()
    }

    pub(crate) fn has_started_run(&self) -> bool {
        self.active
            .as_ref()
            .is_some_and(|active| active.run.is_some())
    }

    pub fn next(
        &mut self,
        wallet: &mut Wallet,
        store: &mut ChainStore,
        clock: &mut ClockMonitor,
    ) -> SyncResult<RetainedSyncStep> {
        self.reconciliation = None;
        wallet.validate_runtime_context(&self.context)?;
        self.select(wallet, Instant::now())?;
        let result = self
            .current(wallet, store)
            .and_then(|()| self.next_checked(wallet, store, clock));
        self.remember_cursor();
        result.map_err(|error| self.failed(wallet, error))
    }

    fn next_checked(
        &mut self,
        wallet: &mut Wallet,
        store: &mut ChainStore,
        clock: &mut ClockMonitor,
    ) -> SyncResult<RetainedSyncStep> {
        if self.active.is_none() {
            return Ok(if wallet.sync_work_lease.upgrade().is_some() {
                RetainedSyncStep::Waiting
            } else {
                RetainedSyncStep::Idle
            });
        }
        let purpose = self
            .active
            .as_ref()
            .expect("selected active purpose")
            .purpose;
        let sample = Self::sample(wallet, clock)?;
        if let Some(id) = purpose.operation() {
            if !self.authorized(wallet, id, &sample)? {
                return Ok(RetainedSyncStep::Progress(wallet.synchronization_view(id)?));
            }
            wallet.sync_transition_with(
                id,
                SyncState::Running,
                Some(point(store)),
                None,
                Some(&sample),
            )?;
        }
        if self.active.as_ref().expect("active checked").run.is_none() {
            if wallet.sync_work_lease.upgrade().is_some() {
                return Ok(RetainedSyncStep::Waiting);
            }
            if purpose == RunPurpose::Receive
                && !wallet.prepare_recovery_watches(store.chain(), &sample)?
            {
                return Ok(RetainedSyncStep::Waiting);
            }
            if confirmed_source(&self.source).is_some() {
                wallet.enable_incoming_receipts()?;
            }
            let run = SyncRun::for_source(
                self.source.clone(),
                self.spool.clone(),
                self.limits,
                purpose,
                self.evidence_cursor,
                if purpose == RunPurpose::Receive {
                    None
                } else {
                    self.owner_relay_nudge
                },
            )?;
            self.active.as_mut().expect("active checked").run = Some(run);
        }
        let result = self
            .active
            .as_mut()
            .expect("active checked")
            .run
            .as_mut()
            .expect("run created")
            .next(store, wallet, clock);
        match result {
            Ok(Step::Acquire(work)) => {
                let after = Self::sample(wallet, clock)?;
                if let Some(id) = purpose.operation()
                    && !self.authorized(wallet, id, &after)?
                {
                    drop(work);
                    return Ok(RetainedSyncStep::Progress(wallet.synchronization_view(id)?));
                }
                Ok(RetainedSyncStep::Acquire(work))
            }
            Ok(Step::Waiting) => Ok(RetainedSyncStep::Waiting),
            Ok(Step::Complete(progress)) => {
                let reconciliation = self.completed_reconciliation();
                let after = Self::sample(wallet, clock)?;
                self.bookkeep_completion(purpose, progress, reconciliation, wallet, store, &after)
            }
            Err(error) => Err(error),
        }
    }

    fn completed_reconciliation(&mut self) -> Option<synchronization::ReconciliationEvidence> {
        self.remember_cursor();
        let active = self.active.as_mut().expect("completed active run");
        let reconciliation = active
            .run
            .as_mut()
            .expect("completed run")
            .take_reconciliation();
        active.run = None;
        reconciliation
    }

    fn bookkeep_completion(
        &mut self,
        purpose: RunPurpose,
        progress: synchronization::SyncProgress,
        reconciliation: Option<synchronization::ReconciliationEvidence>,
        wallet: &mut Wallet,
        store: &ChainStore,
        after: &Sample,
    ) -> SyncResult<RetainedSyncStep> {
        self.reconciliation = None;
        self.finish_receive_check(
            ((!progress.header_complete || !progress.view.scan_complete)
                && (progress.admitted_headers > 0 || progress.scanned_blocks > 0))
                || (purpose == RunPurpose::Receive
                    && progress.header_complete
                    && wallet.recovery_expansion_due()?),
        );
        if let Some(confirmed) = confirmed_source(&self.source) {
            let checked = if self.source.receive_only() {
                (progress.header_complete && progress.view.scan_complete).then_some(after.utc())
            } else if progress.view.availability == ChainAvailability::Current {
                progress.view.observed_at_utc
            } else {
                None
            };
            wallet.set_confirmed_source_status(
                confirmed,
                observe::Status::Online,
                checked,
                None,
            )?;
        }
        match purpose {
            RunPurpose::Requested(Some(id)) => {
                let step = self.finish_progress(id, progress, wallet, store, after)?;
                // Only a completed bounded run can yield, after its
                // bookkeeping and after the old lease has dropped.
                if self.passive_due(wallet, Instant::now())? {
                    let resume = Self::running(wallet, id).then_some(id);
                    self.active = Some(Active {
                        purpose: RunPurpose::Passive { resume },
                        run: None,
                    });
                }
                if matches!(&step, RetainedSyncStep::Progress(view) if view.state == SyncState::Completed)
                {
                    self.reconciliation = reconciliation;
                }
                Ok(step)
            }
            RunPurpose::Passive { resume } => {
                self.end_passive(wallet, resume, Instant::now());
                self.reconciliation = reconciliation;
                Ok(RetainedSyncStep::Idle)
            }
            RunPurpose::Receive => {
                self.active = None;
                Ok(RetainedSyncStep::Idle)
            }
            RunPurpose::Requested(None) | RunPurpose::RecoverySweep => {
                Err(synchronization::Error::InvalidWork)
            }
        }
    }

    fn finish_progress(
        &mut self,
        id: [u8; 16],
        progress: synchronization::SyncProgress,
        wallet: &mut Wallet,
        store: &ChainStore,
        sample: &Sample,
    ) -> SyncResult<RetainedSyncStep> {
        if !self.authorized(wallet, id, sample)? {
            return Ok(RetainedSyncStep::Progress(wallet.synchronization_view(id)?));
        }
        let current = wallet.sync_view_sampled(store, sample)?;
        let full = progress.header_complete && current.scan_complete;
        if full && current.discovery_complete && current.availability == ChainAvailability::Current
        {
            self.active = None;
            Ok(RetainedSyncStep::Progress(wallet.sync_transition_with(
                id,
                SyncState::Completed,
                Some(point(store)),
                None,
                Some(sample),
            )?))
        } else if full {
            self.active = None;
            let code = current
                .blocker
                .and_then(|b| BlockerCode::try_from(b.as_str()).ok())
                .unwrap_or(BlockerCode::Error(PublicErrorCode::RecoveryRequired));
            Ok(RetainedSyncStep::Progress(wallet.sync_transition_with(
                id,
                SyncState::Failed,
                Some(point(store)),
                Some(code),
                Some(sample),
            )?))
        } else {
            Ok(RetainedSyncStep::Progress(wallet.sync_transition_with(
                id,
                SyncState::Running,
                Some(point(store)),
                None,
                Some(sample),
            )?))
        }
    }

    pub fn accept(
        &mut self,
        completion: Completion,
        wallet: &mut Wallet,
        store: &mut ChainStore,
        clock: &mut ClockMonitor,
    ) -> SyncResult<()> {
        self.reconciliation = None;
        wallet.validate_runtime_context(&self.context)?;
        let active = self
            .active
            .as_ref()
            .ok_or(synchronization::Error::InvalidWork)?;
        let run = active
            .run
            .as_ref()
            .ok_or(synchronization::Error::InvalidWork)?;
        if !run.is_expected_completion(&completion) {
            return Err(synchronization::Error::InvalidWork);
        }
        let purpose = active.purpose;
        let result = self
            .current(wallet, store)
            .and_then(|()| self.accept_checked(completion, purpose, wallet, store, clock));
        self.remember_cursor();
        result.map_err(|error| self.failed(wallet, error))
    }

    fn accept_checked(
        &mut self,
        completion: Completion,
        purpose: RunPurpose,
        wallet: &mut Wallet,
        store: &mut ChainStore,
        clock: &mut ClockMonitor,
    ) -> SyncResult<()> {
        let sample = Self::sample(wallet, clock)?;
        if let Some(id) = purpose.operation()
            && !self.authorized(wallet, id, &sample)?
        {
            return Err(Error::AuthorityUnavailable.into());
        }
        self.active
            .as_mut()
            .expect("active authorized")
            .run
            .as_mut()
            .ok_or(synchronization::Error::InvalidWork)?
            .accept(completion, store, wallet, clock)?;
        let after = Self::sample(wallet, clock)?;
        if let Some(id) = purpose.operation() {
            if !self.authorized(wallet, id, &after)? {
                return Err(Error::AuthorityUnavailable.into());
            }
            wallet.sync_transition_with(
                id,
                SyncState::Running,
                Some(point(store)),
                None,
                Some(&after),
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod conformance;

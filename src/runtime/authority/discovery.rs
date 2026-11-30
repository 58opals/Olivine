//! A single owner-bound historical block observation. Only public work detaches.

use super::{
    Acquisition, Authority, BoundaryError, BoundaryResult, Error, ProcessState, Session, safe,
};
use crate::{
    block,
    block_download::{self, AcquireError, AcquireLimits, BlockPayload},
    chain::Chain,
    local_protocol::{
        self as wire, CorrelationId, Frame, RecoveryCoverageRequest, RecoveryDiscoveryRequest,
    },
    transaction::Outpoint,
    wallet::{self, ChainPoint, RefusalCode},
};
use std::{
    sync::{Arc, Weak},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const TIMEOUT: Duration = Duration::from_secs(30);
type Job = JoinHandle<std::result::Result<BlockPayload, AcquireError>>;

#[cfg(test)]
mod conformance;

pub(super) struct DiscoveryWorker {
    ticket: Weak<()>,
    job: Option<Job>,
}

struct Scope {
    wallet_id: [u8; 16],
    snapshot: [u8; 32],
    chain_sequence: u64,
    include_saved_frontiers: bool,
    deadline: Instant,
}

impl Scope {
    fn check_time(&self) -> BoundaryResult<()> {
        if Instant::now() >= self.deadline {
            return Err(BoundaryError::Unavailable);
        }
        Ok(())
    }
}

pub(in crate::runtime) struct DiscoveryPending {
    ticket: Arc<()>,
    scope: Scope,
    id: CorrelationId,
    request: RecoveryDiscoveryRequest,
    spend_candidates: Option<Vec<Outpoint>>,
}

pub(in crate::runtime) struct DiscoveryOutput {
    // Keep the slot reserved while the original descriptor can emit bytes.
    _ticket: Option<Arc<()>>,
    scope: Option<Scope>,
}

pub(in crate::runtime) enum DiscoveryStart {
    Pending(DiscoveryPending),
    Reply(Frame, DiscoveryOutput),
}

fn selected_header(chain: &Chain, point: ChainPoint) -> Option<[u8; 80]> {
    let offset = point
        .height
        .checked_sub(chain.profile().checkpoint_height())?;
    if chain.selected_path().get(offset as usize) != Some(&point.hash) {
        return None;
    }
    chain.header(&point.hash).copied()
}

fn encode_refusal(id: &CorrelationId, code: RefusalCode) -> BoundaryResult<Frame> {
    wire::encode_error_reply(id, safe(code)).map_err(|_| BoundaryError::Unavailable)
}

fn refuse(
    id: &CorrelationId,
    code: RefusalCode,
    scope: Option<Scope>,
) -> BoundaryResult<DiscoveryStart> {
    Ok(DiscoveryStart::Reply(
        encode_refusal(id, code)?,
        DiscoveryOutput {
            _ticket: None,
            scope,
        },
    ))
}

pub(in crate::runtime) fn discovery_schema_refusal(
    id: &CorrelationId,
) -> BoundaryResult<DiscoveryStart> {
    refuse(id, RefusalCode::InvalidArguments, None)
}

impl Authority {
    pub(in crate::runtime) fn start_discovery(
        &mut self,
        session: &Session,
        id: CorrelationId,
        request: RecoveryDiscoveryRequest,
    ) -> BoundaryResult<DiscoveryStart> {
        self.start_recovery_block(session, id, request, None)
    }

    pub(in crate::runtime) fn start_coverage(
        &mut self,
        session: &Session,
        id: CorrelationId,
        request: RecoveryCoverageRequest,
    ) -> BoundaryResult<DiscoveryStart> {
        self.start_recovery_block(
            session,
            id,
            request.selection,
            Some(request.spend_candidates),
        )
    }

    fn start_recovery_block(
        &mut self,
        session: &Session,
        id: CorrelationId,
        request: RecoveryDiscoveryRequest,
        spend_candidates: Option<Vec<Outpoint>>,
    ) -> BoundaryResult<DiscoveryStart> {
        let deadline = Instant::now()
            .checked_add(TIMEOUT)
            .ok_or(BoundaryError::Unavailable)?;
        self.sources()?;
        if self.receive_only() {
            return refuse(&id, RefusalCode::Unavailable, None);
        }
        let (Session::Owner(owner), ProcessState::Unlocked, Some(store)) =
            (session, self.phase, self.headers.as_ref())
        else {
            return refuse(&id, RefusalCode::Unavailable, None);
        };
        let include_saved_frontiers = spend_candidates.is_some();
        let Ok(snapshot) =
            self.wallet
                .runtime_discovery_source(owner, request.wallet_id, include_saved_frontiers)
        else {
            return refuse(&id, RefusalCode::Unavailable, None);
        };
        let Some(header) = selected_header(store.chain(), request.point) else {
            return refuse(&id, RefusalCode::Unavailable, None);
        };
        let scope = Scope {
            wallet_id: request.wallet_id,
            snapshot,
            chain_sequence: store.sequence(),
            include_saved_frontiers,
            deadline,
        };
        scope.check_time()?;
        if self.worker.is_some() {
            return refuse(&id, RefusalCode::Busy, Some(scope));
        }

        let peer = self.peer;
        let https = self.https.as_ref().map(|(source, _)| source.clone());
        let profile = store.chain().profile();
        let spool = self.spool.clone();
        let job = thread::Builder::new().spawn(move || {
            let timeout = deadline.saturating_duration_since(Instant::now());
            if let Some(source) = https {
                return source.block(&header, timeout, None);
            }
            block_download::acquire(
                peer,
                profile,
                &header,
                &spool,
                AcquireLimits {
                    timeout,
                    ..AcquireLimits::default()
                },
            )
        });
        let Ok(job) = job else {
            return refuse(&id, RefusalCode::Unavailable, Some(scope));
        };
        let ticket = Arc::new(());
        self.worker = Some(Acquisition::Discovery(DiscoveryWorker {
            ticket: Arc::downgrade(&ticket),
            job: Some(job),
        }));
        Ok(DiscoveryStart::Pending(DiscoveryPending {
            ticket,
            scope,
            id,
            request,
            spend_candidates,
        }))
    }

    pub(in crate::runtime) fn poll_discovery(
        &mut self,
        session: &Session,
        pending: &DiscoveryPending,
    ) -> BoundaryResult<Option<Frame>> {
        pending.scope.check_time()?;
        let Some(Acquisition::Discovery(worker)) = &mut self.worker else {
            return Err(BoundaryError::Unavailable);
        };
        if !worker.ticket.ptr_eq(&Arc::downgrade(&pending.ticket)) {
            return Err(BoundaryError::Unavailable);
        }
        let job = worker.job.as_ref().ok_or(BoundaryError::Unavailable)?;
        if !job.is_finished() {
            return Ok(None);
        }
        let result = worker.job.take().expect("finished discovery worker").join();
        let Ok(result) = result else {
            self.fail(Error);
            return Err(BoundaryError::Fatal(Error));
        };
        self.check_discovery_scope(session, &pending.scope)?;
        let response = match result {
            Ok(payload) => self.observe_discovery(session, pending, &payload),
            Err(AcquireError::ResourceLimit) => Err(RefusalCode::UnsupportedData),
            Err(_) => Err(RefusalCode::Unavailable),
        };
        pending.scope.check_time()?;
        let frame = match response {
            Ok(frame) => frame,
            Err(code) => encode_refusal(&pending.id, code)?,
        };
        Ok(Some(frame))
    }

    fn observe_discovery(
        &self,
        session: &Session,
        pending: &DiscoveryPending,
        payload: &BlockPayload,
    ) -> std::result::Result<Frame, RefusalCode> {
        let (Session::Owner(owner), Some(store)) = (session, self.headers.as_ref()) else {
            return Err(RefusalCode::Unavailable);
        };
        let block = payload
            .parse(block::Limits::default())
            .map_err(|error| match error {
                block::Error::ResourceLimit => RefusalCode::UnsupportedData,
                _ => RefusalCode::Unavailable,
            })?;
        let request = &pending.request;
        let error_code = |error| match error {
            wallet::Error::UnsupportedData => RefusalCode::UnsupportedData,
            _ => RefusalCode::Unavailable,
        };
        if let Some(candidates) = pending.spend_candidates.as_deref() {
            let (observation, spends) = self
                .wallet
                .inspect_recovery_coverage_block(
                    owner,
                    store.chain(),
                    &block,
                    (request.branch, request.children.clone()),
                    candidates,
                    wire::MAX_RECOVERY_DISCOVERY_ROWS,
                )
                .map_err(error_code)?;
            return wire::encode_recovery_coverage_reply(&pending.id, observation, spends)
                .map_err(|_| RefusalCode::UnsupportedData);
        }
        let observation = self
            .wallet
            .inspect_recovery_discovery_block_with_limit(
                owner,
                store.chain(),
                &block,
                request.branch,
                request.children.clone(),
                wire::MAX_RECOVERY_DISCOVERY_ROWS,
            )
            .map_err(error_code)?;
        wire::encode_recovery_discovery_reply(&pending.id, observation)
            .map_err(|_| RefusalCode::UnsupportedData)
    }

    fn check_discovery_scope(&mut self, session: &Session, scope: &Scope) -> BoundaryResult<()> {
        scope.check_time()?;
        self.sources()?;
        let (Session::Owner(owner), ProcessState::Unlocked, Some(store)) =
            (session, self.phase, self.headers.as_ref())
        else {
            return Err(BoundaryError::Unavailable);
        };
        if store.sequence() != scope.chain_sequence
            || self
                .wallet
                .runtime_discovery_source(owner, scope.wallet_id, scope.include_saved_frontiers)
                .ok()
                != Some(scope.snapshot)
        {
            return Err(BoundaryError::Unavailable);
        }
        scope.check_time()
    }

    pub(in crate::runtime) fn check_discovery_output(
        &mut self,
        session: &Session,
        output: &DiscoveryOutput,
    ) -> BoundaryResult<()> {
        if let Some(scope) = &output.scope {
            self.check_discovery_scope(session, scope)
        } else {
            // Fixed unscoped refusals contain no held data.
            self.sources()
        }
    }

    pub(super) fn drain_orphaned_discovery(&mut self) -> super::Result<bool> {
        if !matches!(&self.worker, Some(Acquisition::Discovery(worker))
            if worker.ticket.strong_count() == 0 && worker.job.as_ref().is_none_or(JoinHandle::is_finished))
        {
            return Ok(false);
        }
        let Some(Acquisition::Discovery(worker)) = self.worker.take() else {
            unreachable!("orphaned discovery worker")
        };
        if worker.job.is_some_and(|job| job.join().is_err()) {
            self.fail(Error);
            return Err(Error);
        }
        Ok(true)
    }
}

impl DiscoveryPending {
    pub(in crate::runtime) fn into_output(self) -> DiscoveryOutput {
        DiscoveryOutput {
            _ticket: Some(self.ticket),
            scope: Some(self.scope),
        }
    }
}

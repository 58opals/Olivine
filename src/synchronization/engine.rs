//! Detached acquisition owns public data only. Commits stay with the authority.
use super::*;
use crate::{
    contextual::Profile,
    peer::Connection,
    wallet::{RuntimeContext, payments::RelayRunTarget},
    wallet_scan::ChainPoint,
};
use std::sync::Arc;

// Leave time for a tip GET, two probes, two locator lookups and one
// complete replacement header even if each GET uses its full allowance.
const BINARY_HEADER_WORK_TIMEOUT: Duration = Duration::from_secs(220);

pub enum Step {
    Acquire(Work),
    Waiting,
    Complete(SyncProgress),
}

enum Request {
    Headers(header_download::Request),
    Block {
        profile: Profile,
        header: [u8; 80],
        spool: PathBuf,
    },
}
enum Acquired {
    Headers(Vec<[u8; 80]>),
    Block(block_download::BlockPayload),
}
enum Parsed<'a> {
    Headers(&'a [[u8; 80]]),
    Block(block::Block<'a>),
}

/// Consumed once, with no wallet/store reference or authorization secret.
pub struct Work {
    marker: Arc<()>,
    number: u64,
    source: Source,
    request: Request,
    deadline: Instant,
    dispatch: Sample,
    floor: u64,
    connection: Option<Connection>,
    https_cancellation: Option<Arc<crate::https::Cancellation>>,
    cache_recovery_body: bool,
}

/// Unforgeable safe-Rust result envelope, including the acquisition's failure.
pub struct Completion {
    marker: Arc<()>,
    number: u64,
    outcome: Result<Acquired, Error>,
    receipt: Result<Sample, runtime_clock::Error>,
    connection: Option<Connection>,
}

impl Work {
    pub fn execute(mut self) -> Completion {
        let mut retained = None;
        let mut cache_destination = None;
        let outcome = (|| {
            let mut timeout = if matches!(
                (&self.source, &self.request),
                (Source::Https(source), Request::Headers(_)) if source.uses_binary_headers()
            ) {
                remaining(self.deadline)?.min(BINARY_HEADER_WORK_TIMEOUT)
            } else {
                request_timeout(self.deadline)?
            };
            if self.cache_recovery_body
                && let Request::Block { header, spool, .. } = &self.request
            {
                let deadline = (Instant::now() + timeout).min(self.deadline);
                if let Some(body) = recovery_blocks::load(spool, header, deadline) {
                    retained = self.connection.take();
                    return Ok(Acquired::Block(body));
                }
                timeout = remaining(deadline)?;
                cache_destination = Some((spool.clone(), deadline));
            }
            let peer = match self.source {
                Source::Peer(peer) => peer,
                Source::Directory(directory) => {
                    let deadline = (Instant::now() + timeout).min(self.deadline);
                    return match self.request {
                        Request::Headers(request) => {
                            receive_directory::headers(&directory, &request, deadline)
                                .map(Acquired::Headers)
                        }
                        Request::Block {
                            profile, header, ..
                        } => receive_directory::block(&directory, profile, &header, deadline)
                            .map(Acquired::Block),
                    };
                }
                Source::Https(source) => {
                    return match self.request {
                        Request::Headers(request) => source
                            .headers(&request, timeout, self.https_cancellation.as_deref())
                            .map(Acquired::Headers)
                            .map_err(Into::into),
                        Request::Block { header, .. } => source
                            .block(&header, timeout, self.https_cancellation.as_deref())
                            .map(Acquired::Block)
                            .map_err(Into::into),
                    };
                }
            };
            let profile = match &self.request {
                Request::Headers(request) => request.profile(),
                Request::Block { profile, .. } => *profile,
            };
            // Both acquisition profiles use the same finite receive allowance.
            let budget = header_download::AcquireLimits::default().max_received_bytes;
            let mut connection = if let Some(mut connection) = self.connection.take() {
                let deadline = Instant::now()
                    .checked_add(timeout)
                    .ok_or(Error::InvalidLimits)?
                    .min(self.deadline);
                connection.begin_request(peer, profile, deadline, budget)?;
                connection
            } else {
                let mut connection = Connection::open(peer, profile, timeout, budget)?;
                // Initial handshake stays inside the original request deadline
                // and receive allowance; it is never rearmed after admission.
                connection.limit_deadline(self.deadline);
                connection
            };
            let acquired = match self.request {
                Request::Headers(request) => {
                    header_download::acquire_on(&mut connection, request).map(Acquired::Headers)
                }
                Request::Block { header, spool, .. } => block_download::acquire_on(
                    &mut connection,
                    &header,
                    &spool,
                    block_download::AcquireLimits {
                        timeout,
                        ..Default::default()
                    },
                )
                .map(Acquired::Block),
            }?;
            retained = Some(connection);
            Ok(acquired)
        })();
        // Capture receipt here, not when a queued completion is later applied.
        let receipt = self.dispatch.refresh(self.floor);
        if let (Ok(Acquired::Block(body)), Some((spool, deadline))) = (&outcome, cache_destination)
        {
            recovery_blocks::remember(&spool, body, deadline);
        }
        Completion {
            marker: self.marker,
            number: self.number,
            outcome,
            receipt,
            connection: retained,
        }
    }
}

enum Phase {
    Start,
    Headers,
    Blocks,
    Evidence,
    EvidenceProbe,
    Finish,
    Done,
}
#[derive(Clone, Copy)]
enum Expected {
    Headers { cursor: chain::Hash },
    Probe { cursor: chain::Hash },
    Block { header: [u8; 80] },
    Historical { header: [u8; 80] },
}
struct Flight {
    number: u64,
    expected: Expected,
    https_cancellation: Option<Arc<crate::https::Cancellation>>,
}

impl Drop for Flight {
    fn drop(&mut self) {
        if let Some(cancellation) = &self.https_cancellation {
            cancellation.stop();
        }
    }
}

/// One run purpose, with no saved credential or reconstructed caller request.
/// The passive bookmark is only the canonical Running operation to resume.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RunPurpose {
    Requested(Option<[u8; 16]>),
    Passive { resume: Option<[u8; 16]> },
    Receive,
    RecoverySweep,
}
impl RunPurpose {
    pub(crate) fn operation(self) -> Option<[u8; 16]> {
        match self {
            Self::Requested(operation) => operation,
            Self::Passive { .. } | Self::Receive | Self::RecoverySweep => None,
        }
    }
}

/// Facts from one successful completed run; this carries no caller authority.
/// Only the run's accepted Start and genuine terminal response can create it.
pub(crate) struct ReconciliationEvidence {
    started_at: Sample,
    terminal_tip: ChainPoint,
    original_terminal: Sample,
    relay_target: Option<RelayRunTarget>,
}
impl ReconciliationEvidence {
    pub(crate) fn relay_target(&self) -> Option<&RelayRunTarget> {
        self.relay_target.as_ref()
    }

    pub(crate) fn into_parts(self) -> (Sample, ChainPoint, Sample) {
        (self.started_at, self.terminal_tip, self.original_terminal)
    }
}

pub struct SyncRun {
    source: Source,
    spool: PathBuf,
    limits: SyncLimits,
    deadline: Instant,
    marker: Arc<()>,
    context: Option<RuntimeContext>,
    purpose: RunPurpose,
    phase: Phase,
    flight: Option<Flight>,
    next_number: u64,
    header_batches: u32,
    admitted_headers: u32,
    scanned_blocks: u32,
    body_requests: u32,
    started_at: Option<Sample>,
    terminal: Option<(ChainPoint, Sample)>,
    https_terminal_rechecked: bool,
    reconciliation: Option<ReconciliationEvidence>,
    evidence_cursor: Option<ChainPoint>,
    evidence_attempts: usize,
    evidence_limit: Option<usize>,
    evidence_probe_needed: bool,
    relay_operation: Option<[u8; 16]>,
    relay_target: Option<RelayRunTarget>,
    connection: Option<Connection>,
}

impl SyncRun {
    pub fn new(peer: SocketAddr, spool: PathBuf, limits: SyncLimits) -> Result<Self, Error> {
        Self::for_purpose(peer, spool, limits, RunPurpose::Requested(None), None, None)
    }

    pub(crate) fn for_purpose(
        peer: SocketAddr,
        spool: PathBuf,
        limits: SyncLimits,
        purpose: RunPurpose,
        evidence_cursor: Option<ChainPoint>,
        relay_operation: Option<[u8; 16]>,
    ) -> Result<Self, Error> {
        Self::for_source(
            Source::Peer(peer),
            spool,
            limits,
            purpose,
            evidence_cursor,
            relay_operation,
        )
    }

    pub(crate) fn for_source(
        source: Source,
        spool: PathBuf,
        limits: SyncLimits,
        purpose: RunPurpose,
        evidence_cursor: Option<ChainPoint>,
        relay_operation: Option<[u8; 16]>,
    ) -> Result<Self, Error> {
        if !(1..=32).contains(&limits.max_header_batches)
            || limits.max_blocks > 1024
            || limits.timeout.is_zero()
        {
            return Err(Error::InvalidLimits);
        }
        let deadline = Instant::now()
            .checked_add(limits.timeout)
            .ok_or(Error::InvalidLimits)?;
        Ok(Self {
            source,
            spool,
            limits,
            deadline,
            marker: Arc::new(()),
            context: None,
            purpose,
            phase: Phase::Start,
            flight: None,
            next_number: 0,
            header_batches: 0,
            admitted_headers: 0,
            scanned_blocks: 0,
            body_requests: 0,
            started_at: None,
            terminal: None,
            https_terminal_rechecked: false,
            reconciliation: None,
            evidence_cursor,
            evidence_attempts: 0,
            evidence_limit: None,
            evidence_probe_needed: false,
            relay_operation,
            relay_target: None,
            connection: None,
        })
    }

    fn operation_barrier(&self, wallet: &mut Wallet, sample: &Sample) -> Result<(), Error> {
        if let Some(operation) = self.purpose.operation() {
            wallet.sync_operation_barrier(operation, sample)?;
        }
        Ok(())
    }

    fn sample_current(
        &self,
        clock: &mut ClockMonitor,
        wallet: &mut Wallet,
    ) -> Result<Sample, Error> {
        let now = sample(clock, wallet, self.deadline)?;
        self.operation_barrier(wallet, &now)?;
        Ok(now)
    }

    pub fn next(
        &mut self,
        store: &mut ChainStore,
        wallet: &mut Wallet,
        clock: &mut ClockMonitor,
    ) -> Result<Step, Error> {
        self.reconciliation = None;
        if matches!(self.phase, Phase::Done) {
            return Err(Error::InvalidWork);
        }
        if matches!(self.phase, Phase::Start)
            && self.source.receive_only(store.chain().profile())
            && (self.purpose != RunPurpose::Receive
                || self.evidence_cursor.is_some()
                || self.relay_operation.is_some())
        {
            return Err(Error::InvalidWork);
        }
        if self.context.is_none() {
            wallet.claim_sync_run(&self.marker)?;
            self.context = Some(wallet.capture_runtime_context()?);
        }
        // Stale lifecycle evidence must never cause a safety-status write.
        if let Err(error) = self.validate_context(wallet) {
            self.connection = None;
            return Err(error);
        }
        match self.next_current(store, wallet, clock) {
            Ok(step) => Ok(step),
            Err(error) => Err(self.fail(error, wallet)),
        }
    }

    fn next_current(
        &mut self,
        store: &mut ChainStore,
        wallet: &mut Wallet,
        clock: &mut ClockMonitor,
    ) -> Result<Step, Error> {
        remaining(self.deadline)?;
        if self.flight.is_some() {
            return Ok(Step::Waiting);
        }
        loop {
            match self.phase {
                Phase::Start => {
                    store.verify_current()?;
                    if wallet.info()?.profile != store.chain().profile() {
                        return Err(Error::ProfileMismatch);
                    }
                    if matches!(self.source, Source::Directory(_))
                        && store.chain().profile() != Profile::Chipnet
                    {
                        return Err(Error::ProfileMismatch);
                    }
                    if self.source.receive_only(store.chain().profile())
                        && wallet.scan_start_pending()?
                        && !(matches!(self.source, Source::Https(_))
                            && wallet.allows_mainnet_https_first_receive()?)
                    {
                        return Err(Error::InvalidView);
                    }
                    if !crate::wallet_freshness::supports_next(store.chain()) {
                        // The known selected path can remove old support even
                        // when no next-rule work or healthy clock is available.
                        wallet.reconcile_chain(store.chain())?;
                        return Err(Error::Unsupported);
                    }
                    let now = self.sample_current(clock, wallet)?;
                    self.start_sampled(store, wallet, &now)?;
                }
                Phase::Headers => {
                    if self.header_batches == self.limits.max_header_batches {
                        self.phase = if wallet.scan_start_pending()? {
                            Phase::Finish
                        } else {
                            Phase::Blocks
                        };
                        continue;
                    }
                    store.verify_current()?;
                    let dispatch = self.sample_current(clock, wallet)?;
                    let cursor = store.download_tip().hash;
                    let mut request = header_download::Request::prepare(store.chain(), &cursor)?;
                    request.historic_locator = self
                        .chipnet_history(store, wallet)?
                        .map(|history| &history.tip);
                    return self.dispatch(
                        Request::Headers(request),
                        Expected::Headers { cursor },
                        dispatch,
                        wallet,
                    );
                }
                Phase::Blocks => {
                    if self.body_requests == self.limits.max_blocks {
                        self.phase = match self.source {
                            Source::Https(_) => Phase::Evidence,
                            _ => Phase::Finish,
                        };
                        continue;
                    }
                    store.verify_current()?;
                    self.invalidate_old_terminal(store);
                    if wallet.scan_start_pending()? {
                        let (point, observed) = self.terminal.as_ref().ok_or(Error::InvalidView)?;
                        let now = self.sample_current(clock, wallet)?;
                        wallet.bind_scan_start(store.chain(), *point, observed, &now)?;
                    }
                    let Some(header) = next_header(store, wallet)? else {
                        self.phase = Phase::Evidence;
                        continue;
                    };
                    let dispatch = self.sample_current(clock, wallet)?;
                    return self.dispatch(
                        Request::Block {
                            profile: store.chain().profile(),
                            header,
                            spool: self.spool.clone(),
                        },
                        Expected::Block { header },
                        dispatch,
                        wallet,
                    );
                }
                Phase::Evidence => {
                    store.verify_current()?;
                    self.invalidate_old_terminal(store);
                    let view = wallet.scan_view()?;
                    if matches!(self.source, Source::Https(_))
                        && self.terminal.is_some()
                        && !self.https_terminal_rechecked
                        && view.scan_complete
                        && view.discovery_complete
                    {
                        // Refresh the live tip after the counted body scan,
                        // even if the first observation is still young.
                        self.phase = Phase::EvidenceProbe;
                        continue;
                    }
                    if self.purpose == RunPurpose::Receive
                        || self.body_requests == self.limits.max_blocks
                        || !view.scan_complete
                        || !view.discovery_complete
                        || !wallet.has_reconciliation_history()?
                    {
                        self.phase = Phase::Finish;
                        continue;
                    }
                    let points = historical_points(store, wallet)?;
                    let limit = *self.evidence_limit.get_or_insert(points.len());
                    if points.is_empty() || self.evidence_attempts >= limit {
                        self.phase = Phase::Finish;
                        continue;
                    }
                    let dispatch = self.sample_current(clock, wallet)?;
                    let fresh = self.terminal.as_ref().is_some_and(|(_, observed)| {
                        dispatch.elapsed_since(observed).is_some_and(|(utc, mono)| {
                            utc <= Duration::from_secs(60) && mono <= Duration::from_secs(60)
                        })
                    });
                    if self.evidence_probe_needed || !fresh {
                        self.phase = Phase::EvidenceProbe;
                        continue;
                    }
                    let point = successor(&points, self.evidence_cursor);
                    let header = *store
                        .chain()
                        .header(&point.hash)
                        .ok_or(Error::InvalidView)?;
                    let work = self.dispatch(
                        Request::Block {
                            profile: store.chain().profile(),
                            header,
                            spool: self.spool.clone(),
                        },
                        Expected::Historical { header },
                        dispatch,
                        wallet,
                    )?;
                    // Dispatch, not probing or budget exhaustion, advances the
                    // scheduling cursor even if acquisition later fails.
                    self.evidence_cursor = Some(point);
                    self.evidence_attempts += 1;
                    return Ok(work);
                }
                Phase::EvidenceProbe => {
                    if self.header_batches == self.limits.max_header_batches {
                        self.phase = Phase::Finish;
                        continue;
                    }
                    store.verify_current()?;
                    let dispatch = self.sample_current(clock, wallet)?;
                    let cursor = store.download_tip().hash;
                    let request = header_download::Request::prepare(store.chain(), &cursor)?;
                    return self.dispatch(
                        Request::Headers(request),
                        Expected::Probe { cursor },
                        dispatch,
                        wallet,
                    );
                }
                Phase::Finish => {
                    let now = sample(clock, wallet, self.deadline)?;
                    let progress = self.finish_sampled(store, wallet, &now)?;
                    return Ok(Step::Complete(progress));
                }
                Phase::Done => return Err(Error::InvalidWork),
            }
        }
    }

    fn start_sampled(
        &mut self,
        store: &ChainStore,
        wallet: &mut Wallet,
        now: &Sample,
    ) -> Result<(), Error> {
        if !matches!(self.phase, Phase::Start) {
            return Err(Error::InvalidWork);
        }
        // The earlier operation selector is keyless. Actual target identity,
        // material and lifecycle are captured only at this accepted Start,
        // before reconciliation can change any of those facts.
        if !matches!(
            self.purpose,
            RunPurpose::Receive | RunPurpose::RecoverySweep
        ) {
            self.relay_target = wallet.runtime_relay_run_target(self.relay_operation)?;
        }
        if self.directory_scan_complete(store, wallet)? {
            wallet.interrupt_sync(Availability::Unavailable)?;
        } else {
            match self.purpose {
                RunPurpose::Passive { .. } => wallet.begin_passive_sync(store.chain(), now)?,
                RunPurpose::Receive => wallet.begin_receive_sync(store.chain(), now)?,
                RunPurpose::Requested(_) => wallet.begin_sync(store.chain(), now)?,
                RunPurpose::RecoverySweep => {
                    wallet.begin_recovery_sweep_sync(store.chain(), now)?
                }
            }
            store.verify_current()?;
            wallet.sync_reconcile(store.chain(), now)?;
        }
        self.started_at = Some(now.clone());
        self.phase = Phase::Headers;
        Ok(())
    }

    fn chipnet_history(
        &self,
        store: &ChainStore,
        wallet: &Wallet,
    ) -> Result<Option<&'static chipnet_history::History>, Error> {
        if matches!(self.source, Source::Https(_))
            && store.chain().header_count() == 0
            && wallet.permits_chipnet_header_bootstrap()?
        {
            Ok(chipnet_history::checked())
        } else {
            Ok(None)
        }
    }

    fn dispatch(
        &mut self,
        request: Request,
        expected: Expected,
        dispatch: Sample,
        wallet: &Wallet,
    ) -> Result<Step, Error> {
        remaining(self.deadline)?;
        let floor = wallet.effect_floor()?;
        match expected {
            Expected::Headers { .. } | Expected::Probe { .. } => {
                if self.header_batches >= self.limits.max_header_batches {
                    return Err(Error::InvalidWork);
                }
                self.header_batches += 1;
            }
            Expected::Block { .. } | Expected::Historical { .. } => {
                if self.body_requests >= self.limits.max_blocks {
                    return Err(Error::InvalidWork);
                }
                self.body_requests += 1;
            }
        }
        let number = self.next_number;
        self.next_number = self.next_number.checked_add(1).ok_or(Error::InvalidWork)?;
        let https_cancellation = matches!(self.source, Source::Https(_))
            .then(|| Arc::new(crate::https::Cancellation::default()));
        let cache_recovery_body = matches!(expected, Expected::Block { .. })
            && !matches!(self.source, Source::Directory(_))
            && wallet.needs_recovery_watch_scan()?;
        self.flight = Some(Flight {
            number,
            expected,
            https_cancellation: https_cancellation.clone(),
        });
        Ok(Step::Acquire(Work {
            marker: self.marker.clone(),
            number,
            source: self.source.clone(),
            request,
            deadline: self.deadline,
            dispatch,
            floor,
            connection: self.connection.take(),
            https_cancellation,
            cache_recovery_body,
        }))
    }

    pub fn accept(
        &mut self,
        completion: Completion,
        store: &mut ChainStore,
        wallet: &mut Wallet,
        clock: &mut ClockMonitor,
    ) -> Result<(), Error> {
        self.reconciliation = None;
        // Check identity before even touching lifecycle/store state. A foreign
        // result cannot consume this run's legitimate outstanding item.
        if !self.is_expected_completion(&completion) {
            return Err(Error::InvalidWork);
        }
        if let Err(error) = self.validate_context(wallet) {
            self.connection = None;
            self.phase = Phase::Done;
            self.flight = None;
            return Err(error);
        }
        let flight = self.flight.take().expect("checked outstanding work");
        match self.accept_current(flight.expected, completion, store, wallet, clock) {
            Ok(()) => Ok(()),
            Err(error @ (Error::InvalidWork | Error::StaleWork)) => {
                self.connection = None;
                self.phase = Phase::Done;
                Err(error)
            }
            Err(error) => Err(self.fail(error, wallet)),
        }
    }

    /// Identity check only; it performs no clock/source/authority work.
    pub(crate) fn is_expected_completion(&self, completion: &Completion) -> bool {
        Arc::ptr_eq(&self.marker, &completion.marker)
            && self.flight.as_ref().is_some_and(|flight| {
                flight.number == completion.number
                    && matches!(
                        (&flight.expected, &completion.outcome),
                        (_, Err(_))
                            | (
                                Expected::Headers { .. } | Expected::Probe { .. },
                                Ok(Acquired::Headers(_))
                            )
                            | (
                                Expected::Block { .. } | Expected::Historical { .. },
                                Ok(Acquired::Block(_))
                            )
                    )
            })
    }

    fn accept_current(
        &mut self,
        expected: Expected,
        completion: Completion,
        store: &mut ChainStore,
        wallet: &mut Wallet,
        clock: &mut ClockMonitor,
    ) -> Result<(), Error> {
        // Preserve a primary acquisition error just as the synchronous driver.
        let acquired = completion.outcome?;
        let receipt = completion.receipt?;
        let parsed = match &acquired {
            Acquired::Headers(headers) => Parsed::Headers(headers),
            Acquired::Block(payload) => Parsed::Block(payload.parse(Default::default())?),
        };
        let now = sample(clock, wallet, self.deadline)?;
        self.apply_sampled(expected, parsed, receipt, &now, store, wallet)?;
        // Framing/body/source/lifecycle and authoritative publication have all
        // passed. This descriptor carries no authority of its own.
        self.connection = completion.connection;
        Ok(())
    }

    fn apply_sampled(
        &mut self,
        expected: Expected,
        parsed: Parsed<'_>,
        receipt: Sample,
        now: &Sample,
        store: &mut ChainStore,
        wallet: &mut Wallet,
    ) -> Result<(), Error> {
        if now.elapsed_since(&receipt).is_none() {
            return Err(Error::Clock(runtime_clock::Error::Backwards));
        }
        effect_time_for_sample(wallet, now)?;
        self.operation_barrier(wallet, now)?;
        store.verify_current()?;
        // A changed durable request/scan position is rejected without mutation.
        let current = match expected {
            Expected::Headers { cursor } | Expected::Probe { cursor } => {
                store.download_tip().hash == cursor
            }
            Expected::Block { header } => match next_header(store, wallet) {
                Ok(current) => current == Some(header),
                Err(Error::InvalidView) => false,
                Err(error) => return Err(error),
            },
            Expected::Historical { header } => {
                let hash = crate::hash::sha256d(&header);
                historical_points(store, wallet)?
                    .iter()
                    .any(|point| point.hash == hash)
                    && store.chain().header(&hash) == Some(&header)
                    && wallet.scan_view()?.scan_complete
            }
        };
        if !current {
            return Err(Error::StaleWork);
        }
        self.invalidate_old_terminal(store);
        match (expected, parsed) {
            (
                Expected::Headers { cursor } | Expected::Probe { cursor },
                Parsed::Headers(headers),
            ) => {
                let probe = matches!(expected, Expected::Probe { .. });
                let clock = Clock::Healthy(now.utc());
                let history = if probe {
                    None
                } else {
                    self.chipnet_history(store, wallet)?.filter(|history| {
                        headers
                            .first()
                            .is_some_and(|header| header[4..36] == history.tip.hash)
                    })
                };
                let update = match history {
                    Some(history) => {
                        store.admit_download_batch_with_history(history.headers, headers, clock)?
                    }
                    None => store.admit_download_batch(headers, clock)?,
                };
                store.verify_current()?;
                if !self.directory_scan_complete(store, wallet)? {
                    wallet.sync_reconcile(store.chain(), now)?;
                }
                if !crate::wallet_freshness::supports_next(store.chain()) {
                    return Err(Error::Unsupported);
                }
                self.admitted_headers += update.added as u32;
                let selected = store.chain().selected_tip();
                let tail = headers.last().map(|header| crate::hash::sha256d(header));
                if cursor_after_response(cursor, selected.hash, tail)?.is_none() {
                    if !probe {
                        wallet.sync_begin_receipt_backfill(store.chain(), now)?;
                    }
                    self.terminal = Some((
                        ChainPoint {
                            height: selected.height,
                            hash: selected.hash,
                        },
                        receipt,
                    ));
                    self.https_terminal_rechecked = probe;
                    self.evidence_probe_needed = false;
                    self.phase = if probe {
                        Phase::Evidence
                    } else {
                        Phase::Blocks
                    };
                } else {
                    self.terminal = None;
                    self.https_terminal_rechecked = false;
                    self.phase = Phase::Headers;
                }
            }
            (Expected::Block { header }, Parsed::Block(body)) => {
                if body.header() != &header {
                    return Err(Error::InvalidWork);
                }
                wallet.sync_scan_block(store.chain(), &body, now)?;
                self.scanned_blocks += 1;
            }
            (Expected::Historical { header }, Parsed::Block(body)) => {
                if body.header() != &header {
                    return Err(Error::InvalidWork);
                }
                let chain = store.chain();
                let hash = body.hash();
                let point = chain.tip(&hash).ok_or(Error::StaleWork)?;
                if chain
                    .chipnet_activation_height(&hash)
                    .is_some_and(|height| point.height > height)
                {
                    body.check_faster_chipnet_coinbase()?;
                }
                let (_, observed) = self
                    .live_terminal(chain.profile())
                    .ok_or(Error::StaleWork)?;
                wallet.complete_sync_evidence(chain, &body, observed, now)?;
                self.evidence_probe_needed = true;
                self.phase = Phase::Evidence;
            }
            _ => return Err(Error::InvalidWork),
        }
        Ok(())
    }

    fn finish_sampled(
        &mut self,
        store: &ChainStore,
        wallet: &mut Wallet,
        now: &Sample,
    ) -> Result<SyncProgress, Error> {
        self.reconciliation = None;
        effect_time_for_sample(wallet, now)?;
        self.operation_barrier(wallet, now)?;
        store.verify_current()?;
        self.invalidate_old_terminal(store);
        let view = wallet.scan_view()?;
        let profile = store.chain().profile();
        let caught_up = self.terminal.is_some() && view.scan_complete && view.discovery_complete;
        if self.purpose == RunPurpose::RecoverySweep {
            // The caller uses a current terminal observation for this
            // restricted scan without installing ordinary spending proof.
            wallet.interrupt_sync(Availability::CatchingUp)?;
        } else if let Some((_, observed)) = self.live_terminal(profile).filter(|_| caught_up) {
            wallet.complete_sync(store.chain(), observed, now)?;
        } else if self.source.receive_only(profile) && caught_up {
            // Receive-only coverage can publish receipts without spending proof.
            wallet.interrupt_sync(Availability::Unavailable)?;
            if matches!(self.source, Source::Https(_))
                && self.https_terminal_rechecked
                && let Some((point, observed)) = &self.terminal
            {
                wallet.record_https_receive_observation(*point, observed)?;
            }
        } else {
            wallet.interrupt_sync(Availability::CatchingUp)?;
        }
        remaining(self.deadline)?;
        let view = wallet.sync_view_sampled(store, now)?;
        remaining(self.deadline)?;
        if self.purpose != RunPurpose::Receive
            && view.availability == crate::wallet::ChainAvailability::Current
            && view.scan_complete
            && view.discovery_complete
            && self
                .relay_target
                .as_ref()
                .is_none_or(|target| wallet.runtime_relay_run_target_current(target))
            && let (Some(started_at), Some((terminal_tip, original_terminal))) =
                (self.started_at.as_ref(), self.live_terminal(profile))
        {
            self.reconciliation = Some(ReconciliationEvidence {
                started_at: started_at.clone(),
                terminal_tip: *terminal_tip,
                original_terminal: original_terminal.clone(),
                relay_target: self.relay_target.clone(),
            });
        }
        self.phase = Phase::Done;
        self.connection = None;
        Ok(SyncProgress {
            admitted_headers: self.admitted_headers,
            scanned_blocks: self.scanned_blocks,
            header_complete: self.terminal.is_some(),
            view,
        })
    }

    pub(crate) fn take_reconciliation(&mut self) -> Option<ReconciliationEvidence> {
        if matches!(self.phase, Phase::Done) {
            self.reconciliation.take()
        } else {
            None
        }
    }

    fn validate_context(&self, wallet: &Wallet) -> Result<(), Error> {
        wallet.validate_runtime_context(self.context.as_ref().ok_or(Error::InvalidWork)?)?;
        Ok(())
    }
    pub(crate) fn evidence_cursor(&self) -> Option<ChainPoint> {
        self.evidence_cursor
    }
    fn directory_scan_complete(&self, store: &ChainStore, wallet: &Wallet) -> Result<bool, Error> {
        if !matches!(self.source, Source::Directory(_)) {
            return Ok(false);
        }
        let selected = store.chain().selected_tip();
        let view = wallet.scan_view()?;
        Ok(view.scan_complete
            && view.scan_tip
                == Some(ChainPoint {
                    height: selected.height,
                    hash: selected.hash,
                }))
    }

    fn invalidate_old_terminal(&mut self, store: &ChainStore) {
        let selected = store.chain().selected_tip();
        if self.terminal.as_ref().is_some_and(|(point, _)| {
            point.height != selected.height || point.hash != selected.hash
        }) {
            self.terminal = None;
            self.https_terminal_rechecked = false;
        }
    }

    fn live_terminal(&self, profile: Profile) -> Option<&(ChainPoint, Sample)> {
        if self.source.receive_only(profile) {
            return None;
        }
        match self.source {
            Source::Peer(_) => self.terminal.as_ref(),
            Source::Https(_) if self.https_terminal_rechecked => self.terminal.as_ref(),
            _ => None,
        }
    }

    pub(super) fn recovery_tip(&self, profile: Profile) -> Option<super::RecoveryTip> {
        if self.purpose != RunPurpose::RecoverySweep
            || !matches!(self.phase, Phase::Done)
            || !matches!(self.source, Source::Peer(_))
        {
            return None;
        }
        let (point, sample) = self.live_terminal(profile)?;
        Some(super::RecoveryTip {
            point: *point,
            observed: sample.clone(),
        })
    }
    fn fail(&mut self, error: Error, wallet: &mut Wallet) -> Error {
        self.reconciliation = None;
        self.phase = Phase::Done;
        self.connection = None;
        let status = match &error {
            Error::Clock(_) => Availability::ClockUncertain,
            error if error.is_unsupported_interval() => Availability::Unsupported,
            _ => Availability::Unavailable,
        };
        if self.validate_context(wallet).is_ok()
            && let Err(publication) = wallet.interrupt_sync(status)
        {
            return error.status_failure(publication);
        }
        error
    }
}

fn historical_points(store: &ChainStore, wallet: &Wallet) -> Result<Vec<ChainPoint>, Error> {
    let mut points: Vec<_> = wallet
        .scanned_transactions()?
        .into_iter()
        .map(|row| row.chain_point)
        .collect();
    points.sort_unstable();
    points.dedup();
    let selected = store.chain().selected_path();
    if points.iter().any(|point| {
        point
            .height
            .checked_sub(store.chain().profile().checkpoint_height())
            .and_then(|index| selected.get(index as usize))
            != Some(&point.hash)
    }) {
        return Err(Error::InvalidView);
    }
    Ok(points)
}

fn successor(points: &[ChainPoint], cursor: Option<ChainPoint>) -> ChainPoint {
    points
        .iter()
        .copied()
        .find(|point| cursor.is_none_or(|cursor| *point > cursor))
        .unwrap_or(points[0])
}

fn next_header(store: &ChainStore, wallet: &Wallet) -> Result<Option<[u8; 80]>, Error> {
    let view = wallet.scan_view()?;
    let chain = store.chain();
    let selected = chain.selected_tip();
    if view.selected_tip
        != (ChainPoint {
            height: selected.height,
            hash: selected.hash,
        })
    {
        return Err(Error::InvalidView);
    }
    let path = chain.selected_path();
    let selected_position = |point: ChainPoint| {
        point
            .height
            .checked_sub(chain.profile().checkpoint_height())
            .map(|height| height as usize)
            .filter(|position| path.get(*position) == Some(&point.hash))
            .ok_or(Error::InvalidView)
    };
    let position = match view.scan_tip {
        None => selected_position(wallet.scan_first_point()?.ok_or(Error::InvalidView)?)?,
        Some(point) => selected_position(point)? + 1,
    };
    path.get(position)
        .map(|hash| chain.header(hash).copied().ok_or(Error::InvalidView))
        .transpose()
}

fn effect_time_for_sample(wallet: &Wallet, sample: &Sample) -> Result<(), Error> {
    if sample.utc() < wallet.effect_floor()? {
        return Err(Error::Clock(runtime_clock::Error::Backwards));
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod conformance;

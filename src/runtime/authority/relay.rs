//! One runtime-owned public preparation or admitted transaction descriptor.
//! The foreground authority owns the guard, handoff and durable transitions.
use super::*;
use crate::{
    authority::{PublicErrorCode, TransportOutcome},
    https::Post,
    peer::{
        self, AcquireError,
        relay::{Sender, Step},
    },
    synchronization::ReconciliationEvidence,
    wallet::{
        RuntimeContext,
        payments::{
            AdmissionTicket, OwnerRelayOutcome, OwnerRelayReceipt, RelayCandidate, RelayCheckpoint,
            RelayWriteStage,
        },
    },
};
use std::time::Duration;

/// Tests the configured relay's authenticated transport without sending HTTP.
pub(super) struct RelayProbe {
    pending: Option<Post>,
    next: Instant,
}

impl RelayProbe {
    pub(super) fn new() -> Self {
        Self {
            pending: None,
            next: Instant::now(),
        }
    }

    fn poll(&mut self, endpoint: &crate::https::Endpoint) -> Option<Option<Instant>> {
        let now = Instant::now();
        if self.pending.is_none() {
            if now < self.next {
                return None;
            }
            self.next = now + Duration::from_secs(10);
            self.pending =
                crate::https::prepare_post(endpoint, 0, now + Duration::from_secs(15)).ok();
            if self.pending.is_none() {
                return Some(None);
            }
        }
        let outcome = self.pending.as_mut()?.poll_ready()?;
        // Drop cancels the authenticated connection before any body handoff.
        self.pending = None;
        self.next = now + Duration::from_secs(10);
        Some(outcome.ok().map(|()| now + Duration::from_secs(30)))
    }
}

pub(super) enum RelaySlot {
    Preparing {
        candidate: RelayCandidate,
        context: RuntimeContext,
        worker: JoinHandle<std::result::Result<peer::Connection, AcquireError>>,
    },
    Ready {
        candidate: RelayCandidate,
        context: RuntimeContext,
        sender: Sender,
    },
    Sending {
        ticket: Box<AdmissionTicket>,
        sender: Sender,
    },
    Retiring {
        worker: JoinHandle<std::result::Result<peer::Connection, AcquireError>>,
    },
    RetiringHttps {
        post: Post,
    },
}

impl Authority {
    pub(super) fn observe_https_relay(&mut self) {
        if self.phase != ProcessState::Unlocked {
            self.relay_probe = None;
            return;
        }
        if let (Some(probe), Some((_, Some(endpoint)))) = (&mut self.relay_probe, &self.https)
            && let Some(reachable_until) = probe.poll(endpoint)
        {
            self.wallet.set_https_relay_reachability(reachable_until);
        }
    }

    /// Fatal sources cannot safely publish. Close the sender before clearing
    /// unlocked state; leave its conservative durable attempt for startup.
    pub(super) fn abandon_relay(&mut self) {
        self.relay = match self.relay.take() {
            Some(RelaySlot::Preparing { worker, .. } | RelaySlot::Retiring { worker }) => {
                Some(RelaySlot::Retiring { worker })
            }
            Some(RelaySlot::Ready { sender, .. } | RelaySlot::Sending { sender, .. }) => sender
                .disarm_retaining()
                .1
                .map(|post| RelaySlot::RetiringHttps { post }),
            slot @ Some(RelaySlot::RetiringHttps { .. }) => slot,
            None => None,
        };
    }

    pub(super) fn drain_retiring_relay(&mut self) -> Result<bool> {
        if let Some(RelaySlot::RetiringHttps { post }) = &mut self.relay {
            let drained = post.poll().is_some();
            if drained {
                self.relay = None;
            }
            return Ok(drained);
        }
        if !matches!(&self.relay, Some(RelaySlot::Retiring { worker }) if worker.is_finished()) {
            return Ok(false);
        }
        let Some(RelaySlot::Retiring { worker }) = self.relay.take() else {
            unreachable!()
        };
        // A retired handshake or post-write ping cannot create another sender.
        if worker.join().is_err() {
            self.fail(Error);
            return Err(Error);
        }
        Ok(true)
    }

    pub(super) fn stop_relay_with(
        &mut self,
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
    ) -> BoundaryResult<()> {
        let Some(slot) = self.relay.take() else {
            return Ok(());
        };
        match slot {
            RelaySlot::Preparing { worker, .. } | RelaySlot::Retiring { worker } => {
                self.relay = Some(RelaySlot::Retiring { worker })
            }
            slot @ RelaySlot::RetiringHttps { .. } => self.relay = Some(slot),
            RelaySlot::Ready { sender, .. } => {
                sender.disarm();
            }
            RelaySlot::Sending { ticket, sender } => {
                let (outcome, post) = sender.disarm_retaining();
                self.relay = post.map(|post| RelaySlot::RetiringHttps { post });
                self.end_relay(&ticket, outcome, sample, entropy)?;
            }
        }
        Ok(())
    }

    pub(super) fn stop_invalid_relay_with(
        &mut self,
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
    ) -> BoundaryResult<()> {
        let valid = match &self.relay {
            Some(RelaySlot::Preparing {
                candidate, context, ..
            }) => {
                self.wallet.validate_runtime_context(context).is_ok()
                    && self.wallet.runtime_relay_candidate_current(candidate)
            }
            Some(RelaySlot::Ready {
                candidate,
                context,
                sender,
            }) => {
                self.wallet.validate_runtime_context(context).is_ok()
                    && self.wallet.runtime_relay_candidate_current(candidate)
                    && sender.check_prepared().is_ok()
            }
            Some(RelaySlot::Sending { ticket, sender }) => match (self.headers.as_ref(), sample) {
                (Some(store), Some(sample)) => self
                    .wallet
                    .runtime_relay_guard(
                        ticket,
                        &sender.identity(),
                        store.chain(),
                        sample,
                        stage(sender),
                    )
                    .is_ok(),
                _ => false,
            },
            Some(RelaySlot::Retiring { .. } | RelaySlot::RetiringHttps { .. }) | None => true,
        };
        if !valid {
            self.stop_relay_with(sample, entropy)?;
        }
        Ok(())
    }

    fn end_relay(
        &mut self,
        ticket: &AdmissionTicket,
        outcome: TransportOutcome,
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
    ) -> BoundaryResult<()> {
        self.sources()?;
        if self
            .wallet
            .runtime_relay_checkpoint(ticket, RelayCheckpoint::Ended(outcome), sample, entropy)
            .is_err()
        {
            self.fail(Error);
            return Err(BoundaryError::Fatal(Error));
        }
        self.sources()
    }

    fn relay_preparation_failed(
        &mut self,
        candidate: &RelayCandidate,
        code: PublicErrorCode,
        sample: Option<&Sample>,
    ) -> Result<()> {
        self.sources().map_err(|_| Error)?;
        if self
            .wallet
            .runtime_relay_preparation_failed(candidate, code, sample, &mut OsEntropy)
            .is_err()
        {
            self.fail(Error);
            return Err(Error);
        }
        self.sources().map_err(|_| Error)
    }

    /// A successful owning reconciliation is consumed at this boundary even
    /// when there is no current clock or the sole descriptor is occupied.
    pub(super) fn begin_retry(
        &mut self,
        evidence: ReconciliationEvidence,
        sample: Option<&Sample>,
    ) -> Result<bool> {
        if self.relay.is_some() {
            return Ok(false);
        }
        self.sources().map_err(|_| Error)?;
        let candidate = match (self.headers.as_ref(), sample) {
            (Some(store), Some(sample)) => self
                .wallet
                .runtime_retry_relay_candidate(evidence, store, sample),
            _ => return Ok(false),
        };
        self.sources().map_err(|_| Error)?;
        let Ok(Some(candidate)) = candidate else {
            return Ok(false);
        };
        self.start_relay(candidate, sample)?;
        Ok(true)
    }

    pub(super) fn begin_owner_relay(
        &mut self,
        operation: [u8; 16],
        evidence: ReconciliationEvidence,
        sample: Option<&Sample>,
    ) -> Result<bool> {
        if self.relay.is_some() {
            return Ok(false);
        }
        self.sources().map_err(|_| Error)?;
        let candidate = match (self.headers.as_ref(), sample) {
            (Some(store), Some(sample)) => self
                .wallet
                .runtime_owner_relay_candidate(evidence, store, sample),
            _ => return Ok(false),
        };
        self.sources().map_err(|_| Error)?;
        let Ok(Some(candidate)) = candidate else {
            return Ok(false);
        };
        if !candidate.is_owner() || candidate.operation_id() != operation {
            return Ok(false);
        }
        self.start_relay(candidate, sample)?;
        Ok(true)
    }

    /// A live command can consume the already prepared owner descriptor in
    /// place. No command or credential is retained on temporary refusal.
    pub(super) fn owner_relay_with(
        &mut self,
        owner: &OwnerSession,
        command: &Command,
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
    ) -> BoundaryResult<WalletResult<OwnerRelayReceipt>> {
        self.sources()?;
        let ready = match &self.relay {
            Some(RelaySlot::Ready {
                candidate,
                context,
                sender,
            }) if candidate.is_owner()
                && self.wallet.validate_runtime_context(context).is_ok()
                && sender.check_prepared().is_ok() =>
            {
                Some((candidate, sender.identity()))
            }
            _ => None,
        };
        let outcome = self.wallet.runtime_owner_relay(
            owner,
            command,
            ready
                .as_ref()
                .map(|(candidate, identity)| (*candidate, identity)),
            self.headers.as_ref(),
            sample,
            entropy,
        );
        self.sources()?;
        match outcome {
            Ok(OwnerRelayOutcome::Retained(receipt)) => Ok(Ok(receipt)),
            Ok(OwnerRelayOutcome::Pending { operation_id }) => {
                if let Some(controller) = &mut self.controller {
                    controller.nudge_owner_relay(operation_id);
                }
                Ok(Err(wallet::Error::Busy))
            }
            Ok(OwnerRelayOutcome::Admitted { receipt, ticket }) => {
                let Some(RelaySlot::Ready { sender, .. }) = self.relay.take() else {
                    // The wallet publication is already an admitted liability;
                    // only restart normalization may resolve this invariant loss.
                    self.fail(Error);
                    return Err(BoundaryError::Fatal(Error));
                };
                self.relay = Some(RelaySlot::Sending { ticket, sender });
                if let Some(controller) = &mut self.controller {
                    let _ = controller.take_owner_relay_nudge();
                }
                Ok(Ok(receipt))
            }
            Err(error) => {
                if matches!(
                    error,
                    wallet::Error::Storage(_)
                        | wallet::Error::DurabilityUncertain(_)
                        | wallet::Error::InvalidState
                        | wallet::Error::InvalidFormat
                        | wallet::Error::OwnerMismatch
                ) {
                    self.fail(Error);
                    return Err(BoundaryError::Fatal(Error));
                }
                Ok(Err(error))
            }
        }
    }

    fn start_relay(&mut self, candidate: RelayCandidate, sample: Option<&Sample>) -> Result<()> {
        if self.receive_only() {
            return Ok(());
        }
        let context = match self.wallet.capture_runtime_context() {
            Ok(context) => context,
            Err(error) => {
                self.relay_preparation_failed(&candidate, code(&error), sample)?;
                return Ok(());
            }
        };
        if let Some((_, Some(endpoint))) = &self.https {
            let frame = match self.wallet.runtime_relay_frame(&candidate) {
                Ok(frame) => frame,
                Err(error) => {
                    self.relay_preparation_failed(&candidate, code(&error), sample)?;
                    return Ok(());
                }
            };
            match frame.into_https_relay(endpoint.clone()) {
                Ok(sender) => {
                    self.relay = Some(RelaySlot::Ready {
                        candidate,
                        context,
                        sender,
                    });
                }
                Err(error) => {
                    self.relay_preparation_failed(&candidate, preparation_code(&error), sample)?
                }
            }
            return Ok(());
        }
        let peer = self.peer;
        let profile = self.profile();
        // No candidate, wallet/session, frame or signing material enters
        // this public-only connect/version/verack worker.
        match thread::Builder::new().spawn(move || {
            peer::Connection::open(peer, profile, Duration::from_secs(30), 2 * 1024 * 1024)
        }) {
            Ok(worker) => {
                self.relay = Some(RelaySlot::Preparing {
                    candidate,
                    context,
                    worker,
                })
            }
            Err(_) => {
                self.relay_preparation_failed(&candidate, PublicErrorCode::KeyUnavailable, sample)?
            }
        }
        Ok(())
    }

    pub(super) fn relay_step(&mut self, starts_allowed: bool) -> Result<bool> {
        self.sources().map_err(|_| Error)?;
        let mut progress = false;
        if matches!(&self.relay, Some(RelaySlot::Preparing { worker, .. }) if worker.is_finished())
        {
            let Some(RelaySlot::Preparing {
                candidate,
                context,
                worker,
            }) = self.relay.take()
            else {
                unreachable!()
            };
            let connection = match worker.join() {
                Ok(connection) => connection,
                Err(_) => {
                    self.fail(Error);
                    return Err(Error);
                }
            };
            progress = true;
            // Lifecycle invalidation wins over a late public error or success.
            if self.wallet.validate_runtime_context(&context).is_ok()
                && self.wallet.runtime_relay_candidate_current(&candidate)
            {
                let sample = self.sample();
                match connection {
                    Err(error) => self.relay_preparation_failed(
                        &candidate,
                        preparation_code(&error),
                        sample.as_ref(),
                    )?,
                    Ok(connection) => {
                        let frame = self.wallet.runtime_relay_frame(&candidate);
                        match frame {
                            Err(error) => self.relay_preparation_failed(
                                &candidate,
                                code(&error),
                                sample.as_ref(),
                            )?,
                            Ok(frame) => match connection.into_relay(frame) {
                                Err(error) => self.relay_preparation_failed(
                                    &candidate,
                                    preparation_code(&error),
                                    sample.as_ref(),
                                )?,
                                Ok(sender) => {
                                    self.relay = Some(RelaySlot::Ready {
                                        candidate,
                                        context,
                                        sender,
                                    })
                                }
                            },
                        }
                    }
                }
            }
        }

        if matches!(&self.relay, Some(RelaySlot::Ready { candidate, sender, .. })
            if candidate.is_owner() && sender.check_prepared().is_err())
        {
            let Some(RelaySlot::Ready { sender, .. }) = self.relay.take() else {
                unreachable!()
            };
            sender.disarm();
            progress = true;
        }

        if starts_allowed
            && matches!(&self.relay, Some(RelaySlot::Ready { candidate, .. }) if !candidate.is_owner())
        {
            // Actual sources precede the admission sample; preparation already
            // fixed the frame and converted the sole descriptor to nonblocking.
            self.sources().map_err(|_| Error)?;
            let sample = self.sample();
            progress |= self.admit_relay_with(sample.as_ref(), &mut OsEntropy)?;
            if self.relay.is_none() {
                return Ok(progress);
            }
        }

        if matches!(self.relay, Some(RelaySlot::Sending { .. })) {
            // The final accepted clock sample comes after every source read and
            // admission publication. The remaining guard is pure memory work.
            self.sources().map_err(|_| Error)?;
            let sample = self.sample();
            progress |= self.pump_relay_with(sample.as_ref(), &mut OsEntropy)?;
        }

        if starts_allowed && self.relay.is_none() {
            self.sources().map_err(|_| Error)?;
            let sample = self.sample();
            let candidate = match (self.headers.as_ref(), sample.as_ref()) {
                (Some(store), Some(sample)) => self.wallet.runtime_relay_candidate(store, sample),
                _ => return Ok(progress),
            };
            self.sources().map_err(|_| Error)?;
            let Ok(Some(candidate)) = candidate else {
                return Ok(progress);
            };
            self.start_relay(candidate, sample.as_ref())?;
            progress = true;
        }
        Ok(progress)
    }

    /// Admission publishes and returns an opaque ticket without writing. This
    /// accepted-time kernel is shared by the actual actor and conformance.
    pub(super) fn admit_relay_with(
        &mut self,
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
    ) -> Result<bool> {
        let Some(RelaySlot::Ready {
            candidate,
            context,
            sender,
        }) = self.relay.take()
        else {
            return Ok(false);
        };
        if candidate.is_owner() {
            self.relay = Some(RelaySlot::Ready {
                candidate,
                context,
                sender,
            });
            return Ok(false);
        }
        if self.wallet.validate_runtime_context(&context).is_err()
            || !self.wallet.runtime_relay_candidate_current(&candidate)
        {
            sender.disarm();
            return Ok(true);
        }
        if let Err(error) = sender.check_prepared() {
            sender.disarm();
            let code = if matches!(error, AcquireError::Network(_)) {
                PublicErrorCode::NetworkUnavailable
            } else {
                PublicErrorCode::Internal
            };
            self.relay_preparation_failed(&candidate, code, sample)?;
            return Ok(true);
        }
        let admitted = match (self.headers.as_ref(), sample) {
            (Some(store), Some(sample)) => self.wallet.runtime_relay_admit(
                &candidate,
                &sender.identity(),
                store,
                sample,
                entropy,
            ),
            _ => Err(wallet::Error::ClockUnavailable),
        };
        match admitted {
            Ok(ticket) => {
                self.relay = Some(RelaySlot::Sending {
                    ticket: Box::new(ticket),
                    sender,
                })
            }
            Err(error) => {
                sender.disarm();
                self.sources().map_err(|_| Error)?;
                if matches!(
                    error,
                    wallet::Error::Storage(_)
                        | wallet::Error::DurabilityUncertain(_)
                        | wallet::Error::InvalidState
                        | wallet::Error::InvalidFormat
                        | wallet::Error::OwnerMismatch
                ) {
                    self.fail(Error);
                    return Err(Error);
                }
                // Temporary guard loss consumed no admission. A retry's
                // opportunity is gone; only another owning reconciliation may
                // start its next public preparation.
            }
        }
        Ok(true)
    }

    /// Concrete accepted-time write kernel. The production caller checks actual
    /// sources and samples its ClockMonitor immediately before entering here.
    /// Private conformance can qualify that same policy with exposed samples.
    pub(super) fn pump_relay_with(
        &mut self,
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
    ) -> Result<bool> {
        let slot = self.relay.take();
        let Some(RelaySlot::Sending { ticket, mut sender }) = slot else {
            self.relay = slot;
            return Ok(false);
        };
        let allowed = match (self.headers.as_ref(), sample) {
            (Some(store), Some(sample)) => self
                .wallet
                .runtime_relay_guard(
                    &ticket,
                    &sender.identity(),
                    store.chain(),
                    sample,
                    stage(&sender),
                )
                .is_ok(),
            _ => false,
        };
        if !allowed {
            let (outcome, post) = sender.disarm_retaining();
            self.relay = post.map(|post| RelaySlot::RetiringHttps { post });
            self.end_relay(&ticket, outcome, sample, entropy)
                .map_err(|_| Error)?;
            return Ok(true);
        }
        let first = !sender.has_emitted();
        match sender.write_once() {
            Step::Waiting => {
                self.relay = Some(RelaySlot::Sending { ticket, sender });
                Ok(false)
            }
            Step::Progress => {
                self.relay = Some(RelaySlot::Sending { ticket, sender });
                if first {
                    self.sources().map_err(|_| Error)?;
                    let sample = self.sample();
                    let Some(RelaySlot::Sending { ticket, .. }) = &self.relay else {
                        unreachable!()
                    };
                    let result = self.wallet.runtime_relay_checkpoint(
                        ticket,
                        RelayCheckpoint::HandedOff,
                        sample.as_ref(),
                        entropy,
                    );
                    if result.is_err() {
                        self.fail(Error);
                        return Err(Error);
                    }
                    self.sources().map_err(|_| Error)?;
                }
                Ok(true)
            }
            Step::Ended(outcome, connection) => {
                drop(sender);
                self.sources().map_err(|_| Error)?;
                let sample = self.sample();
                self.end_relay(&ticket, outcome, sample.as_ref(), entropy)
                    .map_err(|_| Error)?;
                // Only the public socket crosses this boundary. The transaction
                // and all permission to write its bytes stay on the authority.
                if let Some(connection) = connection
                    && let Ok(worker) = thread::Builder::new()
                        .spawn(move || connection.finish_transaction_delivery())
                {
                    self.relay = Some(RelaySlot::Retiring { worker });
                }
                Ok(true)
            }
        }
    }
}

fn stage(sender: &Sender) -> RelayWriteStage {
    if sender.has_emitted() {
        RelayWriteStage::Continuation
    } else {
        RelayWriteStage::FirstByte
    }
}
fn preparation_code(error: &AcquireError) -> PublicErrorCode {
    match error {
        AcquireError::Network(_)
        | AcquireError::Protocol(_)
        | AcquireError::UnsupportedPeer
        | AcquireError::SelfConnection
        | AcquireError::NotFound => PublicErrorCode::NetworkUnavailable,
        AcquireError::ResourceLimit => PublicErrorCode::KeyUnavailable,
        AcquireError::Entropy(_) => PublicErrorCode::EntropyUnavailable,
        AcquireError::Clock => PublicErrorCode::ClockUncertain,
        AcquireError::InvalidLimits | AcquireError::Storage(_) => PublicErrorCode::Internal,
    }
}

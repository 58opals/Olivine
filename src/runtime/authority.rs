//! Single owned wallet authority. Network acquisition owns public Work only;
//! effects and every protected descriptor write return through these guards.
use super::{BoundaryError, BoundaryResult, Config, Error, Result};
use crate::{
    backup_handoff::monitor_publisher::Publisher,
    chain_store::ChainStore,
    contextual::{Clock, Profile},
    hash::sha256,
    local_protocol::{
        self as wire, Command, CorrelationId, Frame, Hello, OwnerStatus, ProcessState, Request,
        SafeError,
    },
    runtime_clock::{ClockMonitor, Sample},
    synchronization::{Completion, Source, SyncLimits},
    wallet::{
        self, AuthAttempt, AuthRole, CredentialIssue, EffectKind, Entropy, IntegrationHello,
        IntegrationSession, LocalEndpoints, OperationSelector, OsEntropy, OwnerSession,
        PendingChallenge, ReadContext, ReadRequest, ReadSession, RecoveryReceipt, RefusalCode,
        RetainedSyncStep, RetainedSynchronizer, Wallet,
        payments::{OwnerRelayReceipt, PrepareAdmission},
        runtime_bridge::{ControlStamp, EffectResult, OwnerControl},
    },
    wallet_disk::WriterLease,
};
use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::Arc,
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

pub(super) mod discovery;
#[cfg(target_os = "macos")]
mod local_route;
mod relay;
use relay::{RelayProbe, RelaySlot};

type WalletResult<T> = std::result::Result<T, wallet::Error>;

const IDLE_SOURCE_INTERVAL: Duration = Duration::from_millis(50);

pub(super) enum Session {
    Owner(OwnerSession),
    Integration(IntegrationSession),
}
impl Session {
    fn actor(&self) -> ReadSession<'_> {
        match self {
            Self::Owner(owner) => ReadSession::Owner(owner),
            Self::Integration(session) => ReadSession::Integration(session),
        }
    }
    fn owner(&self) -> WalletResult<&OwnerSession> {
        match self {
            Self::Owner(owner) => Ok(owner),
            _ => Err(wallet::Error::AuthorityUnavailable),
        }
    }
}

pub(super) struct ReplyRecipe {
    id: CorrelationId,
    kind: ReplyKind,
    digest: [u8; 32],
}
enum ReplyKind {
    Export {
        receipt: RecoveryReceipt,
    },
    PassphraseRotation {
        status: OwnerStatus,
        sequence: u64,
        snapshot_hash: [u8; 32],
    },
    Cancellation {
        request: wallet::OperationRequest,
        outcome: std::result::Result<(), RefusalCode>,
    },
    Read {
        context: ReadContext,
        request: ReadRequest,
    },
    Submission {
        context: ReadContext,
        request: ReadRequest,
    },
    OwnerRelay {
        context: ReadContext,
        receipt: OwnerRelayReceipt,
    },
    Credential {
        issue: Option<CredentialIssue>,
    },
    Acknowledged {
        command: Command,
    },
    Unsupported {
        command: Command,
    },
    Status,
    RuntimeVersion,
    ClockStatus(bool),
    Control {
        stamp: ControlStamp,
        phase: ProcessState,
        transition: bool,
    },
    Refused {
        code: RefusalCode,
        command: Option<Command>,
    },
}
impl ReplyRecipe {
    pub(super) fn defers_signing(&self) -> bool {
        matches!(self.kind, ReplyKind::Submission { .. })
    }

    pub(super) fn retires_connection(&self) -> bool {
        matches!(self.kind, ReplyKind::Control { .. })
    }
    pub(super) fn retires_others(&self) -> bool {
        matches!(
            self.kind,
            ReplyKind::Control {
                transition: true,
                ..
            }
        )
    }
}

pub(super) struct Authority {
    wallet: Wallet,
    owner_commitment: [u8; 32],
    headers: Option<ChainStore>,
    clock: Option<ClockMonitor>,
    peer: SocketAddr,
    public_receipt_fallback: bool,
    receive_directory: Option<PathBuf>,
    https: Option<(
        crate::chain_https::ChainSource,
        Option<crate::https::Endpoint>,
    )>,
    spool: PathBuf,
    controller: Option<RetainedSynchronizer>,
    worker: Option<Acquisition>,
    relay: Option<RelaySlot>,
    relay_probe: Option<RelayProbe>,
    monitor_delivery: Publisher,
    #[cfg(target_os = "macos")]
    local_route: Option<local_route::Discovery>,
    next_idle_source_check: Instant,
    phase: ProcessState,
    failure: Option<Error>,
}

enum Acquisition {
    Synchronize(JoinHandle<Completion>),
    Discovery(discovery::DiscoveryWorker),
}

impl Authority {
    pub(super) fn open_with_directory(
        config: Config,
        receive_directory: Option<PathBuf>,
    ) -> Result<Self> {
        Self::open_with_transport(config, receive_directory, None, false)
    }

    pub(super) fn open_https(
        config: Config,
        source: crate::chain_https::ChainSource,
        broadcast: Option<crate::https::Endpoint>,
    ) -> Result<Self> {
        Self::open_with_transport(config, None, Some((source, broadcast)), false)
    }

    pub(super) fn open_local(config: Config) -> Result<Self> {
        Self::open_with_transport(config, None, None, true)
    }

    fn open_with_transport(
        config: Config,
        receive_directory: Option<PathBuf>,
        https: Option<(
            crate::chain_https::ChainSource,
            Option<crate::https::Endpoint>,
        )>,
        local: bool,
    ) -> Result<Self> {
        match std::fs::symlink_metadata(config.state_dir.join(super::LOCAL_MARKER)) {
            Ok(_) if local => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && !local => {}
            _ => return Err(Error),
        }
        if (receive_directory.is_some() || https.is_some())
            && (config.headers.is_none()
                || config.peer.port() != 0
                || !config.peer.ip().is_loopback())
        {
            return Err(Error);
        }
        if let Some(directory) = &receive_directory
            && (https.is_some()
                || config.profile != Profile::Chipnet
                || !directory.is_absolute()
                || !directory.is_dir())
        {
            return Err(Error);
        }
        if let Some((_, broadcast)) = &https
            && config.profile == Profile::Chipnet
            && broadcast.is_none()
        {
            return Err(Error);
        }
        let wallet = Wallet::open(&config.state_dir, config.profile).map_err(|_| Error)?;
        let owner_commitment = wallet.runtime_owner_commitment().map_err(|_| Error)?;
        if let Some(headers) = &config.headers {
            headers.verify_current().map_err(|_| Error)?;
            if headers.chain().profile() != config.profile {
                return Err(Error);
            }
        }
        Ok(Self {
            wallet,
            owner_commitment,
            headers: config.headers,
            clock: None,
            peer: config.peer,
            public_receipt_fallback: false,
            receive_directory,
            https,
            monitor_delivery: Publisher::new(config.state_dir.clone()),
            #[cfg(target_os = "macos")]
            local_route: None,
            spool: config.state_dir,
            controller: None,
            worker: None,
            relay: None,
            relay_probe: None,
            next_idle_source_check: Instant::now(),
            phase: ProcessState::Locked,
            failure: None,
        })
    }

    pub(super) fn set_public_receipt_fallback(&mut self, enabled: bool) {
        self.public_receipt_fallback = enabled;
    }

    #[cfg(target_os = "macos")]
    pub(super) fn publish_local_monitor(
        &mut self,
        publish: impl FnMut(&Wallet, Clock) + Send + 'static,
    ) {
        self.monitor_delivery.set_local(publish);
    }

    pub(super) fn start_local(
        &mut self,
        material: &crate::local_protocol::UnlockMaterial,
        verify: impl FnOnce(&mut Wallet) -> bool,
    ) -> Result<()> {
        self.wallet
            .runtime_unlock_local(
                material.as_bytes(),
                self.headers.as_ref().map(ChainStore::chain),
                &mut crate::wallet::OsEntropy,
            )
            .map_err(|_| Error)?;
        if !verify(&mut self.wallet) {
            return Err(Error);
        }
        self.phase = ProcessState::Unlocking;
        self.startup().map_err(|_| Error)?;
        if self.phase != ProcessState::Unlocked || self.sample().is_none() {
            return Err(Error);
        }
        Ok(())
    }

    pub(super) fn bind_local_endpoints(&self) -> Result<LocalEndpoints> {
        self.wallet.bind_local_endpoints().map_err(|_| Error)
    }

    pub(super) fn socket_free_writer(&self) -> Result<WriterLease> {
        self.wallet.socket_free_writer().map_err(|_| Error)
    }

    pub(super) fn profile(&self) -> Profile {
        self.wallet.runtime_profile()
    }
    pub(super) fn phase(&self) -> ProcessState {
        self.phase
    }
    pub(super) fn drained(&self) -> bool {
        self.worker.is_none() && self.relay.is_none()
    }
    pub(super) fn monitor_delivery_ready_to_exit(&self) -> bool {
        self.monitor_delivery.ready_to_exit()
    }
    pub(super) fn failed(&self) -> bool {
        self.failure.is_some()
    }
    pub(super) fn fail(&mut self, error: Error) {
        if self.failure.is_none() {
            self.abandon_relay();
            self.failure = Some(error);
            self.controller = None;
            self.wallet.lock();
            self.phase = ProcessState::Stopping;
        }
    }
    fn sources(&mut self) -> BoundaryResult<()> {
        if self.failed() {
            return Err(BoundaryError::Fatal(Error));
        }
        let valid = self
            .wallet
            .runtime_owner_commitment()
            .is_ok_and(|current| current == self.owner_commitment)
            && self
                .headers
                .as_ref()
                .is_none_or(|headers| headers.verify_current().is_ok());
        if !valid {
            self.fail(Error);
            return Err(BoundaryError::Fatal(Error));
        }
        Ok(())
    }

    fn sample(&mut self) -> Option<Sample> {
        let floor = self.wallet.runtime_time_floor()?;
        if self.clock.is_none() {
            self.clock = ClockMonitor::new(floor).ok();
        }
        self.clock.as_mut()?.sample(floor).ok()
    }

    fn sdk<T>(&mut self, outcome: WalletResult<T>) -> BoundaryResult<T> {
        self.sources()?;
        outcome.map_err(|_| BoundaryError::Unavailable)
    }

    #[cfg(test)]
    pub(super) fn begin_auth(&mut self, role: AuthRole) -> BoundaryResult<AuthAttempt> {
        self.begin_auth_before(role, Instant::now() + Duration::from_secs(5))
    }

    pub(super) fn begin_auth_before(
        &mut self,
        role: AuthRole,
        deadline: Instant,
    ) -> BoundaryResult<AuthAttempt> {
        self.sources()?;
        if self.phase == ProcessState::Stopping
            || (role == AuthRole::Integration && self.phase != ProcessState::Unlocked)
        {
            return Err(BoundaryError::Unavailable);
        }
        let outcome = self.wallet.runtime_auth_attempt_before(role, deadline);
        self.sdk(outcome)
    }

    fn check_challenge_time_with(
        &mut self,
        pending: &PendingChallenge,
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
    ) -> BoundaryResult<()> {
        if pending.challenge().role == AuthRole::Integration {
            self.final_expiry(sample, entropy)?;
        }
        self.wallet
            .runtime_pending_time(pending, sample)
            .map_err(|_| BoundaryError::Unavailable)
    }

    pub(super) fn challenge(
        &mut self,
        attempt: AuthAttempt,
        hello: Hello,
    ) -> BoundaryResult<PendingChallenge> {
        let sample = self.sample();
        self.challenge_with(attempt, hello, sample.as_ref(), &mut OsEntropy)
    }
    fn challenge_with(
        &mut self,
        attempt: AuthAttempt,
        hello: Hello,
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
    ) -> BoundaryResult<PendingChallenge> {
        self.sources()?;
        let outcome = if hello.principal_id == [0; 16] {
            if hello.credential_generation != 1 {
                return Err(BoundaryError::Unavailable);
            }
            self.wallet
                .runtime_owner_challenge(attempt, hello.client_nonce, entropy)
        } else {
            if self.phase != ProcessState::Unlocked {
                return Err(BoundaryError::Unavailable);
            }
            let headers = self.headers.as_ref().ok_or(BoundaryError::Unavailable)?;
            let sample = sample.ok_or(BoundaryError::Unavailable)?;
            self.wallet.runtime_integration_challenge(
                attempt,
                headers,
                IntegrationHello {
                    principal_id: hello.principal_id,
                    credential_generation: hello.credential_generation,
                    client_nonce: hello.client_nonce,
                },
                sample,
                entropy,
            )
        };
        self.sdk(outcome)
    }

    pub(super) fn check_challenge(&mut self, pending: &PendingChallenge) -> BoundaryResult<()> {
        let sample = self.sample();
        self.sources()?;
        if pending.challenge().role == AuthRole::Integration && self.phase != ProcessState::Unlocked
        {
            return Err(BoundaryError::Unavailable);
        }
        let outcome = self.wallet.runtime_pending(
            pending,
            self.headers.as_ref(),
            sample.as_ref(),
            &mut OsEntropy,
        );
        self.sdk(outcome)?;
        let latest = self.sample();
        self.check_challenge_time_with(pending, latest.as_ref(), &mut OsEntropy)
    }

    pub(super) fn authenticate(
        &mut self,
        pending: PendingChallenge,
        proof: [u8; 32],
    ) -> BoundaryResult<Session> {
        let sample = self.sample();
        self.authenticate_with(pending, proof, sample.as_ref(), &mut OsEntropy)
    }
    fn authenticate_with(
        &mut self,
        pending: PendingChallenge,
        proof: [u8; 32],
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
    ) -> BoundaryResult<Session> {
        self.sources()?;
        let outcome = match pending.challenge().role {
            AuthRole::Owner => self
                .wallet
                .authenticate_owner(pending, proof)
                .map(Session::Owner),
            AuthRole::Integration => {
                if self.phase != ProcessState::Unlocked {
                    return Err(BoundaryError::Unavailable);
                }
                self.wallet
                    .runtime_authenticate_integration(
                        pending,
                        proof,
                        self.headers.as_ref().ok_or(BoundaryError::Unavailable)?,
                        sample.ok_or(BoundaryError::Unavailable)?,
                        entropy,
                    )
                    .map(Session::Integration)
            }
        };
        self.sdk(outcome)
    }

    pub(super) fn check_session(&mut self, session: &Session) -> BoundaryResult<()> {
        let sample = self.sample();
        self.check_session_with(session, sample.as_ref(), &mut OsEntropy)?;
        let latest = self.sample();
        self.check_session_time_with(session, latest.as_ref(), &mut OsEntropy)
    }
    fn check_session_time_with(
        &mut self,
        session: &Session,
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
    ) -> BoundaryResult<()> {
        if matches!(session, Session::Integration(_)) {
            self.final_expiry(sample, entropy)?;
        }
        self.wallet
            .runtime_session_time(session.actor(), sample)
            .map_err(|_| BoundaryError::Unavailable)
    }

    fn final_expiry(
        &mut self,
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
    ) -> BoundaryResult<()> {
        if self.wallet.runtime_expiry_due(sample) {
            // A newly observed terminal expiry is published before refusing.
            // No positive output follows this IO, so no resample loop is needed.
            let outcome = self.wallet.runtime_expire(sample, entropy);
            self.stop_invalid_relay_with(sample, entropy)?;
            self.sources()?;
            if outcome.is_err() {
                self.fail(Error);
                return Err(BoundaryError::Fatal(Error));
            }
            return Err(BoundaryError::Unavailable);
        }
        Ok(())
    }
    fn check_session_with(
        &mut self,
        session: &Session,
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
    ) -> BoundaryResult<()> {
        self.sources()?;
        if self.phase == ProcessState::Stopping
            || (matches!(session, Session::Integration(_)) && self.phase != ProcessState::Unlocked)
        {
            return Err(BoundaryError::Unavailable);
        }
        let outcome =
            self.wallet
                .runtime_session(session.actor(), self.headers.as_ref(), sample, entropy);
        self.stop_invalid_relay_with(sample, entropy)?;
        self.sdk(outcome)
    }

    fn status(&self) -> WalletResult<OwnerStatus> {
        let identity = if self.wallet.is_locked() {
            None
        } else {
            let info = self.wallet.info()?;
            Some((info.wallet_id, info.recovery_generation))
        };
        Ok(OwnerStatus {
            process_state: self.phase,
            profile: self.profile(),
            wallet_id: identity.map(|pair| pair.0),
            recovery_generation: identity.map(|pair| pair.1),
        })
    }

    pub(super) fn dispatch(
        &mut self,
        session: &Session,
        request: Request,
    ) -> BoundaryResult<(Frame, ReplyRecipe)> {
        let sample = self.sample();
        let revoked = matches!(&request.command, Command::RevokeIntegration(_));
        let reply = self.dispatch_with(session, request, sample.as_ref(), &mut OsEntropy);
        if revoked && matches!(session, Session::Owner(_)) && self.phase == ProcessState::Unlocked {
            self.poll_monitor_delivery(true);
        }
        reply
    }

    fn poll_monitor_delivery(&mut self, after_revocation: bool) {
        let clock = self
            .sample()
            .map_or(Clock::Unavailable, |sample| Clock::Healthy(sample.utc()));
        self.monitor_delivery
            .poll(&self.wallet, clock, after_revocation);
    }

    fn dispatch_with(
        &mut self,
        session: &Session,
        request: Request,
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
    ) -> BoundaryResult<(Frame, ReplyRecipe)> {
        if (self.receive_only() && !receive_only_command(&request.command))
            || (self.wallet.has_local_receive()
                && matches!(session, Session::Owner(_))
                && !local_owner_command(&request.command))
        {
            self.check_session_with(session, sample, entropy)?;
            return self.make_reply(
                session,
                request.id,
                refused(RefusalCode::Unavailable, None),
                sample,
                entropy,
            );
        }
        if let Command::ExportRecovery { filename, material } = &request.command {
            self.sources()?;
            let outcome = if self.phase == ProcessState::Unlocked {
                self.wallet.runtime_export_recovery(
                    session.actor(),
                    filename,
                    material.as_bytes(),
                    sample,
                    entropy,
                )
            } else {
                Err(wallet::Error::AuthorityUnavailable)
            };
            // No failure or reply recipe may retain the protected request.
            let Request { id, command } = request;
            drop(command);
            self.sources()?;
            let kind = match outcome {
                Ok(receipt) => ReplyKind::Export { receipt },
                Err(error) => refused(code(&error), None),
            };
            return self.make_reply(session, id, kind, sample, entropy);
        }
        if let Command::RotatePassphrase { passphrase } = &request.command {
            self.sources()?;
            let outcome = if self.phase == ProcessState::Unlocked {
                self.wallet.runtime_rotate_passphrase(
                    session.actor(),
                    passphrase.as_bytes(),
                    sample,
                    entropy,
                )
            } else {
                Err(wallet::Error::AuthorityUnavailable)
            };
            // Even a failed admission or postcommit check must discard the
            // phrase before a success/refusal recipe can outlive dispatch.
            let Request { id, command } = request;
            drop(command);
            self.sources()?;
            let kind = match outcome {
                Ok((sequence, snapshot_hash)) => ReplyKind::PassphraseRotation {
                    status: self.status().map_err(|_| BoundaryError::Unavailable)?,
                    sequence,
                    snapshot_hash,
                },
                Err(error) => refused(code(&error), None),
            };
            return self.make_reply(session, id, kind, sample, entropy);
        }
        if let Command::CancelOperation(command) = &request.command {
            let command = *command;
            self.check_cancel_session(session, sample, entropy)?;
            let result = self.wallet.runtime_cancel(
                session.actor(),
                command,
                self.headers.as_ref(),
                sample,
                entropy,
            );
            // Refused admitted cancellation cannot disarm the existing sender.
            if !matches!(self.relay, Some(RelaySlot::Sending { .. })) {
                self.stop_invalid_relay_with(sample, entropy)?;
            }
            self.sources()?;
            return self.make_reply(
                session,
                request.id,
                ReplyKind::Cancellation {
                    request: command,
                    outcome: result.map(|_| ()).map_err(|error| code(&error)),
                },
                sample,
                entropy,
            );
        }
        if matches!(
            request.command,
            Command::ApprovePayment(_) | Command::RejectPayment(_)
        ) {
            // Owner decisions commit their receipt/reduction before retiring an
            // invalid sender. In particular a clock-safe Reject must not End
            // that sender merely because no accepted sample was available.
            self.sources()?;
            if self.phase == ProcessState::Stopping {
                return Err(BoundaryError::Unavailable);
            }
            let outcome = self.wallet.runtime_session(
                session.actor(),
                self.headers.as_ref(),
                sample,
                entropy,
            );
            self.sdk(outcome)?;
        } else {
            self.check_session_with(session, sample, entropy)?;
        }
        let Request { id, command } = request;
        let command = match command {
            Command::FundingAddress(receive) if self.wallet.has_local_receive() => {
                Command::Read(ReadRequest::FirstFundingAddress {
                    wallet_id: receive.wallet_id,
                    account_id: receive.account_id,
                })
            }
            command => command,
        };
        let kind = match command {
            Command::GetOwnerStatus | Command::GetRuntimeVersion => {
                if let Ok(owner) = session.owner() {
                    let outcome = self.wallet.runtime_control(owner, OwnerControl::Status);
                    self.sdk(outcome)?;
                    if matches!(command, Command::GetRuntimeVersion) {
                        ReplyKind::RuntimeVersion
                    } else {
                        ReplyKind::Status
                    }
                } else {
                    refused(RefusalCode::Unavailable, None)
                }
            }
            Command::GetClockStatus => {
                if self.phase == ProcessState::Unlocked && session.owner().is_ok() {
                    ReplyKind::ClockStatus(sample.is_some())
                } else {
                    refused(RefusalCode::Unavailable, None)
                }
            }
            Command::Unlock(material) => {
                let owner = match session.owner() {
                    Ok(owner) => owner,
                    Err(_) => {
                        return self.make_reply(
                            session,
                            id,
                            refused(RefusalCode::Unavailable, None),
                            sample,
                            entropy,
                        );
                    }
                };
                let outcome = self.wallet.runtime_control(owner, OwnerControl::Unlock);
                self.sdk(outcome)?;
                let transition = self.wallet.is_locked();
                if transition {
                    if let Err(error) = self.wallet.runtime_unlock(
                        material.as_bytes(),
                        self.headers.as_ref().map(ChainStore::chain),
                        entropy,
                    ) {
                        if matches!(
                            error,
                            wallet::Error::Authentication | wallet::Error::InvalidPassphrase
                        ) {
                            return self.make_reply(
                                session,
                                id,
                                refused(RefusalCode::KeyUnavailable, None),
                                sample,
                                entropy,
                            );
                        }
                        // Here these verdicts describe the actual decrypted
                        // source, unlike rejection of a new publication candidate.
                        if matches!(
                            error,
                            wallet::Error::InvalidState
                                | wallet::Error::InvalidFormat
                                | wallet::Error::OwnerMismatch
                        ) {
                            self.fail(Error);
                            return Err(BoundaryError::Fatal(Error));
                        }
                        self.sdk::<()>(Err(error))?;
                    }
                    self.phase = ProcessState::Unlocking;
                    self.startup()?;
                }
                let outcome = self.wallet.runtime_control_stamp(owner);
                let stamp = self.sdk(outcome)?;
                ReplyKind::Control {
                    stamp,
                    phase: self.phase,
                    transition,
                }
            }
            Command::Lock | Command::Shutdown => {
                let owner = match session.owner() {
                    Ok(owner) => owner,
                    Err(_) => {
                        return self.make_reply(
                            session,
                            id,
                            refused(RefusalCode::Unavailable, None),
                            sample,
                            entropy,
                        );
                    }
                };
                let shutdown = matches!(command, Command::Shutdown);
                let control = if shutdown {
                    OwnerControl::Shutdown
                } else {
                    OwnerControl::Lock
                };
                let outcome = self.wallet.runtime_control(owner, control);
                if let Err(error) = outcome {
                    self.sources()?;
                    return self.make_reply(
                        session,
                        id,
                        refused(code(&error), None),
                        sample,
                        entropy,
                    );
                }
                // A failed durable closure cannot produce a successful lock
                // acknowledgment even when the old source is still intact.
                self.stop_relay_with(sample, entropy)?;
                if !self.wallet.is_locked()
                    && self.wallet.close_preparations_for_lock(sample).is_err()
                {
                    self.fail(Error);
                    return Err(BoundaryError::Fatal(Error));
                }
                self.controller = None;
                self.wallet.lock();
                self.phase = if shutdown {
                    ProcessState::Stopping
                } else {
                    ProcessState::Locked
                };
                let outcome = self.wallet.runtime_control_stamp(owner);
                let stamp = self.sdk(outcome)?;
                ReplyKind::Control {
                    stamp,
                    phase: self.phase,
                    transition: true,
                }
            }
            command if self.phase != ProcessState::Unlocked => {
                refused(RefusalCode::Unavailable, Some(command))
            }
            Command::Read(request) => {
                let outcome = self.wallet.runtime_read_begin(
                    session.actor(),
                    self.headers.as_ref(),
                    sample,
                    entropy,
                );
                match outcome {
                    Ok(context) => ReplyKind::Read { context, request },
                    Err(error) => {
                        self.sources()?;
                        refused(code(&error), None)
                    }
                }
            }
            Command::FundingAddress(_) if !matches!(session, Session::Integration(_)) => {
                refused(RefusalCode::Unavailable, None)
            }
            Command::PreparePayment(command) if matches!(session, Session::Integration(_)) => {
                let result = self.start_prepare_with(session, command, sample, entropy);
                self.sources()?;
                let admission = match result {
                    Ok(admission) => admission,
                    Err(error) => {
                        return self.make_reply(
                            session,
                            id,
                            refused(code(&error), Some(Command::PreparePayment(command))),
                            sample,
                            entropy,
                        );
                    }
                };
                // Planning and its first durable publication have completed.
                // Never reuse the entry sample for the finish publication.
                let after = self.sample();
                return self.prepare_reply_with(
                    session,
                    id,
                    command,
                    admission,
                    after.as_ref(),
                    entropy,
                );
            }
            Command::SubmitPayment(command) if matches!(session, Session::Integration(_)) => {
                let result = match (session, self.headers.as_ref(), sample) {
                    (Session::Integration(integration), Some(store), Some(sample)) => self
                        .wallet
                        .runtime_submit_intent(integration, command, store, sample, entropy),
                    _ => Err(wallet::Error::ClockUnavailable),
                };
                self.sources()?;
                match result {
                    Ok(_) => {
                        let context = self.wallet.runtime_read_begin(
                            session.actor(),
                            self.headers.as_ref(),
                            sample,
                            entropy,
                        );
                        ReplyKind::Submission {
                            context: self.sdk(context)?,
                            request: ReadRequest::GetOperation {
                                wallet_id: command.wallet_id,
                                selector: OperationSelector::ByRequest {
                                    effect_kind: EffectKind::SubmitPayment,
                                    request_key: command.request_key,
                                },
                            },
                        }
                    }
                    Err(error) => refused(code(&error), Some(Command::SubmitPayment(command))),
                }
            }
            command @ Command::AuthorizePaymentRelay(_) => {
                let outcome = match session.owner() {
                    Ok(owner) => self.owner_relay_with(owner, &command, sample, entropy)?,
                    Err(error) => Err(error),
                };
                self.sources()?;
                match outcome {
                    Ok(receipt) => {
                        let context = self.wallet.runtime_read_begin(
                            session.actor(),
                            self.headers.as_ref(),
                            sample,
                            entropy,
                        );
                        ReplyKind::OwnerRelay {
                            context: self.sdk(context)?,
                            receipt,
                        }
                    }
                    Err(error) => refused(code(&error), Some(command)),
                }
            }
            command @ (Command::PreparePayment(_) | Command::SubmitPayment(_)) => {
                let outcome = self.wallet.runtime_unsupported(
                    session.actor(),
                    &command,
                    self.headers.as_ref(),
                    sample,
                    entropy,
                    true,
                );
                match outcome {
                    Err(wallet::Error::RetainedRefusal(_) | wallet::Error::RequestConflict) => {
                        ReplyKind::Unsupported { command }
                    }
                    Err(error) => {
                        self.sources()?;
                        refused(code(&error), Some(command))
                    }
                    Ok(()) => return Err(BoundaryError::Unavailable),
                }
            }
            command => {
                let defers_signing = matches!(command, Command::ApprovePayment(_));
                let (command, funding_account) = match command {
                    Command::FundingAddress(receive) => {
                        (Command::Receive(receive), Some(receive.account_id))
                    }
                    command => (command, None),
                };
                let outcome = self.wallet.runtime_effect(
                    session.actor(),
                    &command,
                    self.headers.as_ref(),
                    sample,
                    entropy,
                );
                self.stop_invalid_relay_with(sample, entropy)?;
                match outcome {
                    Ok(EffectResult::Operation {
                        wallet_id,
                        operation_id,
                    }) => {
                        let request = if let Some(account_id) = funding_account {
                            ReadRequest::FundingAddress {
                                wallet_id,
                                account_id,
                                operation_id,
                            }
                        } else {
                            ReadRequest::GetOperation {
                                wallet_id,
                                selector: OperationSelector::ById(operation_id),
                            }
                        };
                        let outcome = self.wallet.runtime_read_begin(
                            session.actor(),
                            self.headers.as_ref(),
                            sample,
                            entropy,
                        );
                        let context = self.sdk(outcome)?;
                        if defers_signing {
                            ReplyKind::Submission { context, request }
                        } else {
                            ReplyKind::Read { context, request }
                        }
                    }
                    Ok(EffectResult::Credential(issue)) => {
                        ReplyKind::Credential { issue: Some(issue) }
                    }
                    Ok(EffectResult::Acknowledged) => ReplyKind::Acknowledged { command },
                    Err(error) => {
                        self.sources()?;
                        refused(code(&error), Some(command))
                    }
                }
            }
        };
        self.make_reply(session, id, kind, sample, entropy)
    }

    fn start_prepare_with(
        &mut self,
        session: &Session,
        command: wallet::PrepareRequest,
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
    ) -> WalletResult<PrepareAdmission> {
        let Session::Integration(integration) = session else {
            return Err(wallet::Error::AuthorityUnavailable);
        };
        if self.phase != ProcessState::Unlocked {
            return Err(wallet::Error::AuthorityUnavailable);
        }
        self.wallet.runtime_prepare_start(
            integration,
            command,
            self.headers
                .as_ref()
                .ok_or(wallet::Error::AuthorityUnavailable)?,
            sample.ok_or(wallet::Error::ClockUnavailable)?,
            entropy,
        )
    }

    fn prepare_reply_with(
        &mut self,
        session: &Session,
        id: CorrelationId,
        command: wallet::PrepareRequest,
        admission: PrepareAdmission,
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
    ) -> BoundaryResult<(Frame, ReplyRecipe)> {
        let Session::Integration(integration) = session else {
            return Err(BoundaryError::Unavailable);
        };
        let outcome = match admission {
            PrepareAdmission::Retained(operation) => Ok(operation),
            PrepareAdmission::Planned(work) => match (self.headers.as_ref(), sample) {
                (Some(store), Some(sample)) => {
                    self.wallet
                        .runtime_prepare_finish(integration, work, store, sample, entropy)
                }
                _ => Err(wallet::Error::ClockUnavailable),
            },
        };
        self.sources()?;
        let kind = match outcome {
            Ok(operation_id) => {
                let context = self.wallet.runtime_read_begin(
                    session.actor(),
                    self.headers.as_ref(),
                    sample,
                    entropy,
                );
                let context = self.sdk(context)?;
                ReplyKind::Read {
                    context,
                    request: ReadRequest::GetOperation {
                        wallet_id: command.wallet_id,
                        selector: OperationSelector::ById(operation_id),
                    },
                }
            }
            Err(error) => refused(code(&error), Some(Command::PreparePayment(command))),
        };
        self.make_reply(session, id, kind, sample, entropy)
    }

    fn check_cancel_session(
        &mut self,
        session: &Session,
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
    ) -> BoundaryResult<()> {
        self.sources()?;
        if self.phase != ProcessState::Unlocked {
            return Err(BoundaryError::Unavailable);
        }
        let result =
            self.wallet
                .runtime_cancel_guard(session.actor(), self.headers.as_ref(), sample);
        if result.is_err() {
            self.final_expiry(sample, entropy)?;
        }
        self.sdk(result)
    }

    fn make_reply(
        &mut self,
        session: &Session,
        id: CorrelationId,
        kind: ReplyKind,
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
    ) -> BoundaryResult<(Frame, ReplyRecipe)> {
        let mut recipe = ReplyRecipe {
            id,
            kind,
            digest: [0; 32],
        };
        let frame = self.render(session, &mut recipe, sample, entropy)?;
        recipe.digest = sha256(frame.as_bytes());
        Ok((frame, recipe))
    }

    pub(super) fn check_reply(
        &mut self,
        session: &Session,
        recipe: &mut ReplyRecipe,
    ) -> BoundaryResult<()> {
        let sample = self.sample();
        self.check_reply_with(session, recipe, sample.as_ref(), &mut OsEntropy)?;
        let latest = self.sample();
        self.check_reply_time_with(session, recipe, latest.as_ref(), &mut OsEntropy)
    }
    fn check_reply_time_with(
        &mut self,
        session: &Session,
        recipe: &ReplyRecipe,
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
    ) -> BoundaryResult<()> {
        // The ordinary source/session/method check and exact reprojection just
        // completed. Only accepted time may change before this descriptor write.
        if let ReplyKind::PassphraseRotation {
            status,
            sequence,
            snapshot_hash,
        } = &recipe.kind
        {
            return self.rotation_time(session, *status, *sequence, *snapshot_hash, sample);
        }
        if let ReplyKind::Export { receipt } = &recipe.kind {
            if self.phase != ProcessState::Unlocked {
                return Err(BoundaryError::Unavailable);
            }
            return self
                .wallet
                .runtime_export_time(session.actor(), receipt, sample)
                .map_err(|_| BoundaryError::Unavailable);
        }
        if matches!(recipe.kind, ReplyKind::Control { .. }) {
            return Ok(());
        }
        if matches!(recipe.kind, ReplyKind::Cancellation { .. }) {
            self.final_expiry(sample, entropy)?;
            return self
                .wallet
                .runtime_cancel_time(session.actor(), sample)
                .map_err(|_| BoundaryError::Unavailable);
        }
        if !matches!(
            recipe.kind,
            ReplyKind::Status | ReplyKind::RuntimeVersion | ReplyKind::ClockStatus(_)
        ) {
            self.final_expiry(sample, entropy)?;
        }
        if let ReplyKind::ClockStatus(accepted) = recipe.kind
            && (self.phase != ProcessState::Unlocked || accepted != sample.is_some())
        {
            return Err(BoundaryError::Unavailable);
        }
        self.wallet
            .runtime_session_time(session.actor(), sample)
            .map_err(|_| BoundaryError::Unavailable)?;
        match &recipe.kind {
            ReplyKind::Read { context, request } | ReplyKind::Submission { context, request } => {
                self.wallet
                    .runtime_read_time(self.headers.as_ref(), context, request, sample)
            }
            ReplyKind::OwnerRelay { context, receipt } => self.wallet.runtime_read_time(
                self.headers.as_ref(),
                context,
                &ReadRequest::GetOperation {
                    wallet_id: receipt.wallet_id,
                    selector: OperationSelector::ById(receipt.operation_id),
                },
                sample,
            ),
            ReplyKind::Credential { issue } => self
                .wallet
                .runtime_issue_time(issue.as_ref().ok_or(BoundaryError::Unavailable)?, sample),
            _ => Ok(()),
        }
        .map_err(|_| BoundaryError::Unavailable)
    }
    fn check_reply_with(
        &mut self,
        session: &Session,
        recipe: &mut ReplyRecipe,
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
    ) -> BoundaryResult<()> {
        let latest = self.render(session, recipe, sample, entropy)?;
        if sha256(latest.as_bytes()) != recipe.digest {
            return Err(BoundaryError::Unavailable);
        }
        Ok(())
    }

    fn rotation_time(
        &self,
        session: &Session,
        status: OwnerStatus,
        sequence: u64,
        snapshot_hash: [u8; 32],
        sample: Option<&Sample>,
    ) -> BoundaryResult<()> {
        if self.phase != ProcessState::Unlocked
            || status.process_state != ProcessState::Unlocked
            || self.status().map_err(|_| BoundaryError::Unavailable)? != status
        {
            return Err(BoundaryError::Unavailable);
        }
        self.wallet
            .runtime_rotation_time(session.actor(), sequence, snapshot_hash, sample)
            .map_err(|_| BoundaryError::Unavailable)
    }

    fn render(
        &mut self,
        session: &Session,
        recipe: &mut ReplyRecipe,
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
    ) -> BoundaryResult<Frame> {
        self.sources()?;
        if let ReplyKind::PassphraseRotation {
            status,
            sequence,
            snapshot_hash,
        } = &recipe.kind
        {
            let owner = session.owner().map_err(|_| BoundaryError::Unavailable)?;
            let outcome = self.wallet.runtime_control(owner, OwnerControl::Status);
            self.sdk(outcome)?;
            self.rotation_time(session, *status, *sequence, *snapshot_hash, sample)?;
            return wire::encode_owner_status_reply(&recipe.id, *status)
                .map_err(|_| BoundaryError::Unavailable);
        }
        if let ReplyKind::Export { receipt } = &recipe.kind {
            if self.phase != ProcessState::Unlocked {
                return Err(BoundaryError::Unavailable);
            }
            self.wallet
                .runtime_export_time(session.actor(), receipt, sample)
                .map_err(|_| BoundaryError::Unavailable)?;
            return wire::encode_export_recovery_reply(&recipe.id, receipt)
                .map_err(|_| BoundaryError::Unavailable);
        }
        if let ReplyKind::Control { stamp, phase, .. } = &recipe.kind {
            if self.phase != *phase {
                return Err(BoundaryError::Unavailable);
            }
            let owner = session.owner().map_err(|_| BoundaryError::Unavailable)?;
            let outcome = self.wallet.runtime_check_control_stamp(owner, stamp);
            self.sdk(outcome)?;
            return wire::encode_owner_status_reply(
                &recipe.id,
                self.status().map_err(|_| BoundaryError::Unavailable)?,
            )
            .map_err(|_| BoundaryError::Unavailable);
        }
        if let ReplyKind::Cancellation { request, outcome } = &recipe.kind {
            self.check_cancel_session(session, sample, entropy)?;
            let result = match outcome {
                Ok(_) => match self.wallet.cancellation_response(
                    session.actor(),
                    request,
                    self.headers.as_ref(),
                    sample,
                ) {
                    Ok(response) => wire::encode_read_reply(&recipe.id, response),
                    Err(error) => {
                        self.sources()?;
                        wire::encode_error_reply(&recipe.id, safe(code(&error)))
                    }
                },
                Err(code) => wire::encode_error_reply(&recipe.id, safe(*code)),
            };
            self.sources()?;
            return result.map_err(|_| BoundaryError::Unavailable);
        }
        self.check_session_with(session, sample, entropy)?;
        let outcome = match &mut recipe.kind {
            ReplyKind::Read { context, request } | ReplyKind::Submission { context, request } => {
                let result = self.wallet.runtime_read_finish(
                    session.actor(),
                    self.headers.as_ref(),
                    context,
                    request,
                    sample,
                    entropy,
                );
                match result {
                    Ok(response) => wire::encode_read_reply(&recipe.id, response),
                    Err(error) => {
                        self.sources()?;
                        wire::encode_error_reply(&recipe.id, safe(code(&error)))
                    }
                }
            }
            ReplyKind::OwnerRelay { context, receipt } => {
                let owner = session.owner().map_err(|_| BoundaryError::Unavailable)?;
                let result = self.wallet.runtime_owner_relay_result(
                    owner,
                    self.headers.as_ref(),
                    context,
                    *receipt,
                    sample,
                    entropy,
                );
                match result {
                    Ok(response) => wire::encode_read_reply(&recipe.id, response),
                    Err(error) => {
                        self.sources()?;
                        wire::encode_error_reply(&recipe.id, safe(code(&error)))
                    }
                }
            }
            ReplyKind::Credential { issue } => {
                let owner = session.owner().map_err(|_| BoundaryError::Unavailable)?;
                let delivered = issue.take().ok_or(BoundaryError::Unavailable)?;
                let result = self.wallet.runtime_issue(owner, delivered, sample, entropy);
                let current = self.sdk(result)?;
                let frame = wire::encode_credential_reply(&recipe.id, &current);
                *issue = Some(current);
                frame
            }
            ReplyKind::Acknowledged { command } => {
                let owner = session.owner().map_err(|_| BoundaryError::Unavailable)?;
                let result = self
                    .wallet
                    .runtime_acknowledgment(owner, command, sample, entropy);
                let acknowledged = self.sdk(result)?;
                wire::encode_owner_acknowledged_reply(&recipe.id, acknowledged)
            }
            ReplyKind::Unsupported { command } => {
                let result = self.wallet.runtime_unsupported(
                    session.actor(),
                    command,
                    self.headers.as_ref(),
                    sample,
                    entropy,
                    false,
                );
                let error = result.err().ok_or(BoundaryError::Unavailable)?;
                self.sources()?;
                wire::encode_error_reply(&recipe.id, safe(code(&error)))
            }
            ReplyKind::Status | ReplyKind::RuntimeVersion => {
                let owner = session.owner().map_err(|_| BoundaryError::Unavailable)?;
                let result = self.wallet.runtime_control(owner, OwnerControl::Status);
                self.sdk(result)?;
                if matches!(recipe.kind, ReplyKind::RuntimeVersion) {
                    wire::encode_runtime_version_reply(&recipe.id)
                } else {
                    wire::encode_owner_status_reply(
                        &recipe.id,
                        self.status().map_err(|_| BoundaryError::Unavailable)?,
                    )
                }
            }
            ReplyKind::ClockStatus(accepted) => {
                if self.phase != ProcessState::Unlocked || *accepted != sample.is_some() {
                    return Err(BoundaryError::Unavailable);
                }
                let owner = session.owner().map_err(|_| BoundaryError::Unavailable)?;
                let result = self.wallet.runtime_control(owner, OwnerControl::Status);
                self.sdk(result)?;
                wire::encode_clock_status_reply(&recipe.id, *accepted)
            }
            ReplyKind::Refused { code, command } => {
                if let Some(command) = command {
                    if self.phase != ProcessState::Unlocked
                        && !matches!(*code, RefusalCode::Unavailable)
                    {
                        return Err(BoundaryError::Unavailable);
                    }
                    // A no-effect safe denial does not redispatch the intention.
                    // Retained non-generic errors still require its exact scope.
                    if *code != RefusalCode::Unavailable {
                        let result = self.wallet.runtime_check_effect_scope(
                            session.actor(),
                            command,
                            self.headers.as_ref(),
                            sample,
                            entropy,
                        );
                        self.sdk(result)?;
                    }
                }
                wire::encode_error_reply(&recipe.id, safe(*code))
            }
            ReplyKind::Control { .. } => unreachable!("terminal recipe handled above"),
            ReplyKind::Cancellation { .. } => unreachable!("cancellation recipe handled above"),
            ReplyKind::Export { .. } => unreachable!("export receipt handled above"),
            ReplyKind::PassphraseRotation { .. } => {
                unreachable!("rotation acknowledgment handled above")
            }
        };
        self.sources()?;
        match outcome {
            Ok(frame) => Ok(frame),
            Err(wire::CodecError::UnsupportedData) => {
                wire::encode_error_reply(&recipe.id, safe(RefusalCode::UnsupportedData))
                    .map_err(|_| BoundaryError::Unavailable)
            }
            Err(_) => Err(BoundaryError::Unavailable),
        }
    }

    fn startup(&mut self) -> BoundaryResult<bool> {
        if self.worker.is_some() || self.relay.is_some() {
            return Ok(false);
        }
        self.sources()?;
        if let Some(headers) = &self.headers {
            let outcome = self.wallet.reconcile_chain(headers.chain());
            self.sdk(outcome)?;
        }
        let _ = self.sample();
        let source = match (&self.receive_directory, &self.https) {
            (Some(directory), _) => Source::Directory(directory.clone()),
            (_, Some((source, broadcast))) => {
                Source::Https(Arc::new(source.clone()), broadcast.is_some())
            }
            _ => Source::Peer(self.peer),
        };
        match RetainedSynchronizer::open_source(
            &mut self.wallet,
            source,
            self.spool.clone(),
            SyncLimits::default(),
            self.public_receipt_fallback,
        ) {
            Ok(controller) => {
                self.controller = Some(controller);
                if self.profile() == Profile::Mainnet
                    && self
                        .https
                        .as_ref()
                        .is_some_and(|(_, relay)| relay.is_some())
                {
                    self.wallet.set_https_relay_reachability(None);
                    self.relay_probe = Some(RelayProbe::new());
                }
                self.phase = ProcessState::Unlocked;
                Ok(true)
            }
            Err(crate::synchronization::Error::Wallet(wallet::Error::Busy)) => Ok(false),
            Err(_) => {
                self.fail(Error);
                Err(BoundaryError::Fatal(Error))
            }
        }
    }

    fn receive_only(&self) -> bool {
        self.receive_directory.is_some()
            || self
                .https
                .as_ref()
                .is_some_and(|(_, broadcast)| broadcast.is_none())
    }

    fn idle_without_work(&self) -> bool {
        self.drained()
            && (self.receive_only() || self.wallet.runtime_payment_idle())
            && self
                .controller
                .as_ref()
                .is_some_and(|controller| controller.idle_without_work(&self.wallet))
    }

    fn refresh_relay_wait(&mut self, sample: Option<&Sample>) -> Result<()> {
        if self.wallet.runtime_relay_wait(sample).is_err() {
            self.fail(Error);
            return Err(Error);
        }
        Ok(())
    }

    /// Never waits for acquisition or joins an unfinished worker. Stopping and
    /// failed authorities drain public results without source checks or apply.
    pub(super) fn background_step(&mut self, signing_allowed: bool) -> Result<bool> {
        self.observe_https_relay();
        let payments_allowed = !self.receive_only();
        let signing_allowed = signing_allowed && payments_allowed;
        let mut progress = self.drain_retiring_relay()?;
        progress |= self.drain_orphaned_discovery()?;
        if matches!(&self.worker, Some(Acquisition::Synchronize(worker)) if worker.is_finished()) {
            let Some(Acquisition::Synchronize(worker)) = self.worker.take() else {
                unreachable!("finished synchronization worker")
            };
            let result = worker.join();
            progress = true;
            match result {
                Ok(completion) => {
                    if self.phase == ProcessState::Unlocked && !self.failed() {
                        if self.sources().is_err() {
                            drop(completion);
                            return Err(Error);
                        }
                        if let (Some(controller), Some(headers), Some(clock)) =
                            (&mut self.controller, &mut self.headers, &mut self.clock)
                        {
                            // The controller retains its own peer/job outcome.
                            // Only actual unavailable/uncertain sources stop
                            // this process; a failed new candidate may leave
                            // every current source intact.
                            let accepted =
                                controller.accept(completion, &mut self.wallet, headers, clock);
                            self.sources().map_err(|_| Error)?;
                            // Reconciliation and retained sync bookkeeping are
                            // one serialized step. Retire an invalid/confirmed
                            // sender before any following controller/effect.
                            let after = self.sample();
                            self.stop_invalid_relay_with(after.as_ref(), &mut OsEntropy)
                                .map_err(|_| Error)?;
                            if accepted
                                .as_ref()
                                .err()
                                .is_some_and(crate::synchronization::Error::authority_failure)
                            {
                                self.fail(Error);
                                return Err(Error);
                            }
                        }
                    }
                    // Otherwise the owned public completion and its lease drop.
                }
                Err(_) => {
                    self.fail(Error);
                    return Err(Error);
                }
            }
        }
        if self.phase == ProcessState::Stopping {
            return Ok(progress);
        }
        #[cfg(target_os = "macos")]
        self.poll_local_mainnet_route()?;
        if self.monitor_delivery.due() {
            self.poll_monitor_delivery(false);
        }
        if self.phase == ProcessState::Unlocked
            && let (Some(controller), Some(headers)) = (&mut self.controller, &self.headers)
        {
            match controller.poll_receiving(&mut self.wallet, headers, self.owner_commitment) {
                Ok(observed) => progress |= observed,
                Err(_) => {
                    self.fail(Error);
                    return Err(Error);
                }
            }
        }
        // Defer the idle check only on a turn that can finish without an
        // authority effect. Requests and active work keep their own guards.
        let idle_check_due = Instant::now() >= self.next_idle_source_check;
        let mut idle_time_rejected = false;
        if !progress && !idle_check_due {
            if self.phase == ProcessState::Locked && self.drained() {
                return Ok(false);
            }
            if self.phase == ProcessState::Unlocked && self.idle_without_work() {
                let sample = self.sample();
                if sample.is_some() && !self.wallet.runtime_expiry_due(sample.as_ref()) {
                    self.refresh_relay_wait(sample.as_ref())?;
                    return Ok(false);
                }
                idle_time_rejected = sample.is_none();
            }
        }
        self.sources().map_err(|_| Error)?;
        self.next_idle_source_check = Instant::now() + IDLE_SOURCE_INTERVAL;
        if self.phase == ProcessState::Unlocking {
            return self
                .startup()
                .map(|started| progress || started)
                .map_err(|_| Error);
        }
        if self.phase != ProcessState::Unlocked {
            return Ok(progress);
        }
        // Keep a rejected observation for the original expiry decision. A
        // healthy observation of due work gets a fresh post-verification sample.
        let sample = if idle_time_rejected {
            None
        } else {
            self.sample()
        };
        if self.wallet.runtime_expiry_due(sample.as_ref()) {
            let result = self.wallet.runtime_expire(sample.as_ref(), &mut OsEntropy);
            self.stop_invalid_relay_with(sample.as_ref(), &mut OsEntropy)
                .map_err(|_| Error)?;
            self.sources().map_err(|_| Error)?;
            if result.is_err() {
                self.fail(Error);
                return Err(Error);
            }
            progress = true;
        } else if idle_check_due && !progress && sample.is_some() && self.idle_without_work() {
            // The initial guard verified actual sources on this turn. Quiet
            // maintenance changes only the in-memory relay wait.
            self.refresh_relay_wait(sample.as_ref())?;
            return Ok(false);
        }
        // Startup has reconciled and normalized the canonical liability. The
        // first healthy accepted sample establishes a lost/restarted wait;
        // every run below therefore starts after this refresh.
        self.sources().map_err(|_| Error)?;
        let sample = self.sample();
        self.refresh_relay_wait(sample.as_ref())?;
        if sample.is_some() && self.idle_without_work() {
            return Ok(progress);
        }
        // Starting a sync clears the spend proof. Let an admitted HTTPS
        // transfer finish within its existing deadline before starting one.
        // Already-started sync and every relay guard still run normally.
        let sending_https = matches!(self.relay, Some(RelaySlot::Sending { .. }))
            && self
                .https
                .as_ref()
                .is_some_and(|(_, relay)| relay.is_some());
        if self.worker.is_none()
            && let (Some(controller), Some(headers), Some(clock)) =
                (&mut self.controller, &mut self.headers, &mut self.clock)
            && (!sending_https || controller.has_started_run())
        {
            let next = controller.next(&mut self.wallet, headers, clock);
            // Apply the same barrier for every return, including an error
            // after reconciliation, before spawning returned public work.
            self.sources().map_err(|_| Error)?;
            let after = self.sample();
            self.stop_invalid_relay_with(after.as_ref(), &mut OsEntropy)
                .map_err(|_| Error)?;
            if next
                .as_ref()
                .err()
                .is_some_and(crate::synchronization::Error::authority_failure)
            {
                self.fail(Error);
                return Err(Error);
            }
            // Do not retain a permit across foreground/owner work or an
            // occupied descriptor. The factual completion is take-once after
            // canonical bookkeeping and the source/time/sender barrier.
            let completed = self.controller.as_mut().and_then(|controller| {
                controller
                    .take_reconciliation()
                    .map(|evidence| (controller.take_owner_relay_nudge(), evidence))
            });
            if let Some((owner_operation, evidence)) = completed
                && signing_allowed
                && self.relay.is_none()
            {
                progress |= if let Some(operation) = owner_operation {
                    self.begin_owner_relay(operation, evidence, after.as_ref())?
                } else {
                    self.begin_retry(evidence, after.as_ref())?
                };
            }
            if let Ok(RetainedSyncStep::Acquire(work)) = next {
                self.worker = Some(match thread::Builder::new().spawn(move || work.execute()) {
                    Ok(worker) => Acquisition::Synchronize(worker),
                    Err(_) => {
                        self.fail(Error);
                        return Err(Error);
                    }
                });
                progress = true;
            }
        }
        if signing_allowed {
            progress |= self.sign_ready()?;
        }
        if payments_allowed {
            progress |= self.relay_step(signing_allowed)?;
        }
        self.sources().map_err(|_| Error)?;
        Ok(progress)
    }

    /// Owned bounded signing follows prompt output and owner safety ordering.
    /// Only public signed work crosses the actual post-work clock boundary.
    fn sign_ready(&mut self) -> Result<bool> {
        self.sources().map_err(|_| Error)?;
        let context = match self.wallet.capture_runtime_context() {
            Ok(context) => context,
            Err(_) => return Ok(false),
        };
        let before = self.sample();
        let work = match (self.headers.as_ref(), before.as_ref()) {
            (Some(store), Some(before)) => self.wallet.runtime_sign_ready_start(store, before),
            _ => return Ok(false),
        };
        self.sources().map_err(|_| Error)?;
        let Ok(Some(work)) = work else {
            return Ok(false);
        };
        // CPU work may consume peer freshness or the original preparation age.
        // A rejected actual clock sample discards work without publishing it.
        let after = self.sample();
        if self.wallet.validate_runtime_context(&context).is_err() {
            return Ok(false);
        }
        let outcome = match (self.headers.as_ref(), after.as_ref()) {
            (Some(store), Some(after)) => {
                self.wallet
                    .runtime_sign_ready_finish(work, store, after, &mut OsEntropy)
            }
            _ => return Ok(false),
        };
        self.sources().map_err(|_| Error)?;
        Ok(outcome.is_ok())
    }
}

fn local_owner_command(command: &Command) -> bool {
    matches!(
        command,
        Command::GetOwnerStatus
            | Command::GetRuntimeVersion
            | Command::GetClockStatus
            | Command::Shutdown
            | Command::RevokeIntegration(_)
            | Command::ApprovePayment(_)
            | Command::RejectPayment(_)
            | Command::Read(
                ReadRequest::ListAccounts { .. }
                    | ReadRequest::GetRecoveryStatus { .. }
                    | ReadRequest::ListIntegrations { .. }
                    | ReadRequest::GetOperation { .. }
            )
    )
}

fn receive_only_command(command: &Command) -> bool {
    const READ_RECEIVE: u32 = 1 | 4;
    match command {
        Command::Read(_)
        | Command::Receive(_)
        | Command::FundingAddress(_)
        | Command::GetOwnerStatus
        | Command::GetRuntimeVersion
        | Command::GetClockStatus
        | Command::Unlock(_)
        | Command::Lock
        | Command::Shutdown
        | Command::RevokeIntegration(_) => true,
        Command::EnrollIntegration(grant) => grant.capabilities & !READ_RECEIVE == 0,
        _ => false,
    }
}

fn refused(code: RefusalCode, command: Option<Command>) -> ReplyKind {
    ReplyKind::Refused { code, command }
}
fn safe(code: RefusalCode) -> SafeError {
    SafeError {
        code,
        operation_id: None,
    }
}
fn code(error: &wallet::Error) -> RefusalCode {
    match error {
        wallet::Error::RetainedRefusal(code) | wallet::Error::PaymentBlocked(code) => *code,
        wallet::Error::Locked => RefusalCode::WalletLocked,
        wallet::Error::ClockUnavailable | wallet::Error::ClockBackwards => {
            RefusalCode::ClockUncertain
        }
        wallet::Error::Restricted => RefusalCode::AccountRestricted,
        wallet::Error::StaleCursor => RefusalCode::StaleCursor,
        wallet::Error::StaleState => RefusalCode::StaleState,
        wallet::Error::RequestConflict => RefusalCode::RequestConflict,
        wallet::Error::Busy => RefusalCode::Busy,
        wallet::Error::Entropy(_) | wallet::Error::InvalidRandomIdentity => {
            RefusalCode::EntropyUnavailable
        }
        wallet::Error::Authentication
        | wallet::Error::InvalidPassphrase
        | wallet::Error::ResourceUnavailable => RefusalCode::KeyUnavailable,
        wallet::Error::AddressExhausted => RefusalCode::AllocationExhausted,
        wallet::Error::UnsupportedData => RefusalCode::UnsupportedData,
        wallet::Error::Storage(_) | wallet::Error::InvalidState | wallet::Error::InvalidFormat => {
            RefusalCode::Internal
        }
        wallet::Error::InvalidArguments => RefusalCode::InvalidArguments,
        _ => RefusalCode::Unavailable,
    }
}

#[cfg(test)]
mod conformance;

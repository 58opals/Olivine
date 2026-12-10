//! Bounded trusted-owner synchronization over the concrete durable stores.
//! Header publication precedes wallet accounting; restart reconciles progress.

use std::{
    fmt,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

#[derive(Clone)]
pub(crate) enum Source {
    Peer(SocketAddr),
    Directory(PathBuf),
    /// The relay flag comes from the authority's explicit configuration.
    Https(Arc<crate::chain_https::ChainSource>, bool),
}

impl Source {
    pub(crate) fn receive_only(&self) -> bool {
        matches!(self, Self::Directory(_) | Self::Https(_, false))
    }
}

use crate::{
    block, block_download, chain,
    chain_store::{self, ChainStore},
    contextual::{self, Clock},
    header_download,
    runtime_clock::{self, ClockMonitor, Sample},
    wallet::{self, ScanView, Wallet},
    wallet_freshness::Availability,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyncLimits {
    pub max_header_batches: u32,
    pub max_blocks: u32,
    pub timeout: Duration,
}
impl Default for SyncLimits {
    fn default() -> Self {
        Self {
            max_header_batches: 32,
            max_blocks: 32,
            timeout: Duration::from_secs(300),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncProgress {
    pub admitted_headers: u32,
    pub scanned_blocks: u32,
    pub header_complete: bool,
    pub view: ScanView,
}

#[derive(Debug)]
pub enum Error {
    InvalidLimits,
    ProfileMismatch,
    Clock(runtime_clock::Error),
    Store(chain_store::Error),
    Wallet(wallet::Error),
    Acquire(header_download::AcquireError),
    Body(block::Error),
    NoProgress,
    PeerBehind,
    Unsupported,
    Timeout,
    InvalidView,
    InvalidWork,
    StaleWork,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLimits => f.write_str("invalid synchronization limits"),
            Self::ProfileMismatch => {
                f.write_str("synchronization store and wallet profiles differ")
            }
            Self::Clock(e) => write!(f, "synchronization clock unavailable: {e}"),
            Self::Store(e) => write!(f, "synchronization header store unavailable: {e}"),
            Self::Wallet(e) => write!(f, "synchronization wallet unavailable: {e}"),
            Self::Acquire(e) => write!(f, "synchronization acquisition unavailable: {e}"),
            Self::Body(e) => write!(f, "synchronization body unavailable: {e}"),
            Self::NoProgress => f.write_str("peer returned nonempty headers without progress"),
            Self::PeerBehind => {
                f.write_str("peer's terminal branch does not reach the selected tip")
            }
            Self::Unsupported => f.write_str("selected chain reached its supported rule boundary"),
            Self::Timeout => f.write_str("synchronization deadline exceeded"),
            Self::InvalidView => f.write_str("wallet scan is not on the durable selected path"),
            Self::InvalidWork => {
                f.write_str("completion does not belong to the pending synchronization step")
            }
            Self::StaleWork => {
                f.write_str("synchronization work no longer matches the current view")
            }
        }
    }
}
impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Clock(e) => Some(e),
            Self::Store(e) => Some(e),
            Self::Wallet(e) => Some(e),
            Self::Acquire(e) => Some(e),
            Self::Body(e) => Some(e),
            _ => None,
        }
    }
}
impl Error {
    pub(crate) fn is_unsupported_interval(&self) -> bool {
        matches!(
            self,
            Self::Unsupported
                | Self::Store(chain_store::Error::Chain(chain::Error::Validation(
                    contextual::Error::UnsupportedInterval { .. },
                )))
        )
    }

    /// Failures of the authority's real durable sources are never passive
    /// acquisition failures or ordinary backoff. Public spool IO stays Acquire.
    pub(crate) fn authority_failure(&self) -> bool {
        matches!(
            self,
            Self::Wallet(
                wallet::Error::Storage(_)
                    | wallet::Error::DurabilityUncertain(_)
                    | wallet::Error::ExternalChange,
            ) | Self::Store(chain_store::Error::Io(_) | chain_store::Error::DurabilityUncertain(_))
                | Self::Wallet(wallet::Error::ChainStore(
                    chain_store::Error::Io(_) | chain_store::Error::DurabilityUncertain(_),
                ))
        )
    }

    pub(crate) fn status_failure(self, publication: wallet::Error) -> Self {
        let publication = Self::Wallet(publication);
        if self.authority_failure() && !publication.authority_failure() {
            self
        } else {
            publication
        }
    }
}
impl From<chain_store::Error> for Error {
    fn from(e: chain_store::Error) -> Self {
        Self::Store(e)
    }
}
impl From<wallet::Error> for Error {
    fn from(e: wallet::Error) -> Self {
        Self::Wallet(e)
    }
}
impl From<runtime_clock::Error> for Error {
    fn from(e: runtime_clock::Error) -> Self {
        Self::Clock(e)
    }
}
impl From<header_download::AcquireError> for Error {
    fn from(e: header_download::AcquireError) -> Self {
        Self::Acquire(e)
    }
}
impl From<block::Error> for Error {
    fn from(e: block::Error) -> Self {
        Self::Body(e)
    }
}

mod engine;
mod header_history;
mod receive_directory;
mod recovery_blocks;
#[cfg(test)]
pub(crate) use engine::conformance;
pub use engine::{Completion, Step, SyncRun, Work};
pub(crate) use engine::{ReconciliationEvidence, RunPurpose};

/// The compatibility driver uses the same detached engine and commit path.
pub fn synchronize(
    peer: SocketAddr,
    store: &mut ChainStore,
    wallet: &mut Wallet,
    spool_directory: &Path,
    clock: &mut ClockMonitor,
    limits: SyncLimits,
) -> Result<SyncProgress, Error> {
    let mut run = SyncRun::new(peer, spool_directory.to_owned(), limits)?;
    drive(&mut run, store, wallet, clock, &|| false)
}

fn drive(
    run: &mut SyncRun,
    store: &mut ChainStore,
    wallet: &mut Wallet,
    clock: &mut ClockMonitor,
    cancelled: &impl Fn() -> bool,
) -> Result<SyncProgress, Error> {
    loop {
        if cancelled() {
            return Err(Error::StaleWork);
        }
        match run.next(store, wallet, clock)? {
            Step::Acquire(work) => {
                let completion = work.execute();
                if cancelled() {
                    return Err(Error::StaleWork);
                }
                run.accept(completion, store, wallet, clock)?;
            }
            Step::Waiting => return Err(Error::InvalidWork),
            Step::Complete(progress) => return Ok(progress),
        }
    }
}

/// Process-local terminal evidence for a restricted recovery scan. This
/// does not mint ordinary spend readiness or claim discovery beyond the watch.
pub(crate) struct RecoveryTip {
    point: crate::wallet_scan::ChainPoint,
    observed: Sample,
}

impl RecoveryTip {
    pub(crate) fn check(
        &self,
        store: &ChainStore,
        now: &Sample,
    ) -> Result<crate::wallet_scan::ChainPoint, Error> {
        store.verify_current()?;
        if !crate::wallet_freshness::header_observation_current(
            store.chain(),
            self.point,
            &self.observed,
            now,
        ) {
            return Err(Error::StaleWork);
        }
        Ok(self.point)
    }
}

pub(crate) fn synchronize_recovery(
    peer: SocketAddr,
    store: &mut ChainStore,
    wallet: &mut Wallet,
    spool_directory: &Path,
    clock: &mut ClockMonitor,
    cancelled: impl Fn() -> bool,
) -> Result<Option<RecoveryTip>, Error> {
    let limits = SyncLimits::default();
    let mut deadline = Instant::now() + limits.timeout;
    loop {
        if cancelled() {
            return Err(Error::StaleWork);
        }
        remaining(deadline)?;
        if wallet.recovery_expansion_due()?
            || (wallet.recovery_cache_pending()? && !wallet.scan_view()?.scan_complete)
        {
            // The local derivation is already bounded by the per-branch
            // recovery range. Give acquisition its own deadline afterwards.
            let started = Instant::now();
            let floor = wallet.effect_floor()?;
            while !wallet.prepare_recovery_watches(store.chain(), &clock.sample(floor)?)? {
                if cancelled() {
                    return Err(Error::StaleWork);
                }
            }
            deadline = deadline
                .checked_add(started.elapsed())
                .ok_or(Error::InvalidLimits)?;
        }
        // A fully covered snapshot already contains verified accounting.
        // Rebuilding all scripts is only necessary to scan another body.
        let max_blocks = if wallet.recovery_cache_pending()? {
            0
        } else {
            128
        };
        let mut run = SyncRun::for_purpose(
            peer,
            spool_directory.to_owned(),
            SyncLimits {
                max_blocks,
                timeout: remaining(deadline)?,
                ..limits
            },
            RunPurpose::RecoverySweep,
            None,
            None,
        )?;
        let progress = drive(&mut run, store, wallet, clock, &cancelled)?;
        if progress.view.scan_complete && !wallet.recovery_expansion_due()? {
            return Ok(run.recovery_tip());
        }
        if progress.scanned_blocks == 0
            && progress.admitted_headers == 0
            && max_blocks != 0
            && !wallet.recovery_expansion_due()?
        {
            return Ok(None);
        }
    }
}

fn sample(clock: &mut ClockMonitor, wallet: &Wallet, deadline: Instant) -> Result<Sample, Error> {
    remaining(deadline)?;
    let sample = clock.sample(wallet.effect_floor()?)?;
    remaining(deadline)?;
    Ok(sample)
}

fn remaining(deadline: Instant) -> Result<Duration, Error> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or(Error::Timeout)
}
fn request_timeout(deadline: Instant) -> Result<Duration, Error> {
    Ok(remaining(deadline)?.min(Duration::from_secs(30)))
}

pub(crate) fn cursor_after_response(
    cursor: chain::Hash,
    selected: chain::Hash,
    tail: Option<chain::Hash>,
) -> Result<Option<chain::Hash>, Error> {
    match tail {
        None if cursor == selected => Ok(None),
        None => Err(Error::PeerBehind),
        Some(tail) if tail == cursor => Err(Error::NoProgress),
        Some(tail) => Ok(Some(tail)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonfatal_status_failure_cannot_mask_an_actual_source_failure() {
        use std::io;
        let original = Error::Wallet(wallet::Error::Storage(io::Error::from_raw_os_error(5)));
        let result =
            original.status_failure(wallet::Error::Entropy(io::ErrorKind::UnexpectedEof.into()));
        assert!(
            matches!(result, Error::Wallet(wallet::Error::Storage(error)) if error.raw_os_error() == Some(5))
        );
        let original = Error::Store(chain_store::Error::Io(io::Error::from_raw_os_error(5)));
        let result =
            original.status_failure(wallet::Error::Entropy(io::ErrorKind::UnexpectedEof.into()));
        assert!(
            matches!(result, Error::Store(chain_store::Error::Io(error)) if error.raw_os_error() == Some(5))
        );
        let result = Error::Acquire(header_download::AcquireError::NotFound).status_failure(
            wallet::Error::DurabilityUncertain(io::Error::from_raw_os_error(5)),
        );
        assert!(result.authority_failure());
        assert!(
            matches!(result, Error::Wallet(wallet::Error::DurabilityUncertain(error)) if error.raw_os_error() == Some(5))
        );
        assert!(
            !Error::Acquire(header_download::AcquireError::Storage(
                io::ErrorKind::PermissionDenied.into()
            ))
            .authority_failure()
        );
    }

    #[test]
    fn response_cursor_transitions_use_frozen_independent_answers() {
        fn hash(s: &str) -> chain::Hash {
            std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        }
        let mut count = 0;
        for row in include_str!("../tests/fixtures/sync-cursor-transitions-v1.tsv")
            .lines()
            .filter(|s| !s.starts_with('#'))
        {
            let f: Vec<_> = row.split('\t').collect();
            if f[4] == "restart" {
                continue;
            } // HeaderStore owns durable/legacy reopen.
            let tail = if f[4] == "empty" {
                None
            } else {
                Some(hash(f[5]))
            };
            let result = cursor_after_response(hash(f[1]), hash(f[2]), tail);
            match f[8] {
                "continue" => assert!(
                    matches!(result, Ok(Some(next)) if next == hash(f[7])),
                    "{}",
                    f[0]
                ),
                "terminalEmpty" => assert!(matches!(result, Ok(None)), "{}", f[0]),
                "noProgress" => assert!(matches!(result, Err(Error::NoProgress)), "{}", f[0]),
                "peerBehind" => assert!(matches!(result, Err(Error::PeerBehind)), "{}", f[0]),
                _ => panic!("unknown independent cursor outcome"),
            }
            count += 1;
        }
        assert_eq!(count, 8);
    }
}

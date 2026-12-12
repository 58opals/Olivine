//! Read-only account monitoring over the independently verified chain reader.

use super::{ChainPoint, Profile, State, Status, Totals, TransactionRecord, Watch};
#[cfg(target_os = "macos")]
use crate::wallet_scan::{OwnedOutpoint, TransactionOwnership};
use crate::{
    runtime_clock::Sample,
    wallet_freshness::{CurrentHeaderObservation, current_header_observation},
};

#[cfg(target_os = "macos")]
use std::{collections::BTreeMap, sync::Arc};
use std::{net::SocketAddr, path::PathBuf, rc::Rc};

#[cfg(target_os = "macos")]
#[derive(Debug)]
pub(crate) struct MonitorLedger {
    pub(crate) unspent: Vec<OwnedOutpoint>,
    pub(crate) activity: Option<BTreeMap<[u8; 32], TransactionOwnership>>,
    pub(crate) block_times: BTreeMap<ChainPoint, u32>,
}

#[derive(Clone, Debug)]
pub struct MonitorObservation {
    pub first: ChainPoint,
    pub selected_tip: ChainPoint,
    pub totals: Totals,
    pub history: Vec<TransactionRecord>,
    pub checked_utc: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MonitorStatus {
    Current,
    Stale,
    Incomplete,
    Disconnected,
    Unavailable,
}

#[derive(Debug)]
pub struct MonitorActivity {
    pub status: MonitorStatus,
    pub last_verified: Option<MonitorObservation>,
    pub progress: Option<MonitorProgress>,
    pub made_progress: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MonitorProgress {
    pub selected_tip: ChainPoint,
    pub scanned_tip: Option<ChainPoint>,
}

pub(super) struct Scope {
    pub(super) watches: Rc<[Watch]>,
    pub(super) birth: Option<ChainPoint>,
    observation: Option<MonitorObservation>,
    checked: Option<Sample>,
    #[cfg(target_os = "macos")]
    ledger: Option<Arc<MonitorLedger>>,
}

impl Scope {
    pub(super) fn new(watches: Rc<[Watch]>, birth: Option<ChainPoint>) -> Self {
        Self {
            watches,
            birth,
            observation: None,
            checked: None,
            #[cfg(target_os = "macos")]
            ledger: None,
        }
    }
}

pub struct Monitor(State);

impl Monitor {
    /// Open an immutable watch scope from the pinned checkpoint.
    pub fn open(
        profile: Profile,
        peer: SocketAddr,
        context: &[[u8; 80]],
        spool: PathBuf,
        store: PathBuf,
        create: bool,
        scripts: Vec<[u8; 25]>,
    ) -> Result<Self, &'static str> {
        Self::open_with_optional_peer(
            profile,
            Some(peer),
            context,
            spool,
            store,
            create,
            (scripts, None),
        )
    }

    pub(crate) fn open_with_optional_peer(
        profile: Profile,
        peer: Option<SocketAddr>,
        context: &[[u8; 80]],
        spool: PathBuf,
        store: PathBuf,
        create: bool,
        (mut scripts, birth): (Vec<[u8; 25]>, Option<ChainPoint>),
    ) -> Result<Self, &'static str> {
        if peer.is_some_and(|peer| {
            peer.port() == 0 || peer.ip().is_unspecified() || peer.ip().is_multicast()
        }) || scripts.is_empty()
            || birth.is_some_and(|point| {
                profile != Profile::Mainnet
                    || point.height <= profile.checkpoint_height()
                    || point.hash == [0; 32]
            })
            || scripts.len() > 2 * crate::wallet_scan::RECOVERY_BRANCH_LIMIT as usize
            || scripts
                .iter()
                .any(|script| script[..3] != [0x76, 0xa9, 0x14] || script[23..] != [0x88, 0xac])
        {
            return Err("The monitor has invalid chain or address coverage.");
        }
        scripts.sort_unstable();
        if scripts.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err("The monitor has duplicate watched addresses.");
        }
        let mut state =
            State::open(profile, peer, context, spool).map_err(super::super::startup_failure)?;
        #[cfg(target_os = "macos")]
        {
            state.scan.ownership = Some(BTreeMap::new());
        }
        state.scripts = scripts;
        state.monitor = Some(Scope::new(Rc::from(state.watches()), birth));
        state
            .enable_store(store, create)
            .map_err(super::super::startup_failure)?;
        Ok(Self(state))
    }

    pub fn last_verified(&self) -> Option<&MonitorObservation> {
        self.0.monitor.as_ref()?.observation.as_ref()
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn ledger(&self) -> Option<Arc<MonitorLedger>> {
        self.0.monitor.as_ref()?.ledger.clone()
    }

    /// Committed progress on the locally selected branch, including after replay.
    pub fn progress(&self) -> MonitorProgress {
        MonitorProgress {
            selected_tip: self.0.scan.selected_tip,
            scanned_tip: self.0.scan.scan_tip,
        }
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn set_peer(&mut self, peer: SocketAddr) {
        // The locator cursor is part of the durable header replay sequence.
        self.0.peer = Some(peer);
    }

    pub fn refresh(&mut self) -> MonitorActivity {
        self.refresh_with_observation().0
    }

    pub(crate) fn refresh_with_observation(
        &mut self,
    ) -> (MonitorActivity, Option<CurrentHeaderObservation>) {
        let previous = self.progress();
        let result = self.0.refresh_checked();
        let made_progress = self.progress() != previous;
        let (status, observation) = match result {
            Ok(()) => match self.0.current_observation() {
                Ok(Some(observation)) => (MonitorStatus::Current, Some(observation)),
                Ok(None) => (MonitorStatus::Stale, None),
                Err(_) => (MonitorStatus::Unavailable, None),
            },
            Err(Status::Disconnected) => (MonitorStatus::Disconnected, None),
            Err(Status::Incomplete) => (MonitorStatus::Incomplete, None),
            // A receive budget can expire after committing valid records.
            Err(Status::Unsupported) if made_progress => (MonitorStatus::Incomplete, None),
            Err(_) => (MonitorStatus::Unavailable, None),
        };
        let mut activity = self.activity(status);
        activity.made_progress = made_progress;
        (activity, observation)
    }

    pub(crate) fn activity(&self, status: MonitorStatus) -> MonitorActivity {
        MonitorActivity {
            status,
            last_verified: self.last_verified().cloned(),
            progress: Some(self.progress()),
            made_progress: false,
        }
    }
}

impl State {
    pub(super) fn finish_monitor_observation(&mut self, stamp: u64) -> Result<(), Status> {
        let Some(monitor) = &mut self.monitor else {
            return Ok(());
        };
        let first = self
            .scan
            .first(self.chain.profile())
            .ok_or(Status::Uncertain)?;
        let selected_tip = self.scan.selected_tip;
        if let Some(previous) = &mut monitor.observation
            && previous.first == first
            && previous.selected_tip == selected_tip
        {
            previous.checked_utc = stamp;
        } else {
            monitor.observation = Some(MonitorObservation {
                first,
                selected_tip,
                totals: self.scan.totals().map_err(super::accounting)?,
                history: self.scan.transaction_history.clone(),
                checked_utc: stamp,
            });
            #[cfg(target_os = "macos")]
            {
                monitor.ledger = Some(Arc::new(MonitorLedger {
                    unspent: self
                        .scan
                        .utxos
                        .iter()
                        .map(|coin| OwnedOutpoint {
                            outpoint: coin.outpoint,
                            satoshis: coin.amount_sat,
                        })
                        .collect(),
                    activity: self.scan.ownership.clone(),
                    block_times: self
                        .scan
                        .transaction_history
                        .iter()
                        .filter_map(|row| {
                            let header = self.chain.header(&row.chain_point.hash)?;
                            let time = u32::from_le_bytes(header[68..72].try_into().ok()?);
                            Some((row.chain_point, time))
                        })
                        .collect(),
                }));
            }
        }
        Ok(())
    }

    pub(super) fn complete_monitor_check(&mut self, sample: Sample) -> Result<(), Status> {
        self.finish_monitor_observation(sample.utc())?;
        if let Some(monitor) = &mut self.monitor {
            monitor.checked = Some(sample);
        }
        Ok(())
    }

    pub(super) fn monitor_utc_floor(&self) -> u64 {
        self.monitor
            .as_ref()
            .and_then(|monitor| monitor.observation.as_ref())
            .map_or(0, |observation| observation.checked_utc)
    }

    fn current_observation(&mut self) -> Result<Option<CurrentHeaderObservation>, Status> {
        let monitor = self.monitor.as_ref().ok_or(Status::Uncertain)?;
        let observation = monitor.observation.as_ref().ok_or(Status::Uncertain)?;
        let checked = monitor.checked.as_ref().ok_or(Status::Uncertain)?;
        let now = self
            .clock
            .sample(checked.utc())
            .map_err(|_| Status::Uncertain)?;
        Ok(current_header_observation(
            &self.chain,
            observation.selected_tip,
            checked,
            &now,
        ))
    }
}

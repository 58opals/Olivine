//! Run the independent chain reader off the private app pipe.

use super::{Selected, cache, delivery, number, parse_peer};
use crate::{
    bip32,
    cashaddr::{hash160, p2pkh_script},
    json::{Value, object, string},
    setup::{checkpoint_context, layout::PrivateDirectory, monitor_offer::Offer, peer_discovery},
    wallet::fresh_client_nonce,
    wallet_disk::{PrivateStateFile, read_private_bounded},
    wallet_freshness::CurrentHeaderObservation,
    wallet_scan::{ChainPoint, RECOVERY_BRANCH_LIMIT, TransactionRecord},
    wallet_state::hex,
    watch_only::{
        Monitor, MonitorActivity, MonitorLedger, MonitorObservation, MonitorProgress, MonitorStatus,
    },
};
use std::{
    net::SocketAddr,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

pub(super) const DISPLAY_LIMIT: usize = 100;
const PAUSE: Duration = Duration::from_secs(8);
const DISCOVERED_PEER: &str = "discovered-peer";

pub(super) struct Activity {
    thread: JoinHandle<()>,
    stop: Arc<AtomicBool>,
    snapshot: Arc<Mutex<Snapshot>>,
}

#[derive(Clone)]
pub(super) struct Snapshot {
    pub(super) status: MonitorStatus,
    pub(super) last_verified: Option<Observation>,
    pub(super) progress: Option<MonitorProgress>,
    current: Option<CurrentHeaderObservation>,
    pub(super) peer: Option<SocketAddr>,
}

#[derive(Clone)]
pub(super) struct Observation {
    pub(super) first: ChainPoint,
    pub(super) selected_tip: ChainPoint,
    pub(super) confirmed: u64,
    pub(super) checked_utc: u64,
    pub(super) history: Arc<[TransactionRecord]>,
    pub(super) ledger: Option<Arc<MonitorLedger>>,
}

impl Observation {
    fn from_verified(value: &MonitorObservation, ledger: Option<Arc<MonitorLedger>>) -> Self {
        Self {
            first: value.first,
            selected_tip: value.selected_tip,
            confirmed: value.totals.confirmed_sat,
            checked_utc: value.checked_utc,
            history: Arc::from(value.history.as_slice()),
            ledger,
        }
    }

    pub(super) fn block_time(&self, point: ChainPoint) -> Option<u32> {
        self.ledger.as_ref()?.block_times.get(&point).copied()
    }
}

impl Activity {
    pub(super) fn start(
        offer: &Offer,
        directory: &PrivateDirectory,
        peer: Option<SocketAddr>,
        exclude: Option<SocketAddr>,
    ) -> Option<Self> {
        let offer = Offer::verify_catalog(offer.bytes(), &offer.source_pin).ok()?;
        let last_verified = cache::load(directory, &offer);
        let mut saved = last_verified
            .as_ref()
            .map(|view| (view.selected_tip, view.checked_utc));
        let status = if last_verified.is_some() {
            MonitorStatus::Stale
        } else {
            MonitorStatus::Incomplete
        };
        let directory = directory.path().to_owned();
        let stop = Arc::new(AtomicBool::new(false));
        let snapshot = Arc::new(Mutex::new(Snapshot {
            status,
            last_verified,
            progress: None,
            current: None,
            peer: None,
        }));
        let signal = Arc::clone(&stop);
        let output = Arc::clone(&snapshot);
        let thread = thread::Builder::new()
            .name("olivine-monitor".into())
            .spawn(move || {
                run(
                    &offer,
                    &directory,
                    peer,
                    exclude,
                    &signal,
                    |next, ledger, current, peer| {
                        let observation = next
                            .last_verified
                            .as_ref()
                            .map(|view| Observation::from_verified(view, ledger));
                        if let Some(view) = &observation
                            && saved.is_none_or(|(tip, checked)| {
                                tip != view.selected_tip
                                    || checked.saturating_add(60) <= view.checked_utc
                            })
                            && cache::save(&directory, &offer, view).is_ok()
                        {
                            saved = Some((view.selected_tip, view.checked_utc));
                        }
                        if let Ok(mut snapshot) = output.lock() {
                            snapshot.status = if next.status == MonitorStatus::Disconnected
                                && next.made_progress
                            {
                                MonitorStatus::Incomplete
                            } else {
                                next.status
                            };
                            snapshot.progress = next.progress;
                            snapshot.current = current;
                            snapshot.peer = peer;
                            if let Some(mut view) = observation {
                                if let Some(previous) = &snapshot.last_verified
                                    && previous.selected_tip == view.selected_tip
                                {
                                    view.checked_utc = view.checked_utc.max(previous.checked_utc);
                                }
                                snapshot.last_verified = Some(view);
                            }
                        }
                    },
                );
            })
            .ok()?;
        Some(Self {
            thread,
            stop,
            snapshot,
        })
    }

    pub(super) fn snapshot(&self) -> Option<Snapshot> {
        let mut snapshot = self.snapshot.lock().ok()?;
        if snapshot.status == MonitorStatus::Current
            && !snapshot
                .current
                .as_ref()
                .is_some_and(CurrentHeaderObservation::is_current)
        {
            // Once rejected, only another verified peer observation can restore currentness.
            snapshot.status = MonitorStatus::Stale;
            snapshot.current = None;
        }
        Some(snapshot.clone())
    }
}

impl Drop for Activity {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.thread.thread().unpark();
    }
}

fn run(
    offer: &Offer,
    directory: &Path,
    pinned_peer: Option<SocketAddr>,
    exclude: Option<SocketAddr>,
    stop: &AtomicBool,
    mut update: impl FnMut(
        MonitorActivity,
        Option<Arc<MonitorLedger>>,
        Option<CurrentHeaderObservation>,
        Option<SocketAddr>,
    ),
) {
    let unavailable = || MonitorActivity {
        status: MonitorStatus::Unavailable,
        last_verified: None,
        progress: None,
        made_progress: false,
    };
    let Ok(scripts) = scripts(offer, stop) else {
        update(unavailable(), None, None, None);
        return;
    };
    let Ok(scratch) = Scratch::create(directory) else {
        update(unavailable(), None, None, None);
        return;
    };

    let automatic = pinned_peer.is_none();
    let mut cached = automatic
        .then(|| cached_peer(directory))
        .flatten()
        .filter(|peer| exclude.is_none_or(|primary| primary.ip() != peer.ip()));
    let mut peer = pinned_peer.or(cached);
    let mut disconnected = None;
    let mut monitor = None;
    while !stop.load(Ordering::Relaxed) {
        if monitor.is_none() {
            // Replay verified local progress even if no route has been discovered.
            monitor = open(offer, directory, scratch.0.path(), peer, scripts.clone()).ok();
            if stop.load(Ordering::Relaxed) {
                break;
            }
            if let Some(monitor) = &monitor {
                let status = if peer.is_none() {
                    MonitorStatus::Disconnected
                } else if monitor.last_verified().is_some() {
                    MonitorStatus::Stale
                } else {
                    MonitorStatus::Incomplete
                };
                update(monitor.activity(status), monitor.ledger(), None, None);
            }
        }
        let (next, current) = if let Some(monitor) = &mut monitor {
            peer = peer.or_else(|| {
                // Try another peer first, then retry the previous peer if no
                // usable replacement is available.
                peer_discovery::select_available(exclude.or(disconnected), || {
                    stop.load(Ordering::Relaxed)
                })
                .ok()
                .or(disconnected)
            });
            if stop.load(Ordering::Relaxed) {
                break;
            }
            if let Some(address) = peer {
                monitor.set_peer(address);
                monitor.refresh_with_observation()
            } else {
                (monitor.activity(MonitorStatus::Disconnected), None)
            }
        } else {
            (unavailable(), None)
        };
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let status = next.status;
        let observed_peer = peer.filter(|_| current.is_some());
        if automatic {
            if status == MonitorStatus::Disconnected && !next.made_progress && peer.is_some() {
                disconnected = peer.take();
            } else if matches!(status, MonitorStatus::Current | MonitorStatus::Stale)
                && let Some(address) = peer
                && cached != Some(address)
                && PrivateStateFile::open(&directory.join(DISCOVERED_PEER))
                    .and_then(|mut file| file.publish(address.to_string().as_bytes()))
                    .is_ok()
            {
                cached = Some(address);
            }
        }
        update(
            next,
            monitor.as_ref().and_then(Monitor::ledger),
            current,
            observed_peer,
        );
        if !stop.load(Ordering::Relaxed) {
            thread::park_timeout(PAUSE);
        }
    }
}

struct Scratch(PrivateDirectory);

impl Scratch {
    fn create(path: &Path) -> Result<Self, ()> {
        let directory = PrivateDirectory::open(path.to_owned()).map_err(|_| ())?;
        let nonce = fresh_client_nonce().map_err(|_| ())?;
        let spool = directory.child(&format!("spool-{}", hex(&nonce[..16])));
        PrivateDirectory::create(spool).map(Self).map_err(|_| ())
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if self.0.verify().is_ok() {
            let _ = std::fs::remove_dir(self.0.path());
        }
    }
}

fn cached_peer(path: &Path) -> Option<SocketAddr> {
    let bytes = read_private_bounded(path, DISCOVERED_PEER, 64).ok()?;
    parse_peer(std::str::from_utf8(&bytes).ok()?)
        .filter(|peer| peer_discovery::is_public_peer(*peer))
}

fn open(
    offer: &Offer,
    path: &Path,
    spool: &Path,
    peer: Option<SocketAddr>,
    scripts: Vec<[u8; 25]>,
) -> Result<Monitor, &'static str> {
    const ERROR: &str = "The verified history store is unavailable.";
    let directory = PrivateDirectory::open(path.to_owned()).map_err(|_| ERROR)?;
    // The full HD scope must rebuild from the checkpoint. A narrower store
    // cannot supply either its previous accounting or its scanned frontier.
    let store =
        PrivateDirectory::open_or_create(directory.child("history-hd-v1")).map_err(|_| ERROR)?;
    let create = match std::fs::symlink_metadata(store.child("watch.head")) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
        Ok(_) => false,
        Err(_) => return Err(ERROR),
    };
    Monitor::open_with_optional_peer(
        offer.profile,
        peer,
        &checkpoint_context(offer.profile)?,
        spool.to_owned(),
        store.path().to_owned(),
        create,
        (scripts, offer.birth),
    )
}

fn scripts(offer: &Offer, stop: &AtomicBool) -> Result<Vec<[u8; 25]>, ()> {
    // Either branch can use different raw indices as the installation's
    // receive/change allocation grows. Cover the entire supported envelope.
    thread::scope(|scope| {
        let change = thread::Builder::new()
            .name("olivine-monitor-change".into())
            .spawn_scoped(scope, || branch_scripts(offer, true, stop))
            .map_err(|_| ())?;
        let mut receive = branch_scripts(offer, false, stop)?;
        receive.extend(change.join().map_err(|_| ())??);
        Ok(receive)
    })
}

fn branch_scripts(offer: &Offer, change: bool, stop: &AtomicBool) -> Result<Vec<[u8; 25]>, ()> {
    let branch = offer.branch(change).map_err(|_| ())?;
    let mut scripts = Vec::with_capacity(RECOVERY_BRANCH_LIMIT as usize);
    for index in 0..RECOVERY_BRANCH_LIMIT {
        if stop.load(Ordering::Relaxed) {
            return Err(());
        }
        match branch.child(index) {
            Ok(key) => scripts.push(p2pkh_script(&hash160(&key.public_key()))),
            Err(bip32::Error::InvalidChild) => {}
            Err(_) => return Err(()),
        }
    }
    Ok(scripts)
}

impl Selected {
    pub(super) fn activity_snapshot(&self) -> Option<Snapshot> {
        self.activity.as_ref().and_then(Activity::snapshot)
    }

    pub(super) fn verification_status(&self, view: Option<&Snapshot>) -> &'static str {
        match view.map(|view| view.status) {
            Some(MonitorStatus::Current) => "connected",
            Some(MonitorStatus::Stale) => "stale",
            Some(MonitorStatus::Incomplete) => "syncing",
            Some(MonitorStatus::Disconnected) => "disconnected",
            Some(MonitorStatus::Unavailable) => "unavailable",
            None if self.peer.is_none() && self.offer.birth.is_none() => "offline",
            None if self.offer.birth.is_some() => "syncing",
            None => "unavailable",
        }
    }

    pub(super) fn complete_at(&self, view: &Snapshot, observation: &Observation) -> bool {
        view.progress.is_some_and(|progress| {
            progress.selected_tip == observation.selected_tip
                && progress.scanned_tip == Some(progress.selected_tip)
        }) && matches!(
            view.status,
            MonitorStatus::Current | MonitorStatus::Stale | MonitorStatus::Disconnected
        ) && self.offer.history_start.is_some()
    }

    pub(super) fn activity_fields(
        &self,
        view: Option<&Snapshot>,
        root: &PrivateDirectory,
        fields: &mut Vec<(&'static str, Value)>,
    ) {
        let status = self.verification_status(view);
        fields.push(("status", string(status)));
        let last = view.and_then(|view| view.last_verified.as_ref());
        let progress = view.and_then(|view| view.progress);
        if let Some(progress) = progress {
            let mut fields_at_tip = vec![("selectedTip", point(progress.selected_tip))];
            if let Some(scanned) = progress.scanned_tip {
                fields_at_tip.push(("scannedTip", point(scanned)));
            }
            fields.push(("chainProgress", object(fields_at_tip)));
        }
        let complete = view
            .zip(last)
            .is_some_and(|(view, last)| self.complete_at(view, last));
        fields.push(("historyComplete", Value::Bool(complete)));
        if self.offer.is_local() {
            let history = last.map_or(&[][..], |view| view.history.as_ref());
            let retained = delivery::has_unmatched_admission(self, history);
            let coverage = match (last, status, complete) {
                (None, _, _) => "unavailable",
                (Some(_), "connected", true) => "current",
                (Some(_), "connected", false) => "incomplete",
                (Some(_), _, _) => "stale",
            };
            fields.push((
                "paymentEvidence",
                object([
                    ("retainedAdmission", Value::Bool(retained)),
                    ("chainCoverage", string(coverage)),
                ]),
            ));
        }
        let (receive_end, change_end) = if self.activity.is_some() {
            (RECOVERY_BRANCH_LIMIT, RECOVERY_BRANCH_LIMIT)
        } else {
            (self.offer.receive_end, self.offer.change_end)
        };
        fields.push(("receiveEnd", number(receive_end)));
        fields.push(("changeEnd", number(change_end)));
        fields.push((
            "coverageStart",
            number(last.map_or(self.offer.profile.checkpoint_height(), |view| {
                view.first.height
            })),
        ));
        if let Some(verified) = last {
            fields.push((
                "lastVerifiedHistoryComplete",
                Value::Bool(self.offer.history_start.is_some()),
            ));
            fields.push(("height", number(verified.selected_tip.height)));
            fields.push((
                "blockHash",
                string(display_hash(verified.selected_tip.hash)),
            ));
            fields.push(("confirmed", number(verified.confirmed)));
            fields.push(("lastChecked", number(verified.checked_utc)));
        }
        fields.push((
            "transactions",
            Value::Array(last.map_or_else(Vec::new, |view| self.transactions(root, view))),
        ));
    }

    fn transactions(&self, root: &PrivateDirectory, view: &Observation) -> Vec<Value> {
        view.history
            .iter()
            .take(DISPLAY_LIMIT)
            .map(|row| {
                let mut fields = vec![
                    ("id", string(display_hash(row.txid))),
                    ("height", number(row.chain_point.height)),
                    ("incoming", number(row.incoming_sat)),
                    ("outgoing", number(row.outgoing_sat)),
                    (
                        "delta",
                        number(i128::from(row.incoming_sat) - i128::from(row.outgoing_sat)),
                    ),
                ];
                if let Some(fee) = row.fee_sat {
                    fields.push(("fee", number(fee)));
                }
                if let Some(time) = view.block_time(row.chain_point) {
                    fields.push(("blockTime", number(time)));
                }
                if let Some(paid) = delivery::payment(root, self, row) {
                    fields.push(("confirmedBy", string(&self.offer.installation)));
                    fields.push(("paid", number(paid)));
                }
                object(fields)
            })
            .collect()
    }
}

fn point(point: ChainPoint) -> Value {
    object([
        ("height", number(point.height)),
        ("blockHash", string(display_hash(point.hash))),
    ])
}

pub(super) fn display_hash(mut bytes: [u8; 32]) -> String {
    bytes.reverse();
    hex(&bytes)
}

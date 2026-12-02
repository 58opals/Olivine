//! Run the independent chain reader off the private app pipe.

use super::{RECEIPTS, Selected, number, parse_peer, publish_exact};
use crate::{
    bip32,
    cashaddr::{hash160, p2pkh_script},
    json::{Value, object, string},
    setup::{checkpoint_context, layout::PrivateDirectory, monitor_offer::Offer},
    wallet::fresh_client_nonce,
    wallet_disk::read_private_bounded,
    wallet_scan::{RECOVERY_BRANCH_LIMIT, TransactionRecord},
    wallet_state::hex,
    watch_only::{Monitor, MonitorActivity, MonitorObservation, MonitorStatus},
};
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

const DISPLAY_LIMIT: usize = 100;
const PAUSE: Duration = Duration::from_secs(8);
const DISCOVERED_PEER: &str = "discovered-peer";

pub(super) struct Activity {
    thread: JoinHandle<()>,
    stop: Arc<AtomicBool>,
    snapshot: Arc<Mutex<MonitorActivity>>,
}

impl Activity {
    pub(super) fn start(offer: &Offer, directory: &Path, peer: Option<SocketAddr>) -> Option<Self> {
        let offer = Offer::verify(offer.bytes(), &offer.source_pin).ok()?;
        let directory = directory.to_owned();
        let stop = Arc::new(AtomicBool::new(false));
        let snapshot = Arc::new(Mutex::new(MonitorActivity {
            status: MonitorStatus::Incomplete,
            last_verified: None,
        }));
        let signal = Arc::clone(&stop);
        let output = Arc::clone(&snapshot);
        let thread = thread::Builder::new()
            .name("olivine-monitor".into())
            .spawn(move || {
                run(offer, directory, peer, &signal, &output);
            })
            .ok()?;
        Some(Self {
            thread,
            stop,
            snapshot,
        })
    }

    fn snapshot(&self) -> Option<MonitorActivity> {
        let view = self.snapshot.lock().ok()?;
        Some(MonitorActivity {
            status: view.status,
            last_verified: view.last_verified.clone(),
        })
    }
}

impl Drop for Activity {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.thread.thread().unpark();
    }
}

fn run(
    offer: Offer,
    directory: PathBuf,
    peer: Option<SocketAddr>,
    stop: &AtomicBool,
    output: &Mutex<MonitorActivity>,
) {
    let update = |next| {
        if let Ok(mut view) = output.lock() {
            *view = next;
        }
    };
    let Ok(scripts) = scripts(&offer, stop) else {
        update(MonitorActivity {
            status: MonitorStatus::Unavailable,
            last_verified: None,
        });
        return;
    };
    let Some(peer) = peer.or_else(|| discovered_peer(&directory, stop)) else {
        update(MonitorActivity {
            status: MonitorStatus::Unavailable,
            last_verified: None,
        });
        return;
    };
    let Ok(scratch) = Scratch::create(&directory) else {
        update(MonitorActivity {
            status: MonitorStatus::Unavailable,
            last_verified: None,
        });
        return;
    };
    while !stop.load(Ordering::Relaxed) {
        if let Ok(mut monitor) = open(&offer, &directory, scratch.0.path(), peer, scripts.clone()) {
            if let Some(view) = monitor.last_verified().cloned() {
                update(MonitorActivity {
                    status: MonitorStatus::Stale,
                    last_verified: Some(view),
                });
            }
            while !stop.load(Ordering::Relaxed) {
                update(monitor.refresh());
                if !stop.load(Ordering::Relaxed) {
                    thread::park_timeout(PAUSE);
                }
            }
            break;
        }
        update(MonitorActivity {
            status: MonitorStatus::Unavailable,
            last_verified: None,
        });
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

fn discovered_peer(path: &Path, stop: &AtomicBool) -> Option<SocketAddr> {
    let directory = PrivateDirectory::open(path.to_owned()).ok()?;
    match read_private_bounded(path, DISCOVERED_PEER, 64) {
        Ok(bytes) => parse_peer(std::str::from_utf8(&bytes).ok()?),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let peer = crate::setup::peer_discovery::select().ok()?;
            if stop.load(Ordering::Relaxed) {
                return None;
            }
            publish_exact(&directory, DISCOVERED_PEER, peer.to_string().as_bytes(), 64).ok()?;
            Some(peer)
        }
        Err(_) => None,
    }
}

fn open(
    offer: &Offer,
    path: &Path,
    spool: &Path,
    peer: SocketAddr,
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
    Monitor::open(
        offer.profile,
        peer,
        &checkpoint_context(offer.profile)?,
        spool.to_owned(),
        store.path().to_owned(),
        create,
        scripts,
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
    pub(super) fn activity_fields(&self, fields: &mut Vec<(&'static str, Value)>) {
        let view = self.activity.as_ref().and_then(Activity::snapshot);
        let status = match view.as_ref().map(|view| view.status) {
            Some(MonitorStatus::Current) => "connected",
            Some(MonitorStatus::Stale) => "stale",
            Some(MonitorStatus::Incomplete) => "syncing",
            Some(MonitorStatus::Disconnected) => "disconnected",
            Some(MonitorStatus::Unavailable) => "unavailable",
            None if self.peer.is_none() => "offline",
            None => "unavailable",
        };
        fields.push(("status", string(status)));
        let complete = status == "connected"
            && view
                .as_ref()
                .is_some_and(|view| view.last_verified.is_some())
            && self.offer.history_start.is_some();
        fields.push(("historyComplete", Value::Bool(complete)));
        let (receive_end, change_end) = if self.activity.is_some() {
            (RECOVERY_BRANCH_LIMIT, RECOVERY_BRANCH_LIMIT)
        } else {
            (self.offer.receive_end, self.offer.change_end)
        };
        fields.push(("receiveEnd", number(receive_end)));
        fields.push(("changeEnd", number(change_end)));
        let last = view.as_ref().and_then(|view| view.last_verified.as_ref());
        fields.push((
            "coverageStart",
            number(last.map_or(self.offer.profile.checkpoint_height(), |view| {
                view.first.height
            })),
        ));
        if let Some(verified) = last {
            fields.push(("height", number(verified.selected_tip.height)));
            fields.push((
                "blockHash",
                string(display_hash(verified.selected_tip.hash)),
            ));
            fields.push(("confirmed", number(verified.totals.confirmed_sat)));
            fields.push(("lastChecked", number(verified.checked_utc)));
        }
        fields.push((
            "transactions",
            Value::Array(last.map_or_else(Vec::new, |view| self.transactions(view))),
        ));
    }

    fn transactions(&self, view: &MonitorObservation) -> Vec<Value> {
        view.history
            .iter()
            .rev()
            .take(DISPLAY_LIMIT)
            .map(|row| {
                let mut fields = vec![
                    ("id", string(display_hash(row.txid))),
                    ("height", number(row.chain_point.height)),
                    ("incoming", number(row.incoming_sat)),
                    ("outgoing", number(row.outgoing_sat)),
                ];
                if let Some(fee) = row.fee_sat {
                    fields.push(("fee", number(fee)));
                }
                if let Some(paid) = self.verified_payment(row) {
                    fields.push(("confirmedBy", string(&self.offer.installation)));
                    fields.push(("paid", number(paid)));
                }
                object(fields)
            })
            .collect()
    }

    fn verified_payment(&self, row: &TransactionRecord) -> Option<u64> {
        let fee = row.fee_sat.filter(|_| row.outgoing_sat > 0)?;
        let file = hex(&row.txid);
        let path = self.directory.child(RECEIPTS);
        let bytes = read_private_bounded(&path, &file, 1024).ok()?;
        let receipt = self.offer.verify_receipt(&bytes).ok()?;
        (receipt.txid == row.txid
            && receipt.fee_sat == fee
            && receipt.amount_sat.checked_add(fee)
                == row.outgoing_sat.checked_sub(row.incoming_sat))
        .then_some(receipt.amount_sat)
    }
}

fn display_hash(mut bytes: [u8; 32]) -> String {
    bytes.reverse();
    hex(&bytes)
}

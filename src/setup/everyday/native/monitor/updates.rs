//! Consume ordered updates for one open, default-home paired monitor.

use super::{PrivateDirectory, Selected, decode_hex, delivery};
use crate::{
    backup_handoff::{
        MonitorUpdate, match_monitor_request, monitor_pins, receive_monitor_update_https,
    },
    setup::monitor_offer::Offer,
    wallet_disk::{PrivateStateFile, read_private_fixed},
};
use std::{
    io::ErrorKind,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

const CURSOR_DIRECTORY: &str = "https-updates";
const CURSOR: &str = "cursor";
const RETRY: Duration = Duration::from_secs(3);

pub(super) struct Worker {
    stop: Arc<AtomicBool>,
    thread: JoinHandle<()>,
}

impl Worker {
    pub(super) fn start(selected: &Selected, home: &Path) -> Option<Self> {
        let handoff = selected.handoff.as_ref()?;
        let request = decode_hex(&handoff.request)?;
        let invitation = handoff.invitation.clone();
        let pairing = handoff.pairing.clone();
        let home = home.to_owned();
        let wire = selected.offer.bytes().to_vec();
        let source = selected.offer.source_pin;
        let directory = PrivateDirectory::open(selected.directory.path().to_owned()).ok()?;
        selected.directory.verify().ok()?;
        directory.verify().ok()?;
        let stop = Arc::new(AtomicBool::new(false));
        let signal = Arc::clone(&stop);
        let thread = thread::Builder::new()
            .name("olivine-monitor-updates".into())
            .spawn(move || {
                let Some((pins, offer)) = monitor_pins(&home)
                    .ok()
                    .flatten()
                    .filter(|pins| pins.pairing == pairing && pins.source == source)
                    .and_then(|pins| {
                        Offer::verify(&wire, &source)
                            .ok()
                            .map(|offer| (pins, offer))
                    })
                else {
                    return;
                };
                if match_monitor_request(&request, &pins.source, &pins.owner, &offer).as_ref()
                    != Ok(&invitation)
                {
                    return;
                }
                while !signal.load(Ordering::Relaxed) {
                    if receive_next(&directory, &home, &pairing, &offer, &request, &signal)
                        .is_none()
                    {
                        thread::park_timeout(RETRY);
                    }
                }
            })
            .ok()?;
        Some(Self { stop, thread })
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.thread.thread().unpark();
    }
}

fn next_sequence(saved: Option<&[u8]>) -> Option<u64> {
    let Some(saved) = saved else { return Some(1) };
    let last = u64::from_be_bytes(saved.try_into().ok()?);
    last.checked_add(1).filter(|next| *next > 1)
}

fn receive_next(
    directory: &PrivateDirectory,
    home: &Path,
    pairing: &Path,
    offer: &Offer,
    request: &[u8],
    stop: &AtomicBool,
) -> Option<()> {
    directory.verify().ok()?;
    let pins = monitor_pins(home).ok()??;
    if pins.pairing != pairing || pins.source != offer.source_pin {
        return None;
    }
    let cursor_path = directory.child(CURSOR_DIRECTORY);
    let saved = match read_private_fixed::<8>(&cursor_path, CURSOR) {
        Ok(bytes) => Some(bytes),
        Err(error) if error.kind() == ErrorKind::NotFound => None,
        Err(_) => return None,
    };
    let sequence = next_sequence(saved.as_ref().map(|bytes| bytes.as_slice()))?;
    if stop.load(Ordering::Relaxed) {
        return None;
    }
    let update = receive_monitor_update_https(pairing, offer, request, sequence).ok()?;
    if stop.load(Ordering::Relaxed) {
        return None;
    }
    directory.verify().ok()?;
    let cursor = PrivateDirectory::open_or_create(cursor_path).ok()?;
    if cursor.owner() != directory.owner() {
        return None;
    }
    // The cursor's separate directory keeps its lock independent of the
    // existing profile directory lock used by the permission reducer.
    let mut state = PrivateStateFile::open(&cursor.child(CURSOR)).ok()?;
    let retained = state.read_bounded(8).ok()?;
    if next_sequence(retained.as_deref())? != sequence || stop.load(Ordering::Relaxed) {
        return None;
    }
    match update {
        MonitorUpdate::Permissions(bytes) => {
            delivery::retain_permissions(directory, offer, &bytes).ok()?;
        }
        MonitorUpdate::Receipt(receipt) => delivery::retain_receipt(directory, &receipt).ok()?,
    }
    // Each effect is durable and can be replayed if the cursor write is lost.
    directory.verify().ok()?;
    state.publish(&sequence.to_be_bytes()).ok()
}

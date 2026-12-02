//! Move sealed records outside the foreground app-session request loop.

use super::{PrivateDirectory, inbox::INBOX, publish_exact, recovery::OUTBOX};
use crate::{
    backup_handoff::{
        monitor_pins, parse_monitor_delivery, receive_monitor_https, submit_monitor_proof_https,
    },
    hash::{Sha256, sha256},
    wallet_disk::{read_private_bounded, read_private_fixed},
    wallet_state::hex,
};
use std::{
    io,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

const RECORD: &str = "monitor-https-record";
const SENT: &str = "monitor-https-proof-sent";
const MAX_RECORD: usize = 4096;
const PROOF_DOCUMENT_LEN: usize = 195;
const RETRY: Duration = Duration::from_secs(3);

pub(super) struct Worker {
    thread: JoinHandle<()>,
    stop: Arc<AtomicBool>,
}

impl Worker {
    pub(super) fn start(root: &PrivateDirectory, home: &Path) -> Option<Self> {
        let pinned = PrivateDirectory::open(root.path().to_owned()).ok()?;
        root.verify().ok()?;
        pinned.verify().ok()?;
        let home = home.to_owned();
        let stop = Arc::new(AtomicBool::new(false));
        let signal = Arc::clone(&stop);
        let thread = thread::Builder::new()
            .name("olivine-monitor-delivery".into())
            .spawn(move || {
                while !signal.load(Ordering::Relaxed) {
                    if exchange(&pinned, &home, &signal).is_some() {
                        break;
                    }
                    thread::park_timeout(RETRY);
                }
            })
            .ok()?;
        Some(Self { thread, stop })
    }

    pub(super) fn wake(&self) {
        self.thread.thread().unpark();
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.wake();
    }
}

pub(super) fn read_record(inbox: &Path) -> io::Result<Vec<u8>> {
    read_private_bounded(inbox, RECORD, MAX_RECORD)
}

fn exchange(root: &PrivateDirectory, home: &Path, stop: &AtomicBool) -> Option<()> {
    root.verify().ok()?;
    let pins = monitor_pins(home).ok()??;
    let inbox_path = root.child(INBOX);
    let (raw, fetched) = match read_record(&inbox_path) {
        Ok(saved) => (saved, false),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            (receive_monitor_https(&pins.pairing).ok()?, true)
        }
        Err(_) => return None,
    };
    let record = parse_monitor_delivery(&raw, &pins.source, &pins.owner).ok()?;
    root.verify().ok()?;
    if stop.load(Ordering::Relaxed) {
        return None;
    }
    let inbox = if fetched {
        PrivateDirectory::open_or_create(inbox_path).ok()?
    } else {
        PrivateDirectory::open(inbox_path).ok()?
    };
    if inbox.owner() != root.owner() {
        return None;
    }
    if fetched {
        publish_exact(&inbox, RECORD, &raw, MAX_RECORD).ok()?;
    } else if read_record(inbox.path()).ok()? != raw {
        return None;
    }
    inbox.verify().ok()?;

    // Recovery has already verified and published an exact request-bound proof.
    // An upload never has reason to open the backup or the recovery vault.
    let request_hash = sha256(&record.request);
    let issuer = root.child(OUTBOX).join(hex(&pins.source));
    let document = read_private_fixed::<PROOF_DOCUMENT_LEN>(&issuer, &hex(&request_hash)).ok()?;
    let proof = std::str::from_utf8(document.strip_suffix(b"\n")?).ok()?;
    let mut receipt = Sha256::new();
    receipt.update(&request_hash);
    receipt.update(&document);
    let receipt = receipt.finalize();
    match read_private_fixed::<32>(inbox.path(), SENT) {
        Ok(saved) => return (saved == receipt).then_some(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return None,
    }
    root.verify().ok()?;
    inbox.verify().ok()?;
    if stop.load(Ordering::Relaxed) {
        return None;
    }
    submit_monitor_proof_https(&pins.pairing, &record.request, proof).ok()?;
    // Keep the proof for deliberate export and retain a separate transport
    // acknowledgment. A lost acknowledgment retries the same stored proof.
    root.verify().ok()?;
    inbox.verify().ok()?;
    if !stop.load(Ordering::Relaxed) {
        publish_exact(&inbox, SENT, &receipt, receipt.len()).ok()?;
    }
    Some(())
}

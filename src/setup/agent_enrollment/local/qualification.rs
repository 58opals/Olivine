//! Private evidence for the original receive request of a public Mainnet wallet.

use super::super::replace;
use super::{BAD_RECORD, DENIED, STORAGE, nonce, now, read, records::mac, retain, take};
use crate::{
    local_protocol::{receipt_cursor_position, receipt_cursor_resumes},
    runtime::LocalMainnetTip,
    setup::{PrivateDirectory, Result, peer_discovery},
    wallet::Secret,
    wallet_scan::ChainPoint,
};
use std::{
    net::{IpAddr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    sync::{Arc, Mutex},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const OBSERVATION: &str = "funding-observation";
const PROPOSAL: &str = "funding-proposal";
const QUALIFIED: &str = "funding-qualified";
const OBSERVATION_SIZE: usize = 94;
const PROPOSAL_SIZE: usize = OBSERVATION_SIZE + 18 + 8 + 41 * 2;
const FRESH_SECONDS: u64 = 30;
const RETRY: Duration = Duration::from_secs(5);
const RENEW: Duration = Duration::from_secs(15);

pub(super) struct Journal {
    path: PathBuf,
    key: Secret<32>,
}

impl Journal {
    pub(super) fn new(path: PathBuf, unlock: &Secret<32>, pin: [u8; 32]) -> Self {
        Self {
            path,
            key: Secret::from_bytes(mac(unlock.as_bytes(), b"first-funding", &pin)),
        }
    }

    fn directory(&self) -> Result<PrivateDirectory> {
        PrivateDirectory::open(self.path.clone()).map_err(|_| STORAGE)
    }

    fn authenticated(&self, file: &str, size: usize) -> Result<Option<Vec<u8>>> {
        let Some(mut record) = read(&self.directory()?, file, size + 32)? else {
            return Ok(None);
        };
        if record.len() != size + 32
            || mac(self.key.as_bytes(), file.as_bytes(), &record[..size]) != record[size..]
        {
            return Err(BAD_RECORD);
        }
        record.truncate(size);
        Ok(Some(record))
    }

    fn save(&self, file: &str, mut body: Vec<u8>, once: bool) -> Result<()> {
        let tag = mac(self.key.as_bytes(), file.as_bytes(), &body);
        body.extend(tag);
        let directory = self.directory()?;
        if once {
            retain(&directory, file, &body)
        } else {
            replace(&directory, file, &body)
        }
    }

    pub(super) fn observation(&self) -> Result<Option<Observation>> {
        self.authenticated(OBSERVATION, OBSERVATION_SIZE)?
            .map(|bytes| Observation::decode(&mut bytes.as_slice()))
            .transpose()
    }

    fn proposal(&self, file: &str) -> Result<Option<Proposal>> {
        self.authenticated(file, PROPOSAL_SIZE)?
            .map(|bytes| Proposal::decode(&bytes))
            .transpose()
    }

    pub(super) fn qualified(&self) -> Result<bool> {
        Ok(self.acknowledgment()?.is_some())
    }

    pub(super) fn acknowledgment(&self) -> Result<Option<Proposal>> {
        let accepted = self.proposal(QUALIFIED)?;
        if accepted
            .as_ref()
            .is_some_and(|value| value.resumed.is_none())
        {
            return Err(BAD_RECORD);
        }
        Ok(accepted)
    }

    pub(super) fn pending(&self) -> Result<Option<Proposal>> {
        self.proposal(PROPOSAL)
    }

    pub(super) fn propose(&self, proposal: Proposal) -> Result<()> {
        if self.qualified()? {
            return Ok(());
        }
        let current = self.observation()?.ok_or(DENIED)?;
        if !proposal.matches(current, now()?) {
            return Err(DENIED);
        }
        let previous = self.pending()?;
        if proposal.resumed.is_some()
            && !previous.is_some_and(|previous| previous.cursor == proposal.cursor)
        {
            return Err(DENIED);
        }
        self.save(PROPOSAL, proposal.encode(), false)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Observation {
    session: [u8; 32],
    pub(super) peer: SocketAddr,
    pub(super) point: ChainPoint,
    pub(super) utc: u64,
}

impl Observation {
    fn encode(self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(OBSERVATION_SIZE);
        bytes.extend(self.session);
        append_peer(&mut bytes, self.peer);
        bytes.extend(self.point.height.to_le_bytes());
        bytes.extend(self.point.hash);
        bytes.extend(self.utc.to_le_bytes());
        bytes
    }

    fn decode(bytes: &mut &[u8]) -> Result<Self> {
        let session = *take(bytes)?;
        let peer = take_peer(bytes)?;
        let point = ChainPoint {
            height: u32::from_le_bytes(*take(bytes)?),
            hash: *take(bytes)?,
        };
        let utc = u64::from_le_bytes(*take(bytes)?);
        if session == [0; 32] || point.hash == [0; 32] || utc == 0 {
            return Err(BAD_RECORD);
        }
        Ok(Self {
            session,
            peer,
            point,
            utc,
        })
    }

    pub(super) fn current(self, now: u64) -> bool {
        fresh(self.utc, now)
    }

    pub(super) fn same_scan(self, other: Self) -> bool {
        self.session == other.session && self.peer == other.peer && self.point == other.point
    }
}

pub(super) struct Proposal {
    pub(super) writer: Observation,
    pub(super) peer: SocketAddr,
    pub(super) utc: u64,
    pub(super) cursor: [u8; 41],
    pub(super) resumed: Option<[u8; 41]>,
}

impl Proposal {
    fn matches(&self, writer: Observation, utc: u64) -> bool {
        self.writer.same_scan(writer)
            && self.writer.current(utc)
            && self.peer.ip() != writer.peer.ip()
            && peer_discovery::is_public_peer(self.peer)
            && fresh(self.utc, utc)
            && receipt_cursor_position(&self.cursor).is_some()
            && self
                .resumed
                .as_ref()
                .is_none_or(|next| receipt_cursor_resumes(&self.cursor, next))
    }

    fn receipt_position(&self) -> Option<u64> {
        self.resumed.as_ref().and_then(receipt_cursor_position)
    }

    fn encode(&self) -> Vec<u8> {
        let mut bytes = self.writer.encode();
        append_peer(&mut bytes, self.peer);
        bytes.extend(self.utc.to_le_bytes());
        bytes.extend(self.cursor);
        bytes.extend(self.resumed.unwrap_or([0; 41]));
        bytes
    }

    fn decode(mut bytes: &[u8]) -> Result<Self> {
        let writer = Observation::decode(&mut bytes)?;
        let peer = take_peer(&mut bytes)?;
        let utc = u64::from_le_bytes(*take(&mut bytes)?);
        let cursor = *take(&mut bytes)?;
        let resumed = *take(&mut bytes)?;
        let resumed = (resumed != [0; 41]).then_some(resumed);
        if !bytes.is_empty()
            || peer.ip() == writer.peer.ip()
            || utc == 0
            || receipt_cursor_position(&cursor).is_none()
            || resumed
                .as_ref()
                .is_some_and(|next| !receipt_cursor_resumes(&cursor, next))
        {
            return Err(BAD_RECORD);
        }
        Ok(Self {
            writer,
            peer,
            utc,
            cursor,
            resumed,
        })
    }
}

fn fresh(at: u64, now: u64) -> bool {
    now.checked_sub(at).is_some_and(|age| age <= FRESH_SECONDS)
}

fn append_peer(bytes: &mut Vec<u8>, peer: SocketAddr) {
    let address = match peer.ip() {
        IpAddr::V4(ip) => ip.to_ipv6_mapped(),
        IpAddr::V6(ip) => ip,
    };
    bytes.extend(address.octets());
    bytes.extend(peer.port().to_le_bytes());
}

fn take_peer(bytes: &mut &[u8]) -> Result<SocketAddr> {
    let address = Ipv6Addr::from(*take::<16>(bytes)?);
    let address = address
        .to_ipv4_mapped()
        .map_or(IpAddr::V6(address), IpAddr::V4);
    let peer = SocketAddr::new(address, u16::from_le_bytes(*take(bytes)?));
    if !peer_discovery::is_public_peer(peer) {
        return Err(BAD_RECORD);
    }
    Ok(peer)
}

#[derive(Clone)]
pub(super) struct Disclosure {
    journal: Arc<Journal>,
    permit: Arc<Mutex<Option<(ChainPoint, Instant)>>>,
}

impl Disclosure {
    pub(super) fn allows(&self, point: ChainPoint) -> bool {
        self.permit.lock().ok().is_some_and(|permit| {
            permit
                .is_some_and(|(verified, deadline)| point == verified && Instant::now() <= deadline)
        }) && self.journal.qualified() == Ok(true)
    }
}

type Witness = JoinHandle<Option<(ChainPoint, SocketAddr, Instant)>>;

pub(super) struct Writer {
    disclosure: Disclosure,
    session: [u8; 32],
    saved: Option<Observation>,
    full_block: Option<(ChainPoint, SocketAddr)>,
    witness: Option<Witness>,
    next_witness: Instant,
}

impl Writer {
    pub(super) fn new(journal: Journal) -> Result<Self> {
        Ok(Self {
            disclosure: Disclosure {
                journal: Arc::new(journal),
                permit: Arc::new(Mutex::new(None)),
            },
            session: nonce()?,
            saved: None,
            full_block: None,
            witness: None,
            next_witness: Instant::now(),
        })
    }

    pub(super) fn disclosure(&self) -> Disclosure {
        self.disclosure.clone()
    }

    pub(super) fn observe(&mut self, tip: Option<LocalMainnetTip>) {
        let valid = tip.filter(|tip| peer_discovery::is_public_peer(tip.peer));
        if self.advance(valid).is_err()
            && let Ok(mut permit) = self.disclosure.permit.lock()
        {
            *permit = None;
        }
    }

    fn advance(&mut self, tip: Option<LocalMainnetTip>) -> Result<()> {
        let Some(tip) = tip else {
            *self.disclosure.permit.lock().map_err(|_| STORAGE)? = None;
            return Ok(());
        };
        let journal = &self.disclosure.journal;
        let qualified = journal.qualified()?;
        if !qualified && tip.empty_receipt_position.is_none() {
            return Ok(());
        }
        let current = Observation {
            session: self.session,
            peer: tip.peer,
            point: tip.point,
            utc: tip.utc,
        };
        if self.saved.is_none_or(|previous| {
            !previous.same_scan(current) || previous.utc.saturating_add(10) <= tip.utc
        }) {
            journal.observation()?;
            journal.save(OBSERVATION, current.encode(), false)?;
            self.saved = Some(current);
        }
        if !qualified {
            if let Some(proposal) = journal.pending()?
                && proposal.matches(current, tip.utc)
                && tip.empty_receipt_position == proposal.receipt_position()
            {
                let age = tip.utc - proposal.utc.min(proposal.writer.utc);
                let deadline = Instant::now() + Duration::from_secs(FRESH_SECONDS - age);
                journal.save(QUALIFIED, proposal.encode(), true)?;
                *self.disclosure.permit.lock().map_err(|_| STORAGE)? = Some((tip.point, deadline));
                self.full_block = Some((tip.point, tip.peer));
            }
            return Ok(());
        }
        if self.witness.as_ref().is_some_and(JoinHandle::is_finished)
            && let Some(result) = self.witness.take()
            && let Ok(Some((point, peer, deadline))) = result.join()
            && point == tip.point
            && peer == tip.peer
            && Instant::now() < deadline
        {
            *self.disclosure.permit.lock().map_err(|_| STORAGE)? = Some((point, deadline));
            self.full_block = Some((point, peer));
        }
        let now = Instant::now();
        let needs_witness = self
            .disclosure
            .permit
            .lock()
            .map_err(|_| STORAGE)?
            .is_none_or(|(point, deadline)| point != tip.point || deadline <= now + RENEW);
        if needs_witness && self.witness.is_none() && now >= self.next_witness {
            self.next_witness = now + RETRY;
            let spool = journal.path.clone();
            let full_block = self.full_block != Some((tip.point, tip.peer));
            self.witness = Some(
                thread::Builder::new()
                    .name("olivine-funding-witness".into())
                    .spawn(move || {
                        let witness = peer_discovery::corroborate(tip.peer, tip.point).ok()?;
                        if full_block {
                            let payload = crate::block_download::acquire(
                                witness.peer,
                                crate::contextual::Profile::Mainnet,
                                &tip.header,
                                &spool,
                                crate::block_download::AcquireLimits {
                                    timeout: Duration::from_secs(10),
                                    ..Default::default()
                                },
                            )
                            .ok()?;
                            payload.parse(crate::block::Limits::default()).ok()?;
                        }
                        Some((
                            tip.point,
                            tip.peer,
                            now + Duration::from_secs(FRESH_SECONDS),
                        ))
                    })
                    .map_err(|_| STORAGE)?,
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_fixture::ScratchDirectory;

    fn tip(utc: u64) -> LocalMainnetTip {
        LocalMainnetTip {
            peer: "8.8.8.8:8333".parse().unwrap(),
            point: ChainPoint {
                height: 1_000_000,
                hash: [7; 32],
            },
            header: [0; 80],
            utc,
            empty_receipt_position: Some(5),
        }
    }

    fn proposal(writer: Observation, utc: u64) -> Proposal {
        let mut cursor = [9; 41];
        cursor[0] = 1;
        cursor[33..].copy_from_slice(&5u64.to_be_bytes());
        Proposal {
            writer,
            peer: "1.1.1.1:8333".parse().unwrap(),
            utc,
            cursor,
            resumed: None,
        }
    }

    #[test]
    fn funding_proposal_requires_fresh_distinct_evidence_for_the_exact_writer_session_and_tip() {
        let scratch = ScratchDirectory::new("funding-proposal");
        let journal = || Journal::new(scratch.0.clone(), &Secret::from_bytes([3; 32]), [4; 32]);
        let mut writer = Writer::new(journal()).unwrap();
        let utc = now().unwrap();
        let mut current = tip(utc);
        writer.advance(Some(current)).unwrap();
        let observed = journal().observation().unwrap().unwrap();
        assert!(!writer.disclosure().allows(current.point));

        let mut wrong = proposal(observed, utc);
        wrong.writer.point.hash[0] ^= 1;
        assert!(journal().propose(wrong).is_err());
        let mut wrong = proposal(observed, utc);
        wrong.writer.session[0] ^= 1;
        assert!(journal().propose(wrong).is_err());
        let mut wrong = proposal(observed, utc);
        wrong.peer = observed.peer;
        assert!(journal().propose(wrong).is_err());
        let mut wrong = proposal(observed, utc);
        wrong.cursor = [0; 41];
        assert!(journal().propose(wrong).is_err());
        assert!(journal().propose(proposal(observed, utc - 60)).is_err());
        assert!(journal().propose(proposal(observed, utc + 60)).is_err());

        journal().propose(proposal(observed, utc)).unwrap();
        writer.advance(Some(current)).unwrap();
        assert!(!journal().qualified().unwrap());
        assert!(!writer.disclosure().allows(current.point));

        let mut wrong = proposal(observed, utc);
        let mut foreign_cursor = wrong.cursor;
        foreign_cursor[1] ^= 1;
        wrong.resumed = Some(foreign_cursor);
        assert!(journal().propose(wrong).is_err());
        let mut resumed = proposal(observed, utc);
        resumed.resumed = Some(resumed.cursor);
        journal().propose(resumed).unwrap();

        current.empty_receipt_position = None;
        writer.advance(Some(current)).unwrap();
        assert!(!journal().qualified().unwrap());
        assert!(!writer.disclosure().allows(current.point));
        current.empty_receipt_position = Some(6);
        writer.advance(Some(current)).unwrap();
        assert!(!journal().qualified().unwrap());
        assert!(!writer.disclosure().allows(current.point));
        let mut updated = proposal(observed, utc);
        let mut later = updated.cursor;
        later[33..].copy_from_slice(&6u64.to_be_bytes());
        updated.resumed = Some(later);
        journal().propose(updated).unwrap();
        writer.advance(Some(current)).unwrap();
        assert!(writer.disclosure().allows(current.point));
        let acknowledged = journal().acknowledgment().unwrap().unwrap();
        assert_eq!(acknowledged.cursor, proposal(observed, utc).cursor);
        assert_eq!(acknowledged.resumed, Some(later));
        let disclosure = writer.disclosure();
        let previous = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
        *disclosure.permit.lock().unwrap() = Some((current.point, previous));
        assert!(!disclosure.allows(current.point));
        // A fresh witness at the same point restores publication without
        // replacing the retained acknowledgment or the original position.
        let fresh = Instant::now() + Duration::from_secs(30);
        let witness = thread::spawn(move || Some((current.point, current.peer, fresh)));
        let until = Instant::now() + Duration::from_secs(5);
        while !witness.is_finished() {
            assert!(Instant::now() < until);
            thread::yield_now();
        }
        writer.witness = Some(witness);
        writer.next_witness = fresh + RENEW;
        writer.advance(Some(current)).unwrap();
        assert!(disclosure.allows(current.point));
        assert_eq!(
            journal().acknowledgment().unwrap().unwrap().resumed,
            Some(later)
        );
        assert!(!writer.disclosure().allows(ChainPoint {
            hash: [8; 32],
            ..current.point
        }));
        writer.advance(None).unwrap();
        assert!(!writer.disclosure().allows(current.point));
        assert!(journal().qualified().unwrap());
    }

    #[test]
    fn interrupted_preflight_rejects_previous_process_evidence_and_retains_the_original_acknowledgment()
     {
        let scratch = ScratchDirectory::new("funding-interrupted");
        let journal = || Journal::new(scratch.0.clone(), &Secret::from_bytes([3; 32]), [4; 32]);
        let utc = now().unwrap();
        let current = tip(utc);
        let mut interrupted = Writer::new(journal()).unwrap();
        interrupted.advance(Some(current)).unwrap();
        let old = journal().observation().unwrap().unwrap();
        journal().propose(proposal(old, utc)).unwrap();
        drop(interrupted);

        let mut reopened = Writer::new(journal()).unwrap();
        reopened.advance(Some(current)).unwrap();
        assert!(!journal().qualified().unwrap());
        assert!(!reopened.disclosure().allows(current.point));
        let new = journal().observation().unwrap().unwrap();
        assert!(!old.same_scan(new));
        let mut replay = proposal(new, utc);
        replay.cursor[40] -= 1;
        replay.resumed = Some(replay.cursor);
        assert!(journal().propose(replay).is_err());
        let mut resumed = proposal(new, utc);
        resumed.resumed = Some(resumed.cursor);
        journal().propose(resumed).unwrap();
        reopened.advance(Some(current)).unwrap();

        let retained = std::fs::read(scratch.path(QUALIFIED)).unwrap();
        let reconnected = Writer::new(journal()).unwrap();
        assert!(journal().qualified().unwrap());
        assert!(!reconnected.disclosure().allows(current.point));
        assert_eq!(std::fs::read(scratch.path(QUALIFIED)).unwrap(), retained);
        assert!(
            Journal::new(scratch.0.clone(), &Secret::from_bytes([3; 32]), [5; 32])
                .qualified()
                .is_err()
        );

        let mut damaged = retained;
        damaged[OBSERVATION_SIZE] ^= 1;
        journal()
            .directory()
            .unwrap()
            .replace(QUALIFIED, &damaged)
            .unwrap();
        assert!(journal().qualified().is_err());
        assert!(!reopened.disclosure().allows(current.point));
    }
}

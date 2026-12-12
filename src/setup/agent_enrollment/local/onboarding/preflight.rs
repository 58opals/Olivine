//! Qualify against the normal pinned client and the independently scanned monitor.

use super::{Active, Host, NO_HOST, Registration};
use crate::{
    backup_handoff::monitor::Offer,
    setup::{
        Result,
        receipt_client::{
            FundingProbe, FundingProbePhase, FundingProbeResult, probe_local_funding,
        },
    },
};
use std::{
    net::SocketAddr,
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use super::super::{
    DENIED, STORAGE, now,
    qualification::{Observation, Proposal},
};

pub(in crate::setup) struct MonitorCheck {
    pub wallet: [u8; 16],
    pub point: crate::wallet_scan::ChainPoint,
    pub writer: SocketAddr,
    pub unfunded: bool,
}

type Probe = JoinHandle<Result<Option<FundingProbe>>>;

#[derive(Default)]
pub(super) struct Progress {
    worker: Option<(Option<Observation>, Probe)>,
    checked: Option<(Instant, Observation, FundingProbe)>,
    next_probe: Option<Instant>,
}

impl Progress {
    pub(super) fn update(
        &mut self,
        active: &Active,
        monitor: impl FnOnce(MonitorCheck, &dyn Fn(&Offer) -> bool) -> Result<Option<(SocketAddr, u64)>>,
    ) -> Result<Option<String>> {
        active.check_current()?;
        let journal = active.funding_journal()?;
        let utc = now()?;
        let instant = Instant::now();
        let current = journal.observation()?.filter(|value| value.current(utc));
        let phase = if let Some(acknowledged) = journal.acknowledgment()? {
            FundingProbePhase::Published(acknowledged.cursor)
        } else if let Some(pending) = journal.pending()? {
            // Reopen the retained cursor against a fresh scan after a peer,
            // tip or writer change. Only the new scan can qualify it.
            FundingProbePhase::Resume(pending.cursor)
        } else {
            FundingProbePhase::Snapshot
        };
        if self
            .worker
            .as_ref()
            .is_some_and(|(_, job)| job.is_finished())
        {
            let (before, job) = self.worker.take().ok_or(STORAGE)?;
            if let (Some(before), Some(current), Some(probe)) =
                (before, current, job.join().map_err(|_| STORAGE)??)
                && before.same_scan(current)
                && current.point == probe.point
            {
                self.checked = Some((instant, current, probe));
            }
        }
        let Some((checked_at, observation, probe)) = self.checked.as_ref() else {
            self.probe(active, current, phase)?;
            return Ok(None);
        };
        if instant.duration_since(*checked_at) > Duration::from_secs(10)
            || !current.is_some_and(|current| observation.same_scan(current))
        {
            self.checked = None;
            self.probe(active, current, phase)?;
            return Ok(None);
        }

        let check = MonitorCheck {
            wallet: active.config.ids[0],
            point: probe.point,
            writer: observation.peer,
            unfunded: !matches!(phase, FundingProbePhase::Published(_)),
        };
        let Some((peer, witness_at)) =
            monitor(check, &|offer| active.matches_funding_monitor(offer))?
        else {
            return Ok(None);
        };
        let (cursor, resumed) = match (phase, &probe.result) {
            (FundingProbePhase::Snapshot, FundingProbeResult::Empty(cursor)) => (*cursor, None),
            (
                FundingProbePhase::Resume(cursor),
                FundingProbeResult::Resumed { original, current },
            ) if cursor == *original => (cursor, Some(*current)),
            (FundingProbePhase::Published(_), FundingProbeResult::Ready) => {
                // Never retain the address from an asynchronous reply. The
                // current authenticated read rechecks the writer's permit.
                return active.funding_at(probe.point);
            }
            _ => {
                self.checked = None;
                self.probe(active, current, phase)?;
                return Ok(None);
            }
        };
        journal.propose(Proposal {
            writer: *observation,
            peer,
            utc: witness_at,
            cursor,
            resumed,
        })?;
        self.checked = None;
        Ok(None)
    }

    fn probe(
        &mut self,
        active: &Active,
        before: Option<Observation>,
        phase: FundingProbePhase,
    ) -> Result<()> {
        let now = Instant::now();
        if self.worker.is_some() || self.next_probe.is_some_and(|next| now < next) {
            return Ok(());
        }
        let entry = active.entry()?;
        let ids = active.config.ids;
        let reserve = active.reserved_receive();
        let policy = active.config.policy;
        let job = thread::Builder::new()
            .name("olivine-local-preflight".into())
            .spawn(move || {
                let host = Host::discover()?.ok_or(NO_HOST)?;
                if host.read()? != Registration::Entry(entry.clone()) {
                    return Err(DENIED);
                }
                probe_local_funding(entry, ids, reserve, policy, phase)
            })
            .map_err(|_| STORAGE)?;
        self.next_probe = Some(now + Duration::from_secs(if before.is_some() { 3 } else { 10 }));
        self.worker = Some((before, job));
        Ok(())
    }
}

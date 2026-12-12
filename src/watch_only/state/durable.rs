//! Watch-specific records. The store owns framing and the commit boundary;
//! contextual admission and canonical accounting own replay validation.

use super::*;
use crate::{
    hash::Sha256,
    runtime_clock::Sample,
    watch_only::store::{Error as StoreError, Store},
};
use std::{cell::OnceCell, rc::Rc};

const SELECTED_LIMIT: u32 = 2_048;
const GRAPH_LIMIT: usize = 4_096;
const SCAN_LIMIT: usize = 8_192;
const BATCH_BODIES: usize = 16;
const REFRESH_BODIES: usize = 64;

pub(super) struct Durable {
    pub(super) store: Store,
    pub(super) authorized: bool,
    ready: bool,
    view: OnceCell<Result<Rc<[u8]>, Status>>,
}

impl State {
    pub(in crate::watch_only) fn enable_store(
        &mut self,
        path: PathBuf,
        create: bool,
    ) -> Result<(), StartError> {
        let root = fs::canonicalize(&path).map_err(|error| {
            StartError::Store(if error.kind() == std::io::ErrorKind::NotFound {
                StoreError::Missing
            } else {
                StoreError::Uncertain
            })
        })?;
        let scratch = fs::canonicalize(&self.scratch.path).map_err(|_| StartError::Uncertain)?;
        if root.starts_with(&scratch) || scratch.starts_with(&root) {
            return Err(StartError::Invalid);
        }
        let mut identity = Sha256::new();
        let is_monitor = self.monitor.is_some();
        if is_monitor {
            identity.update(b"olivine HD monitor records 1\0");
            for script in &self.scripts {
                identity.update(script);
            }
            if let Some(point) = self.monitor.as_ref().and_then(|monitor| monitor.birth) {
                identity.update(b"olivine HD monitor starting block 1\0");
                identity.update(&point.height.to_be_bytes());
                identity.update(&point.hash);
            }
        } else {
            identity.update(b"olivine watch records 1\0");
        }
        identity.update(match self.chain.profile() {
            Profile::Mainnet => b"mainnet",
            Profile::Chipnet => b"chipnet",
        });
        for header in self.chain.context() {
            identity.update(header);
        }
        let mut ready = false;
        let replay = |payload: &[u8]| self.replay_record(payload, &mut ready);
        let store = if is_monitor {
            Store::open_monitor(path, identity.finalize(), create, replay)
        } else {
            Store::open(path, identity.finalize(), create, replay)
        }
        .map_err(StartError::Store)?;
        self.status = if ready {
            Status::Stale
        } else {
            Status::Incomplete
        };
        self.durable = Some(Durable {
            store,
            authorized: is_monitor,
            ready,
            view: OnceCell::new(),
        });
        Ok(())
    }

    pub(super) fn chain_limits(&self) -> (u32, usize) {
        if self.monitor.is_some() {
            (chain::MAX_HEADERS as u32, chain::MAX_HEADERS)
        } else if self.durable.is_some() {
            (SELECTED_LIMIT, GRAPH_LIMIT)
        } else {
            (MAX_SELECTED_DESCENDANTS, MAX_GRAPH_DESCENDANTS)
        }
    }

    fn scan_limit(&self) -> usize {
        if self.monitor.is_some() {
            wallet_scan::MAX_RETAINED_RECORDS
        } else {
            SCAN_LIMIT
        }
    }

    fn batch_bodies(&self) -> usize {
        if self.monitor.is_some() {
            1
        } else {
            BATCH_BODIES
        }
    }

    fn scan_watches(&self) -> Rc<[Watch]> {
        self.monitor.as_ref().map_or_else(
            || Rc::from(self.watches()),
            |monitor| Rc::clone(&monitor.watches),
        )
    }

    pub(super) fn verify_store(&self) -> Result<(), Status> {
        if let Some(durable) = &self.durable {
            durable.store.verify().map_err(store_status)?;
        }
        Ok(())
    }

    pub(super) fn register_durable(&mut self, scripts: Vec<[u8; 25]>) -> Outcome {
        if self.verify_store().is_err() {
            return Outcome::Uncertain;
        }
        if !covers(&scripts, &self.scripts) {
            return Outcome::Unsupported;
        }
        if scripts != self.scripts {
            let mut payload = vec![b'S', scripts.len() as u8];
            for script in &scripts {
                payload.extend_from_slice(script);
            }
            if let Err(status) = self.commit(&payload, false) {
                self.status = status;
                return if matches!(status, Status::Unsupported) {
                    Outcome::Unsupported
                } else {
                    Outcome::Uncertain
                };
            }
            self.scripts = scripts;
            self.scan.reset();
            self.status = Status::Incomplete;
        }
        self.durable.as_mut().unwrap().authorized = true;
        self.snapshot()
    }

    pub(super) fn cached_snapshot(&self, durable: &Durable) -> Outcome {
        debug_assert!(durable.ready);
        match durable.view.get_or_init(|| {
            let totals = self.scan.totals().map_err(accounting)?;
            super::super::encoded_view(View {
                scripts: self.scripts.clone(),
                selected_tip: self.scan.selected_tip,
                totals,
                history: self.scan.transaction_history.clone(),
                utxos: self.scan.utxos.clone(),
            })
            .map(Rc::from)
            .map_err(|limit| {
                if limit {
                    Status::Unsupported
                } else {
                    Status::Uncertain
                }
            })
        }) {
            Ok(view) => Outcome::Cached(Rc::clone(view)),
            Err(Status::Unsupported) => Outcome::ReplyLimit,
            Err(_) => Outcome::Uncertain,
        }
    }

    pub(in crate::watch_only) fn page_source(
        &self,
    ) -> Result<(&[[u8; 25]], &ScanState), super::super::paging::Error> {
        use super::super::paging::Error;

        if !matches!(self.status, Status::Stale)
            || !self
                .durable
                .as_ref()
                .is_some_and(|durable| durable.ready && durable.authorized)
        {
            return Err(Error::Invalid);
        }
        self.scratch.verify().map_err(|_| Error::Uncertain)?;
        self.verify_store().map_err(|_| Error::Uncertain)?;
        Ok((&self.scripts, &self.scan))
    }

    pub(super) fn persist_headers(
        &mut self,
        chain: &Chain,
        headers: &[[u8; 80]],
    ) -> Result<(), Status> {
        if self.durable.is_none() {
            return Ok(());
        }
        let mut scan = self.scan.clone();
        scan.reconcile(chain).map_err(accounting)?;
        let mut payload = vec![b'H'];
        payload.extend_from_slice(&(headers.len() as u16).to_be_bytes());
        for header in headers {
            payload.extend_from_slice(header);
        }
        self.commit(&payload, false)?;
        self.scan = scan;
        Ok(())
    }

    pub(super) fn refresh_durable_bodies(
        &mut self,
        connection: &mut Connection,
        deadline: Instant,
    ) -> Result<(), Status> {
        let path = self.chain.selected_path();
        if let Some(scan) = self.bound_monitor_start(&path) {
            self.commit(b"A", false)?;
            self.scan = scan;
        }
        let profile = self.chain.profile();
        let start = scan_offset(&self.scan, profile, &path).ok_or(Status::Uncertain)?;
        let end = path.len().min(start + REFRESH_BODIES);
        if start == end {
            let sample = self.finish_refresh(deadline)?;
            if !self.durable.as_ref().unwrap().ready {
                self.scan.totals().map_err(accounting)?;
                let mut record = self.body_record(true, 0);
                self.date_body_record(&mut record, &sample);
                self.commit(&record, true)?;
            }
            self.complete_monitor_check(sample)?;
            return Ok(());
        }

        let mut scan = self.scan.clone();
        let mut index = scan.batch_index().map_err(accounting)?;
        let watches = self.scan_watches();
        let sorted_watches = self.monitor.is_some();
        let mut applied = start;
        for hashes in path[start..end].chunks(self.batch_bodies()) {
            let ready = applied + hashes.len() == path.len();
            let mut record = self.body_record(ready, hashes.len() as u8);
            for hash in hashes {
                let body = self.acquire_body(connection, hash)?;
                let parsed = body.parse(self.body_limits()).map_err(body_error)?;
                if scan
                    .apply_reconciled(
                        &self.chain,
                        &path,
                        &parsed,
                        &watches,
                        &mut index,
                        sorted_watches,
                    )
                    .map_err(accounting)?
                    > self.scan_limit()
                {
                    return Err(Status::Unsupported);
                }
                record.extend_from_slice(&(body.bytes().len() as u32).to_be_bytes());
                record.extend_from_slice(body.bytes());
            }
            let checked = if ready {
                scan.totals().map_err(accounting)?;
                let sample = self.finish_refresh(deadline)?;
                self.date_body_record(&mut record, &sample);
                Some(sample)
            } else {
                self.scratch.verify_empty()?;
                peer::check_deadline(deadline).map_err(acquisition)?;
                None
            };
            self.commit(&record, ready)?;
            self.scan = scan.clone();
            if let Some(sample) = checked {
                self.complete_monitor_check(sample)?;
            }
            applied += hashes.len();
        }
        if applied == path.len() {
            Ok(())
        } else {
            Err(Status::Incomplete)
        }
    }

    fn bound_monitor_start(&self, path: &[Hash]) -> Option<ScanState> {
        use crate::wallet_scan::ScanStart;

        let original = self.monitor.as_ref()?.birth?;
        let offset = original
            .height
            .checked_sub(self.chain.profile().checkpoint_height())? as usize;
        if self.scan.start != ScanStart::Checkpoint
            || self.scan.scan_tip.is_some()
            || path.get(offset) != Some(&original.hash)
        {
            return None;
        }
        let mut scan = self.scan.clone();
        scan.start = ScanStart::Bound {
            original,
            first: original,
        };
        Some(scan)
    }

    fn body_record(&self, ready: bool, count: u8) -> Vec<u8> {
        let mut record = vec![b'B', u8::from(ready), count];
        if self.monitor.is_some() {
            record.extend_from_slice(&0u64.to_be_bytes());
        }
        record
    }

    fn date_body_record(&self, record: &mut [u8], sample: &Sample) {
        if self.monitor.is_some() {
            record[3..11].copy_from_slice(&sample.utc().to_be_bytes());
        }
    }

    fn finish_refresh(&mut self, deadline: Instant) -> Result<Sample, Status> {
        self.scratch.verify_empty()?;
        let sample = self
            .clock
            .sample(self.monitor_utc_floor())
            .map_err(|_| Status::Uncertain)?;
        peer::check_deadline(deadline).map_err(acquisition)?;
        Ok(sample)
    }

    fn commit(&mut self, payload: &[u8], ready: bool) -> Result<(), Status> {
        let durable = self.durable.as_mut().ok_or(Status::Uncertain)?;
        durable.store.append(payload).map_err(store_status)?;
        durable.ready = ready;
        durable.view.take();
        Ok(())
    }

    fn replay_record(&mut self, payload: &[u8], ready: &mut bool) -> Result<(), StoreError> {
        match payload.split_first() {
            Some((b'S', payload)) if self.monitor.is_none() => {
                let (&count, bytes) = payload.split_first().ok_or(StoreError::Corrupt)?;
                if !(1..=MAX_SCRIPTS).contains(&usize::from(count))
                    || bytes.len() != usize::from(count) * 25
                {
                    return Err(StoreError::Corrupt);
                }
                let (scripts, tail) = bytes.as_chunks::<25>();
                if !tail.is_empty()
                    || scripts.windows(2).any(|pair| pair[0] >= pair[1])
                    || scripts
                        .iter()
                        .any(|s| s[..3] != [0x76, 0xa9, 0x14] || s[23..] != [0x88, 0xac])
                    || scripts == self.scripts
                    || !covers(scripts, &self.scripts)
                {
                    return Err(StoreError::Corrupt);
                }
                self.scripts = scripts.to_vec();
                self.scan.reset();
                *ready = false;
            }
            Some((b'H', payload)) => {
                let count = usize::from(u16::from_be_bytes(
                    payload.first_chunk().copied().ok_or(StoreError::Corrupt)?,
                ));
                let (headers, tail) = payload[2..].as_chunks::<80>();
                if headers.is_empty() || headers.len() != count || !tail.is_empty() {
                    return Err(StoreError::Corrupt);
                }
                self.chain
                    .replay_batch(headers)
                    .map_err(|_| StoreError::Corrupt)?;
                let selected = self.chain.selected_tip();
                let cursor = sha256d(headers.last().unwrap());
                let (selected_limit, graph_limit) = if self.monitor.is_some() {
                    self.chain_limits()
                } else {
                    (SELECTED_LIMIT, GRAPH_LIMIT)
                };
                if self.scripts.is_empty()
                    || cursor == self.download_cursor
                    || self.chain.header_count() > graph_limit
                    || selected.height - self.chain.profile().checkpoint_height() > selected_limit
                    || !supports_next(&self.chain)
                {
                    return Err(StoreError::Corrupt);
                }
                self.download_cursor = cursor;
                self.scan
                    .reconcile(&self.chain)
                    .map_err(|_| StoreError::Corrupt)?;
                *ready = false;
            }
            Some((b'B', payload)) => *ready = self.replay_bodies(payload)?,
            Some((b'A', [])) => {
                self.scan = self
                    .bound_monitor_start(&self.chain.selected_path())
                    .ok_or(StoreError::Corrupt)?;
                *ready = false;
            }
            _ => return Err(StoreError::Corrupt),
        }
        Ok(())
    }

    fn replay_bodies(&mut self, payload: &[u8]) -> Result<bool, StoreError> {
        let &[complete, count] = payload.first_chunk::<2>().ok_or(StoreError::Corrupt)?;
        let count = usize::from(count);
        if self.scripts.is_empty()
            || complete > 1
            || count > self.batch_bodies()
            || (count == 0 && complete == 0)
        {
            return Err(StoreError::Corrupt);
        }
        let mut bytes = &payload[2..];
        let stamp = if self.monitor.is_some() {
            let (time, rest) = bytes.split_first_chunk().ok_or(StoreError::Corrupt)?;
            bytes = rest;
            let utc = u64::from_be_bytes(*time);
            if (complete == 1) != (utc != 0) || (complete == 1 && utc < self.monitor_utc_floor()) {
                return Err(StoreError::Corrupt);
            }
            Some(utc)
        } else {
            None
        };
        let path = self.chain.selected_path();
        let start =
            scan_offset(&self.scan, self.chain.profile(), &path).ok_or(StoreError::Corrupt)?;
        let hashes = path.get(start..start + count).ok_or(StoreError::Corrupt)?;
        let mut index = self.scan.batch_index().map_err(|_| StoreError::Corrupt)?;
        let watches = self.scan_watches();
        let sorted_watches = self.monitor.is_some();
        let body_limits = self.body_limits();
        let scan_limit = self.scan_limit();
        for hash in hashes {
            let len = u32::from_be_bytes(bytes.first_chunk().copied().ok_or(StoreError::Corrupt)?)
                as usize;
            let (body, rest) = bytes[4..]
                .split_at_checked(len)
                .ok_or(StoreError::Corrupt)?;
            bytes = rest;
            let header = self.chain.header(hash).ok_or(StoreError::Corrupt)?;
            let block =
                block::Block::parse(body, header, body_limits).map_err(|_| StoreError::Corrupt)?;
            if self
                .scan
                .apply_reconciled(
                    &self.chain,
                    &path,
                    &block,
                    &watches,
                    &mut index,
                    sorted_watches,
                )
                .map_err(|_| StoreError::Corrupt)?
                > scan_limit
            {
                return Err(StoreError::Corrupt);
            }
        }
        if !bytes.is_empty()
            || (complete == 1) != self.scan.complete()
            || (complete == 1 && self.download_cursor != self.scan.selected_tip.hash)
        {
            return Err(StoreError::Corrupt);
        }
        if complete == 1 {
            self.scan.totals().map_err(|_| StoreError::Corrupt)?;
            if let Some(stamp) = stamp {
                self.finish_monitor_observation(stamp)
                    .map_err(|_| StoreError::Corrupt)?;
            }
        }
        Ok(complete == 1)
    }
}

fn covers(scripts: &[[u8; 25]], previous: &[[u8; 25]]) -> bool {
    previous
        .iter()
        .all(|script| scripts.binary_search(script).is_ok())
}

fn scan_offset(scan: &ScanState, profile: Profile, path: &[Hash]) -> Option<usize> {
    let first = scan.first(profile)?;
    let point = scan.scan_tip.unwrap_or(first);
    let offset = point.height.checked_sub(profile.checkpoint_height())? as usize;
    (path.get(offset) == Some(&point.hash)).then_some(offset + usize::from(scan.scan_tip.is_some()))
}

fn store_status(error: StoreError) -> Status {
    match error {
        StoreError::Limit => Status::Unsupported,
        _ => Status::Uncertain,
    }
}

#[cfg(test)]
mod retained_capacity_tests;

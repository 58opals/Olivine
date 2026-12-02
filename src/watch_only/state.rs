//! Checkpoint-inclusive watch state and bounded peer refresh.

mod durable;
pub(super) mod monitor;
use durable::Durable;
use monitor::Scope as MonitorScope;

use std::{
    fs::{self, File},
    net::SocketAddr,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use crate::{
    block, block_download,
    chain::{self, Chain, Hash},
    contextual::{self, Profile},
    hash::sha256d,
    header_download,
    peer::{self, AcquireError, Connection},
    runtime_clock::ClockMonitor,
    wallet_disk::{open_private_root, verify_directory},
    wallet_freshness::supports_next,
    wallet_scan::{
        self, ChainPoint, DerivationChain, ScanState, Totals, TransactionRecord, Utxo, Watch,
    },
};

pub(super) const MAX_SCRIPTS: usize = 64;
// The selected bound allows at most 33 bodies including the checkpoint.
const MAX_SELECTED_DESCENDANTS: u32 = 32;
const MAX_GRAPH_DESCENDANTS: usize = 64;
const MAX_HEADER_EXCHANGES: usize = 8;
const MAX_BODY_BYTES: usize = 1 << 20;
const MAX_BODY_RECORDS: usize = 16_384;
const MAX_SCAN_RECORDS: usize = 512;
const MAX_RECEIVED_BYTES: u64 = 16 << 20;
const REFRESH_TIMEOUT: Duration = Duration::from_secs(15);
const MONITOR_BODY_BYTES: usize = 32_000_000;
const MONITOR_RECEIVED_BYTES: u64 = 64_000_000;

#[derive(Debug)]
pub(super) enum Outcome {
    Incomplete,
    Stale(View),
    Cached(std::rc::Rc<[u8]>),
    ReplyLimit,
    Unavailable,
    Unsupported,
    Uncertain,
    Invalid,
}

#[derive(Debug)]
pub(super) enum StartError {
    Invalid,
    Uncertain,
    Store(super::store::Error),
}

#[derive(Debug)]
pub(super) struct View {
    pub(super) scripts: Vec<[u8; 25]>,
    pub(super) selected_tip: ChainPoint,
    pub(super) totals: Totals,
    pub(super) history: Vec<TransactionRecord>,
    pub(super) utxos: Vec<Utxo>,
}

#[derive(Clone, Copy)]
enum Status {
    Incomplete,
    Stale,
    Disconnected,
    Unavailable,
    Unsupported,
    Uncertain,
}

struct Scratch {
    path: PathBuf,
    directory: File,
    owner: u32,
}

impl Scratch {
    fn open(path: PathBuf) -> Result<Self, StartError> {
        if !path.is_absolute() {
            return Err(StartError::Invalid);
        }
        let metadata = fs::symlink_metadata(&path).map_err(|_| StartError::Invalid)?;
        if !metadata.is_dir() || metadata.permissions().mode() & 0o7777 != 0o700 || !empty(&path) {
            return Err(StartError::Invalid);
        }
        // Check emptiness before the shared effective-UID probe can create
        // even an empty file. The watch service adopts no existing state.
        let (directory, owner) = open_private_root(&path).map_err(|_| StartError::Uncertain)?;
        let held = directory.metadata().map_err(|_| StartError::Uncertain)?;
        if (held.dev(), held.ino()) != (metadata.dev(), metadata.ino()) {
            return Err(StartError::Uncertain);
        }
        let scratch = Self {
            path,
            directory,
            owner,
        };
        scratch.verify_empty().map_err(|_| StartError::Uncertain)?;
        Ok(scratch)
    }

    fn verify(&self) -> Result<(), Status> {
        verify_directory(&self.path, self.owner, &self.directory).map_err(|_| Status::Uncertain)
    }

    fn verify_empty(&self) -> Result<(), Status> {
        self.verify()?;
        if !empty(&self.path) {
            return Err(Status::Uncertain);
        }
        self.verify()
    }
}

fn empty(path: &Path) -> bool {
    fs::read_dir(path).is_ok_and(|mut entries| entries.next().is_none())
}

pub(super) struct State {
    peer: Option<SocketAddr>,
    scratch: Scratch,
    chain: Chain,
    download_cursor: Hash,
    scan: ScanState,
    scripts: Vec<[u8; 25]>,
    clock: ClockMonitor,
    status: Status,
    durable: Option<Durable>,
    monitor: Option<MonitorScope>,
}

impl State {
    pub(super) fn new(
        profile: Profile,
        peer: SocketAddr,
        context: &[[u8; 80]],
        spool: PathBuf,
    ) -> Result<Self, StartError> {
        if !peer.ip().is_loopback() || peer.port() == 0 {
            return Err(StartError::Invalid);
        }
        Self::open(profile, Some(peer), context, spool)
    }

    fn open(
        profile: Profile,
        peer: Option<SocketAddr>,
        context: &[[u8; 80]],
        spool: PathBuf,
    ) -> Result<Self, StartError> {
        let chain = Chain::new(profile, context).map_err(|_| StartError::Invalid)?;
        let scratch = Scratch::open(spool)?;
        Ok(Self {
            peer,
            scratch,
            chain,
            download_cursor: profile.checkpoint_hash(),
            scan: ScanState::new(profile),
            scripts: Vec::new(),
            clock: ClockMonitor::new(0).map_err(|_| StartError::Uncertain)?,
            status: Status::Incomplete,
            durable: None,
            monitor: None,
        })
    }

    pub(super) fn register(&mut self, from_height: u32, mut scripts: Vec<[u8; 25]>) -> Outcome {
        if scripts.is_empty() {
            return Outcome::Invalid;
        }
        let profile = self.chain.profile();
        if scripts.len() > MAX_SCRIPTS
            || from_height != profile.checkpoint_height()
            || scripts
                .iter()
                .any(|script| script[..3] != [0x76, 0xa9, 0x14] || script[23..] != [0x88, 0xac])
        {
            return Outcome::Unsupported;
        }
        if self.scratch.verify().is_err() {
            return Outcome::Uncertain;
        }
        scripts.sort_unstable();
        scripts.dedup();
        if self.durable.is_some() {
            return self.register_durable(scripts);
        }
        if self.scripts != scripts {
            self.scripts = scripts;
            self.scan.reset();
            self.status = Status::Incomplete;
        }
        self.snapshot()
    }

    pub(super) fn refresh(&mut self) -> Outcome {
        if self
            .durable
            .as_ref()
            .is_some_and(|durable| !durable.authorized)
        {
            return self.snapshot();
        }
        self.status = match self.refresh_checked() {
            Ok(()) => Status::Stale,
            Err(status) => status,
        };
        self.snapshot()
    }

    pub(super) fn snapshot(&self) -> Outcome {
        if self.scratch.verify().is_err() {
            return Outcome::Uncertain;
        }
        if let Some(durable) = &self.durable {
            if durable.store.verify().is_err() {
                return Outcome::Uncertain;
            }
            if !durable.authorized {
                return Outcome::Incomplete;
            }
            if matches!(self.status, Status::Stale) {
                return self.cached_snapshot(durable);
            }
        }
        match self.status {
            Status::Incomplete => Outcome::Incomplete,
            Status::Stale => match self.scan.totals() {
                Ok(totals) => Outcome::Stale(View {
                    scripts: self.scripts.clone(),
                    selected_tip: self.scan.selected_tip,
                    totals,
                    history: self.scan.transaction_history.clone(),
                    utxos: self.scan.utxos.clone(),
                }),
                Err(_) => Outcome::Uncertain,
            },
            Status::Disconnected | Status::Unavailable => Outcome::Unavailable,
            Status::Unsupported => Outcome::Unsupported,
            Status::Uncertain => Outcome::Uncertain,
        }
    }

    fn refresh_checked(&mut self) -> Result<(), Status> {
        self.scratch.verify_empty()?;
        if self.scripts.is_empty()
            || self
                .durable
                .as_ref()
                .is_some_and(|durable| !durable.authorized)
        {
            return Err(Status::Incomplete);
        }
        self.verify_store()?;
        let peer = self.peer.ok_or(Status::Disconnected)?;
        let deadline = peer::operation_deadline(REFRESH_TIMEOUT).map_err(acquisition)?;
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|duration| !duration.is_zero())
            .ok_or(Status::Unavailable)?;
        let mut connection = Connection::open(
            peer,
            self.chain.profile(),
            remaining,
            if self.monitor.is_some() {
                MONITOR_RECEIVED_BYTES
            } else {
                MAX_RECEIVED_BYTES
            },
        )
        .map_err(acquisition)?;
        // Do not rearm: the handshake and all exchanges share the same
        // receive budget and absolute deadline.
        connection.limit_deadline(deadline);
        self.refresh_headers(&mut connection)?;
        if self.durable.is_some() {
            return self.refresh_durable_bodies(&mut connection, deadline);
        }
        let watches = self.watches();
        let mut scan = self.scan.clone();
        scan.reconcile(&self.chain).map_err(accounting)?;
        let path = self.chain.selected_path();
        let start = match scan.scan_tip {
            Some(point) => {
                path.iter()
                    .position(|hash| *hash == point.hash)
                    .ok_or(Status::Uncertain)?
                    + 1
            }
            None => 0,
        };
        for hash in &path[start..] {
            let payload = self.acquire_body(&mut connection, hash)?;
            let block = payload.parse(self.body_limits()).map_err(body_error)?;
            scan.apply(&self.chain, &block, &watches)
                .map_err(accounting)?;
            if scan.record_count().map_err(accounting)? > MAX_SCAN_RECORDS {
                return Err(Status::Unsupported);
            }
        }
        self.scratch.verify_empty()?;
        self.clock.sample(0).map_err(|_| Status::Uncertain)?;
        scan.totals().map_err(accounting)?;
        peer::check_deadline(deadline).map_err(acquisition)?;
        self.scan = scan;
        Ok(())
    }

    fn watches(&self) -> Vec<Watch> {
        // Ordinals are scanner bookkeeping, without key or derivation authority.
        self.scripts
            .iter()
            .enumerate()
            .map(|(index, script)| Watch {
                chain: DerivationChain::Receive,
                child_index: index as u32,
                script: *script,
            })
            .collect()
    }

    fn acquire_body(
        &self,
        connection: &mut Connection,
        hash: &Hash,
    ) -> Result<block_download::BlockPayload, Status> {
        let header = self.chain.header(hash).ok_or(Status::Uncertain)?;
        self.scratch.verify_empty()?;
        let payload = block_download::acquire_on(
            connection,
            header,
            &self.scratch.path,
            self.body_limits().max_block_bytes,
        )
        .map_err(acquisition)?;
        self.scratch.verify_empty()?;
        Ok(payload)
    }

    fn refresh_headers(&mut self, connection: &mut Connection) -> Result<(), Status> {
        for _ in 0..MAX_HEADER_EXCHANGES {
            let request = header_download::Request::prepare(&self.chain, &self.download_cursor)
                .map_err(acquisition)?;
            let headers = header_download::acquire_on(connection, request).map_err(acquisition)?;
            self.scratch.verify()?;
            let now = self
                .clock
                .sample(self.monitor_utc_floor())
                .map_err(|_| Status::Uncertain)?;
            let Some(last) = headers.last() else {
                return if self.download_cursor != self.chain.selected_tip().hash {
                    Err(Status::Unavailable)
                } else if supports_next(&self.chain) {
                    Ok(())
                } else {
                    Err(Status::Unsupported)
                };
            };
            let tail = sha256d(last);
            if tail == self.download_cursor {
                return Err(Status::Unavailable);
            }
            let (selected_limit, graph_limit) = self.chain_limits();
            if headers.len() > graph_limit {
                return Err(Status::Unsupported);
            }
            let mut chain = self.chain.clone();
            let update = chain
                .admit_batch(&headers, now.utc())
                .map_err(|error| match error {
                    chain::Error::Validation(contextual::Error::UnsupportedInterval { .. })
                    | chain::Error::CapacityExceeded => Status::Unsupported,
                    _ => Status::Unavailable,
                })?;
            if chain.header_count() > graph_limit
                || update.selected.height - chain.profile().checkpoint_height() > selected_limit
            {
                return Err(Status::Unsupported);
            }
            if !supports_next(&chain) {
                return Err(Status::Unsupported);
            }
            // Admit the new frontier and its non-accounting phase together.
            self.persist_headers(&chain, &headers)?;
            self.chain = chain;
            self.download_cursor = tail;
        }
        Err(Status::Incomplete)
    }
    fn body_limits(&self) -> block::Limits {
        if self.monitor.is_some() {
            block::Limits {
                max_block_bytes: MONITOR_BODY_BYTES,
                max_records: wallet_scan::MAX_BLOCK_RECORDS,
            }
        } else {
            block::Limits {
                max_block_bytes: MAX_BODY_BYTES,
                max_records: MAX_BODY_RECORDS,
            }
        }
    }
}

fn body_error(error: block::Error) -> Status {
    match error {
        block::Error::ResourceLimit | block::Error::BlockSize => Status::Unsupported,
        _ => Status::Unavailable,
    }
}

fn acquisition(error: AcquireError) -> Status {
    match error {
        AcquireError::ResourceLimit | AcquireError::UnsupportedPeer => Status::Unsupported,
        AcquireError::Clock | AcquireError::Storage(_) => Status::Uncertain,
        AcquireError::Network(_) => Status::Disconnected,
        _ => Status::Unavailable,
    }
}

fn accounting(error: wallet_scan::Error) -> Status {
    match error {
        wallet_scan::Error::ResourceUnavailable => Status::Unsupported,
        _ => Status::Uncertain,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::fs::DirBuilderExt,
        sync::atomic::{AtomicU64, Ordering},
    };

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "olivine-watch-state-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }

        fn open(scratch: &Path) -> Result<State, StartError> {
            let context: Vec<[u8; 80]> =
                include_str!("../../tests/fixtures/chipnet-325617-325627.headers.hex")
                    .lines()
                    .map(|line| {
                        std::array::from_fn(|i| {
                            u8::from_str_radix(&line[2 * i..2 * i + 2], 16).unwrap()
                        })
                    })
                    .collect();
            State::new(
                Profile::Chipnet,
                "127.0.0.1:1".parse().unwrap(),
                &context,
                scratch.to_path_buf(),
            )
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn scratch_refuses_existing_content_and_replaced_directory() {
        let fixture = Fixture::new();
        let scratch = fixture.0.join("scratch");
        fs::DirBuilder::new().mode(0o700).create(&scratch).unwrap();
        let sentinel = scratch.join("existing");
        fs::write(&sentinel, b"unrelated data").unwrap();
        assert!(matches!(Fixture::open(&scratch), Err(StartError::Invalid)));
        assert_eq!(fs::read(&sentinel).unwrap(), b"unrelated data");
        fs::remove_file(sentinel).unwrap();

        let mut state = Fixture::open(&scratch).unwrap();
        assert!(matches!(state.snapshot(), Outcome::Incomplete));
        fs::rename(&scratch, fixture.0.join("moved")).unwrap();
        fs::DirBuilder::new().mode(0o700).create(&scratch).unwrap();
        assert!(matches!(state.snapshot(), Outcome::Uncertain));
        assert!(matches!(state.refresh(), Outcome::Uncertain));
        assert!(empty(&scratch));
    }
}

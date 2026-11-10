//! Concrete loopback/store composition using exposed static custody fixtures.
//! Actual historical headers/body prove as-of progress only, never live Current.
use olivine::{
    chain_store::ChainStore,
    contextual::Profile,
    hash::{sha256, sha256d},
    runtime_clock::ClockMonitor,
    synchronization::{self, SyncLimits, synchronize},
    wallet::{ChainAvailability, Wallet},
};
use std::{
    fs::{self, DirBuilder, OpenOptions},
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::{Duration, Instant},
};

#[path = "synchronization/chipnet_reorg.rs"]
mod chipnet_reorg;
#[path = "synchronization/peer_reuse.rs"]
mod peer_reuse;

type Row = Vec<&'static str>;
fn bytes(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    let s: String = s.split_ascii_whitespace().collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
fn fixed<const N: usize>(s: &str) -> [u8; N] {
    bytes(s).try_into().unwrap()
}
fn row(data: &'static str, id: &str) -> Row {
    data.lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| l.split('\t').collect::<Vec<_>>())
        .find(|r| r[0] == id)
        .unwrap_or_else(|| panic!("missing {id}"))
}
fn transport(id: &str) -> Row {
    row(include_str!("fixtures/transport-frames-v1.tsv"), id)
}
fn headers_wire(id: &str) -> Row {
    row(include_str!("fixtures/headers-wire-v1.tsv"), id)
}
fn block_request(height: u32) -> Row {
    row(
        include_str!("fixtures/sync-mainnet-block-requests-v1.tsv"),
        &height.to_string(),
    )
}
fn context(profile: Profile) -> Vec<[u8; 80]> {
    let raw = bytes(match profile {
        Profile::Mainnet => include_str!("fixtures/mainnet-970882-970892.headers.hex"),
        Profile::Chipnet => include_str!("fixtures/chipnet-325617-325627.headers.hex"),
    });
    raw.as_chunks::<80>().0.to_vec()
}
fn limit(blocks: u32) -> SyncLimits {
    SyncLimits {
        max_header_batches: 2,
        max_blocks: blocks,
        timeout: Duration::from_secs(10),
    }
}

static NEXT: AtomicU64 = AtomicU64::new(0);
struct Fixture {
    profile: Profile,
    root: PathBuf,
    wallet: PathBuf,
    spool: PathBuf,
    chain: PathBuf,
    phrase: Vec<u8>,
}
impl Fixture {
    fn scratch(profile: Profile, phrase: Vec<u8>) -> Self {
        let root = std::env::temp_dir().join(format!(
            "olivine-sync-public-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        DirBuilder::new().mode(0o700).create(&root).unwrap();
        let wallet = root.join("wallet");
        let spool = root.join("spool");
        DirBuilder::new().mode(0o700).create(&spool).unwrap();
        Self {
            profile,
            chain: root.join("headers.oliv"),
            root,
            wallet,
            spool,
            phrase,
        }
    }
    fn new(id: &str) -> Self {
        let c = if id == "mainnet-snapshot" {
            row(include_str!("fixtures/custody-envelope-v1.tsv"), id)
        } else {
            row(
                include_str!("fixtures/freshness-custody-envelope-v1.tsv"),
                id,
            )
        };
        let fixture = Self::scratch(Profile::Mainnet, bytes(c[3]));
        DirBuilder::new()
            .mode(0o700)
            .create(&fixture.wallet)
            .unwrap();
        for (name, data) in [
            ("wallet.oliv", bytes(c[11])),
            ("owner.bootstrap", (0x60..0x80).collect()),
            ("wallet.lock", Vec::new()),
        ] {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(fixture.wallet.join(name))
                .unwrap();
            f.write_all(&data).unwrap();
            f.sync_all().unwrap();
        }
        fixture
    }
    fn open(&self) -> Wallet {
        Wallet::open(&self.wallet, self.profile).unwrap()
    }
    fn unlock(&self) -> Wallet {
        let mut w = self.open();
        assert!(w.is_locked());
        w.unlock(&self.phrase).unwrap();
        w
    }
    fn store(&self) -> ChainStore {
        ChainStore::create(&self.chain, self.profile, &context(self.profile)).unwrap()
    }
    fn reopen_store(&self) -> ChainStore {
        ChainStore::open(&self.chain, self.profile, &context(self.profile)).unwrap()
    }
    fn no_spool(&self) {
        assert_eq!(fs::read_dir(&self.spool).unwrap().count(), 0)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

fn magic(profile: Profile) -> [u8; 4] {
    match profile {
        Profile::Mainnet => [0xe3, 0xe1, 0xf3, 0xe8],
        Profile::Chipnet => [0xe2, 0xb7, 0xda, 0xaf],
    }
}
fn receive(s: &mut TcpStream, profile: Profile) -> Vec<u8> {
    try_receive(s, profile).unwrap()
}
fn try_receive(s: &mut TcpStream, profile: Profile) -> io::Result<Vec<u8>> {
    let mut h = [0; 24];
    s.read_exact(&mut h)?;
    assert_eq!(h[..4], magic(profile));
    let n = u32::from_le_bytes(h[16..20].try_into().unwrap()) as usize;
    assert!(n <= 4096);
    let mut frame = h.to_vec();
    frame.resize(24 + n, 0);
    s.read_exact(&mut frame[24..])?;
    assert_eq!(frame[20..24], sha256d(&frame[24..])[..4]);
    Ok(frame)
}
fn send(s: &mut TcpStream, profile: Profile, command: &str, payload: &[u8]) -> io::Result<()> {
    let mut h = magic(profile).to_vec();
    let mut c = [0; 12];
    c[..command.len()].copy_from_slice(command.as_bytes());
    h.extend(c);
    h.extend((payload.len() as u32).to_le_bytes());
    h.extend(&sha256d(payload)[..4]);
    s.write_all(&h)?;
    s.write_all(payload)
}
fn handshake(s: &mut TcpStream, profile: Profile) {
    let got = receive(s, profile);
    assert_eq!(&got[4..16], b"version\0\0\0\0\0");
    let v = &got[24..];
    let mut want = bytes(transport(&format!("{}-version-client-fixed", profile.name()))[3]);
    assert_eq!(v.len(), 101);
    want[12..20].copy_from_slice(&v[12..20]);
    want[72..80].copy_from_slice(&v[72..80]);
    assert_eq!(v, want);
    let mut remote = bytes(transport(&format!("{}-version-peer-fixed", profile.name()))[3]);
    for i in 72..80 {
        remote[i] = v[i] ^ 255;
    }
    send(s, profile, "version", &remote).unwrap();
    let verack = bytes(transport(&format!("{}-verack", profile.name()))[4]);
    assert_eq!(receive(s, profile), verack);
    s.write_all(&verack).unwrap();
}

enum Step {
    Headers(&'static str, &'static str),
    Body(u32, bool),
    MalformedBody,
    DelayedHeaders,
    DelayedBody,
    Exact { request: Vec<u8>, reply: Vec<u8> },
    Fragmented { request: Vec<u8>, reply: Vec<u8> },
    Disconnect { request: Vec<u8>, partial: Vec<u8> },
    Closed,
}
fn server(profile: Profile, steps: Vec<Step>) -> (SocketAddr, thread::JoinHandle<()>) {
    let (address, handle, _) = counted_server(profile, steps);
    (address, handle)
}

fn counted_server(
    profile: Profile,
    steps: Vec<Step>,
) -> (
    SocketAddr,
    thread::JoinHandle<()>,
    std::sync::Arc<AtomicU64>,
) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let connections = std::sync::Arc::new(AtomicU64::new(0));
    let accepted = connections.clone();
    let handle = thread::spawn(move || {
        let mut connection: Option<TcpStream> = None;
        for step in steps {
            if matches!(&step, Step::Closed) {
                let mut extra = [0];
                assert_eq!(connection.as_mut().unwrap().read(&mut extra).unwrap(), 0);
                connection = None;
                continue;
            }
            let end = Instant::now() + Duration::from_secs(10);
            let actual = loop {
                if connection.is_none() {
                    let mut stream = loop {
                        match listener.accept() {
                            Ok((stream, _)) => break stream,
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                assert!(Instant::now() < end, "expected next explicit acquisition");
                                thread::sleep(Duration::from_millis(1))
                            }
                            Err(e) => panic!("{e}"),
                        }
                    };
                    stream.set_nonblocking(false).unwrap();
                    stream.set_nodelay(true).unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(3)))
                        .unwrap();
                    stream
                        .set_write_timeout(Some(Duration::from_secs(3)))
                        .unwrap();
                    handshake(&mut stream, profile);
                    accepted.fetch_add(1, Ordering::Relaxed);
                    connection = Some(stream);
                }
                match try_receive(connection.as_mut().unwrap(), profile) {
                    Ok(request) => break request,
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
                        ) =>
                    {
                        connection = None;
                        assert!(Instant::now() < end, "expected resumed acquisition");
                    }
                    Err(e) => panic!("{e}"),
                }
            };
            let s = connection.as_mut().unwrap();
            match step {
                Step::Headers(stage, response) => {
                    let expected = if stage == "cursor2" {
                        bytes(
                            row(
                                include_str!("fixtures/sync-mainnet-header-requests-v1.tsv"),
                                "cursor2",
                            )[2],
                        )
                    } else {
                        bytes(headers_wire(&format!("mainnet-getheaders-{stage}"))[5])
                    };
                    assert_eq!(actual, expected);
                    s.write_all(&bytes(
                        headers_wire(&format!("mainnet-headers-{response}"))[5],
                    ))
                    .unwrap();
                }
                Step::Body(height, present) => {
                    let request = block_request(height);
                    let expected = bytes(request[3]);
                    assert_eq!(sha256(&expected), fixed(request[4]));
                    assert_eq!(actual, expected);
                    if present {
                        assert_eq!(height, 970892);
                        let body = bytes(include_str!("fixtures/mainnet-970892.block.hex"));
                        assert_eq!(
                            sha256(&body),
                            fixed(
                                "7dcffde1f6a679cf405a24cdd97ecdc457919b399260da3afcf2c18ae87da46f"
                            )
                        );
                        send(s, profile, "block", &body).unwrap()
                    } else {
                        let mut missing = vec![1];
                        missing.extend(2_u32.to_le_bytes());
                        missing.extend(bytes(request[2]));
                        send(s, profile, "notfound", &missing).unwrap()
                    }
                }
                Step::MalformedBody => {
                    assert_eq!(actual, bytes(block_request(970892)[3]));
                    let r = row(
                        include_str!("fixtures/sync-checkpoint-malformed-body-v1.tsv"),
                        "checkpoint-empty-transactions",
                    );
                    let frame = bytes(r[2]);
                    assert_eq!(sha256(&frame), fixed(r[3]));
                    s.write_all(&frame).unwrap();
                }
                Step::DelayedHeaders => {
                    assert_eq!(
                        actual,
                        bytes(headers_wire("mainnet-getheaders-checkpoint")[5])
                    );
                    thread::sleep(Duration::from_millis(1200));
                    let _ = s.write_all(&bytes(headers_wire("mainnet-headers-empty")[5]));
                }
                Step::DelayedBody => {
                    assert_eq!(actual, bytes(block_request(970892)[3]));
                    thread::sleep(Duration::from_millis(1200));
                    let _ = send(
                        s,
                        profile,
                        "block",
                        &bytes(include_str!("fixtures/mainnet-970892.block.hex")),
                    );
                }
                Step::Exact { request, reply } => {
                    assert_eq!(actual, request);
                    s.write_all(&reply).unwrap();
                }
                Step::Fragmented { request, reply } => {
                    assert_eq!(actual, request);
                    s.write_all(&reply[..7]).unwrap();
                    thread::sleep(Duration::from_millis(2));
                    for chunk in reply[7..].chunks(1024) {
                        s.write_all(chunk).unwrap();
                    }
                }
                Step::Disconnect { request, partial } => {
                    assert_eq!(actual, request);
                    s.write_all(&partial).unwrap();
                    connection = None;
                }
                Step::Closed => unreachable!(),
            }
        }
    });
    (addr, handle, connections)
}
fn run(
    f: &Fixture,
    store: &mut ChainStore,
    wallet: &mut Wallet,
    clock: &mut ClockMonitor,
    configuration: SyncLimits,
    steps: Vec<Step>,
) -> Result<synchronization::SyncProgress, synchronization::Error> {
    let (addr, peer) = server(f.profile, steps);
    let result = synchronize(addr, store, wallet, &f.spool, clock, configuration);
    peer.join().unwrap();
    f.no_spool();
    result
}
fn not_current(view: &olivine::wallet::ScanView) {
    assert_ne!(view.availability, ChainAvailability::Current);
    assert!(!view.spend_ready);
}
fn unavailable_peer() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
}

#[test]
fn checkpoint_scan_resumes_after_budget_and_both_stores_reopen_to_complete_asof_only() {
    let f = Fixture::new("mainnet-snapshot");
    let mut store = f.store();
    let mut wallet = f.unlock();
    let mut clock = ClockMonitor::new(0).unwrap();
    let before = wallet.info().unwrap();
    let first = run(
        &f,
        &mut store,
        &mut wallet,
        &mut clock,
        limit(0),
        vec![Step::Headers("checkpoint", "empty")],
    )
    .unwrap();
    assert_eq!(
        (
            first.admitted_headers,
            first.scanned_blocks,
            first.header_complete
        ),
        (0, 0, true)
    );
    assert!(!first.view.scan_complete);
    assert_eq!(first.view.confirmed_sat, None);
    not_current(&first.view);
    assert_eq!(store.sequence(), 1);
    drop(wallet);
    drop(store);
    let mut store = f.reopen_store();
    let mut wallet = f.unlock();
    let mut clock = ClockMonitor::new(0).unwrap();
    let progress = run(
        &f,
        &mut store,
        &mut wallet,
        &mut clock,
        limit(1),
        vec![
            Step::Headers("checkpoint", "empty"),
            Step::Body(970892, true),
        ],
    )
    .unwrap();
    assert_eq!(
        (
            progress.admitted_headers,
            progress.scanned_blocks,
            progress.header_complete
        ),
        (0, 1, true)
    );
    assert!(progress.view.scan_complete && progress.view.discovery_complete);
    assert_eq!(progress.view.scan_tip, Some(progress.view.selected_tip));
    assert_eq!(progress.view.selected_tip.height, 970892);
    assert_eq!(progress.view.confirmed_sat, Some(0));
    not_current(&progress.view);
    assert_eq!(wallet.info().unwrap().receive_next, before.receive_next);
    assert_eq!(wallet.info().unwrap().account_id, before.account_id);
    let sequence = wallet.info().unwrap().sequence;
    drop(wallet);
    drop(store);
    let mut store = f.reopen_store();
    let mut wallet = f.unlock();
    let view = wallet.sync_view(&store).unwrap();
    assert!(view.scan_complete);
    assert_eq!(view.confirmed_sat, Some(0));
    not_current(&view);
    assert_eq!(wallet.info().unwrap().sequence, sequence);
    let mut clock = ClockMonitor::new(0).unwrap();
    let again = run(
        &f,
        &mut store,
        &mut wallet,
        &mut clock,
        limit(0),
        vec![Step::Headers("checkpoint", "empty")],
    )
    .unwrap();
    assert_eq!(again.scanned_blocks, 0);
    assert!(again.view.scan_complete);
    not_current(&again.view);
}

#[test]
fn durable_headers_ahead_of_missing_body_reopen_and_resume_exact_next_available_block() {
    let f = Fixture::new("mainnet-snapshot");
    let mut store = f.store();
    let mut wallet = f.unlock();
    let mut clock = ClockMonitor::new(0).unwrap();
    let mut header_limited = limit(0);
    header_limited.max_header_batches = 1;
    let partial = run(
        &f,
        &mut store,
        &mut wallet,
        &mut clock,
        header_limited,
        vec![Step::Headers("checkpoint", "eight")],
    )
    .unwrap();
    assert_eq!(
        (
            partial.admitted_headers,
            partial.scanned_blocks,
            partial.header_complete
        ),
        (8, 0, false)
    );
    assert!(!partial.view.scan_complete);
    not_current(&partial.view);
    let result = run(
        &f,
        &mut store,
        &mut wallet,
        &mut clock,
        limit(2),
        vec![
            Step::Headers("advanced8", "empty"),
            Step::Body(970892, false),
        ],
    );
    assert!(matches!(
        result,
        Err(synchronization::Error::Acquire(
            olivine::block_download::AcquireError::NotFound
        ))
    ));
    assert_eq!(store.chain().header_count(), 8);
    assert_eq!(store.sequence(), 2);
    let v = wallet.sync_view(&store).unwrap();
    assert_eq!(v.selected_tip.height, 970900);
    assert_eq!(v.scan_tip, None);
    assert_eq!(v.confirmed_sat, None);
    not_current(&v);
    drop(wallet);
    drop(store);
    let mut store = f.reopen_store();
    let mut wallet = f.unlock();
    let mut clock = ClockMonitor::new(0).unwrap();
    let second = run(
        &f,
        &mut store,
        &mut wallet,
        &mut clock,
        limit(1),
        vec![
            Step::Headers("advanced8", "empty"),
            Step::Body(970892, true),
        ],
    )
    .unwrap();
    assert_eq!((second.admitted_headers, second.scanned_blocks), (0, 1));
    assert_eq!(second.view.scan_tip.unwrap().height, 970892);
    assert!(!second.view.scan_complete);
    assert_eq!(second.view.confirmed_sat, None);
    not_current(&second.view);
    drop(wallet);
    drop(store);
    let mut store = f.reopen_store();
    let mut wallet = f.unlock();
    let mut clock = ClockMonitor::new(0).unwrap();
    let third = run(
        &f,
        &mut store,
        &mut wallet,
        &mut clock,
        limit(1),
        vec![
            Step::Headers("advanced8", "empty"),
            Step::Body(970893, false),
        ],
    );
    assert!(matches!(
        third,
        Err(synchronization::Error::Acquire(
            olivine::block_download::AcquireError::NotFound
        ))
    ));
    let v = wallet.sync_view(&store).unwrap();
    assert_eq!(v.selected_tip.height, 970900);
    assert_eq!(v.scan_tip.unwrap().height, 970892);
    not_current(&v);
    assert_eq!(store.sequence(), 2);
    let bytes = fs::read(&f.chain).unwrap();
    let no_progress = run(
        &f,
        &mut store,
        &mut wallet,
        &mut clock,
        limit(0),
        vec![Step::Headers("advanced8", "eight")],
    );
    assert!(matches!(
        no_progress,
        Err(synchronization::Error::NoProgress)
    ));
    assert_eq!(fs::read(&f.chain).unwrap(), bytes);
    not_current(&wallet.sync_view(&store).unwrap());
}

#[test]
fn body_integrity_failure_and_total_deadline_preserve_progress_then_retry_succeeds() {
    let f = Fixture::new("mainnet-snapshot");
    let mut store = f.store();
    let mut wallet = f.unlock();
    let mut clock = ClockMonitor::new(0).unwrap();
    let original = fs::read(&f.chain).unwrap();
    let bad = run(
        &f,
        &mut store,
        &mut wallet,
        &mut clock,
        limit(1),
        vec![Step::Headers("checkpoint", "empty"), Step::MalformedBody],
    );
    assert!(matches!(bad, Err(synchronization::Error::Body(_))));
    assert_eq!(fs::read(&f.chain).unwrap(), original);
    assert_eq!(wallet.scan_view().unwrap().scan_tip, None);
    not_current(&wallet.sync_view(&store).unwrap());
    let mut short = limit(1);
    short.timeout = Duration::from_secs(2);
    let started = Instant::now();
    let timed = run(
        &f,
        &mut store,
        &mut wallet,
        &mut clock,
        short,
        vec![Step::DelayedHeaders, Step::DelayedBody],
    );
    assert!(
        matches!(&timed, Err(synchronization::Error::Timeout))
            || matches!(&timed,Err(synchronization::Error::Acquire(olivine::header_download::AcquireError::Network(e)))if e.kind()==io::ErrorKind::TimedOut)
    );
    assert!(started.elapsed() < Duration::from_secs(5));
    not_current(&wallet.sync_view(&store).unwrap());
    assert_eq!(wallet.scan_view().unwrap().scan_tip, None);
    let good = run(
        &f,
        &mut store,
        &mut wallet,
        &mut clock,
        limit(1),
        vec![
            Step::Headers("checkpoint", "empty"),
            Step::Body(970892, true),
        ],
    )
    .unwrap();
    assert_eq!(good.scanned_blocks, 1);
    assert!(good.view.scan_complete);
    not_current(&good.view);
}

#[test]
fn invalid_limits_locked_profile_and_changed_sources_refuse_before_network_work() {
    let f = Fixture::new("mainnet-snapshot");
    let mut store = f.store();
    let mut wallet = f.open();
    let mut clock = ClockMonitor::new(0).unwrap();
    let original = fs::read(f.wallet.join("wallet.oliv")).unwrap();
    for configuration in [
        SyncLimits {
            max_header_batches: 0,
            ..limit(0)
        },
        SyncLimits {
            max_header_batches: 33,
            ..limit(0)
        },
        SyncLimits {
            max_blocks: 1025,
            ..limit(0)
        },
        SyncLimits {
            timeout: Duration::ZERO,
            ..limit(0)
        },
    ] {
        assert!(matches!(
            synchronize(
                unavailable_peer(),
                &mut store,
                &mut wallet,
                &f.spool,
                &mut clock,
                configuration
            ),
            Err(synchronization::Error::InvalidLimits)
        ));
        assert_eq!(fs::read(f.wallet.join("wallet.oliv")).unwrap(), original);
    }
    assert!(matches!(
        synchronize(
            unavailable_peer(),
            &mut store,
            &mut wallet,
            &f.spool,
            &mut clock,
            limit(0)
        ),
        Err(synchronization::Error::Wallet(
            olivine::wallet::Error::Locked
        ))
    ));
    wallet.unlock(&f.phrase).unwrap();
    let mut other = ChainStore::create(
        &f.root.join("chipnet.oliv"),
        Profile::Chipnet,
        &context(Profile::Chipnet),
    )
    .unwrap();
    assert!(matches!(
        synchronize(
            unavailable_peer(),
            &mut other,
            &mut wallet,
            &f.spool,
            &mut clock,
            limit(0)
        ),
        Err(synchronization::Error::ProfileMismatch)
    ));
    let mut bad = fs::read(&f.chain).unwrap();
    bad[0] ^= 1;
    fs::write(&f.chain, &bad).unwrap();
    assert!(matches!(
        synchronize(
            unavailable_peer(),
            &mut store,
            &mut wallet,
            &f.spool,
            &mut clock,
            limit(0)
        ),
        Err(synchronization::Error::Store(_))
    ));
    assert_eq!(fs::read(&f.chain).unwrap(), bad);
    let mut fresh = ChainStore::create(
        &f.root.join("other-mainnet.oliv"),
        Profile::Mainnet,
        &context(Profile::Mainnet),
    )
    .unwrap();
    let mut bad = fs::read(f.wallet.join("wallet.oliv")).unwrap();
    *bad.last_mut().unwrap() ^= 1;
    fs::write(f.wallet.join("wallet.oliv"), &bad).unwrap();
    assert!(matches!(
        synchronize(
            unavailable_peer(),
            &mut fresh,
            &mut wallet,
            &f.spool,
            &mut clock,
            limit(0)
        ),
        Err(synchronization::Error::Wallet(_))
    ));
    assert_eq!(fs::read(f.wallet.join("wallet.oliv")).unwrap(), bad);
}

#[test]
fn known_only_header_cursor_publishes_and_reopens_across_a_one_batch_limit() {
    let f = Fixture::new("mainnet-snapshot");
    drop(f.store());
    let literal = bytes(include_str!(
        "fixtures/sync-contextual-mainnet-known-cursor2-v2.hex"
    ));
    fs::write(&f.chain, &literal).unwrap();
    let mut store = f.reopen_store();
    assert_eq!(store.sequence(), 3);
    assert_eq!(store.chain().selected_tip().height, 970900);
    let selected = store.chain().selected_tip();
    let mut wallet = f.unlock();
    let mut clock = ClockMonitor::new(0).unwrap();
    let configuration = SyncLimits {
        max_header_batches: 1,
        ..limit(0)
    };
    let first = run(
        &f,
        &mut store,
        &mut wallet,
        &mut clock,
        configuration,
        vec![Step::Headers("cursor2", "eight")],
    )
    .unwrap();
    assert_eq!(
        (
            first.admitted_headers,
            first.scanned_blocks,
            first.header_complete
        ),
        (0, 0, false)
    );
    assert_eq!(store.chain().selected_tip(), selected);
    assert_eq!(
        store.sequence(),
        4,
        "known-only advancement must publish its cursor"
    );
    let snapshot = fs::read(&f.chain).unwrap();
    assert_eq!(&snapshot[72..104], bytes(block_request(970900)[2]));
    not_current(&first.view);
    drop(wallet);
    drop(store);
    let mut store = f.reopen_store();
    let mut wallet = f.unlock();
    let mut clock = ClockMonitor::new(0).unwrap();
    assert_eq!(store.sequence(), 4);
    let second = run(
        &f,
        &mut store,
        &mut wallet,
        &mut clock,
        configuration,
        vec![Step::Headers("advanced8", "empty")],
    )
    .unwrap();
    assert!(
        second.header_complete,
        "restart must use the acknowledged cursor rather than repeat known prefix"
    );
    assert_eq!((second.admitted_headers, second.scanned_blocks), (0, 0));
    assert!(!second.view.scan_complete);
    not_current(&second.view);
    assert_eq!(store.chain().selected_tip(), selected);
}

#[test]
fn stored_current_cold_open_loses_live_proof_and_future_floor_survives_clock_refusal() {
    let f = Fixture::new("mainnet-stored-current-cold-proof");
    let store = f.store();
    let wallet = f.unlock();
    let view = wallet.sync_view(&store).unwrap();
    assert!(view.scan_complete);
    assert_eq!(view.confirmed_sat, Some(100800));
    assert_eq!(view.observed_at_utc, Some(1794000000));
    not_current(&view);
    drop(wallet);
    drop(store);
    let f = Fixture::new("mainnet-future-effect-floor");
    let mut store = f.store();
    let mut wallet = f.unlock();
    let mut clock = ClockMonitor::new(0).unwrap();
    let result = synchronize(
        unavailable_peer(),
        &mut store,
        &mut wallet,
        &f.spool,
        &mut clock,
        limit(0),
    );
    assert!(matches!(result, Err(synchronization::Error::Clock(_))));
    not_current(&wallet.sync_view(&store).unwrap());
    let sequence = wallet.info().unwrap().sequence;
    drop(wallet);
    drop(store);
    let mut store = f.reopen_store();
    let mut wallet = f.unlock();
    assert_eq!(wallet.info().unwrap().sequence, sequence);
    let mut clock = ClockMonitor::new(0).unwrap();
    assert!(matches!(
        synchronize(
            unavailable_peer(),
            &mut store,
            &mut wallet,
            &f.spool,
            &mut clock,
            limit(0)
        ),
        Err(synchronization::Error::Clock(_))
    ));
    not_current(&wallet.sync_view(&store).unwrap());
}

//! Reproducible std-only public-fixture workloads. See Documentation/Performance.md.
#![forbid(unsafe_code)]

use olivine::{
    chain_store::ChainStore,
    contextual::{Clock, Profile},
    hash::sha256d,
    local_protocol::{ExpectedServer, Hello, WireChallenge, answer_challenge},
    runtime_clock::ClockMonitor,
    synchronization::{SyncLimits, synchronize},
    wallet::{ChainAvailability, OwnerSession, ReadRequest, ReadSession, Wallet},
};
use std::{
    error::Error,
    fs::{self, DirBuilder, OpenOptions},
    hint::black_box,
    io::{self, Read, Write},
    net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const PROFILE: Profile = Profile::Mainnet;
const MAGIC: [u8; 4] = [0xe3, 0xe1, 0xf3, 0xe8];
const PHRASE: &[u8] = b"public benchmark recovery phrase";

#[path = "foundation_bench/large_state.rs"]
mod large_state;

fn bytes(text: &str) -> Vec<u8> {
    let compact: String = text.split_ascii_whitespace().collect();
    assert_eq!(compact.len() % 2, 0);
    compact
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn row(text: &'static str, id: &str) -> Vec<&'static str> {
    text.lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| line.split('\t').collect::<Vec<_>>())
        .find(|fields| fields[0] == id)
        .expect("packaged fixture row")
}

fn context() -> Vec<[u8; 80]> {
    bytes(include_str!(
        "../tests/fixtures/mainnet-970882-970892.headers.hex"
    ))
    .as_chunks::<80>()
    .0
    .to_vec()
}

fn descendants() -> Vec<[u8; 80]> {
    bytes(include_str!("../tests/fixtures/mainnet-970893-970900.hex"))
        .as_chunks::<80>()
        .0
        .to_vec()
}

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> io::Result<Self> {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "olivine-foundation-bench-{}-{nonce}",
            std::process::id()
        ));
        DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.0) {
            eprintln!("benchmark scratch cleanup failed: {error}");
        }
    }
}

struct World {
    scratch: Scratch,
    phrase: Vec<u8>,
}
impl World {
    fn new() -> Result<Self> {
        let fixture = row(
            include_str!("../tests/fixtures/custody-envelope-v1.tsv"),
            "mainnet-snapshot",
        );
        Self::from_envelope(bytes(fixture[3]), bytes(fixture[11]))
    }
    fn from_envelope(phrase: Vec<u8>, envelope: Vec<u8>) -> Result<Self> {
        let scratch = Scratch::new()?;
        let wallet = scratch.0.join("wallet");
        DirBuilder::new().mode(0o700).create(&wallet)?;
        for (name, contents) in [
            ("wallet.oliv", envelope),
            ("owner.bootstrap", (0x60..0x80).collect()),
            ("wallet.lock", Vec::new()),
        ] {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(wallet.join(name))?;
            file.write_all(&contents)?;
            file.sync_all()?;
        }
        DirBuilder::new()
            .mode(0o700)
            .create(scratch.0.join("spool"))?;
        Ok(Self { scratch, phrase })
    }
    fn wallet_path(&self) -> PathBuf {
        self.scratch.0.join("wallet")
    }
    fn chain_path(&self) -> PathBuf {
        self.scratch.0.join("chain")
    }
    fn open(&self) -> Result<Wallet> {
        Ok(Wallet::open(&self.wallet_path(), PROFILE)?)
    }
    fn sizes(&self) -> Result<(u64, u64)> {
        Ok((
            fs::metadata(self.wallet_path().join("wallet.oliv"))?.len(),
            fs::metadata(self.chain_path())?.len(),
        ))
    }
}

#[derive(Clone, Copy, Default)]
struct Counts {
    connections: u64,
    read: u64,
    written: u64,
    requests: u64,
}
impl Counts {
    fn since(self, before: Self) -> Self {
        Self {
            connections: self.connections - before.connections,
            read: self.read - before.read,
            written: self.written - before.written,
            requests: self.requests - before.requests,
        }
    }
}

#[derive(Default)]
struct Meter(Mutex<Counts>);
impl Meter {
    fn counts(&self) -> Counts {
        // The same lock spans each response write and its completed-exchange
        // counters. After the client receives that response, this snapshot is
        // a peer-completion barrier even if write_all has not returned yet.
        *self.0.lock().unwrap()
    }
}

fn receive(stream: &mut TcpStream, meter: &Meter) -> io::Result<Vec<u8>> {
    let mut header = [0; 24];
    stream.read_exact(&mut header)?;
    assert_eq!(header[..4], MAGIC);
    let size = u32::from_le_bytes(header[16..20].try_into().unwrap()) as usize;
    assert!(size <= 4096, "bounded client message");
    let mut frame = header.to_vec();
    frame.resize(24 + size, 0);
    stream.read_exact(&mut frame[24..])?;
    assert_eq!(frame[20..24], sha256d(&frame[24..])[..4]);
    meter.0.lock().unwrap().read += frame.len() as u64;
    Ok(frame)
}

fn send(
    stream: &mut TcpStream,
    meter: &Meter,
    command: &str,
    payload: &[u8],
    completes_request: bool,
) -> io::Result<()> {
    let mut frame = MAGIC.to_vec();
    let mut name = [0; 12];
    name[..command.len()].copy_from_slice(command.as_bytes());
    frame.extend(name);
    frame.extend((payload.len() as u32).to_le_bytes());
    frame.extend(&sha256d(payload)[..4]);
    frame.extend(payload);
    let mut counts = meter.0.lock().unwrap();
    stream.write_all(&frame)?;
    counts.written += frame.len() as u64;
    counts.requests += u64::from(completes_request);
    Ok(())
}

struct Corpus {
    version: Vec<u8>,
    checkpoint_request: Vec<u8>,
    cursor_request: Vec<u8>,
    header_payload: Vec<u8>,
    block_requests: [Vec<u8>; 3],
    bodies: [Vec<u8>; 3],
}
impl Corpus {
    fn new() -> Self {
        let mut header_payload = vec![2];
        for header in &descendants()[..2] {
            header_payload.extend(header);
            header_payload.push(0);
        }
        Self {
            version: bytes(
                row(
                    include_str!("../tests/fixtures/transport-frames-v1.tsv"),
                    "mainnet-version-peer-fixed",
                )[3],
            ),
            checkpoint_request: bytes(
                row(
                    include_str!("../tests/fixtures/headers-wire-v1.tsv"),
                    "mainnet-getheaders-checkpoint",
                )[5],
            ),
            cursor_request: bytes(
                row(
                    include_str!("../tests/fixtures/sync-mainnet-header-requests-v1.tsv"),
                    "cursor2",
                )[2],
            ),
            header_payload,
            block_requests: std::array::from_fn(|index| {
                bytes(
                    row(
                        include_str!("../tests/fixtures/sync-mainnet-block-requests-v1.tsv"),
                        &(970892 + index).to_string(),
                    )[3],
                )
            }),
            bodies: [
                bytes(include_str!("../tests/fixtures/mainnet-970892.block.hex")),
                bytes(include_str!("../tests/fixtures/mainnet-970893.block.hex")),
                bytes(include_str!("../tests/fixtures/mainnet-970894.block.hex")),
            ],
        }
    }
}

fn serve_connection(stream: &mut TcpStream, meter: &Meter, corpus: &Corpus) -> io::Result<()> {
    let version = receive(stream, meter)?;
    assert_eq!(&version[4..16], b"version\0\0\0\0\0");
    let mut remote = corpus.version.clone();
    for index in 72..80 {
        remote[index] = version[24 + index] ^ 255;
    }
    send(stream, meter, "version", &remote, false)?;
    let verack = receive(stream, meter)?;
    assert_eq!(&verack[4..16], b"verack\0\0\0\0\0\0");
    send(stream, meter, "verack", &[], false)?;
    loop {
        let request = match receive(stream, meter) {
            Ok(request) => request,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
                ) =>
            {
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        match &request[4..16] {
            b"getheaders\0\0" => {
                // Exact independently frozen locator requests, including a
                // reconnect at the known two-header cursor.
                if request == corpus.checkpoint_request {
                    send(stream, meter, "headers", &corpus.header_payload, true)?;
                } else {
                    assert_eq!(request, corpus.cursor_request);
                    send(stream, meter, "headers", &[0], true)?;
                }
            }
            b"getdata\0\0\0\0\0" => {
                let index = corpus
                    .block_requests
                    .iter()
                    .position(|expected| expected == &request)
                    .expect("exact fixture block request");
                send(stream, meter, "block", &corpus.bodies[index], true)?;
            }
            _ => panic!("unexpected fixture request"),
        }
    }
}

struct Peer {
    address: SocketAddr,
    meter: Arc<Meter>,
    stop: Arc<AtomicBool>,
    current: Arc<Mutex<Option<TcpStream>>>,
    worker: Option<JoinHandle<io::Result<()>>>,
}
impl Peer {
    fn start() -> io::Result<Self> {
        // Decode fixture inputs before timing any client operation.
        let corpus = Corpus::new();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let address = listener.local_addr()?;
        listener.set_nonblocking(true)?;
        let meter = Arc::new(Meter::default());
        let stop = Arc::new(AtomicBool::new(false));
        let current = Arc::new(Mutex::new(None));
        let (m, s, c) = (meter.clone(), stop.clone(), current.clone());
        let worker = thread::spawn(move || {
            while !s.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        // Darwin can inherit the listener's nonblocking mode.
                        // The fixture worker uses bounded blocking frame IO.
                        stream.set_nonblocking(false)?;
                        stream.set_nodelay(true)?;
                        stream.set_read_timeout(Some(Duration::from_secs(30)))?;
                        stream.set_write_timeout(Some(Duration::from_secs(30)))?;
                        *c.lock().unwrap() = Some(stream.try_clone()?);
                        m.0.lock().unwrap().connections += 1;
                        let outcome = serve_connection(&mut stream, &m, &corpus);
                        *c.lock().unwrap() = None;
                        if !s.load(Ordering::Relaxed) {
                            outcome?;
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(1))
                    }
                    Err(error) => return Err(error),
                }
            }
            Ok(())
        });
        Ok(Self {
            address,
            meter,
            stop,
            current,
            worker: Some(worker),
        })
    }
    fn close(&mut self) -> Result<()> {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(stream) = self.current.lock().unwrap().as_ref() {
            let _ = stream.shutdown(Shutdown::Both);
        }
        if let Some(worker) = self.worker.take() {
            worker.join().map_err(|_| "loopback peer panicked")??;
        }
        Ok(())
    }
}
impl Drop for Peer {
    fn drop(&mut self) {
        if let Err(error) = self.close() {
            eprintln!("loopback peer failed during cleanup: {error}");
        }
    }
}

fn sample(
    world: &World,
    workload: &str,
    iteration: usize,
    elapsed: Duration,
    counts: Counts,
    scanned: u32,
    complete: bool,
) -> Result<()> {
    let (wallet, chain) = world.sizes()?;
    println!(
        "{workload},{iteration},{},{wallet},{chain},{},{},{},{},{scanned},{complete}",
        elapsed.as_nanos(),
        counts.connections,
        counts.read,
        counts.written,
        counts.requests
    );
    Ok(())
}

fn owner(wallet: &mut Wallet) -> Result<OwnerSession> {
    let info = wallet.info()?;
    let hello = Hello {
        principal_id: [0; 16],
        credential_generation: 1,
        client_nonce: [0x55; 32],
    };
    let attempt = wallet.owner_auth_attempt()?;
    let pending = wallet.owner_challenge(attempt, hello.client_nonce)?;
    let expected =
        ExpectedServer::unlocked_owner(PROFILE, info.wallet_id, info.recovery_generation)?;
    let key = std::array::from_fn(|index| 0x60 + index as u8);
    let proof = answer_challenge(
        &key,
        &hello,
        &expected,
        &WireChallenge::from(pending.challenge()),
    )?;
    Ok(wallet.authenticate_owner(pending, proof)?)
}

fn sync(
    world: &World,
    peer: &Peer,
    wallet: &mut Wallet,
    store: &mut ChainStore,
    iteration: usize,
    workload: &str,
) -> Result<()> {
    let mut clock = ClockMonitor::new(0)?;
    let before = peer.meter.counts();
    let started = Instant::now();
    let progress = synchronize(
        peer.address,
        store,
        wallet,
        &world.scratch.0.join("spool"),
        &mut clock,
        SyncLimits {
            max_header_batches: 2,
            max_blocks: 3,
            timeout: Duration::from_secs(120),
        },
    )?;
    let elapsed = started.elapsed();
    assert!(progress.header_complete && progress.view.scan_complete);
    assert_eq!(progress.view.scan_tip.unwrap().height, 970894);
    assert_eq!(progress.view.confirmed_sat, Some(0));
    assert_ne!(progress.view.availability, ChainAvailability::Current);
    assert!(!progress.view.spend_ready);
    sample(
        world,
        workload,
        iteration,
        elapsed,
        peer.meter.counts().since(before),
        progress.scanned_blocks,
        progress.view.scan_complete,
    )
}

fn reads(
    world: &World,
    wallet: &mut Wallet,
    store: &ChainStore,
    samples: usize,
    history: usize,
) -> Result<()> {
    let session = owner(wallet)?;
    let info = wallet.info()?;
    for (name, request) in [
        (
            "owner_frontiers",
            ReadRequest::GetAllocationFrontiers {
                wallet_id: info.wallet_id,
            },
        ),
        (
            "account_balance",
            ReadRequest::GetBalance {
                wallet_id: info.wallet_id,
                account_id: info.account_id,
            },
        ),
    ] {
        let name = format!("{name}_history_{history}");
        for iteration in 0..samples {
            let started = Instant::now();
            black_box(
                wallet
                    .read(ReadSession::Owner(&session), Some(store), None, &request)?
                    .to_json()?,
            );
            sample(
                world,
                &name,
                iteration,
                started.elapsed(),
                Counts::default(),
                0,
                wallet.info()?.scan_complete,
            )?;
        }
    }
    Ok(())
}

fn main() -> Result<()> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if arguments
        .first()
        .is_some_and(|value| value == "--large-state")
    {
        return large_state::run(&arguments[1..]);
    }
    if arguments.len() > 2 {
        return Err("usage: foundation_bench [samples=20] [allocations=8]".into());
    }
    let samples = arguments
        .first()
        .map(|value| value.parse())
        .transpose()?
        .unwrap_or(20_usize);
    let allocations = arguments
        .get(1)
        .map(|value| value.parse())
        .transpose()?
        .unwrap_or(8_usize);
    if !(1..=1000).contains(&samples) || !(1..=64).contains(&allocations) {
        return Err("samples must be 1..1000; allocations 1..64".into());
    }
    eprintln!(
        "public historical fixtures; loopback only; OS={} ARCH={}; samples={samples} allocations={allocations}; snapshot columns are file sizes, not total disk IO",
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    println!(
        "workload,iteration,elapsed_ns,source_wallet_snapshot_bytes,source_chain_snapshot_bytes,connections,peer_read_bytes,peer_written_bytes,requests,scanned_blocks,scan_complete"
    );
    for count in [0, 8] {
        let world = World::new()?;
        let mut store = ChainStore::create(&world.chain_path(), PROFILE, &context())?;
        store.replay_batch(&descendants()[..count])?;
        let workload = format!("verify_headers_{count}");
        for iteration in 0..samples {
            let started = Instant::now();
            store.verify_current()?;
            sample(
                &world,
                &workload,
                iteration,
                started.elapsed(),
                Counts::default(),
                0,
                false,
            )?;
        }
    }
    // Each catch-up begins from byte-identical exposed encrypted state; KDF
    // and peer construction are outside this timed workload.
    for iteration in 0..samples.min(5) {
        let world = World::new()?;
        let mut wallet = world.open()?;
        wallet.unlock(&world.phrase)?;
        let mut store = ChainStore::create(&world.chain_path(), PROFILE, &context())?;
        let mut peer = Peer::start()?;
        sync(
            &world,
            &peer,
            &mut wallet,
            &mut store,
            iteration,
            "catchup_three_blocks",
        )?;
        peer.close()?;
    }
    let world = World::new()?;
    let mut wallet = world.open()?;
    wallet.unlock(&world.phrase)?;
    let mut store = ChainStore::create(&world.chain_path(), PROFILE, &context())?;
    let mut peer = Peer::start()?;
    sync(
        &world,
        &peer,
        &mut wallet,
        &mut store,
        0,
        "receive_setup_sync",
    )?;
    reads(&world, &mut wallet, &store, samples, 0)?;
    let account = wallet.info()?.account_id;
    for iteration in 0..allocations {
        let mut key = [0; 32];
        key[..8].copy_from_slice(&(iteration as u64 + 1).to_le_bytes());
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let started = Instant::now();
        let receive = wallet.receive(account, PROFILE, key, Clock::Healthy(now))?;
        sample(
            &world,
            "receive_after_sync",
            iteration,
            started.elapsed(),
            Counts::default(),
            0,
            wallet.info()?.scan_complete,
        )?;
        let started = Instant::now();
        assert_eq!(
            wallet.receive(account, PROFILE, key, Clock::Unavailable)?,
            receive
        );
        sample(
            &world,
            "receive_same_request_replay",
            iteration,
            started.elapsed(),
            Counts::default(),
            0,
            wallet.info()?.scan_complete,
        )?;
        sync(
            &world,
            &peer,
            &mut wallet,
            &mut store,
            iteration,
            "resync_after_receive",
        )?;
        let history = iteration + 1;
        if history.is_power_of_two() || history == allocations {
            reads(&world, &mut wallet, &store, samples, history)?;
        }
    }
    peer.close()?;
    drop(wallet);
    for iteration in 0..samples.min(5) {
        let started = Instant::now();
        wallet = world.open()?;
        assert!(wallet.is_locked());
        sample(
            &world,
            "restart_locked_open",
            iteration,
            started.elapsed(),
            Counts::default(),
            0,
            false,
        )?;
        let started = Instant::now();
        wallet.unlock(&world.phrase)?;
        assert!(wallet.sync_view(&store)?.scan_complete);
        sample(
            &world,
            "restart_unlock_and_scan_read",
            iteration,
            started.elapsed(),
            Counts::default(),
            0,
            true,
        )?;
        let started = Instant::now();
        wallet.lock();
        assert!(wallet.is_locked());
        sample(
            &world,
            "owner_lock",
            iteration,
            started.elapsed(),
            Counts::default(),
            0,
            false,
        )?;
        drop(wallet);
    }
    wallet = world.open()?;
    wallet.unlock(&world.phrase)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let started = Instant::now();
    wallet.export_recovery("benchmark.recovery", PHRASE, Clock::Healthy(now))?;
    sample(
        &world,
        "recovery_export",
        0,
        started.elapsed(),
        Counts::default(),
        0,
        true,
    )?;
    let package = fs::read(world.wallet_path().join("benchmark.recovery"))?;
    let started = Instant::now();
    let mut recovered = Wallet::recover(
        &world.scratch.0.join("recovered"),
        PROFILE,
        &package,
        PHRASE,
        PHRASE,
    )?;
    assert!(recovered.is_locked());
    sample(
        &world,
        "recovery_package_create_locked",
        0,
        started.elapsed(),
        Counts::default(),
        0,
        false,
    )?;
    let started = Instant::now();
    recovered.unlock(PHRASE)?;
    let info = recovered.info()?;
    assert!(info.restricted && !info.scan_complete && !info.authority_history_complete);
    assert_eq!(info.receive_next, wallet.info()?.receive_next);
    sample(
        &world,
        "recovery_unlock_restricted",
        0,
        started.elapsed(),
        Counts::default(),
        0,
        false,
    )?;
    Ok(())
}

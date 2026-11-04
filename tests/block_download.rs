//! Owned loopback/public-data acquisition proof. Synthetic headers are unmined;
//! no real peer, wallet, funds, header admission or host qualification is used.
use olivine::{
    block,
    block_download::{AcquireError, AcquireLimits, BlockPayload, acquire},
    contextual::Profile,
    hash::{Sha256, sha256, sha256d},
};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::{
    fs::{self, DirBuilder, OpenOptions},
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command},
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

type Row = Vec<&'static str>;
fn hex(s: &str) -> Vec<u8> {
    let s: String = s.split_ascii_whitespace().collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
fn fixed<const N: usize>(s: &str) -> [u8; N] {
    hex(s).try_into().unwrap()
}
fn row(text: &'static str, id: &str) -> Row {
    text.lines()
        .filter(|s| !s.starts_with('#'))
        .map(|s| s.split('\t').collect::<Vec<_>>())
        .find(|r| r[0] == id)
        .unwrap_or_else(|| panic!("unknown fixture {id}"))
}
fn wire(id: &str) -> Row {
    row(include_str!("fixtures/transport-frames-v1.tsv"), id)
}
fn control(id: &str) -> Row {
    row(include_str!("fixtures/transport-controls-v1.tsv"), id)
}
fn magic(p: Profile) -> [u8; 4] {
    match p {
        Profile::Mainnet => [0xe3, 0xe1, 0xf3, 0xe8],
        Profile::Chipnet => [0xe2, 0xb7, 0xda, 0xaf],
    }
}
fn name(p: Profile) -> &'static str {
    match p {
        Profile::Mainnet => "mainnet",
        Profile::Chipnet => "chipnet",
    }
}
fn limits(timeout: Duration) -> AcquireLimits {
    AcquireLimits {
        max_block_bytes: 32_000_000,
        max_received_bytes: 64_000_000,
        timeout,
    }
}
fn outcome(result: &Result<BlockPayload, AcquireError>) -> String {
    match result {
        Ok(payload) => format!(
            "unexpected complete payload: {} bytes",
            payload.bytes().len()
        ),
        Err(error) => format!("{error:?}"),
    }
}

static NEXT: AtomicU64 = AtomicU64::new(0);
struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "olivine-transport-unit-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        DirBuilder::new().mode(0o700).create(&p).unwrap();
        let mut keep = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(p.join("keep"))
            .unwrap();
        keep.write_all(b"public sentinel").unwrap();
        Self(p)
    }
    fn clean(&self) {
        assert_eq!(fs::read(self.0.join("keep")).unwrap(), b"public sentinel");
        let entries: Vec<_> = fs::read_dir(&self.0)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(entries, ["keep"]);
    }
    fn no_named_payload(&self) {
        for e in fs::read_dir(&self.0).unwrap() {
            let e = e.unwrap();
            if e.file_name() != "keep" {
                let metadata = match e.metadata() {
                    Ok(metadata) => metadata,
                    // The live child may unlink an empty spool name after
                    // read_dir listed it and before this metadata lookup.
                    Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                    Err(error) => panic!("spool entry metadata unavailable: {error}"),
                };
                assert_eq!(
                    metadata.len(),
                    0,
                    "crash may leave only an empty create/unlink-gap name"
                );
            }
        }
        assert_eq!(fs::read(self.0.join("keep")).unwrap(), b"public sentinel");
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[derive(Clone)]
struct Fixture {
    r: Row,
}
impl Fixture {
    fn get(id: &str) -> Self {
        Self {
            r: row(include_str!("fixtures/transport-blocks-v1.tsv"), id),
        }
    }
    fn profile(&self) -> Profile {
        if self.r[1] == "mainnet" {
            Profile::Mainnet
        } else {
            Profile::Chipnet
        }
    }
    fn header(&self) -> [u8; 80] {
        fixed(self.r[8])
    }
    fn hash(&self) -> [u8; 32] {
        fixed(self.r[9])
    }
    fn body(&self) -> RecipeReader {
        let parts = if self.r[2] == "large" {
            let tiny = Fixture::get("mainnet-tiny-synthetic");
            let cb = hex(tiny.r[10])[81..].to_vec();
            let mut parts = vec![
                Segment::Literal(hex(self.r[8])),
                Segment::Literal(vec![4]),
                Segment::Literal(cb),
            ];
            for index in [0u8, 2, 1] {
                let mut prefix = 2u32.to_le_bytes().to_vec();
                prefix.push(1);
                prefix.extend([0x40 + index; 32]);
                prefix.extend(u32::from(index).to_le_bytes());
                prefix.push(0);
                prefix.extend([0xff; 4]);
                prefix.push(1);
                prefix.extend(1u64.to_le_bytes());
                prefix.push(0xfe);
                prefix.extend(899936u32.to_le_bytes());
                parts.push(Segment::Literal(prefix));
                parts.push(Segment::Repeat(0x51 + index, 899936));
                parts.push(Segment::Literal(u32::from(index).to_le_bytes().to_vec()));
            }
            parts
        } else if self.r[2] == "historical" {
            vec![Segment::Literal(hex(include_str!(
                "fixtures/mainnet-970892.block.hex"
            )))]
        } else {
            vec![Segment::Literal(hex(self.r[10]))]
        };
        RecipeReader {
            parts,
            index: 0,
            offset: 0,
        }
    }
    fn assert_payload(&self, payload: &BlockPayload) {
        assert_eq!(payload.bytes().len(), self.r[5].parse::<usize>().unwrap());
        assert_eq!(sha256(payload.bytes()), fixed::<32>(self.r[6]));
        assert_eq!(sha256d(payload.bytes()), fixed::<32>(self.r[7]));
        assert_eq!(payload.block_hash(), self.hash());
        let mut h = Sha256::new();
        h.update(&hex(self.r[3]));
        h.update(payload.bytes());
        assert_eq!(h.finalize(), fixed::<32>(self.r[4]));
        if self.r[11] == "invalid" {
            assert!(payload.parse(block::Limits::default()).is_err());
        } else {
            let parsed = payload.parse(block::Limits::default()).unwrap();
            assert_eq!(
                parsed.transactions().len(),
                self.r[11].parse::<usize>().unwrap()
            );
            if self.r[2] == "historical" {
                assert_eq!(
                    parsed
                        .transactions()
                        .iter()
                        .flat_map(|t| t.outputs())
                        .filter(|o| o.token.is_some())
                        .count(),
                    47
                );
            }
        }
    }
}
enum Segment {
    Literal(Vec<u8>),
    Repeat(u8, usize),
}
struct RecipeReader {
    parts: Vec<Segment>,
    index: usize,
    offset: usize,
}
impl Read for RecipeReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.index == self.parts.len() || out.is_empty() {
            return Ok(0);
        }
        let (n, done) = match &self.parts[self.index] {
            Segment::Literal(b) => {
                let n = out.len().min(b.len() - self.offset);
                out[..n].copy_from_slice(&b[self.offset..self.offset + n]);
                (n, self.offset + n == b.len())
            }
            Segment::Repeat(byte, len) => {
                let n = out.len().min(len - self.offset);
                out[..n].fill(*byte);
                (n, self.offset + n == *len)
            }
        };
        self.offset += n;
        if done {
            self.index += 1;
            self.offset = 0;
        }
        Ok(n)
    }
}

fn send_frame(s: &mut TcpStream, p: Profile, command: &str, payload: &[u8]) -> io::Result<()> {
    let mut b = magic(p).to_vec();
    let mut c = [0; 12];
    c[..command.len()].copy_from_slice(command.as_bytes());
    b.extend(c);
    b.extend((payload.len() as u32).to_le_bytes());
    b.extend(&sha256d(payload)[..4]);
    b.extend(payload);
    s.write_all(&b)
}
fn literal(s: &mut TcpStream, r: Row) -> io::Result<()> {
    s.write_all(&hex(r[4]))
}
fn receive(s: &mut TcpStream, p: Profile) -> (String, Vec<u8>) {
    let mut h = [0; 24];
    s.read_exact(&mut h).unwrap();
    assert_eq!(h[..4], magic(p));
    let end = h[4..16].iter().position(|b| *b == 0).unwrap_or(12);
    let command = String::from_utf8(h[4..4 + end].to_vec()).unwrap();
    let len = u32::from_le_bytes(h[16..20].try_into().unwrap()) as usize;
    assert!(len <= 1024, "client control must stay small");
    let mut payload = vec![0; len];
    s.read_exact(&mut payload).unwrap();
    assert_eq!(&h[20..], &sha256d(&payload)[..4]);
    (command, payload)
}
fn local_version(s: &mut TcpStream, p: Profile) -> [u8; 8] {
    let (command, v) = receive(s, p);
    assert_eq!(command, "version");
    assert_eq!(v.len(), 101);
    assert_eq!(&v[..4], &70016i32.to_le_bytes());
    assert_eq!(&v[4..12], &[0; 8]);
    assert!(i64::from_le_bytes(v[12..20].try_into().unwrap()) >= 0);
    assert!(v[20..72].iter().all(|b| *b == 0));
    assert_eq!(&v[80..96], b"\x0f/Olivine:0.1.0/");
    assert_eq!(&v[96..], &[0; 5]);
    v[72..80].try_into().unwrap()
}
fn peer_version(
    s: &mut TcpStream,
    p: Profile,
    nonce: [u8; 8],
    template: Option<&str>,
    self_connection: bool,
) {
    let r = template
        .map(control)
        .unwrap_or_else(|| wire(&format!("{}-version-peer-fixed", name(p))));
    let mut bytes = hex(r[3]);
    let selected = if self_connection {
        nonce
    } else {
        nonce.map(|b| b ^ 0xff)
    };
    bytes[72..80].copy_from_slice(&selected);
    send_frame(s, p, "version", &bytes).unwrap();
}
fn handshake(s: &mut TcpStream, p: Profile, template: Option<&str>, addr_v2: bool) -> [u8; 8] {
    let nonce = local_version(s, p);
    peer_version(s, p, nonce, template, false);
    if addr_v2 {
        send_frame(s, p, "sendaddrv2", &[]).unwrap();
    }
    let (c, b) = receive(s, p);
    assert_eq!(c, "verack");
    assert!(b.is_empty());
    send_frame(s, p, "verack", &[]).unwrap();
    nonce
}
fn request(s: &mut TcpStream, p: Profile, expected: [u8; 32]) {
    let (c, b) = receive(s, p);
    assert_eq!(c, "getdata");
    let mut wanted = vec![1];
    wanted.extend(2u32.to_le_bytes());
    wanted.extend(expected);
    assert_eq!(b, wanted);
}
fn body(s: &mut TcpStream, f: &Fixture, limit: usize) -> io::Result<usize> {
    let mut input = f.body().take(limit as u64);
    let mut buf = [0; 8192];
    let mut total = 0;
    loop {
        let n = input.read(&mut buf)?;
        if n == 0 {
            break;
        }
        s.write_all(&buf[..n])?;
        total += n;
    }
    Ok(total)
}
fn complete(s: &mut TcpStream, f: &Fixture) -> io::Result<()> {
    s.write_all(&hex(f.r[3]))?;
    body(s, f, usize::MAX)?;
    Ok(())
}
fn peer<F>(action: F) -> (SocketAddr, thread::JoinHandle<()>)
where
    F: FnOnce(&mut TcpStream) + Send + 'static,
{
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let handle = thread::spawn(move || {
        let end = Instant::now() + Duration::from_secs(5);
        let mut s = loop {
            match listener.accept() {
                Ok((s, _)) => break s,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < end, "loopback client did not connect");
                    thread::sleep(Duration::from_millis(1));
                }
                Err(e) => panic!("{e}"),
            }
        };
        s.set_nonblocking(false).unwrap();
        s.set_nodelay(true).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
        action(&mut s);
    });
    (addr, handle)
}
fn run<F>(
    f: &Fixture,
    dir: &Path,
    configuration: AcquireLimits,
    action: F,
) -> Result<BlockPayload, AcquireError>
where
    F: FnOnce(&mut TcpStream) + Send + 'static,
{
    let (addr, server) = peer(action);
    let result = acquire(addr, f.profile(), &f.header(), dir, configuration);
    server.join().unwrap();
    result
}

#[test]
fn historical_chipnet_and_over2mib_bodies_acquire_then_explicitly_parse() {
    for id in [
        "mainnet-historical-mainnet",
        "chipnet-tiny-synthetic",
        "mainnet-large-synthetic",
        "chipnet-large-synthetic",
        "mainnet-malformed-body",
    ] {
        let dir = Scratch::new();
        let f = Fixture::get(id);
        let server_f = f.clone();
        let payload = run(&f, &dir.0, limits(Duration::from_secs(5)), move |s| {
            let p = server_f.profile();
            handshake(s, p, None, true);
            request(s, p, server_f.hash());
            if p == Profile::Mainnet {
                literal(s, wire("mainnet-ping")).unwrap();
                let (c, b) = receive(s, p);
                assert_eq!(c, "pong");
                assert_eq!(b, hex(wire("mainnet-ping")[3]));
                literal(s, control("unknown-notice")).unwrap();
            }
            complete(s, &server_f).unwrap();
        })
        .unwrap();
        f.assert_payload(&payload);
        dir.clean();
        drop(payload);
        dir.clean();
    }
    for template in [
        "peer-future-version",
        "peer-relay-absent",
        "peer-version-trailing",
    ] {
        let dir = Scratch::new();
        let f = Fixture::get("mainnet-tiny-synthetic");
        let sf = f.clone();
        let payload = run(&f, &dir.0, limits(Duration::from_secs(3)), move |s| {
            handshake(s, Profile::Mainnet, Some(template), false);
            request(s, Profile::Mainnet, sf.hash());
            complete(s, &sf).unwrap();
        })
        .unwrap();
        f.assert_payload(&payload);
        dir.clean();
    }
}

#[test]
fn peer_and_session_refusals_return_no_payload_or_named_partial() {
    let cases = [
        "peer-old-version",
        "peer-no-full-services",
        "peer-limited-only",
        "peer-relay-invalid",
        "peer-agent-noncanonical",
        "peer-agent-over256",
        "self",
        "early-verack",
        "early-block",
        "duplicate-version",
        "verack-nonempty",
        "sendaddrv2-nonempty",
        "late-verack",
        "late-version",
        "ping-short",
        "notfound-noncanonical",
        "notfound-trailing",
        "matching-notfound",
        "disconnect",
        "truncated-frame",
        "truncated-body",
        "checksum",
        "mismatch",
    ];
    for case in cases {
        let dir = Scratch::new();
        let f = Fixture::get(if case == "mismatch" {
            "mainnet-large-synthetic"
        } else {
            "mainnet-tiny-synthetic"
        });
        let sf = f.clone();
        let result = run(&f, &dir.0, limits(Duration::from_secs(2)), move |s| {
            let p = Profile::Mainnet;
            if case.starts_with("peer-") || case == "self" {
                let nonce = local_version(s, p);
                peer_version(
                    s,
                    p,
                    nonce,
                    if case == "self" { None } else { Some(case) },
                    case == "self",
                );
                return;
            }
            if matches!(case, "early-verack" | "early-block") {
                local_version(s, p);
                if case == "early-verack" {
                    let _ = send_frame(s, p, "verack", &[]);
                } else {
                    let _ = complete(s, &Fixture::get("mainnet-tiny-synthetic"));
                }
                return;
            }
            if matches!(
                case,
                "duplicate-version" | "verack-nonempty" | "sendaddrv2-nonempty"
            ) {
                let nonce = local_version(s, p);
                peer_version(s, p, nonce, None, false);
                let (c, b) = receive(s, p);
                assert_eq!(c, "verack");
                assert!(b.is_empty());
                if case == "duplicate-version" {
                    peer_version(s, p, nonce, None, false);
                } else {
                    let _ = literal(s, control(case));
                }
                return;
            }
            let nonce = handshake(s, p, None, false);
            request(s, p, sf.hash());
            match case {
                "late-verack" => {
                    let _ = send_frame(s, p, "verack", &[]);
                }
                "late-version" => peer_version(s, p, nonce, None, false),
                "ping-short" | "notfound-noncanonical" | "notfound-trailing" => {
                    let _ = literal(s, control(case));
                }
                "matching-notfound" => {
                    let _ = literal(s, control("notfound-tiny-match"));
                }
                "disconnect" => {}
                "truncated-frame" => {
                    let _ = s.write_all(&hex(sf.r[3])[..23]);
                }
                "truncated-body" => {
                    let _ = s.write_all(&hex(sf.r[3]));
                    let _ = body(s, &sf, 145);
                }
                "checksum" => {
                    let mut h = hex(sf.r[3]);
                    h[20] ^= 1;
                    let _ = s.write_all(&h);
                    let _ = body(s, &sf, usize::MAX);
                }
                "mismatch" => {
                    let _ = complete(s, &Fixture::get("mainnet-tiny-synthetic"));
                }
                _ => unreachable!(),
            }
        });
        match (case, result) {
            (
                "peer-old-version" | "peer-no-full-services" | "peer-limited-only",
                Err(AcquireError::UnsupportedPeer),
            )
            | ("self", Err(AcquireError::SelfConnection))
            | ("matching-notfound", Err(AcquireError::NotFound)) => {}
            (
                "disconnect" | "truncated-frame" | "truncated-body",
                Err(AcquireError::Network(_)),
            ) => {}
            (case, Err(AcquireError::Protocol(_)))
                if !matches!(
                    case,
                    "peer-old-version"
                        | "peer-no-full-services"
                        | "peer-limited-only"
                        | "self"
                        | "matching-notfound"
                        | "disconnect"
                        | "truncated-frame"
                        | "truncated-body"
                ) => {}
            (case, other) => panic!("{case}: {}", outcome(&other)),
        }
        dir.clean();
    }
}

#[test]
fn unrelated_notfound_is_ignored_and_envelope_budgets_refuse_before_body() {
    let dir = Scratch::new();
    let f = Fixture::get("mainnet-tiny-synthetic");
    let sf = f.clone();
    let payload = run(&f, &dir.0, limits(Duration::from_secs(3)), move |s| {
        handshake(s, Profile::Mainnet, None, false);
        request(s, Profile::Mainnet, sf.hash());
        for id in ["notfound-tiny-wrongtype", "notfound-tiny-otherhash"] {
            literal(s, control(id)).unwrap();
        }
        complete(s, &sf).unwrap();
    })
    .unwrap();
    f.assert_payload(&payload);
    dir.clean();
    for c in include_str!("fixtures/transport-negative-headers-v1.tsv")
        .lines()
        .filter(|s| s.starts_with("mainnet-"))
        .map(|s| s.split('\t').collect::<Vec<_>>())
    {
        if c[0].ends_with("bad-checksum-header") {
            continue;
        }
        let header = hex(c[2]);
        assert_eq!(sha256(&header), fixed::<32>(c[3]));
        let sf = f.clone();
        let local = c[0].ends_with("block-over-local32m");
        let mut config = limits(Duration::from_secs(2));
        if c[0].ends_with("block-over-hard-ceiling") {
            config.max_block_bytes = 2_000_000_001;
            config.max_received_bytes = 4_000_000_000;
        }
        let result = run(&f, &dir.0, config, move |s| {
            handshake(s, Profile::Mainnet, None, false);
            request(s, Profile::Mainnet, sf.hash());
            s.write_all(&header).unwrap();
            let mut byte = [0];
            let _ = s.read(&mut byte);
        });
        if local {
            assert!(
                matches!(result, Err(AcquireError::ResourceLimit)),
                "{}",
                c[0]
            );
        } else {
            assert!(
                matches!(result, Err(AcquireError::Protocol(_))),
                "{}: {}",
                c[0],
                outcome(&result)
            );
        }
        dir.clean();
    }
    // Incoming version125 + verack24 + block170 =319. Outgoing frames do not
    // consume this received-byte budget; equality is accepted, one less is not.
    for (bytes, received, ok) in [(146, 319, true), (145, 319, false), (146, 318, false)] {
        let sf = f.clone();
        let result = run(
            &f,
            &dir.0,
            AcquireLimits {
                max_block_bytes: bytes,
                max_received_bytes: received,
                timeout: Duration::from_secs(2),
            },
            move |s| {
                handshake(s, Profile::Mainnet, None, false);
                request(s, Profile::Mainnet, sf.hash());
                let _ = complete(s, &sf);
            },
        );
        if ok {
            f.assert_payload(&result.unwrap());
        } else {
            assert!(matches!(result, Err(AcquireError::ResourceLimit)));
        }
        dir.clean();
    }
}

#[test]
fn absolute_deadline_does_not_reset_on_pings_and_invalid_timeouts_never_connect() {
    let dir = Scratch::new();
    let f = Fixture::get("mainnet-tiny-synthetic");
    let sf = f.clone();
    let pongs = Arc::new(AtomicUsize::new(0));
    let observed = pongs.clone();
    let result = run(&f, &dir.0, limits(Duration::from_millis(600)), move |s| {
        handshake(s, Profile::Mainnet, None, false);
        request(s, Profile::Mainnet, sf.hash());
        for _ in 0..30 {
            if literal(s, wire("mainnet-ping")).is_err() {
                break;
            }
            let mut header = [0; 24];
            if s.read_exact(&mut header).is_err() {
                break;
            }
            let mut b = [0; 8];
            if s.read_exact(&mut b).is_err() {
                break;
            }
            assert_eq!(&header[4..8], b"pong");
            assert_eq!(b, hex(wire("mainnet-ping")[3]).as_slice());
            observed.fetch_add(1, Ordering::SeqCst);
            thread::sleep(Duration::from_millis(40));
        }
    });
    assert!(
        matches!(result,Err(AcquireError::Network(ref e))if e.kind()==io::ErrorKind::TimedOut),
        "{} after {} ping/pong exchanges",
        outcome(&result),
        pongs.load(Ordering::SeqCst)
    );
    assert!(pongs.load(Ordering::SeqCst) >= 2);
    dir.clean();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    for timeout in [Duration::ZERO, Duration::MAX] {
        let result = acquire(
            listener.local_addr().unwrap(),
            Profile::Mainnet,
            &f.header(),
            &dir.0,
            limits(timeout),
        );
        assert!(matches!(result, Err(AcquireError::InvalidLimits)));
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
    dir.clean();
}

struct KillChild(Child);
impl Drop for KillChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
#[test]
fn interrupted_process_leaves_no_named_payload_and_next_call_restarts() {
    if let Ok(path) = std::env::var("OLIVINE_TRANSPORT_CHILD_DIR") {
        let peer: SocketAddr = std::env::var("OLIVINE_TRANSPORT_CHILD_ADDR")
            .unwrap()
            .parse()
            .unwrap();
        assert!(peer.ip().is_loopback());
        let path = PathBuf::from(path);
        assert!(
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("olivine-transport-unit-")
        );
        let f = Fixture::get("mainnet-large-synthetic");
        let result = acquire(
            peer,
            Profile::Mainnet,
            &f.header(),
            &path,
            limits(Duration::from_secs(10)),
        );
        panic!(
            "child unexpectedly completed during partial delivery: {}",
            outcome(&result)
        );
    }
    let dir = Scratch::new();
    let f = Fixture::get("mainnet-large-synthetic");
    let sf = f.clone();
    let (tx, rx) = mpsc::channel();
    let (addr, server) = peer(move |s| {
        handshake(s, Profile::Mainnet, None, false);
        request(s, Profile::Mainnet, sf.hash());
        s.write_all(&hex(sf.r[3])).unwrap();
        body(s, &sf, 131072).unwrap();
        s.flush().unwrap();
        tx.send(()).unwrap();
        let mut one = [0];
        let _ = s.read(&mut one);
    });
    let mut child = KillChild(
        Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "interrupted_process_leaves_no_named_payload_and_next_call_restarts",
                "--nocapture",
            ])
            .env("OLIVINE_TRANSPORT_CHILD_DIR", &dir.0)
            .env("OLIVINE_TRANSPORT_CHILD_ADDR", addr.to_string())
            .spawn()
            .unwrap(),
    );
    rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(child.0.try_wait().unwrap().is_none());
    dir.no_named_payload();
    child.0.kill().unwrap();
    assert!(!child.0.wait().unwrap().success());
    server.join().unwrap();
    dir.no_named_payload();
    drop(child);
    let sf = f.clone();
    let payload = run(&f, &dir.0, limits(Duration::from_secs(5)), move |s| {
        handshake(s, Profile::Mainnet, None, false);
        request(s, Profile::Mainnet, sf.hash());
        complete(s, &sf).unwrap();
    })
    .unwrap();
    f.assert_payload(&payload);
    dir.no_named_payload();
}

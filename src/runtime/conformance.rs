//! Actual socket/session/lifecycle composition over independently sealed exposed
//! stores. No wallet creation, OS credential enrollment or public peer is used.
use super::*;
use crate::{
    hash::sha256,
    hmac::HmacSha256,
    json::{self, Limits, Value},
    local_protocol::{self as wire, AuthMessage, WireChallenge},
};
use std::{
    fs,
    io::{self, Read, Write},
    os::unix::{
        fs::{DirBuilderExt, PermissionsExt},
        net::UnixStream,
    },
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
    time::Instant,
};
static NEXT: AtomicU64 = AtomicU64::new(0);
pub(super) struct Scratch(pub(super) PathBuf, pub(super) std::net::TcpListener);
impl Scratch {
    pub(super) fn new() -> Self {
        let p = PathBuf::from(format!(
            "/tmp/o-e3-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
        let peer = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        peer.set_nonblocking(true).unwrap();
        Self(p, peer)
    }
    pub(super) fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
pub(super) fn bytes(s: &str) -> Vec<u8> {
    s.trim()
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|b| u8::from_str_radix(std::str::from_utf8(b).unwrap(), 16).unwrap())
        .collect()
}
pub(super) fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}
pub(super) fn field<'a>(v: &'a Value, k: &str) -> &'a Value {
    let Value::Object(f) = v else {
        panic!("object")
    };
    &f.iter().find(|(n, _)| n == k).unwrap().1
}
pub(super) fn text<'a>(v: &'a Value, k: &str) -> &'a str {
    let Value::String(s) = field(v, k) else {
        panic!("string")
    };
    s
}
pub(super) fn array(v: &Value) -> &[Value] {
    let Value::Array(v) = v else { panic!("array") };
    v
}
pub(super) fn write(path: &Path, data: &[u8]) {
    fs::write(path, data).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}
pub(super) fn fixture_runtime(s: &Scratch, profile: Profile, with_headers: bool) -> Runtime {
    fixture_runtime_for_peer(s, profile, with_headers, s.1.local_addr().unwrap())
}
pub(super) fn fixture_runtime_for_peer(
    s: &Scratch,
    profile: Profile,
    with_headers: bool,
    peer: std::net::SocketAddr,
) -> Runtime {
    let root = s.path("w");
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let raw = if profile == Profile::Mainnet {
        include_str!("../../tests/fixtures/runtime-mainnet-snapshot-v1.hex")
    } else {
        include_str!("../../tests/fixtures/runtime-chipnet-snapshot-v1.hex")
    };
    write(&root.join("wallet.oliv"), &bytes(raw));
    write(&root.join("wallet.lock"), b"");
    write(
        &root.join("owner.bootstrap"),
        &std::array::from_fn::<_, 32, _>(|i| 0x60 + i as u8),
    );
    let headers = if with_headers {
        let (context, desc, expected) = if profile == Profile::Mainnet {
            (
                include_str!("../../tests/fixtures/mainnet-970882-970892.headers.hex"),
                include_str!("../../tests/fixtures/mainnet-970893-970900.hex"),
                include_str!("../../tests/fixtures/sync-contextual-mainnet-eight-v2.hex"),
            )
        } else {
            (
                include_str!("../../tests/fixtures/chipnet-325617-325627.headers.hex"),
                include_str!("../../tests/fixtures/chipnet-325628-325635.headers.hex"),
                include_str!("../../tests/fixtures/sync-contextual-chipnet-eight-v2.hex"),
            )
        };
        let context: Vec<[u8; 80]> = context
            .lines()
            .map(|l| bytes(l).try_into().unwrap())
            .collect();
        let desc: Vec<[u8; 80]> = desc.lines().map(|l| bytes(l).try_into().unwrap()).collect();
        let p = s.path("headers");
        let mut store = ChainStore::create(&p, profile, &context).unwrap();
        store.replay_batch(&desc).unwrap();
        assert_eq!(fs::read(p).unwrap(), bytes(expected));
        Some(store)
    } else {
        None
    };
    Runtime::open(Config {
        profile,
        state_dir: root,
        peer,
        headers,
    })
    .unwrap()
}

pub(super) struct Peer {
    pub(super) socket: UnixStream,
    buffer: Vec<u8>,
    pub(super) closed: bool,
}
impl Peer {
    pub(super) fn connect(s: &Scratch, role: AuthRole) -> Self {
        let socket = UnixStream::connect(s.path("w").join(if role == AuthRole::Owner {
            "owner.sock"
        } else {
            "agent.sock"
        }))
        .unwrap();
        // Set while the owned endpoint is live. macOS may reject changing
        // SO_RCVTIMEO after the server has already retired its endpoint.
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        socket.set_nonblocking(true).unwrap();
        Self {
            socket,
            buffer: Vec::new(),
            closed: false,
        }
    }
    pub(super) fn send(&mut self, body: &[u8]) {
        let mut frame = (body.len() as u32).to_be_bytes().to_vec();
        frame.extend_from_slice(body);
        self.socket.write_all(&frame).unwrap();
    }
    pub(super) fn request(&mut self, method: &str, params: &str) {
        self.send(
            format!("{{\"version\":1,\"id\":\"r\",\"method\":\"{method}\",\"params\":{params}}}")
                .as_bytes(),
        );
    }
    pub(super) fn poll(&mut self) -> Option<Vec<u8>> {
        let mut b = [0; 65536];
        match self.socket.read(&mut b) {
            Ok(0) => self.closed = true,
            Ok(n) => self.buffer.extend_from_slice(&b[..n]),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset => self.closed = true,
            Err(e) => panic!("test peer IO:{e}"),
        }
        if self.buffer.len() < 4 {
            return None;
        }
        let n = u32::from_be_bytes(self.buffer[..4].try_into().unwrap()) as usize;
        assert!((1..=262144).contains(&n));
        if self.buffer.len() < n + 4 {
            return None;
        }
        let body = self.buffer[4..4 + n].to_vec();
        self.buffer.drain(..4 + n);
        Some(body)
    }
    pub(super) fn receive(&mut self, runtime: &mut Runtime) -> Vec<u8> {
        let until = Instant::now() + Duration::from_secs(25);
        loop {
            runtime.step().unwrap();
            if let Some(b) = self.poll() {
                return b;
            }
            assert!(!self.closed, "unexpected connection retirement");
            assert!(Instant::now() < until, "test peer response timeout");
            thread::sleep(Duration::from_millis(1));
        }
    }
    pub(super) fn expect_closed(&mut self, runtime: &mut Runtime) {
        let until = Instant::now() + Duration::from_secs(5);
        loop {
            runtime.step().unwrap();
            assert!(self.poll().is_none(), "unexpected extra frame");
            if self.closed {
                return;
            }
            assert!(Instant::now() < until, "descriptor was not retired");
            thread::sleep(Duration::from_millis(1));
        }
    }
}
pub(super) fn proof(
    c: &WireChallenge,
    principal: &[u8; 16],
    key: &[u8; 32],
    label: &[u8],
) -> [u8; 32] {
    let mut t = b"OLIVINE-LOCAL-AUTH-V1\0".to_vec();
    t.push(if c.role == AuthRole::Owner { 0 } else { 1 });
    t.extend(
        (if c.profile == Profile::Mainnet {
            1u32
        } else {
            2
        })
        .to_le_bytes(),
    );
    t.extend(c.wallet_id);
    t.extend(c.recovery_generation);
    t.extend(principal);
    t.extend(c.credential_generation.to_le_bytes());
    t.extend(c.runtime_epoch);
    t.extend(c.client_nonce);
    t.extend(c.server_nonce);
    assert_eq!(t.len(), 179);
    let mut m = HmacSha256::new(key);
    m.update(label);
    m.update(&t);
    m.finalize()
}
pub(super) fn begin(
    runtime: &mut Runtime,
    s: &Scratch,
    role: AuthRole,
    unlocked: bool,
) -> (Peer, WireChallenge, [u8; 32]) {
    let mut peer = Peer::connect(s, role);
    let principal = if role == AuthRole::Owner {
        [0; 16]
    } else {
        [0x11; 16]
    };
    let generation = if role == AuthRole::Owner { 1 } else { 2 };
    let nonce = [0x65; 32];
    peer.send(format!("{{\"version\":1,\"type\":\"hello\",\"principal_id\":\"{}\",\"credential_generation\":\"{generation}\",\"client_nonce\":\"{}\"}}",hex(&principal),hex(&nonce)).as_bytes());
    let bytes = peer.receive(runtime);
    let AuthMessage::Challenge(c) = wire::decode_auth(&bytes, role).unwrap() else {
        panic!("expected actual challenge")
    };
    assert_eq!(c.role, role);
    assert_eq!(c.client_nonce, nonce);
    assert_eq!(c.credential_generation, generation);
    if unlocked {
        assert_eq!(c.wallet_id, std::array::from_fn(|i| 0x10 + i as u8));
        assert_eq!(
            c.recovery_generation,
            std::array::from_fn(|i| 0x30 + i as u8)
        );
    } else {
        assert_eq!(c.wallet_id, [0; 16]);
        assert_eq!(c.recovery_generation, [0; 16]);
    }
    let key = if role == AuthRole::Owner {
        std::array::from_fn(|i| 0x60 + i as u8)
    } else {
        std::array::from_fn(|i| 0xe0 + i as u8)
    };
    assert_eq!(c.server_proof, proof(&c, &principal, &key, b"server\0"));
    let answer = proof(&c, &principal, &key, b"client\0");
    (peer, c, answer)
}
pub(super) fn authenticated(
    runtime: &mut Runtime,
    s: &Scratch,
    role: AuthRole,
    unlocked: bool,
) -> Peer {
    let (mut p, _, answer) = begin(runtime, s, role, unlocked);
    p.send(
        format!(
            "{{\"version\":1,\"type\":\"authenticate\",\"client_proof\":\"{}\"}}",
            hex(&answer)
        )
        .as_bytes(),
    );
    assert_eq!(p.receive(runtime), b"{\"version\":1,\"type\":\"ready\"}");
    p
}
pub(super) fn expected_status(profile: Profile, name: &str) -> Vec<u8> {
    let fixture = json::parse(
        include_bytes!("../../tests/fixtures/runtime-cli-v1.json"),
        Limits::SNAPSHOT,
    )
    .unwrap();
    let id = format!(
        "{}-{name}-r",
        if profile == Profile::Mainnet { 1 } else { 2 }
    );
    let row = array(field(&fixture, "status_literals"))
        .iter()
        .find(|r| text(r, "id") == id)
        .unwrap();
    text(row, "json").as_bytes().to_vec()
}
pub(super) fn unlock(runtime: &mut Runtime, s: &Scratch, profile: Profile) {
    let mut p = authenticated(runtime, s, AuthRole::Owner, false);
    p.request(
        "unlock",
        &format!(
            "{{\"passphrase_hex\":\"{}\"}}",
            hex(b"olivine synthetic passphrase")
        ),
    );
    assert_eq!(p.receive(runtime), expected_status(profile, "unlocked"));
    p.expect_closed(runtime);
}

#[test]
fn an_owner_disconnected_after_status_does_not_block_the_next_owner() {
    let s = Scratch::new();
    let profile = Profile::Chipnet;
    let mut runtime = fixture_runtime(&s, profile, true);
    let mut live_owner = authenticated(&mut runtime, &s, AuthRole::Owner, false);
    let mut status_owner = authenticated(&mut runtime, &s, AuthRole::Owner, false);
    status_owner.request("get_owner_status", "{}");
    assert_eq!(
        status_owner.receive(&mut runtime),
        expected_status(profile, "locked")
    );
    drop(status_owner);

    let mut next_owner = authenticated(&mut runtime, &s, AuthRole::Owner, false);
    next_owner.request("get_owner_status", "{}");
    assert_eq!(
        next_owner.receive(&mut runtime),
        expected_status(profile, "locked")
    );
    live_owner.request("get_owner_status", "{}");
    assert_eq!(
        live_owner.receive(&mut runtime),
        expected_status(profile, "locked")
    );
}

#[test]
fn reserved_slots_count_unauthenticated_connections_and_serve_owner() {
    let s = Scratch::new();
    let mut runtime = fixture_runtime(&s, Profile::Mainnet, true);
    let mut agents: Vec<_> = (0..8)
        .map(|_| Peer::connect(&s, AuthRole::Integration))
        .collect();
    for _ in 0..20 {
        runtime.step().unwrap();
    }
    assert_eq!(runtime.connections[2..].iter().flatten().count(), 8);
    let mut excess = Peer::connect(&s, AuthRole::Integration);
    excess.expect_closed(&mut runtime);
    let mut owner = authenticated(&mut runtime, &s, AuthRole::Owner, false);
    owner.request("get_owner_status", "{}");
    assert_eq!(
        owner.receive(&mut runtime),
        expected_status(Profile::Mainnet, "locked")
    );
    let _second = Peer::connect(&s, AuthRole::Owner);
    for _ in 0..5 {
        runtime.step().unwrap();
    }
    assert_eq!(runtime.connections[..2].iter().flatten().count(), 2);
    let mut third = Peer::connect(&s, AuthRole::Owner);
    third.expect_closed(&mut runtime);
    for p in &mut agents {
        assert!(!p.closed);
    }
    // Real service-bound auth windows expire idle accepted descriptors. Exact
    // nanosecond boundaries belong to the existing private framing kernels.
    let until = Instant::now() + Duration::from_secs(10);
    while runtime.connections[2..].iter().any(Option::is_some) || runtime.connections[1].is_some() {
        runtime.step().unwrap();
        for peer in &mut agents {
            assert!(peer.poll().is_none(), "idle auth produces no reply");
        }
        assert!(
            Instant::now() < until,
            "original auth window did not expire"
        );
        thread::sleep(Duration::from_millis(5));
    }
    assert!(agents.iter().all(|peer| peer.closed));
    // The completed owner exchange has switched phases: application idle is
    // not accidentally subject to the now-expired authentication window.
    owner.request("get_owner_status", "{}");
    assert_eq!(
        owner.receive(&mut runtime),
        expected_status(Profile::Mainnet, "locked")
    );
    owner.request("shutdown", "{}");
    assert_eq!(
        owner.receive(&mut runtime),
        expected_status(Profile::Mainnet, "stopping")
    );
    owner.expect_closed(&mut runtime);
}

#[test]
fn actual_control_acknowledgments_context_retirement_and_cross_descriptor_proofs() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let s = Scratch::new();
        let mut runtime = fixture_runtime(&s, profile, true);
        let unchanged = sha256(&fs::read(s.path("w/wallet.oliv")).unwrap());
        let mut premature = Peer::connect(&s, AuthRole::Owner);
        premature.request("get_owner_status", "{}");
        assert_eq!(
            premature.receive(&mut runtime),
            b"{\"version\":1,\"type\":\"unavailable\"}"
        );
        premature.expect_closed(&mut runtime);
        let (mut premature, _, _) = begin(&mut runtime, &s, AuthRole::Owner, false);
        premature.request(
            "unlock",
            &format!(
                "{{\"passphrase_hex\":\"{}\"}}",
                hex(b"olivine synthetic passphrase")
            ),
        );
        assert_eq!(
            premature.receive(&mut runtime),
            b"{\"version\":1,\"type\":\"unavailable\"}"
        );
        premature.expect_closed(&mut runtime);
        assert_eq!(runtime.authority.phase(), ProcessState::Locked);
        assert_eq!(
            sha256(&fs::read(s.path("w/wallet.oliv")).unwrap()),
            unchanged,
            "application bytes before hello/proof never dispatch unlock"
        );
        let mut owner = authenticated(&mut runtime, &s, AuthRole::Owner, false);
        owner.request("lock", "{}");
        let denied = owner.receive(&mut runtime);
        assert!(
            std::str::from_utf8(&denied)
                .unwrap()
                .contains("\"code\":\"unavailable\"")
        );
        owner.request(
            "unlock",
            &format!(
                "{{\"passphrase_hex\":\"{}\"}}",
                hex(b"wrong synthetic passphrase")
            ),
        );
        let denied = owner.receive(&mut runtime);
        assert!(
            std::str::from_utf8(&denied)
                .unwrap()
                .contains("\"code\":\"keyUnavailable\"")
        );
        owner.request("get_owner_status", "{}");
        assert_eq!(
            owner.receive(&mut runtime),
            expected_status(profile, "locked")
        );
        owner.request(
            "unlock",
            &format!(
                "{{\"passphrase_hex\":\"{}\"}}",
                hex(b"olivine synthetic passphrase")
            ),
        );
        assert_eq!(
            owner.receive(&mut runtime),
            expected_status(profile, "unlocked")
        );
        owner.expect_closed(&mut runtime);
        let (mut a, _, proof_a) = begin(&mut runtime, &s, AuthRole::Integration, true);
        let (mut b, _, _) = begin(&mut runtime, &s, AuthRole::Integration, true);
        b.send(
            format!(
                "{{\"version\":1,\"type\":\"authenticate\",\"client_proof\":\"{}\"}}",
                hex(&proof_a)
            )
            .as_bytes(),
        );
        assert_eq!(
            b.receive(&mut runtime),
            b"{\"version\":1,\"type\":\"unavailable\"}"
        );
        b.expect_closed(&mut runtime);
        a.send(
            format!(
                "{{\"version\":1,\"type\":\"authenticate\",\"client_proof\":\"{}\"}}",
                hex(&proof_a)
            )
            .as_bytes(),
        );
        assert_eq!(
            a.receive(&mut runtime),
            b"{\"version\":1,\"type\":\"ready\"}"
        );
        a.send(b"{\"version\":1,\"type\":\"authenticate\",\"client_proof\":\"0000000000000000000000000000000000000000000000000000000000000000\"}");
        a.expect_closed(&mut runtime);
        let mut owner = authenticated(&mut runtime, &s, AuthRole::Owner, true);
        owner.request(
            "unlock",
            &format!(
                "{{\"passphrase_hex\":\"{}\"}}",
                hex(b"unused bounded raw bytes")
            ),
        );
        assert_eq!(
            owner.receive(&mut runtime),
            expected_status(profile, "unlocked")
        );
        owner.expect_closed(&mut runtime);
        let mut owner = authenticated(&mut runtime, &s, AuthRole::Owner, true);
        owner.request("lock", "{}");
        assert_eq!(
            owner.receive(&mut runtime),
            expected_status(profile, "locked")
        );
        owner.expect_closed(&mut runtime);
        let mut owner = authenticated(&mut runtime, &s, AuthRole::Owner, false);
        owner.request("shutdown", "{}");
        assert_eq!(
            owner.receive(&mut runtime),
            expected_status(profile, "stopping")
        );
        owner.expect_closed(&mut runtime);
        let before = sha256(&fs::read(s.path("w/wallet.oliv")).unwrap());
        drop(runtime);
        assert!(!s.path("w/owner.sock").exists());
        assert_eq!(sha256(&fs::read(s.path("w/wallet.oliv")).unwrap()), before);
    }
}

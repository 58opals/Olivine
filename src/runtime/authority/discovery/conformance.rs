//! Held-source and descriptor cuts over an actual local acquisition.
use super::*;
use crate::{
    chain_store::ChainStore,
    contextual::Profile,
    json::{self, Limits},
    local_protocol::{AuthMessage, Hello, WireChallenge},
    peer::wire as peer_wire,
    runtime::{
        Config, Runtime,
        conformance::{Peer, Scratch, array, bytes, field, hex, proof, text},
        connection::Connection,
    },
    runtime_clock::ClockMonitor,
    wallet::{AuthRole, DerivationChain, Wallet},
    wallet_state::fixture_support::reference_blob,
};
use std::{fs, io, io::Read, mem, net::TcpListener, sync::mpsc};

const PROFILE: Profile = Profile::Chipnet;
const WAIT: Duration = Duration::from_secs(8);
const PASS: &[u8] = b"disposable discovery conformance passphrase";
const WALLET: [u8; 16] = [
    0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f,
];
const A_HASH: &str = "535be89b6cb0a45a1e9d7b4f2e9ec04057f628c6acca5435dff0668100000000";

fn header(raw: &str) -> [u8; 80] {
    bytes(raw)[..80].try_into().unwrap()
}

fn prepared(scratch: &Scratch) -> Runtime {
    let packages = json::parse(
        include_bytes!("../../../../tests/fixtures/policy-recovery3-v1.json"),
        Limits::SNAPSHOT,
    )
    .unwrap();
    let package = array(field(&packages, "cases"))
        .iter()
        .find(|case| text(case, "id") == "chipnet-autonomous-none")
        .unwrap();
    let raw = reference_blob(field(package, "recovery_file")).unwrap();
    let phrase = bytes(text(
        field(package, "source_context"),
        "recovery_passphrase_hex",
    ));
    let root = scratch.path("w");
    let restored = Wallet::recover(&root, PROFILE, &raw, &phrase, PASS).unwrap();
    assert!(restored.is_locked());
    drop(restored);

    let context: Vec<[u8; 80]> =
        include_str!("../../../../tests/fixtures/chipnet-325617-325627.headers.hex")
            .lines()
            .map(|line| bytes(line).try_into().unwrap())
            .collect();
    let mut store = ChainStore::create(&scratch.path("headers"), PROFILE, &context).unwrap();
    let ancestors = [
        header(include_str!(
            "../../../../tests/fixtures/chipnet-325628.block.hex"
        )),
        header(include_str!(
            "../../../../tests/fixtures/chipnet-325629-a.block.hex"
        )),
    ];
    assert_eq!(
        store
            .admit_batch(&ancestors, 1_790_717_064_u64)
            .unwrap()
            .added,
        2
    );
    assert_eq!(store.chain().selected_tip().hash, request().point.hash);
    let mut runtime = Runtime::open(Config {
        profile: PROFILE,
        state_dir: root,
        peer: scratch.1.local_addr().unwrap(),
        headers: Some(store),
    })
    .unwrap();
    let mut locked = owner_peer(&mut runtime, scratch, false);
    locked.request(
        "unlock",
        &format!("{{\"passphrase_hex\":\"{}\"}}", hex(PASS)),
    );
    let reply = locked.receive(&mut runtime);
    assert!(wire::decode_reply(&reply).unwrap().error().is_none());
    locked.expect_closed(&mut runtime);
    assert_eq!(runtime.authority.phase(), ProcessState::Unlocked);
    let info = runtime.authority.wallet.info().unwrap();
    assert_eq!(info.wallet_id, WALLET);
    assert!(info.restricted && !info.discovery_complete);
    runtime
}

fn hello() -> Hello {
    Hello {
        principal_id: [0; 16],
        credential_generation: 1,
        client_nonce: [0x65; 32],
    }
}

fn answer(scratch: &Scratch, challenge: &WireChallenge) -> [u8; 32] {
    let key = fs::read(scratch.path("w/owner.bootstrap"))
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(challenge.profile, PROFILE);
    assert_eq!(
        challenge.server_proof,
        proof(challenge, &[0; 16], &key, b"server\0")
    );
    proof(challenge, &[0; 16], &key, b"client\0")
}

fn owner_peer(runtime: &mut Runtime, scratch: &Scratch, unlocked: bool) -> Peer {
    let mut peer = Peer::connect(scratch, AuthRole::Owner);
    let frame = wire::encode_auth(&AuthMessage::Hello(hello())).unwrap();
    peer.send(frame.as_bytes());
    let reply = peer.receive(runtime);
    let AuthMessage::Challenge(challenge) = wire::decode_auth(&reply, AuthRole::Owner).unwrap()
    else {
        panic!("expected owner challenge");
    };
    let pins = if unlocked {
        let info = runtime.authority.wallet.info().unwrap();
        (WALLET, info.recovery_generation)
    } else {
        ([0; 16], [0; 16])
    };
    assert_eq!((challenge.wallet_id, challenge.recovery_generation), pins);
    let frame = wire::encode_auth(&AuthMessage::Authenticate(answer(scratch, &challenge))).unwrap();
    peer.send(frame.as_bytes());
    assert_eq!(peer.receive(runtime), b"{\"version\":1,\"type\":\"ready\"}");
    peer
}

fn owner_session(authority: &mut Authority, scratch: &Scratch) -> Session {
    let attempt = authority.begin_auth(AuthRole::Owner).ok().unwrap();
    let pending = authority.challenge(attempt, hello()).ok().unwrap();
    let challenge = WireChallenge::from(pending.challenge());
    authority
        .authenticate(pending, answer(scratch, &challenge))
        .ok()
        .unwrap()
}

fn request() -> RecoveryDiscoveryRequest {
    RecoveryDiscoveryRequest {
        wallet_id: WALLET,
        point: ChainPoint {
            height: 325_629,
            hash: bytes(A_HASH).try_into().unwrap(),
        },
        branch: DerivationChain::Receive,
        children: 0..1,
    }
}

fn files(scratch: &Scratch) -> [Vec<u8>; 3] {
    ["w/wallet.oliv", "w/owner.bootstrap", "headers"]
        .map(|name| fs::read(scratch.path(name)).unwrap())
}

fn serve_a(listener: &TcpListener, after_getdata: impl FnOnce()) {
    let until = Instant::now() + WAIT;
    let mut stream = loop {
        match listener.accept() {
            Ok((stream, address)) => {
                assert!(address.ip().is_loopback());
                break stream;
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                assert!(Instant::now() < until);
                thread::sleep(Duration::from_millis(1));
            }
            Err(error) => panic!("accept: {error}"),
        }
    };
    stream.set_nonblocking(false).unwrap();
    stream.set_read_timeout(Some(WAIT)).unwrap();
    stream.set_write_timeout(Some(WAIT)).unwrap();
    let mut budget = 4096;
    let mut receive = |stream: &mut _, command| {
        let frame = peer_wire::read_header(stream, PROFILE, &mut budget).unwrap();
        assert_eq!(frame.command(), command);
        peer_wire::read_control_payload(stream, &frame).unwrap()
    };
    let version = receive(&mut stream, "version");
    let nonce = u64::from_le_bytes(version[72..80].try_into().unwrap());
    let mut version = peer_wire::encode_version(!nonce, 0);
    version[4..12].copy_from_slice(&1_u64.to_le_bytes());
    peer_wire::write_message(&mut stream, PROFILE, "version", &version).unwrap();
    assert!(receive(&mut stream, "verack").is_empty());
    peer_wire::write_message(&mut stream, PROFILE, "verack", &[]).unwrap();
    assert_eq!(
        receive(&mut stream, "getdata"),
        bytes(&format!("0102000000{A_HASH}"))
    );
    after_getdata();
    let body = bytes(include_str!(
        "../../../../tests/fixtures/chipnet-325629-a.block.hex"
    ));
    peer_wire::write_message(&mut stream, PROFILE, "block", &body).unwrap();
}

fn queued(runtime: &mut Runtime) -> Connection {
    let until = Instant::now() + WAIT;
    loop {
        for slot in &mut runtime.connections {
            if let Some(connection) = slot {
                connection.poll_input(&mut runtime.authority).unwrap();
                if connection.has_command() {
                    return slot.take().unwrap();
                }
            }
        }
        assert!(Instant::now() < until);
        thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn actual_discovery_prefix_survives_but_selected_reorg_refuses_body_without_wall_clock() {
    let scratch = Scratch::new();
    let mut runtime = prepared(&scratch);
    let mut peer = owner_peer(&mut runtime, &scratch, true);
    let baseline = files(&scratch);
    let reference = json::parse(
        include_bytes!("../../../../tests/fixtures/runtime-recovery-discovery-v1.json"),
        Limits::WIRE,
    )
    .unwrap();
    let invalid = field(field(&reference, "syntax_cases"), "width_65_request");
    peer.send(text(invalid, "payload_utf8").as_bytes());
    let mut descriptor = queued(&mut runtime);
    let a = &mut runtime.authority;
    a.clock = None;
    assert!(!descriptor.dispatch(a).unwrap());
    assert!(descriptor.poll_output(a).unwrap());
    assert!(descriptor.poll_output(a).unwrap());
    assert!(a.clock.is_none() && a.worker.is_none());
    peer.socket.set_nonblocking(false).unwrap();
    peer.socket.set_read_timeout(Some(WAIT)).unwrap();
    let refusal = field(field(&reference, "refusals"), "invalidArguments");
    let expected = text(field(refusal, "response"), "payload_utf8").as_bytes();
    let mut framed = vec![0; 4 + expected.len()];
    peer.socket.read_exact(&mut framed).unwrap();
    assert_eq!(&framed[..4], &(expected.len() as u32).to_be_bytes());
    assert_eq!(&framed[4..], expected);
    assert_eq!(files(&scratch), baseline);
    peer.socket.set_nonblocking(true).unwrap();
    assert!(runtime.connections[0].replace(descriptor).is_none());

    peer.send(format!("{{\"version\":1,\"id\":\"cli\",\"method\":\"inspect_recovery_discovery_block\",\"params\":{{\"wallet_id\":\"{}\",\"block_height\":\"325629\",\"block_hash\":\"{A_HASH}\",\"branch\":\"receive\",\"child_start\":\"0\",\"child_end\":\"1\"}}}}", hex(&WALLET)).as_bytes());
    let mut descriptor = queued(&mut runtime);
    let a = &mut runtime.authority;
    a.clock = Some(
        ClockMonitor::start_at(
            a.wallet.runtime_time_floor().unwrap(),
            Some(Duration::from_secs(u64::MAX / 4)),
            Instant::now(),
        )
        .unwrap(),
    );
    assert!(a.sample().is_none());

    thread::scope(|scope| {
        let server = scope.spawn(|| serve_a(&scratch.1, || {}));
        let started = Instant::now();
        assert!(!descriptor.dispatch(a).unwrap());
        let until = Instant::now() + WAIT;
        loop {
            assert!(!descriptor.poll_input(a).unwrap());
            if descriptor.poll_output(a).unwrap() {
                break;
            }
            assert!(Instant::now() < until);
            thread::sleep(Duration::from_millis(1));
        }
        server.join().unwrap();
        peer.socket.set_nonblocking(false).unwrap();
        let mut prefix = [0; 4];
        peer.socket.read_exact(&mut prefix).unwrap();
        assert_eq!(prefix, [0, 0, 1, 0xa3]); // exact independently frozen A reply length
        assert_eq!(files(&scratch), baseline);
        assert!(a.worker.is_some());
        assert!(!a.drain_orphaned_discovery().unwrap());

        let b = header(include_str!(
            "../../../../tests/fixtures/chipnet-325629-b.block.hex"
        ));
        let b2 = header(include_str!(
            "../../../../tests/fixtures/chipnet-325630-b2.block.hex"
        ));
        let store = a.headers.as_mut().unwrap();
        let update = store.admit_batch(&[b, b2], 1_790_717_064_u64).unwrap();
        assert_eq!(update.detached.as_slice(), [request().point.hash]);
        assert_eq!(
            update.attached.as_slice(),
            [crate::hash::sha256d(&b), crate::hash::sha256d(&b2)]
        );
        let after_reorg = files(&scratch);
        assert_eq!(&after_reorg[..2], &baseline[..2]);
        assert_ne!(after_reorg[2], baseline[2]);
        assert!(started.elapsed() < TIMEOUT);
        assert!(descriptor.poll_output(a).unwrap());
        assert!(descriptor.is_closed());
        drop(descriptor);
        let mut remainder = Vec::new();
        peer.socket.read_to_end(&mut remainder).unwrap();
        assert!(remainder.is_empty());
        assert!(a.drain_orphaned_discovery().unwrap());
        assert!(!a.failed());
        assert_eq!(files(&scratch), after_reorg);

        let session = owner_session(a, &scratch);
        let mut unknown = request();
        unknown.point.hash = [0xaa; 32];
        let mut mismatched_height = request();
        mismatched_height.point = ChainPoint {
            height: 325_630,
            hash: crate::hash::sha256d(&b),
        };
        let unavailable = field(field(&reference, "refusals"), "unavailable");
        let exact = text(field(unavailable, "response"), "payload_utf8").as_bytes();
        for rejected in [request(), unknown, mismatched_height] {
            let DiscoveryStart::Reply(frame, guard) = a
                .start_discovery(&session, CorrelationId::new("cli").unwrap(), rejected)
                .ok()
                .unwrap()
            else {
                panic!("unknown, nonselected or mismatched point acquired peer work");
            };
            assert!(a.check_discovery_output(&session, &guard).is_ok());
            assert_eq!(frame.as_bytes(), exact);
            assert!(a.worker.is_none());
        }
        assert_eq!(
            scratch.1.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(files(&scratch), after_reorg);
    });
}

#[test]
fn discovery_busy_scope_ticket_and_expiry_keep_one_slot_until_the_orphan_drains() {
    let scratch = Scratch::new();
    let mut runtime = prepared(&scratch);
    let a = &mut runtime.authority;
    let session = owner_session(a, &scratch);
    let baseline = files(&scratch);
    let id = CorrelationId::new("cli").unwrap();
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let listener = &scratch.1;
    thread::scope(|scope| {
        let server = scope.spawn(move || {
            serve_a(listener, || {
                entered_tx.send(()).unwrap();
                release_rx.recv_timeout(WAIT).unwrap();
            })
        });
        let DiscoveryStart::Pending(mut pending) = a
            .start_discovery(&session, id.clone(), request())
            .ok()
            .unwrap()
        else {
            panic!("expected eligible held acquisition");
        };
        entered_rx.recv_timeout(WAIT).unwrap();
        assert!(a.check_discovery_scope(&session, &pending.scope).is_ok());
        pending.scope.snapshot[0] ^= 1;
        assert!(matches!(
            a.check_discovery_scope(&session, &pending.scope),
            Err(BoundaryError::Unavailable)
        ));
        pending.scope.snapshot[0] ^= 1;
        assert!(a.check_discovery_scope(&session, &pending.scope).is_ok());
        for (wallet_id, expected) in [
            ([1; 16], RefusalCode::Unavailable),
            (WALLET, RefusalCode::Busy),
        ] {
            let mut other = request();
            other.wallet_id = wallet_id;
            let DiscoveryStart::Reply(frame, output) =
                a.start_discovery(&session, id.clone(), other).ok().unwrap()
            else {
                panic!("occupied slot cannot start another acquisition");
            };
            assert!(a.check_discovery_output(&session, &output).is_ok());
            assert_eq!(
                wire::decode_reply(frame.as_bytes())
                    .unwrap()
                    .error()
                    .unwrap()
                    .code,
                expected
            );
        }
        let ticket = mem::replace(&mut pending.ticket, Arc::new(()));
        assert!(matches!(
            a.poll_discovery(&session, &pending),
            Err(BoundaryError::Unavailable)
        ));
        pending.ticket = ticket;
        assert!(matches!(a.poll_discovery(&session, &pending), Ok(None)));
        pending.scope.deadline = Instant::now();
        assert!(matches!(
            a.poll_discovery(&session, &pending),
            Err(BoundaryError::Unavailable)
        ));
        drop(pending);
        assert!(!a.drain_orphaned_discovery().unwrap());
        assert!(a.worker.is_some());
        release_tx.send(()).unwrap();
        server.join().unwrap();
        let until = Instant::now() + WAIT;
        while !a.drain_orphaned_discovery().unwrap() {
            assert!(Instant::now() < until);
            thread::sleep(Duration::from_millis(1));
        }
        assert!(a.worker.is_none());
    });
    assert!(!a.failed());
    assert_eq!(files(&scratch), baseline);
}

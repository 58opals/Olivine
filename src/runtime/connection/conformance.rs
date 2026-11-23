//! Real socket framing and held public acquisition. These causal witnesses
//! supplement, rather than impersonate, the private exact time/issuer kernels.
use super::*;
use crate::{
    hash::{sha256, sha256d},
    runtime::{self, conformance::*},
};
use std::{
    fs,
    io::{Read, Write},
    net::TcpStream,
    thread,
    time::{Duration, Instant},
};
mod policy;
mod reconciliation;

fn scope() -> (&'static str, &'static str) {
    (
        "101112131415161718191a1b1c1d1e1f",
        "202122232425262728292a2b2c2d2e2f",
    )
}
fn reply_value(bytes: &[u8]) -> crate::json::Value {
    crate::json::parse(bytes, crate::json::Limits::WIRE).unwrap()
}
fn operation(bytes: &[u8]) -> crate::json::Value {
    field(&reply_value(bytes), "result").clone()
}

#[test]
fn owner_frame_byte_progress_keeps_the_foreground_runnable() {
    let scratch = Scratch::new();
    let profile = crate::contextual::Profile::Mainnet;
    let mut runtime = fixture_runtime(&scratch, profile, true);
    let mut owner = authenticated(&mut runtime, &scratch, AuthRole::Owner, false);
    assert!(!runtime.step().unwrap());

    let body = br#"{"version":1,"id":"r","method":"get_owner_status","params":{}}"#;
    let prefix = (body.len() as u32).to_be_bytes();
    for part in [&prefix[..2], &prefix[2..], &body[..7]] {
        owner.socket.write_all(part).unwrap();
        assert!(
            runtime.step().unwrap(),
            "received bytes are foreground work"
        );
        assert!(
            owner.poll().is_none(),
            "an incomplete request cannot dispatch"
        );
        assert!(!runtime.step().unwrap(), "an empty read can sleep");
    }
    owner.socket.write_all(&body[7..]).unwrap();
    assert!(runtime.step().unwrap());
    assert_eq!(
        owner.receive(&mut runtime),
        expected_status(profile, "locked")
    );
}

#[test]
fn owner_revoke_wins_over_a_queued_request_and_closes_partial_output() {
    // Distinct pre-execution realization of the frozen safety-priority row:
    // queue the agent first through the actual parser, then the owner, without
    // dispatching either. The scheduler must choose revoke over allocation.
    {
        let s = Scratch::new();
        let profile = crate::contextual::Profile::Mainnet;
        let mut rt = fixture_runtime(&s, profile, true);
        unlock(&mut rt, &s, profile);
        let mut agent = authenticated(&mut rt, &s, AuthRole::Integration, true);
        let mut owner = authenticated(&mut rt, &s, AuthRole::Owner, true);
        let (w, a) = scope();
        let before = sha256(&fs::read(s.path("w/wallet.oliv")).unwrap());
        agent.request(
            "create_receive_request",
            &format!(
                "{{\"wallet_id\":\"{w}\",\"account_id\":\"{a}\",\"request_key\":\"{}\"}}",
                "da".repeat(32)
            ),
        );
        owner.request(
            "revoke_integration",
            &format!(
                "{{\"wallet_id\":\"{w}\",\"request_key\":\"{}\",\"integration_id\":\"{}\"}}",
                "db".repeat(32),
                "11".repeat(16)
            ),
        );
        let until = Instant::now() + Duration::from_secs(3);
        for slot in [2, 0] {
            while !rt.connections[slot].as_ref().unwrap().has_command() {
                rt.connections[slot]
                    .as_mut()
                    .unwrap()
                    .poll_input(&mut rt.authority)
                    .unwrap();
                assert!(Instant::now() < until, "owned request did not queue");
            }
        }
        assert_eq!(
            sha256(&fs::read(s.path("w/wallet.oliv")).unwrap()),
            before,
            "input parsing alone must not publish either intention"
        );
        assert!(rt.connections[0].as_ref().unwrap().is_safety());
        assert!(!rt.connections[2].as_ref().unwrap().is_safety());
        let acknowledged = owner.receive(&mut rt);
        assert_eq!(acknowledged,format!("{{\"version\":1,\"id\":\"r\",\"result\":{{\"target_id\":\"{}\",\"resulting_revision\":\"2\"}}}}","11".repeat(16)).as_bytes());
        agent.expect_closed(&mut rt);
        owner.request(
            "create_receive_request",
            &format!(
                "{{\"wallet_id\":\"{w}\",\"account_id\":\"{a}\",\"request_key\":\"{}\"}}",
                "dc".repeat(32)
            ),
        );
        let allocated = operation(&owner.receive(&mut rt));
        let expected_script =
            include_str!("../../../tests/fixtures/credential-receive-paths-v1.tsv")
                .lines()
                .find(|row| row.starts_with("1\t3\t"))
                .unwrap()
                .split('\t')
                .nth(3)
                .unwrap();
        assert_eq!(
            text(field(&allocated, "operation"), "script_hex"),
            expected_script,
            "the queued agent never consumed child3 before owner revoke"
        );
        owner.request("shutdown", "{}");
        assert_eq!(owner.receive(&mut rt), expected_status(profile, "stopping"));
        owner.expect_closed(&mut rt);
    }
    let s = Scratch::new();
    let mut rt = fixture_runtime(&s, crate::contextual::Profile::Mainnet, true);
    unlock(&mut rt, &s, crate::contextual::Profile::Mainnet);
    let mut agent = authenticated(&mut rt, &s, AuthRole::Integration, true);
    let mut owner = authenticated(&mut rt, &s, AuthRole::Owner, true);
    let (w, a) = scope();
    let params = format!("{{\"wallet_id\":\"{w}\",\"account_id\":\"{a}\"}}");
    agent.request("list_utxos", &params);
    let until = Instant::now() + Duration::from_secs(3);
    let connection = rt.connections[2].as_mut().unwrap();
    while !connection.has_command() {
        connection.poll_input(&mut rt.authority).unwrap();
        assert!(Instant::now() < until, "owned read did not queue");
    }
    assert!(!connection.dispatch(&mut rt.authority).unwrap());
    let Phase::Writing {
        frame: Some(frame), ..
    } = &connection.phase
    else {
        panic!("authorized read did not prepare a reply");
    };
    assert!(
        std::str::from_utf8(frame.as_bytes())
            .unwrap()
            .contains("\"utxos\"")
    );
    let expected_prefix = u32::try_from(frame.as_bytes().len()).unwrap().to_be_bytes();
    // A single production write emits the frame prefix over the Unix socket.
    // Queue revocation before the runtime's next write attempt can send the body.
    assert!(connection.poll_output(&mut rt.authority).unwrap());
    assert_eq!(
        connection.stream.write_progress(),
        Some(expected_prefix.len())
    );
    owner.request(
        "revoke_integration",
        &format!(
            "{{\"wallet_id\":\"{w}\",\"request_key\":\"{}\",\"integration_id\":\"{}\"}}",
            "d9".repeat(32),
            "11".repeat(16)
        ),
    );
    let until = Instant::now() + Duration::from_secs(3);
    let connection = rt.connections[0].as_mut().unwrap();
    while !connection.has_command() {
        connection.poll_input(&mut rt.authority).unwrap();
        assert!(Instant::now() < until, "owner revocation did not queue");
    }
    assert!(connection.is_safety());
    let acknowledged = owner.receive(&mut rt);
    assert_eq!(acknowledged,format!("{{\"version\":1,\"id\":\"r\",\"result\":{{\"target_id\":\"{}\",\"resulting_revision\":\"2\"}}}}","11".repeat(16)).as_bytes());
    assert!(
        rt.connections[2].is_none(),
        "revoked partial output must be dropped immediately"
    );
    agent.socket.set_nonblocking(false).unwrap();
    let mut received = Vec::new();
    agent.socket.read_to_end(&mut received).unwrap();
    assert_eq!(
        received, expected_prefix,
        "no bytes or replacement error suffix after measured partial frame"
    );
    owner.request("shutdown", "{}");
    assert_eq!(
        owner.receive(&mut rt),
        expected_status(crate::contextual::Profile::Mainnet, "stopping")
    );
    owner.expect_closed(&mut rt);
    // The same final-write boundary also owns source integrity. Materialize an
    // actual read response, but leave its frame wholly unsent before changing
    // this disposable root's bootstrap contents.
    {
        let source = Scratch::new();
        let profile = crate::contextual::Profile::Mainnet;
        let mut rt = fixture_runtime(&source, profile, true);
        unlock(&mut rt, &source, profile);
        let mut agent = authenticated(&mut rt, &source, AuthRole::Integration, true);
        let snapshot = sha256(&fs::read(source.path("w/wallet.oliv")).unwrap());
        let (w, a) = scope();
        agent.request(
            "list_utxos",
            &format!("{{\"wallet_id\":\"{w}\",\"account_id\":\"{a}\"}}"),
        );
        let until = Instant::now() + Duration::from_secs(3);
        while !rt.connections[2].as_ref().unwrap().has_command() {
            rt.connections[2]
                .as_mut()
                .unwrap()
                .poll_input(&mut rt.authority)
                .unwrap();
            assert!(Instant::now() < until, "owned read did not queue");
        }
        assert!(
            !rt.connections[2]
                .as_mut()
                .unwrap()
                .dispatch(&mut rt.authority)
                .unwrap()
        );
        let pending = rt.connections[2].as_ref().unwrap();
        assert!(matches!(
            pending.phase,
            Phase::Writing { frame: Some(_), .. }
        ));
        assert_eq!(pending.stream.write_progress(), None);
        assert_eq!(
            sha256(&fs::read(source.path("w/wallet.oliv")).unwrap()),
            snapshot
        );
        fs::write(source.path("w/owner.bootstrap"), [0x77; 32]).unwrap();
        assert!(rt.step().is_err(), "changed source must retire the runtime");
        assert!(rt.authority.failed());
        assert_eq!(
            rt.authority.phase(),
            crate::local_protocol::ProcessState::Stopping
        );
        drop(rt);
        agent.socket.set_nonblocking(false).unwrap();
        let mut disclosure = Vec::new();
        agent.socket.read_to_end(&mut disclosure).unwrap();
        assert!(disclosure.is_empty(), "no stale response or error suffix");
        assert_eq!(
            sha256(&fs::read(source.path("w/wallet.oliv")).unwrap()),
            snapshot
        );
        assert_eq!(
            fs::read(source.path("w/owner.bootstrap")).unwrap(),
            [0x77; 32],
            "source failure never regenerates the bootstrap"
        );
    }
}

fn read_message(peer: &mut TcpStream) -> (String, Vec<u8>) {
    let mut header = [0; 24];
    peer.read_exact(&mut header).unwrap();
    assert_eq!(&header[..4], &[0xe3, 0xe1, 0xf3, 0xe8]);
    let n = u32::from_le_bytes(header[16..20].try_into().unwrap()) as usize;
    assert!(n <= 2_097_152);
    let mut body = vec![0; n];
    peer.read_exact(&mut body).unwrap();
    assert_eq!(&header[20..24], &sha256d(&body)[..4]);
    let command = std::str::from_utf8(&header[4..16])
        .unwrap()
        .trim_end_matches('\0')
        .to_owned();
    (command, body)
}
fn send_message(peer: &mut TcpStream, command: &str, body: &[u8]) {
    let mut header = vec![0xe3, 0xe1, 0xf3, 0xe8];
    let mut name = [0; 12];
    name[..command.len()].copy_from_slice(command.as_bytes());
    header.extend(name);
    header.extend((body.len() as u32).to_le_bytes());
    header.extend(&sha256d(body)[..4]);
    peer.write_all(&header).unwrap();
    peer.write_all(body).unwrap();
}
fn peer_handshake(rt: &mut runtime::Runtime, s: &Scratch) -> (TcpStream, bool) {
    let until = Instant::now() + Duration::from_secs(5);
    let mut peer = loop {
        rt.step().unwrap();
        match s.1.accept() {
            Ok((peer, _)) => {
                peer.set_nonblocking(false).unwrap();
                peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                break peer;
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(e) => panic!("owned loopback accept:{e}"),
        };
        assert!(
            Instant::now() < until,
            "sync worker never requested owned peer"
        );
        thread::sleep(Duration::from_millis(1));
    };
    let (command, client) = read_message(&mut peer);
    assert_eq!(command, "version");
    let mut version = 70016i32.to_le_bytes().to_vec();
    version.extend(1u64.to_le_bytes());
    version.extend(1794000000i64.to_le_bytes());
    version.extend([0; 52]);
    version.extend(0x1122334455667788u64.to_le_bytes());
    version.push(0);
    version.extend(0i32.to_le_bytes());
    version.push(0);
    send_message(&mut peer, "version", &version);
    send_message(&mut peer, "verack", &[]);
    assert_eq!(read_message(&mut peer), ("verack".into(), Vec::new()));
    (peer, client[100] == 1)
}
fn held_headers(rt: &mut runtime::Runtime, s: &Scratch) -> TcpStream {
    let (mut peer, observes_transactions) = peer_handshake(rt, s);
    assert!(!observes_transactions);
    check_held_headers(rt, &mut peer);
    peer
}

fn held_initial_headers(rt: &mut runtime::Runtime, s: &Scratch) -> (TcpStream, TcpStream) {
    let (first, first_observes) = peer_handshake(rt, s);
    let (second, second_observes) = peer_handshake(rt, s);
    assert_ne!(first_observes, second_observes);
    let (mut scan, observer) = if first_observes {
        (second, first)
    } else {
        (first, second)
    };
    check_held_headers(rt, &mut scan);
    (scan, observer)
}

fn check_held_headers(rt: &runtime::Runtime, peer: &mut TcpStream) {
    let (command, body) = read_message(peer);
    assert_eq!(command, "getheaders");
    assert_eq!(&body[..4], &70016i32.to_le_bytes());
    assert_eq!(&body[body.len() - 32..], &[0; 32]);
    assert!(!rt.authority.drained());
}

fn held_block_request(rt: &mut runtime::Runtime, peer: &mut TcpStream, expected_hash: [u8; 32]) {
    // Continue the actual admitted stream rather than waiting for another
    // handshake. Peeking preserves partial framing while the owner pumps work.
    peer.set_nonblocking(true).unwrap();
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        rt.step().unwrap();
        let mut first = [0];
        match peer.peek(&mut first) {
            Ok(0) => panic!("admitted peer closed before the next request"),
            Ok(_) => break,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(error) => panic!("owned loopback next request:{error}"),
        }
        assert!(
            Instant::now() < until,
            "sync worker never reused owned peer"
        );
        thread::sleep(Duration::from_millis(1));
    }
    peer.set_nonblocking(false).unwrap();
    let (command, body) = read_message(peer);
    assert_eq!(command, "getdata");
    assert_eq!(body.len(), 37);
    assert_eq!(&body[..5], &[1, 2, 0, 0, 0]);
    assert_eq!(body[5..], expected_hash);
    assert!(!rt.authority.drained());
}
fn release_valid_known_headers(peer: &mut TcpStream) {
    let mut body = vec![2];
    for line in include_str!("../../../tests/fixtures/mainnet-970893-970900.hex")
        .lines()
        .take(2)
    {
        body.extend(bytes(line));
        body.push(0);
    }
    send_message(peer, "headers", &body);
}
fn drain(rt: &mut runtime::Runtime) {
    let until = Instant::now() + Duration::from_secs(5);
    while !rt.authority.drained() {
        rt.step().unwrap();
        assert!(Instant::now() < until, "public acquisition did not drain");
        thread::sleep(Duration::from_millis(1));
    }
}
#[test]
fn lost_receive_reply_and_held_work_lock_unlock_stopping_keep_truthful_ownership() {
    let profile = crate::contextual::Profile::Mainnet;
    let s = Scratch::new();
    let mut rt = fixture_runtime(&s, profile, true);
    unlock(&mut rt, &s, profile);
    // Leave the configured observer connected and finish the automatic first
    // attempt before asserting the distinct, explicit synchronize command.
    let (initial_scan, _observer) = held_initial_headers(&mut rt, &s);
    drop(initial_scan);
    drain(&mut rt);
    let (w, a) = scope();
    let mut agent = authenticated(&mut rt, &s, AuthRole::Integration, true);
    let receive = format!(
        "{{\"wallet_id\":\"{w}\",\"account_id\":\"{a}\",\"request_key\":\"{}\"}}",
        "c7".repeat(32)
    );
    let before = sha256(&fs::read(s.path("w/wallet.oliv")).unwrap());
    agent.request("create_receive_request", &receive);
    // Drive the actual dispatch/output without reading its reply; then lose the
    // adapter. The stable snapshot change establishes durable admission.
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        rt.step().unwrap();
        if sha256(&fs::read(s.path("w/wallet.oliv")).unwrap()) != before {
            break;
        }
        assert!(Instant::now() < until);
    }
    drop(agent);
    for _ in 0..5 {
        rt.step().unwrap();
    }
    let published = sha256(&fs::read(s.path("w/wallet.oliv")).unwrap());
    let mut agent = authenticated(&mut rt, &s, AuthRole::Integration, true);
    agent.request("create_receive_request", &receive);
    let first = agent.receive(&mut rt);
    let v = operation(&first);
    let op = field(&v, "operation");
    assert_eq!(text(op, "kind"), "receive");
    let expected_script = include_str!("../../../tests/fixtures/credential-receive-paths-v1.tsv")
        .lines()
        .find(|r| r.starts_with("1\t3\t"))
        .unwrap()
        .split('\t')
        .nth(3)
        .unwrap();
    assert_eq!(text(op, "script_hex"), expected_script);
    assert_eq!(
        sha256(&fs::read(s.path("w/wallet.oliv")).unwrap()),
        published
    );
    agent.request("create_receive_request", &receive);
    assert_eq!(agent.receive(&mut rt), first);
    assert_eq!(
        sha256(&fs::read(s.path("w/wallet.oliv")).unwrap()),
        published
    );
    let before_sync = sha256(&fs::read(s.path("w/wallet.oliv")).unwrap());
    let synchronize = format!(
        "{{\"wallet_id\":\"{w}\",\"account_id\":\"{a}\",\"request_key\":\"{}\"}}",
        "c8".repeat(32)
    );
    agent.request("synchronize_account", &synchronize);
    // Lose this response after actual durable admission. No adapter remains
    // when the already retained operation reaches its real getheaders request.
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        rt.step().unwrap();
        if sha256(&fs::read(s.path("w/wallet.oliv")).unwrap()) != before_sync {
            break;
        }
        assert!(Instant::now() < until, "synchronization was not admitted");
    }
    drop(agent);
    for _ in 0..5 {
        rt.step().unwrap();
    }
    let mut peer = held_headers(&mut rt, &s);
    let held_snapshot = sha256(&fs::read(s.path("w/wallet.oliv")).unwrap());
    let mut agent = authenticated(&mut rt, &s, AuthRole::Integration, true);
    agent.request("synchronize_account", &synchronize);
    let resumed = agent.receive(&mut rt);
    let retained = operation(&resumed);
    assert_eq!(text(field(&retained, "operation"), "state"), "running");
    let retained_id = text(field(&retained, "operation"), "operation_id").to_owned();
    agent.request(
        "get_operation",
        &format!(
            "{{\"wallet_id\":\"{w}\",\"effect_kind\":\"synchronize_account\",\"request_key\":\"{}\"}}",
            "c8".repeat(32)
        ),
    );
    let lookup = operation(&agent.receive(&mut rt));
    assert_eq!(
        text(field(&lookup, "operation"), "operation_id"),
        retained_id
    );
    agent.request("synchronize_account", &synchronize);
    assert_eq!(agent.receive(&mut rt), resumed);
    assert_eq!(
        sha256(&fs::read(s.path("w/wallet.oliv")).unwrap()),
        held_snapshot,
        "same-key synchronization replay/lookup creates no new operation or publication"
    );
    let header_hash = sha256(&fs::read(s.path("headers")).unwrap());
    let mut owner = authenticated(&mut rt, &s, AuthRole::Owner, true);
    owner.request(
        "revoke_integration",
        &format!(
            "{{\"wallet_id\":\"{w}\",\"request_key\":\"{}\",\"integration_id\":\"{}\"}}",
            "da".repeat(32),
            "11".repeat(16)
        ),
    );
    let ack = owner.receive(&mut rt);
    assert!(
        std::str::from_utf8(&ack)
            .unwrap()
            .contains("\"resulting_revision\":\"2\"")
    );
    assert!(!rt.authority.drained());
    release_valid_known_headers(&mut peer);
    drop(peer);
    drain(&mut rt);
    assert_eq!(
        sha256(&fs::read(s.path("headers")).unwrap()),
        header_hash,
        "revoked origin cannot publish even valid known-header cursor advancement"
    );
    owner.request(
        "synchronize_account",
        &format!(
            "{{\"wallet_id\":\"{w}\",\"account_id\":\"{a}\",\"request_key\":\"{}\"}}",
            "c9".repeat(32)
        ),
    );
    let queued = owner.receive(&mut rt);
    assert_eq!(
        text(field(&operation(&queued), "operation"), "state"),
        "queued"
    );
    let mut peer = held_headers(&mut rt, &s);
    owner.request("lock", "{}");
    assert_eq!(owner.receive(&mut rt), expected_status(profile, "locked"));
    owner.expect_closed(&mut rt);
    assert!(!rt.authority.drained());
    let mut owner = authenticated(&mut rt, &s, AuthRole::Owner, false);
    owner.request(
        "unlock",
        &format!(
            "{{\"passphrase_hex\":\"{}\"}}",
            hex(b"olivine synthetic passphrase")
        ),
    );
    assert_eq!(
        owner.receive(&mut rt),
        expected_status(profile, "unlocking-validated")
    );
    owner.expect_closed(&mut rt);
    assert_eq!(
        rt.authority.phase(),
        crate::local_protocol::ProcessState::Unlocking
    );
    assert!(!rt.authority.drained());
    let mut refused = Peer::connect(&s, AuthRole::Integration);
    refused.send(format!("{{\"version\":1,\"type\":\"hello\",\"principal_id\":\"{}\",\"credential_generation\":\"2\",\"client_nonce\":\"{}\"}}","11".repeat(16),"65".repeat(32)).as_bytes());
    assert_eq!(
        refused.receive(&mut rt),
        b"{\"version\":1,\"type\":\"unavailable\"}"
    );
    refused.expect_closed(&mut rt);
    let mut owner = authenticated(&mut rt, &s, AuthRole::Owner, true);
    owner.request("shutdown", "{}");
    assert_eq!(owner.receive(&mut rt), expected_status(profile, "stopping"));
    owner.expect_closed(&mut rt);
    assert!(!rt.authority.drained());
    assert_eq!(sha256(&fs::read(s.path("headers")).unwrap()), header_hash);
    let wallet_hash = sha256(&fs::read(s.path("w/wallet.oliv")).unwrap());
    release_valid_known_headers(&mut peer);
    drop(peer);
    let until = Instant::now() + Duration::from_secs(5);
    while !rt.authority.drained() {
        rt.step().unwrap();
        assert!(
            Instant::now() < until,
            "public worker did not drain after owned peer release"
        );
        thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(sha256(&fs::read(s.path("headers")).unwrap()), header_hash);
    assert_eq!(
        sha256(&fs::read(s.path("w/wallet.oliv")).unwrap()),
        wallet_hash,
        "stopping drops valid old completion without wallet publication"
    );
    drop(rt);
    assert!(!s.path("w/owner.sock").exists());
}

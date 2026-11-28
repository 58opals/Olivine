use super::*;
use crate::block::ParsedTransaction;
use std::{io::Read, net::TcpListener};

const PROFILE: Profile = Profile::Chipnet;

fn receive(stream: &mut TcpStream) -> (String, Vec<u8>) {
    let frame = wire::read_header(stream, PROFILE, &mut (2 * 1024 * 1024)).unwrap();
    let payload = wire::read_control_payload(stream, &frame).unwrap();
    (frame.command().to_owned(), payload)
}

fn send(stream: &mut TcpStream, command: &str, payload: &[u8]) {
    wire::write_message(stream, PROFILE, command, payload).unwrap();
}

fn handshake(listener: &TcpListener) -> TcpStream {
    listener.set_nonblocking(true).unwrap();
    let mut stream = wait(|| match listener.accept() {
        Ok((stream, _)) => Some(stream),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => None,
        Err(error) => panic!("observer accept: {error}"),
    });
    stream.set_nonblocking(false).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let (command, version) = receive(&mut stream);
    assert_eq!(command, "version");
    assert_eq!(version[100], 1, "observer enables BCH transaction relay");
    let nonce = u64::from_le_bytes(version[72..80].try_into().unwrap());
    let mut version = wire::encode_version(!nonce, 0);
    version[4..12].copy_from_slice(&1u64.to_le_bytes());
    send(&mut stream, "version", &version);
    assert_eq!(receive(&mut stream), ("verack".into(), Vec::new()));
    send(&mut stream, "verack", &[]);
    stream
}

fn wait<T>(mut sample: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(value) = sample() {
            return value;
        }
        assert!(Instant::now() < deadline, "observer did not progress");
        thread::sleep(Duration::from_millis(5));
    }
}

fn entry_vector(entries: impl IntoIterator<Item = (u32, [u8; 32])>) -> Vec<u8> {
    let mut payload = vec![0];
    for (kind, hash) in entries {
        payload[0] += 1;
        payload.extend(kind.to_le_bytes());
        payload.extend(hash);
    }
    payload
}

fn fixture_transaction() -> Vec<u8> {
    let frame = include_str!("../../../tests/fixtures/chipnet-m4e-payment.tx-frame.hex");
    frame.trim().as_bytes().as_chunks::<2>().0[24..]
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn unreachable_diagnostic_only_describes_the_tcp_connect_failure() {
    let unreachable = AcquireError::Network(io::ErrorKind::NetworkUnreachable.into());
    let refused = AcquireError::Network(io::ErrorKind::ConnectionRefused.into());
    let status = Status::after_connection_failure(false, &unreachable);
    assert_eq!(status.as_str(), "offline");
    assert!(status.network_unreachable());
    assert!(!Status::after_connection_failure(true, &unreachable).network_unreachable());
    assert!(!Status::after_connection_failure(false, &refused).network_unreachable());
}

#[test]
fn complete_requested_transactions_survive_announcements_and_reconnect() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let monitor = Monitor::start(listener.local_addr().unwrap(), PROFILE).unwrap();
    let mut socket = handshake(&listener);
    wait(|| {
        let poll = monitor.poll();
        (poll.status == Status::Online).then(|| assert!(!poll.scan))
    });
    let payload = fixture_transaction();
    let expected_hash = sha256d(&payload);
    let announcement = entry_vector([(MSG_TX, expected_hash), (MSG_TX, expected_hash)]);
    send(&mut socket, "inv", &announcement);
    assert_eq!(
        receive(&mut socket),
        ("getdata".into(), entry_vector([(MSG_TX, expected_hash)]))
    );
    assert!(monitor.poll().transaction.is_none());

    let mut incorrect = payload.clone();
    incorrect.push(0);
    send(&mut socket, "tx", &incorrect);
    send(&mut socket, "ping", &[1; 8]);
    assert_eq!(receive(&mut socket), ("pong".into(), vec![1; 8]));
    assert!(monitor.poll().transaction.is_none());
    assert!(matches!(
        ParsedTransaction::parse(&incorrect, 32_768),
        Err(block::Error::TrailingData)
    ));

    let received_at = Instant::now();
    send(&mut socket, "tx", &payload);
    let received = wait(|| monitor.poll().transaction);
    assert!(received_at.elapsed() < Duration::from_secs(2));
    let transaction = ParsedTransaction::parse(&received, 32_768).unwrap();
    assert_eq!(transaction.txid(), expected_hash);
    assert_eq!(transaction.outputs()[0].amount_sat, 1700);
    send(&mut socket, "tx", &payload);
    send(&mut socket, "inv", &announcement);
    let blocks = entry_vector([(MSG_BLOCK, [4; 32]), (MSG_BLOCK, [5; 32])]);
    send(&mut socket, "inv", &blocks);
    send(&mut socket, "ping", &[2; 8]);
    assert_eq!(receive(&mut socket), ("pong".into(), vec![2; 8]));
    let next = monitor.poll();
    assert!(next.scan);
    assert!(next.transaction.is_none());
    assert!(!monitor.poll().scan);
    drop(socket);
    wait(|| {
        let poll = monitor.poll();
        matches!(poll.status, Status::Offline { .. }).then(|| {
            assert!(poll.gap);
            assert!(!poll.status.network_unreachable());
        })
    });
    let mut socket = handshake(&listener);
    wait(|| {
        let poll = monitor.poll();
        poll.scan.then(|| assert_eq!(poll.status, Status::Online))
    });
    drop(monitor);
    assert_eq!(socket.read(&mut [0u8]).unwrap(), 0);
}

#[test]
fn observer_caps_requests_and_queued_transactions_and_reports_both_gaps() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let monitor = Monitor::start(listener.local_addr().unwrap(), PROFILE).unwrap();
    let mut socket = handshake(&listener);
    let transactions: Vec<_> = (0..20).map(|id| vec![id; 64]).collect();
    let announcement = entry_vector(
        transactions
            .iter()
            .map(|payload| (MSG_TX, sha256d(payload))),
    );
    send(&mut socket, "inv", &announcement);
    assert_eq!(
        receive(&mut socket),
        (
            "getdata".into(),
            entry_vector(
                transactions[..16]
                    .iter()
                    .map(|payload| (MSG_TX, sha256d(payload)))
            )
        )
    );
    assert!(monitor.poll().gap, "overfull request set leaves a gap");
    assert!(!monitor.poll().gap);
    for payload in &transactions[..16] {
        send(&mut socket, "tx", payload);
    }
    send(&mut socket, "ping", &[3; 8]);
    assert_eq!(receive(&mut socket), ("pong".into(), vec![3; 8]));
    let poll = monitor.poll();
    assert!(poll.gap, "full handoff queue leaves a separate gap");
    assert_eq!(
        poll.transaction.as_deref(),
        Some(transactions[0].as_slice())
    );
    for expected in &transactions[1..8] {
        assert_eq!(&monitor.poll().transaction.unwrap(), expected);
    }
    assert!(monitor.poll().transaction.is_none());
}

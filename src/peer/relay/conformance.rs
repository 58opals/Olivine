//! Exact independent framing plus concrete loopback. Injected syscall results
//! qualify the sticky accounting kernel, not actual OS scheduling or egress.
use super::*;
use crate::json::{self, Limits, Value};
use std::{
    io::Read,
    net::{TcpListener, TcpStream},
    time::Duration,
};

fn field<'a>(v: &'a Value, name: &str) -> &'a Value {
    let Value::Object(fields) = v else {
        panic!("object")
    };
    &fields.iter().find(|(key, _)| key == name).unwrap().1
}
fn text<'a>(v: &'a Value, name: &str) -> &'a str {
    let Value::String(value) = field(v, name) else {
        panic!("string")
    };
    value
}
fn bytes(value: &str) -> Vec<u8> {
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|b| u8::from_str_radix(std::str::from_utf8(b).unwrap(), 16).unwrap())
        .collect()
}
fn pair(profile: Profile, payload: &[u8]) -> (Sender, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (remote, _) = listener.accept().unwrap();
    remote
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let connection = Connection {
        stream,
        peer: listener.local_addr().unwrap(),
        profile,
        deadline: Instant::now() + Duration::from_secs(3),
        remaining_received: 4096,
    };
    (
        connection
            .into_relay(TxFrame::new(profile, payload).unwrap())
            .unwrap(),
        remote,
    )
}

#[test]
fn all_six_independent_frames_match_exactly_and_conversion_emits_nothing() {
    let data = json::parse(
        include_bytes!("../../../tests/fixtures/relay-tx-frames-v1.json"),
        Limits::SNAPSHOT,
    )
    .unwrap();
    let Value::Array(rows) = field(&data, "cases") else {
        panic!("cases")
    };
    assert_eq!(rows.len(), 6);
    for row in rows {
        let profile = if text(row, "id").starts_with("mainnet") {
            Profile::Mainnet
        } else {
            Profile::Chipnet
        };
        let payload = bytes(text(row, "payload_hex"));
        let expected = bytes(text(row, "frame_hex"));
        let frame = TxFrame::new(profile, &payload).unwrap();
        assert_eq!(frame.bytes, expected, "{}", text(row, "id"));
        assert!(
            frame
                .identity()
                .matches(profile, sha256(&payload), payload.len())
        );
        assert!(
            !frame
                .identity()
                .matches(profile, sha256(&payload), expected.len())
        );
        let (mut sender, mut remote) = pair(profile, &payload);
        remote.set_nonblocking(true).unwrap();
        assert_eq!(
            remote.read(&mut [0u8; 1]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        remote.set_nonblocking(false).unwrap();
        let mut complete = false;
        for _ in 0..1_000 {
            match sender.write_once() {
                Step::Waiting | Step::Progress => std::thread::yield_now(),
                Step::Ended(TransportOutcome::LocalWriteComplete, Some(_)) => {
                    complete = true;
                    break;
                }
                Step::Ended(other, _) => panic!("unexpected {other:?}"),
            }
        }
        assert!(complete);
        let mut actual = Vec::new();
        remote.read_to_end(&mut actual).unwrap();
        assert_eq!(actual, expected);
        assert!(matches!(
            sender.write_once(),
            Step::Ended(TransportOutcome::LocalWriteComplete, None)
        ));
    }
    assert!(matches!(
        TxFrame::new(Profile::Mainnet, &[]),
        Err(AcquireError::Protocol(_))
    ));
    assert!(matches!(
        TxFrame::new(Profile::Mainnet, &vec![0; MAX_PAYLOAD_BYTES + 1]),
        Err(AcquireError::Protocol(_))
    ));
}

#[test]
fn completed_transaction_keeps_its_socket_until_the_matching_pong() {
    let profile = Profile::Chipnet;
    let body = [0x51; 100];
    let (mut sender, mut remote) = pair(profile, &body);
    let connection = loop {
        match sender.write_once() {
            Step::Waiting | Step::Progress => std::thread::yield_now(),
            Step::Ended(TransportOutcome::LocalWriteComplete, Some(connection)) => {
                break connection;
            }
            Step::Ended(other, _) => panic!("unexpected {other:?}"),
        }
    };
    drop(sender);
    let worker = std::thread::spawn(move || connection.finish_transaction_delivery());
    let mut budget = 4096;
    let mut read = |remote: &mut TcpStream, command: &str| {
        let header = wire::read_header(remote, profile, &mut budget).unwrap();
        assert_eq!(header.command(), command);
        wire::read_control_payload(remote, &header).unwrap()
    };
    assert_eq!(read(&mut remote, "tx"), body);
    let nonce = read(&mut remote, "ping");
    assert_eq!(nonce.len(), 8);
    let mut unrelated = nonce.clone();
    unrelated[0] ^= 1;
    wire::write_message(&mut remote, profile, "pong", &unrelated).unwrap();
    wire::write_message(&mut remote, profile, "ping", &unrelated).unwrap();
    assert_eq!(read(&mut remote, "pong"), unrelated);
    wire::write_message(&mut remote, profile, "pong", &nonce).unwrap();
    let _connection = worker.join().unwrap().unwrap();
    assert_eq!(remote.read(&mut [0; 1]).unwrap(), 0);
}

#[test]
fn sticky_positive_prefix_survives_late_error_deadline_and_disarm() {
    for prefix in [1usize, 24, 25] {
        let (mut sender, _remote) = pair(Profile::Mainnet, &[0x51; 100]);
        assert!(matches!(sender.record_result(Ok(prefix)), Step::Progress));
        assert!(sender.has_emitted());
        assert!(matches!(
            sender.record_result(Err(io::ErrorKind::BrokenPipe.into())),
            Step::Ended(TransportOutcome::TransportError, None)
        ));
        assert_eq!(sender.disarm(), TransportOutcome::TransportError);
    }
    let (mut partial, _remote) = pair(Profile::Chipnet, &[0x51; 100]);
    partial.deadline = Instant::now() - Duration::from_secs(1);
    assert!(matches!(
        partial.record_result(Ok(1)),
        Step::Ended(TransportOutcome::TransportError, None)
    ));
    assert!(partial.has_emitted());
    let (mut full, _remote) = pair(Profile::Chipnet, &[0x51; 100]);
    full.deadline = Instant::now() - Duration::from_secs(1);
    let length = full.frame.bytes.len();
    assert!(matches!(
        full.record_result(Ok(length)),
        Step::Ended(TransportOutcome::LocalWriteComplete, Some(_))
    ));
    assert_eq!(full.disarm(), TransportOutcome::LocalWriteComplete);
}

#[test]
fn zero_progress_waits_keep_cursor_and_deadline_then_close_without_handoff() {
    let (mut sender, mut remote) = pair(Profile::Mainnet, &[0x51; 100]);
    let deadline = sender.deadline;
    for kind in [io::ErrorKind::WouldBlock, io::ErrorKind::Interrupted] {
        assert!(matches!(
            sender.record_result(Err(kind.into())),
            Step::Waiting
        ));
        assert!(!sender.has_emitted());
        assert_eq!(sender.deadline, deadline);
    }
    sender.deadline = Instant::now() - Duration::from_secs(1);
    assert!(matches!(
        sender.write_once(),
        Step::Ended(TransportOutcome::NoHandoffProven, None)
    ));
    assert_eq!(sender.disarm(), TransportOutcome::NoHandoffProven);
    assert_eq!(remote.read(&mut [0u8; 1]).unwrap(), 0);
}

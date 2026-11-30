//! Real nonblocking Unix pairs plus production-used fixed-Instant/IO kernels.
//! Byte completion conveys no authentication or protected-write authorization.
use super::super::conformance as oracle;
use super::*;
use std::{collections::VecDeque, thread};

enum ReadStep {
    Bytes(Vec<u8>),
    Error(io::ErrorKind),
    Eof,
}
struct Reader {
    steps: VecDeque<ReadStep>,
    calls: usize,
    requested: Vec<usize>,
}
impl Reader {
    fn new(steps: Vec<ReadStep>) -> Self {
        Self {
            steps: steps.into(),
            calls: 0,
            requested: Vec::new(),
        }
    }
}
impl Read for Reader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        self.calls += 1;
        self.requested.push(out.len());
        match self.steps.pop_front().unwrap_or(ReadStep::Eof) {
            ReadStep::Bytes(b) => {
                let n = b.len().min(out.len());
                out[..n].copy_from_slice(&b[..n]);
                if n < b.len() {
                    self.steps.push_front(ReadStep::Bytes(b[n..].to_vec()));
                }
                Ok(n)
            }
            ReadStep::Error(e) => Err(io::Error::from(e)),
            ReadStep::Eof => Ok(0),
        }
    }
}
struct Writer {
    steps: VecDeque<std::result::Result<usize, io::ErrorKind>>,
    bytes: Vec<u8>,
    calls: usize,
    requested: Vec<usize>,
}
impl Writer {
    fn new(steps: Vec<std::result::Result<usize, io::ErrorKind>>) -> Self {
        Self {
            steps: steps.into(),
            bytes: Vec::new(),
            calls: 0,
            requested: Vec::new(),
        }
    }
}
impl Write for Writer {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.calls += 1;
        self.requested.push(b.len());
        match self.steps.pop_front().unwrap_or(Ok(usize::MAX)) {
            Ok(n) => {
                let n = n.min(b.len());
                self.bytes.extend_from_slice(&b[..n]);
                Ok(n)
            }
            Err(e) => Err(io::Error::from(e)),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
fn ready() -> Vec<u8> {
    let data = oracle::fixture("auth");
    oracle::text_field(
        oracle::case(&data, "valid", "1-integration-unlocked-ready"),
        "json",
    )
    .as_bytes()
    .to_vec()
}
fn framing(base: Instant, phase: &str) -> Framing {
    let mut f = Framing::new_at(base, AUTH_TIMEOUT).unwrap();
    if phase == "application" {
        f.switch_to_application_at(base).unwrap();
    }
    f
}
fn framed(b: &[u8]) -> Vec<u8> {
    let mut v = (b.len() as u32).to_be_bytes().to_vec();
    v.extend(b);
    v
}
fn read_class(result: std::result::Result<ReadStatus, StreamError>) -> &'static str {
    match result {
        Ok(ReadStatus::Pending) => "Pending",
        Ok(ReadStatus::Frame(_)) => "Frame",
        Ok(ReadStatus::Closed) => "Closed",
        Err(StreamError::Timeout) => "timeout",
        Err(StreamError::Truncated) => "truncated",
        Err(StreamError::InvalidLength) => "invalid-length",
        Err(StreamError::Io(_)) => "io-error",
        _ => panic!("unexpected read class"),
    }
}
fn write_class(result: std::result::Result<WriteStatus, StreamError>) -> &'static str {
    match result {
        Ok(WriteStatus::Pending { .. }) => "Pending",
        Ok(WriteStatus::Complete) => "Complete",
        Err(StreamError::Timeout) => "timeout",
        Err(StreamError::Io(_)) => "io-error",
        _ => panic!("unexpected write class"),
    }
}
fn assert_poison(f: &mut Framing, at: Instant) {
    let mut r = Reader::new(vec![]);
    assert!(matches!(
        f.poll_read_with(&mut r, at, || at),
        Err(StreamError::Poisoned)
    ));
    assert_eq!(r.calls, 0);
}
#[test]
fn frozen_prefix_eof_retry_and_allocation_boundaries_use_one_io_per_poll() {
    let data = oracle::fixture("stream");
    let base = Instant::now();
    let rows = oracle::array(oracle::field(&data, "cases"));
    let mut lengths = 0;
    for row in rows
        .iter()
        .filter(|r| oracle::text_field(r, "event") == "read-prefix")
    {
        let mut f = framing(base, oracle::text_field(row, "phase"));
        let prefix = oracle::bytes(oracle::text_field(row, "prefix_hex"));
        let mut r = Reader::new(vec![ReadStep::Bytes(prefix)]);
        let result = f.poll_read_with(&mut r, base, || base);
        let n = oracle::number(row, "advertised") as usize;
        assert_eq!(r.calls, 1);
        assert_eq!(r.requested, vec![4]);
        if oracle::text_field(row, "outcome") == "body-pending" {
            assert!(matches!(result, Ok(ReadStatus::Pending)));
            let Input::Body { frame, used, .. } = &f.input else {
                panic!("accepted length allocates only its bounded body")
            };
            assert_eq!(frame.as_bytes().len(), n);
            assert_eq!(*used, 0);
        } else {
            assert!(matches!(result, Err(StreamError::InvalidLength)));
            assert_poison(&mut f, base);
        }
        lengths += 1;
    }
    assert_eq!(lengths, 14);
    // The frozen single-byte recipe deterministically crosses every body
    // offset, rather than relying on socket buffering to produce short reads.
    let payload = ready();
    let raw = framed(&payload);
    let mut f = framing(base, "application");
    let mut reader = Reader::new(
        raw.iter()
            .map(|byte| ReadStep::Bytes(vec![*byte]))
            .collect(),
    );
    for i in 0..raw.len() {
        let calls = reader.calls;
        let result = f.poll_read_with(&mut reader, base, || base);
        assert_eq!(reader.calls - calls, 1);
        assert_eq!(
            *reader.requested.last().unwrap(),
            if i < 4 { 4 - i } else { raw.len() - i }
        );
        if i + 1 == raw.len() {
            let ReadStatus::Frame(frame) = result.unwrap() else {
                panic!("completed single-byte frame")
            };
            assert_eq!(frame.as_bytes(), payload);
        } else {
            assert!(matches!(result, Ok(ReadStatus::Pending)));
        }
    }
    assert_eq!(reader.calls, raw.len());
    assert!(f.input.is_empty());
    assert_eq!(
        oracle::text_field(
            oracle::case(&data, "cases", "fragmented-single-byte"),
            "outcome"
        ),
        "Frame"
    );
    for phase in ["authentication", "application"] {
        for (label, steps, expected) in [
            ("boundary-eof", vec![ReadStep::Eof], "Closed"),
            (
                "partial-prefix-eof",
                vec![ReadStep::Bytes(vec![0, 0]), ReadStep::Eof],
                "truncated",
            ),
            (
                "partial-body-eof",
                vec![
                    ReadStep::Bytes((ready().len() as u32).to_be_bytes().to_vec()),
                    ReadStep::Bytes(vec![b'{']),
                    ReadStep::Eof,
                ],
                "truncated",
            ),
            (
                "interrupted",
                vec![ReadStep::Error(io::ErrorKind::Interrupted)],
                "Pending",
            ),
            (
                "wouldblock",
                vec![ReadStep::Error(io::ErrorKind::WouldBlock)],
                "Pending",
            ),
            (
                "io-failure",
                vec![ReadStep::Error(io::ErrorKind::ConnectionReset)],
                "io-error",
            ),
        ] {
            let row = oracle::case(&data, "cases", &format!("{phase}-{label}"));
            assert_eq!(oracle::text_field(row, "outcome"), expected);
            let mut f = framing(base, phase);
            let calls = steps.len();
            let mut r = Reader::new(steps);
            for i in 0..calls {
                let before = r.calls;
                let got = read_class(f.poll_read_with(&mut r, base, || base));
                assert_eq!(r.calls - before, 1);
                if i + 1 == calls {
                    assert_eq!(got, expected);
                } else {
                    assert_eq!(got, "Pending");
                }
            }
            if expected == "Closed" {
                assert_eq!(
                    read_class(f.poll_read_with(&mut r, base, || base)),
                    "Closed"
                );
                assert_eq!(r.calls, calls);
                assert!(matches!(
                    f.start_write_with(
                        &mut Writer::new(vec![]),
                        Frame::new(ready()).unwrap(),
                        base,
                        || base
                    ),
                    Err(StreamError::Closed)
                ));
            } else if expected != "Pending" {
                assert_poison(&mut f, base);
            }
        }
    }
}
#[test]
fn in_process_pair_shares_its_thirty_second_authentication_deadline() {
    let (unix, _peer) = UnixStream::pair().unwrap();
    let unix_started = Instant::now();
    let unix = FramedStream::accepted_at(unix, unix_started).unwrap();
    assert_eq!(unix.auth_deadline(), unix_started + Duration::from_secs(5));

    let before = Instant::now();
    let (mut client, mut server) = FramedStream::in_process_pair().unwrap();
    let after = Instant::now();
    let timeout = Duration::from_secs(30);
    let deadline = client.auth_deadline();
    assert!((before + timeout..=after + timeout).contains(&deadline));
    assert_eq!(server.auth_deadline(), deadline);

    // A prefix started late in authentication cannot move either cutoff.
    let near_deadline = deadline - Duration::from_nanos(1);
    assert_eq!(
        client
            .framing
            .start_write_with(
                &mut client.stream,
                Frame::new(ready()).unwrap(),
                near_deadline,
                || near_deadline,
            )
            .unwrap(),
        WriteStatus::Pending { started: true },
    );
    assert!(matches!(
        server
            .framing
            .poll_read_with(&mut server.stream, near_deadline, || near_deadline),
        Ok(ReadStatus::Pending),
    ));
    assert!(matches!(
        client
            .framing
            .poll_write_with(&mut client.stream, deadline, || deadline),
        Err(StreamError::Timeout),
    ));
    assert!(matches!(
        server
            .framing
            .poll_read_with(&mut server.stream, deadline, || deadline),
        Err(StreamError::Timeout),
    ));
}

#[test]
fn original_auth_deadline_includes_idle_partial_frames_and_phase_switch() {
    let data = oracle::fixture("stream");
    let base = Instant::now();
    let mut checked = 0;
    for row in oracle::array(oracle::field(&data, "cases"))
        .iter()
        .filter(|r| {
            oracle::text_field(r, "phase") == "authentication"
                && ["idle-read", "finish-read", "finish-write", "switch"]
                    .contains(&oracle::text_field(r, "event"))
        })
    {
        let at = base + Duration::from_nanos(oracle::number(row, "elapsed_ns"));
        let mut f = framing(base, "authentication");
        let payload = ready();
        let got = match oracle::text_field(row, "event") {
            "idle-read" => read_class(f.poll_read_with(
                &mut Reader::new(vec![ReadStep::Error(io::ErrorKind::WouldBlock)]),
                at,
                || at,
            )),
            "finish-read" => {
                let mut r = Reader::new(vec![ReadStep::Bytes(framed(&payload))]);
                assert_eq!(
                    read_class(f.poll_read_with(&mut r, base, || base)),
                    "Pending"
                );
                read_class(f.poll_read_with(&mut r, at, || at))
            }
            "finish-write" => {
                let mut w = Writer::new(vec![]);
                assert_eq!(
                    f.start_write_with(&mut w, Frame::new(payload).unwrap(), base, || base)
                        .unwrap(),
                    WriteStatus::Pending { started: true }
                );
                write_class(f.poll_write_with(&mut w, at, || at))
            }
            "switch" => match f.switch_to_application_at(at) {
                Ok(()) => "ok",
                Err(StreamError::Timeout) => "timeout",
                _ => panic!("switch"),
            },
            _ => unreachable!(),
        };
        assert_eq!(
            got,
            oracle::text_field(row, "outcome"),
            "{}",
            oracle::text_field(row, "id")
        );
        if got == "timeout" {
            assert_poison(&mut f, at);
        }
        checked += 1;
    }
    assert_eq!(checked, 12);
    let mut f = framing(base, "authentication");
    let payload = ready();
    let raw = framed(&payload);
    let mut r = Reader::new(vec![
        ReadStep::Bytes(raw[..1].to_vec()),
        ReadStep::Error(io::ErrorKind::Interrupted),
        ReadStep::Error(io::ErrorKind::WouldBlock),
        ReadStep::Bytes(raw[1..4].to_vec()),
        ReadStep::Bytes(payload),
    ]);
    for n in [0, 2, 4] {
        let t = base + Duration::from_secs(n);
        assert_eq!(read_class(f.poll_read_with(&mut r, t, || t)), "Pending");
    }
    let t = base + Duration::from_millis(4900);
    assert_eq!(read_class(f.poll_read_with(&mut r, t, || t)), "Pending");
    let t = base + Duration::from_secs(5);
    assert_eq!(
        read_class(f.poll_read_with(&mut r, t, || t)),
        oracle::text_field(
            oracle::case(&data, "cases", "auth-no-progress-no-renewal"),
            "outcome"
        )
    );
    assert_eq!(r.calls, 4);
}
#[test]
fn normal_deadlines_begin_at_first_prefix_or_write_attempt_and_never_renew() {
    let data = oracle::fixture("stream");
    let base = Instant::now();
    let payload = ready();
    let mut idle = framing(base, "application");
    let mut blocked = Reader::new(vec![ReadStep::Error(io::ErrorKind::WouldBlock)]);
    let t = base + Duration::from_secs(100);
    assert_eq!(
        read_class(idle.poll_read_with(&mut blocked, t, || t)),
        "Pending"
    );
    assert!(matches!(
        idle.input,
        Input::Prefix {
            used: 0,
            deadline: None,
            ..
        }
    ));
    let mut r = Reader::new(vec![ReadStep::Bytes(vec![0])]);
    let after = base + Duration::from_secs(130);
    assert_eq!(
        read_class(idle.poll_read_with(&mut r, t, || after)),
        oracle::text_field(
            oracle::case(&data, "cases", "first-prefix-after-sample-exact-deadline"),
            "outcome"
        )
    );
    let mut checked = 0;
    for row in oracle::array(oracle::field(&data, "cases"))
        .iter()
        .filter(|r| {
            oracle::text_field(r, "phase") == "application"
                && ["finish-read", "finish-write"].contains(&oracle::text_field(r, "event"))
        })
    {
        let mut f = framing(base, "application");
        let at = base + Duration::from_nanos(oracle::number(row, "elapsed_since_start_ns"));
        let got = if oracle::text_field(row, "event") == "finish-read" {
            let mut r = Reader::new(vec![ReadStep::Bytes(framed(&payload))]);
            assert_eq!(
                read_class(f.poll_read_with(&mut r, base, || base)),
                "Pending"
            );
            read_class(f.poll_read_with(&mut r, at, || at))
        } else {
            let mut w = Writer::new(vec![Err(io::ErrorKind::WouldBlock)]);
            assert_eq!(
                f.start_write_with(&mut w, Frame::new(payload.clone()).unwrap(), base, || base)
                    .unwrap(),
                WriteStatus::Pending { started: false }
            );
            let t = base + Duration::from_secs(10);
            assert_eq!(
                f.poll_write_with(&mut w, t, || t).unwrap(),
                WriteStatus::Pending { started: true }
            );
            write_class(f.poll_write_with(&mut w, at, || at))
        };
        assert_eq!(got, oracle::text_field(row, "outcome"));
        checked += 1;
    }
    assert_eq!(checked, 6);
    for write in [false, true] {
        let mut f = framing(base, "application");
        let t10 = base + Duration::from_secs(10);
        let t20 = base + Duration::from_secs(20);
        let t29 = base + Duration::from_secs(29);
        let t30 = base + Duration::from_secs(30);
        if write {
            let mut w = Writer::new(vec![
                Ok(1),
                Err(io::ErrorKind::Interrupted),
                Err(io::ErrorKind::WouldBlock),
                Ok(3),
            ]);
            assert!(matches!(
                f.start_write_with(&mut w, Frame::new(payload.clone()).unwrap(), base, || base),
                Ok(WriteStatus::Pending { started: true })
            ));
            for t in [t10, t20, t29] {
                assert_eq!(
                    f.poll_write_with(&mut w, t, || t).unwrap(),
                    WriteStatus::Pending { started: true }
                );
            }
            assert_eq!(
                write_class(f.poll_write_with(&mut w, t30, || t30)),
                "timeout"
            );
            assert_eq!(w.calls, 4);
        } else {
            let raw = framed(&payload);
            let mut r = Reader::new(vec![
                ReadStep::Bytes(raw[..1].to_vec()),
                ReadStep::Error(io::ErrorKind::Interrupted),
                ReadStep::Error(io::ErrorKind::WouldBlock),
                ReadStep::Bytes(raw[1..4].to_vec()),
                ReadStep::Bytes(payload.clone()),
            ]);
            for t in [base, t10, t20, t29] {
                assert_eq!(read_class(f.poll_read_with(&mut r, t, || t)), "Pending");
            }
            assert_eq!(read_class(f.poll_read_with(&mut r, t30, || t30)), "timeout");
            assert_eq!(r.calls, 4);
        }
        let mut f = framing(base, "application");
        if write {
            let mut w = Writer::new(vec![]);
            f.start_write_with(&mut w, Frame::new(payload.clone()).unwrap(), base, || base)
                .unwrap();
            assert_eq!(
                write_class(f.poll_write_with(&mut w, t29, || t30)),
                "timeout"
            );
            assert_eq!(
                w.bytes,
                framed(&payload),
                "timeout cannot claim bytes were not sent"
            );
        } else {
            let mut r = Reader::new(vec![ReadStep::Bytes(framed(&payload))]);
            f.poll_read_with(&mut r, base, || base).unwrap();
            assert_eq!(read_class(f.poll_read_with(&mut r, t29, || t30)), "timeout");
        }
        assert_poison(&mut f, t30);
    }
}
#[test]
fn writer_progress_busy_and_phase_errors_preserve_the_original_pending_frame() {
    let data = oracle::fixture("stream");
    let base = Instant::now();
    let payload = ready();
    let mut f = framing(base, "application");
    let mut w = Writer::new(vec![
        Err(io::ErrorKind::WouldBlock),
        Err(io::ErrorKind::Interrupted),
        Ok(1),
        Err(io::ErrorKind::WouldBlock),
        Ok(3),
        Ok(1),
        Err(io::ErrorKind::WouldBlock),
    ]);
    assert_eq!(
        f.start_write_with(&mut w, Frame::new(payload.clone()).unwrap(), base, || base)
            .unwrap(),
        WriteStatus::Pending { started: false }
    );
    assert_eq!(
        f.poll_write_with(&mut w, base, || base).unwrap(),
        WriteStatus::Pending { started: false }
    );
    assert_eq!(
        f.poll_write_with(&mut w, base, || base).unwrap(),
        WriteStatus::Pending { started: true }
    );
    let calls = w.calls;
    assert!(matches!(
        f.start_write_with(
            &mut w,
            Frame::new(b"replacement".to_vec()).unwrap(),
            base,
            || base
        ),
        Err(StreamError::Busy)
    ));
    assert_eq!(w.calls, calls);
    assert_eq!(f.output.as_ref().unwrap().frame.as_bytes(), payload);
    assert_eq!(
        f.poll_write_with(&mut w, base, || base).unwrap(),
        WriteStatus::Pending { started: true }
    );
    assert!(Frame::new(vec![]).is_err());
    assert!(Frame::new(vec![0; 262145]).is_err());
    assert_eq!(f.output.as_ref().unwrap().frame.as_bytes(), payload);
    // Finish the prefix, then accept one body byte, then WouldBlock. The
    // eventual resume must start at the exact remaining body position.
    for expected_bytes in [4, 5, 5] {
        let before = w.calls;
        assert_eq!(
            f.poll_write_with(&mut w, base, || base).unwrap(),
            WriteStatus::Pending { started: true }
        );
        assert_eq!(w.calls - before, 1);
        assert_eq!(w.bytes.len(), expected_bytes);
    }
    let before = w.calls;
    assert_eq!(
        f.poll_write_with(&mut w, base, || base).unwrap(),
        WriteStatus::Complete
    );
    assert_eq!(w.calls - before, 1);
    assert!(f.output.is_none());
    assert_eq!(w.bytes, framed(&payload));
    assert_eq!(
        w.requested,
        vec![
            4,
            4,
            4,
            3,
            3,
            payload.len(),
            payload.len() - 1,
            payload.len() - 1
        ]
    );
    assert!(oracle::boolean(
        oracle::case(&data, "cases", "write-body-progress"),
        "started"
    ));
    for prior in [0, 1] {
        let mut f = framing(base, "application");
        let mut w = Writer::new(if prior == 0 {
            vec![Ok(0)]
        } else {
            vec![Ok(1), Ok(0)]
        });
        let result =
            f.start_write_with(&mut w, Frame::new(payload.clone()).unwrap(), base, || base);
        if prior == 1 {
            assert!(result.is_ok());
            assert!(
                matches!(f.poll_write_with(&mut w,base,||base),Err(StreamError::Io(ref e))if e.kind()==io::ErrorKind::WriteZero)
            );
        } else {
            assert!(
                matches!(result,Err(StreamError::Io(ref e))if e.kind()==io::ErrorKind::WriteZero)
            );
        }
        assert_eq!(w.bytes.len(), prior);
        assert_poison(&mut f, base);
    }
    let mut f = framing(base, "authentication");
    let mut w = Writer::new(vec![]);
    assert!(matches!(
        f.start_write_with(&mut w, Frame::new(vec![0; 4097]).unwrap(), base, || base),
        Err(StreamError::InvalidLength)
    ));
    assert_eq!(w.calls, 0);
    assert!(f.health == Health::Open);
    for pending_output in [false, true] {
        let mut f = framing(base, "authentication");
        if pending_output {
            f.start_write_with(
                &mut Writer::new(vec![Err(io::ErrorKind::WouldBlock)]),
                Frame::new(payload.clone()).unwrap(),
                base,
                || base,
            )
            .unwrap();
        } else {
            f.poll_read_with(
                &mut Reader::new(vec![ReadStep::Bytes(vec![0])]),
                base,
                || base,
            )
            .unwrap();
        }
        assert!(matches!(
            f.switch_to_application_at(base),
            Err(StreamError::InvalidPhase)
        ));
        assert!(f.phase == Phase::Authentication);
        assert!(f.health == Health::Open);
        assert_eq!(f.output.is_some(), pending_output);
        assert_eq!(f.input.is_empty(), pending_output);
    }
    assert!(
        format!(
            "{:?}",
            Frame::new(b"SECRET-PUBLIC-FIXTURE".to_vec()).unwrap()
        )
        .len()
            < 64
    );
    assert_eq!(
        oracle::text_field(
            oracle::case(&data, "cases", "write-second-start-busy"),
            "outcome"
        ),
        "Busy"
    );
}
fn next_frame(stream: &mut FramedStream) -> Frame {
    let end = Instant::now() + Duration::from_secs(2);
    loop {
        match stream.poll_read().unwrap() {
            ReadStatus::Frame(frame) => return frame,
            ReadStatus::Pending => {
                assert!(Instant::now() < end);
                thread::yield_now();
            }
            ReadStatus::Closed => panic!("early EOF"),
        }
    }
}
#[test]
fn public_owned_unix_pairs_keep_fragmented_coalesced_and_maximum_frames_separate() {
    let auth = oracle::fixture("auth");
    let ready = oracle::bytes(oracle::text_field(
        oracle::case(&auth, "valid", "1-integration-unlocked-ready"),
        "frame_hex",
    ));
    let unavailable = oracle::bytes(oracle::text_field(
        oracle::case(&auth, "valid", "1-integration-unlocked-unavailable"),
        "frame_hex",
    ));
    let (left, mut peer) = UnixStream::pair().unwrap();
    let mut stream = FramedStream::new(left).unwrap();
    for b in &ready[..3] {
        peer.write_all(&[*b]).unwrap();
        assert!(matches!(stream.poll_read().unwrap(), ReadStatus::Pending));
    }
    peer.write_all(&ready[3..]).unwrap();
    assert_eq!(next_frame(&mut stream).as_bytes(), &ready[4..]);
    let mut both = ready.clone();
    both.extend(&unavailable);
    peer.write_all(&both).unwrap();
    assert_eq!(next_frame(&mut stream).as_bytes(), &ready[4..]);
    assert_eq!(next_frame(&mut stream).as_bytes(), &unavailable[4..]);
    stream.switch_to_application_frames().unwrap();
    let payload = vec![0xa5; 262144];
    let expected = payload.clone();
    let sending = thread::spawn(move || {
        peer.write_all(&(payload.len() as u32).to_be_bytes())
            .unwrap();
        peer.write_all(&payload).unwrap();
        peer
    });
    assert_eq!(next_frame(&mut stream).as_bytes(), expected);
    let mut peer = sending.join().unwrap();
    let expected = framed(&expected);
    let receiving = thread::spawn(move || {
        let mut b = vec![0; expected.len()];
        peer.read_exact(&mut b).unwrap();
        assert_eq!(b, expected);
    });
    let mut status = stream
        .start_write(Frame::new(vec![0xa5; 262144]).unwrap())
        .unwrap();
    let end = Instant::now() + Duration::from_secs(2);
    while matches!(status, WriteStatus::Pending { .. }) {
        assert!(Instant::now() < end);
        status = stream.poll_write().unwrap();
        thread::yield_now();
    }
    receiving.join().unwrap();
    let end = Instant::now() + Duration::from_secs(2);
    loop {
        match stream.poll_read().unwrap() {
            ReadStatus::Closed => break,
            ReadStatus::Pending => {
                assert!(Instant::now() < end);
                thread::yield_now();
            }
            ReadStatus::Frame(_) => panic!("unexpected extra frame"),
        }
    }
}

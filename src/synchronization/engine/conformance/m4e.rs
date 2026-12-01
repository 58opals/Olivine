//! Real Chipnet peer acquisition with the M4-E historical clock witnesses.

use super::*;
use crate::hash::sha256d;
use crate::test_fixture::peer_handshake::{expect_control, standard_handshake};
use std::{
    io::{self, Write},
    net::{Ipv4Addr, TcpListener},
    thread,
};

const IO_TIMEOUT: Duration = Duration::from_secs(8);
const RUN_TIMEOUT: Duration = Duration::from_secs(40);
const PROFILE: Profile = Profile::Chipnet;
const FRAME_HEADER_BYTES: usize = 24;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Response {
    Headers,
    Block,
}

fn response_kind(frame: &[u8]) -> Response {
    assert!(frame.len() >= FRAME_HEADER_BYTES);
    match &frame[4..16] {
        b"headers\0\0\0\0\0" => Response::Headers,
        b"block\0\0\0\0\0\0\0" => Response::Block,
        _ => panic!("unexpected M4-E fixture response"),
    }
}

fn headers_request(store: &ChainStore, cursor: chain::Hash) -> Vec<u8> {
    // Through the owner successor, these path lengths use locator positions
    // are eleven unit gaps, then gaps of 2, 4, 8, 16, 32 and the checkpoint.
    const OFFSETS: [usize; 17] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 17, 25, 41, 73];
    let path = store.chain().path_to(&cursor).unwrap();
    let tip = path.len() - 1;
    assert!((101..=104).contains(&tip));
    assert_eq!(path[0], PROFILE.checkpoint_hash());
    assert_eq!(path[tip], cursor);
    let mut payload = 70_016_i32.to_le_bytes().to_vec();
    payload.push(18);
    for offset in OFFSETS {
        payload.extend_from_slice(&path[tip - offset]);
    }
    payload.extend_from_slice(&path[0]);
    payload.extend_from_slice(&[0; 32]);
    payload
}

fn serve(listener: &TcpListener, command: &str, request: &[u8], response: &[u8]) {
    let deadline = Instant::now() + IO_TIMEOUT;
    let mut stream = loop {
        match listener.accept() {
            Ok((stream, address)) => {
                assert!(address.ip().is_loopback());
                break stream;
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                assert!(Instant::now() < deadline, "M4-E peer accept timed out");
                thread::sleep(Duration::from_millis(1));
            }
            Err(error) => panic!("M4-E peer accept failed: {error}"),
        }
    };
    stream.set_nonblocking(false).unwrap();
    stream.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
    stream.set_write_timeout(Some(IO_TIMEOUT)).unwrap();
    let mut budget = 2 * 1024 * 1024;
    standard_handshake(&mut stream, PROFILE, &mut budget);
    assert_eq!(
        expect_control(&mut stream, PROFILE, &mut budget, command),
        request
    );
    stream.write_all(response).unwrap();
}

/// Run one of the bounded M4-E scripts. The samples are the accepted Start,
/// transport-receipt/application and Finish witnesses, in that order.
/// `after_response` observes the actual state between acquisitions.
pub(crate) fn run_loopback(
    wallet: &mut Wallet,
    store: &mut ChainStore,
    spool: &Path,
    [start, receipt, finish]: [&Sample; 3],
    responses: &[&[u8]],
    mut after_response: impl FnMut(&Wallet, &ChainStore, usize),
) -> SyncProgress {
    let header_count = responses
        .iter()
        .take_while(|frame| response_kind(frame) == Response::Headers)
        .count();
    let body_count = responses.len() - header_count;
    assert!(matches!(
        (header_count, body_count),
        (1, 0) | (2, 1) | (2, 2)
    ));
    assert_eq!(&responses[header_count - 1][FRAME_HEADER_BYTES..], &[0]);
    assert!(receipt.elapsed_since(start).is_some());
    assert!(finish.elapsed_since(receipt).is_some());

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut run = SyncRun::new(
        listener.local_addr().unwrap(),
        spool.to_path_buf(),
        SyncLimits {
            max_header_batches: header_count as u32,
            max_blocks: body_count as u32,
            timeout: RUN_TIMEOUT,
        },
    )
    .unwrap();
    store.verify_current().unwrap();
    assert_eq!(store.chain().profile(), PROFILE);
    assert_eq!(wallet.info().unwrap().profile, PROFILE);
    assert!(crate::wallet_freshness::supports_next(store.chain()));
    wallet.claim_sync_run(&run.marker).unwrap();
    run.context = Some(wallet.capture_runtime_context().unwrap());
    run.validate_context(wallet).unwrap();
    run.start_sampled(store, wallet, start).unwrap();

    for (index, &frame) in responses.iter().enumerate() {
        run.validate_context(wallet).unwrap();
        store.verify_current().unwrap();
        let (request, expected, command, request_bytes) = match response_kind(frame) {
            Response::Headers => {
                assert!(index < header_count && matches!(run.phase, Phase::Headers));
                let cursor = store.download_tip().hash;
                (
                    Request::Headers(
                        header_download::Request::prepare(store.chain(), &cursor).unwrap(),
                    ),
                    Expected::Headers { cursor },
                    "getheaders",
                    headers_request(store, cursor),
                )
            }
            Response::Block => {
                assert!(index >= header_count && matches!(run.phase, Phase::Blocks));
                run.invalidate_old_terminal(store);
                let header = next_header(store, wallet).unwrap().unwrap();
                let mut request_bytes = vec![1, 2, 0, 0, 0];
                request_bytes.extend_from_slice(&sha256d(&header));
                (
                    Request::Block {
                        profile: PROFILE,
                        header,
                        spool: spool.to_path_buf(),
                    },
                    Expected::Block { header },
                    "getdata",
                    request_bytes,
                )
            }
        };
        let Step::Acquire(work) = run
            .dispatch(request, expected, receipt.clone(), wallet)
            .unwrap()
        else {
            panic!("expected one M4-E peer acquisition");
        };
        let completion = thread::scope(|scope| {
            let peer = scope.spawn(|| serve(&listener, command, &request_bytes, frame));
            let completion = work.execute();
            peer.join().unwrap();
            completion
        });
        assert!(run.is_expected_completion(&completion));
        run.validate_context(wallet).unwrap();
        let expected = run.flight.take().unwrap().expected;
        let Completion {
            outcome,
            receipt: os_receipt,
            ..
        } = completion;
        // Actual acquisition still ran. Only the historical policy decision
        // uses accepted fixture time after the incompatible OS receipt.
        assert!(os_receipt.is_err());
        let acquired = outcome.unwrap();
        let payload = &frame[FRAME_HEADER_BYTES..];
        let parsed = match &acquired {
            Acquired::Headers(headers) => {
                assert_eq!(payload[0] as usize, headers.len());
                assert_eq!(payload.len(), 1 + 81 * headers.len());
                let (rows, _) = payload[1..].as_chunks::<81>();
                for (header, row) in headers.iter().zip(rows) {
                    assert_eq!(header.as_slice(), &row[..80]);
                    assert_eq!(row[80], 0);
                }
                Parsed::Headers(headers)
            }
            Acquired::Block(body) => {
                assert_eq!(body.bytes(), payload);
                Parsed::Block(body.parse(Default::default()).unwrap())
            }
        };
        run.apply_sampled(expected, parsed, receipt.clone(), receipt, store, wallet)
            .unwrap();
        after_response(wallet, store, index);
    }
    assert!(matches!(run.phase, Phase::Blocks));
    assert_eq!(run.header_batches, run.limits.max_header_batches);
    assert_eq!(run.body_requests, run.limits.max_blocks);
    let progress = run.finish_sampled(store, wallet, finish).unwrap();
    assert!(progress.header_complete);
    assert_eq!(progress.scanned_blocks, body_count as u32);
    progress
}

/// Refetch both selected transaction-history blocks in a passive run.
/// Each acquisition and intervening terminal probe crosses the real peer.
pub(crate) fn passive_history_on_loopback(
    wallet: &mut Wallet,
    store: &mut ChainStore,
    spool: &Path,
    samples: [&Sample; 6],
    terminal: &[u8],
    bodies: [&[u8]; 2],
) -> SyncProgress {
    let [
        start,
        first_terminal,
        first_body,
        probe_terminal,
        second_body,
        finish,
    ] = samples;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut run = SyncRun::for_purpose(
        listener.local_addr().unwrap(),
        spool.to_path_buf(),
        SyncLimits::default(),
        RunPurpose::Passive { resume: None },
        None,
        None,
    )
    .unwrap();
    wallet.claim_sync_run(&run.marker).unwrap();
    run.context = Some(wallet.capture_runtime_context().unwrap());
    run.start_sampled(store, wallet, start).unwrap();

    let cursor = store.download_tip().hash;
    passive_acquire(
        &mut run,
        wallet,
        store,
        &listener,
        Expected::Headers { cursor },
        first_terminal,
        terminal,
    );
    assert!(next_header(store, wallet).unwrap().is_none());
    let view = wallet.scan_view().unwrap();
    assert!(view.scan_complete && view.discovery_complete);
    assert!(wallet.has_reconciliation_history().unwrap());
    run.phase = Phase::Evidence;

    for (sample, frame) in [first_body, second_body].into_iter().zip(bodies) {
        if run.evidence_probe_needed {
            run.phase = Phase::EvidenceProbe;
            let cursor = store.download_tip().hash;
            passive_acquire(
                &mut run,
                wallet,
                store,
                &listener,
                Expected::Probe { cursor },
                probe_terminal,
                terminal,
            );
        }
        assert!(matches!(run.phase, Phase::Evidence));
        let (_, observed) = run.live_terminal(PROFILE).unwrap();
        let (utc, monotonic) = sample.elapsed_since(observed).unwrap();
        assert!(utc <= Duration::from_secs(60) && monotonic <= Duration::from_secs(60));
        let points = historical_points(store, wallet).unwrap();
        assert_eq!(points.len(), bodies.len());
        let point = successor(&points, run.evidence_cursor);
        let header = *store.chain().header(&point.hash).unwrap();
        assert_eq!(&frame[24..104], &header);
        passive_acquire(
            &mut run,
            wallet,
            store,
            &listener,
            Expected::Historical { header },
            sample,
            frame,
        );
        run.evidence_cursor = Some(point);
        run.evidence_attempts += 1;
    }
    assert_eq!(run.evidence_attempts, 2);
    assert_eq!(
        (run.scanned_blocks, run.body_requests, run.header_batches),
        (0, 2, 2)
    );
    run.finish_sampled(store, wallet, finish).unwrap()
}

fn passive_acquire(
    run: &mut SyncRun,
    wallet: &mut Wallet,
    store: &mut ChainStore,
    listener: &TcpListener,
    expected: Expected,
    receipt: &Sample,
    frame: &[u8],
) {
    let (command, request) = match expected {
        Expected::Headers { cursor } | Expected::Probe { cursor } => {
            ("getheaders", headers_request(store, cursor))
        }
        Expected::Historical { header } => {
            let mut request = vec![1, 2, 0, 0, 0];
            request.extend_from_slice(&sha256d(&header));
            ("getdata", request)
        }
        _ => unreachable!("this passive run already has complete accounting"),
    };
    run.validate_context(wallet).unwrap();
    store.verify_current().unwrap();
    let Step::Acquire(work) = run
        .schedule(expected, receipt.clone(), store, wallet)
        .unwrap()
    else {
        panic!("expected one passive acquisition");
    };
    let completion = thread::scope(|scope| {
        let peer = scope.spawn(|| serve(listener, command, &request, frame));
        let completion = work.execute();
        peer.join().unwrap();
        completion
    });
    assert!(run.is_expected_completion(&completion));
    assert!(completion.receipt.is_err()); // Host time differs from fixture time.
    let acquired = completion.outcome.unwrap();
    let parsed = match &acquired {
        Acquired::Headers(headers) => {
            assert_eq!(&frame[24..], &[0]);
            assert!(headers.is_empty());
            Parsed::Headers(headers)
        }
        Acquired::Block(body) => {
            assert_eq!(body.bytes(), &frame[24..]);
            Parsed::Block(body.parse(Default::default()).unwrap())
        }
    };
    let expected = run.flight.take().unwrap().expected;
    run.apply_sampled(expected, parsed, receipt.clone(), receipt, store, wallet)
        .unwrap();
}

//! Independent loopback exchanges exercise real retained transport and stores.
use super::*;
use olivine::synchronization::{Step as SyncStep, SyncRun};

fn frame(command: &str, payload: &[u8]) -> Vec<u8> {
    let mut encoded = magic(Profile::Mainnet).to_vec();
    let mut name = [0; 12];
    name[..command.len()].copy_from_slice(command.as_bytes());
    encoded.extend(name);
    encoded.extend((payload.len() as u32).to_le_bytes());
    encoded.extend(&sha256d(payload)[..4]);
    encoded.extend(payload);
    encoded
}

fn body(height: u32) -> Vec<u8> {
    bytes(match height {
        970892 => include_str!("../fixtures/mainnet-970892.block.hex"),
        970893 => include_str!("../fixtures/mainnet-970893.block.hex"),
        970894 => include_str!("../fixtures/mainnet-970894.block.hex"),
        _ => unreachable!(),
    })
}

fn body_step(height: u32) -> Step {
    Step::Exact {
        request: bytes(block_request(height)[3]),
        reply: frame("block", &body(height)),
    }
}

fn initial_headers() -> Vec<Step> {
    let descendants = bytes(include_str!("../fixtures/mainnet-970893-970900.hex"));
    let mut payload = vec![2];
    for header in descendants.as_chunks::<80>().0.iter().take(2) {
        payload.extend(header);
        payload.push(0);
    }
    vec![
        Step::Exact {
            request: bytes(headers_wire("mainnet-getheaders-checkpoint")[5]),
            reply: frame("headers", &payload),
        },
        terminal_headers(),
    ]
}

fn terminal_headers() -> Step {
    Step::Exact {
        request: bytes(
            row(
                include_str!("../fixtures/sync-mainnet-header-requests-v1.tsv"),
                "cursor2",
            )[2],
        ),
        reply: bytes(headers_wire("mainnet-headers-empty")[5]),
    }
}

#[test]
fn one_admitted_connection_serves_headers_and_three_blocks_with_ping_and_fragmented_frames() {
    let fixture = Fixture::new("mainnet-snapshot");
    let mut wallet = fixture.unlock();
    let mut store = fixture.store();
    let mut steps = initial_headers();
    let mut ping_and_body = bytes(transport("mainnet-ping")[4]);
    ping_and_body.extend(frame("block", &body(970892)));
    steps.extend([
        Step::Fragmented {
            request: bytes(block_request(970892)[3]),
            reply: ping_and_body,
        },
        Step::Exact {
            request: bytes(transport("mainnet-pong")[4]),
            reply: Vec::new(),
        },
        body_step(970893),
        body_step(970894),
        Step::Closed,
    ]);
    let (address, peer, connections) = counted_server(Profile::Mainnet, steps);
    let mut clock = ClockMonitor::new(0).unwrap();
    let mut run = SyncRun::new(address, fixture.spool.clone(), limit(3)).unwrap();
    let progress = loop {
        match run.next(&mut store, &mut wallet, &mut clock).unwrap() {
            SyncStep::Acquire(work) => run
                .accept(work.execute(), &mut store, &mut wallet, &mut clock)
                .unwrap(),
            SyncStep::Complete(progress) => break progress,
            SyncStep::Waiting => panic!("synchronous fixture cannot leave outstanding work"),
        }
    };
    // The peer observes EOF while the completed run object is still retained.
    peer.join().unwrap();
    assert_eq!(connections.load(Ordering::Relaxed), 1);
    assert_eq!((progress.admitted_headers, progress.scanned_blocks), (2, 3));
    assert!(progress.header_complete && progress.view.scan_complete);
    assert_eq!(progress.view.scan_tip.unwrap().height, 970894);
    not_current(&progress.view);
    assert!(run.next(&mut store, &mut wallet, &mut clock).is_err());
    fixture.no_spool();
}

#[test]
fn interrupted_reused_connection_preserves_committed_body_and_reopens_at_next_block() {
    let fixture = Fixture::new("mainnet-snapshot");
    let mut wallet = fixture.unlock();
    let mut store = fixture.store();
    let mut steps = initial_headers();
    steps.extend([
        body_step(970892),
        Step::Disconnect {
            request: bytes(block_request(970893)[3]),
            partial: frame("block", &body(970893))[..107].to_vec(),
        },
        terminal_headers(),
        body_step(970893),
        body_step(970894),
        Step::Closed,
    ]);
    let (address, peer, connections) = counted_server(Profile::Mainnet, steps);
    let result = synchronize(
        address,
        &mut store,
        &mut wallet,
        &fixture.spool,
        &mut ClockMonitor::new(0).unwrap(),
        limit(3),
    );
    assert!(matches!(result, Err(synchronization::Error::Acquire(_))));
    assert_eq!(wallet.scan_view().unwrap().scan_tip.unwrap().height, 970892);
    fixture.no_spool();
    drop(wallet);
    drop(store);
    let mut wallet = fixture.unlock();
    let mut store = fixture.reopen_store();
    assert_eq!(wallet.scan_view().unwrap().scan_tip.unwrap().height, 970892);
    let progress = synchronize(
        address,
        &mut store,
        &mut wallet,
        &fixture.spool,
        &mut ClockMonitor::new(0).unwrap(),
        limit(2),
    )
    .unwrap();
    peer.join().unwrap();
    assert_eq!(connections.load(Ordering::Relaxed), 2);
    assert_eq!(progress.scanned_blocks, 2);
    assert!(progress.header_complete && progress.view.scan_complete);
    assert_eq!(progress.view.scan_tip.unwrap().height, 970894);
    not_current(&progress.view);
    fixture.no_spool();
}

#[test]
fn invalid_reply_discards_reused_session_before_a_new_bounded_invocation() {
    for invalid in ["checksum", "header", "handshake", "body"] {
        let fixture = Fixture::new("mainnet-snapshot");
        let mut wallet = fixture.unlock();
        let mut store = fixture.store();
        let mut reply = frame("block", &body(970893));
        match invalid {
            "checksum" => reply[20] ^= 1,
            "header" => {
                reply[24] ^= 1;
                reply.truncate(104);
            }
            "handshake" => reply = bytes(transport("mainnet-version-peer-fixed")[4]),
            "body" => {
                let mut payload = body(970893);
                *payload.last_mut().unwrap() ^= 1;
                reply = frame("block", &payload);
            }
            _ => unreachable!(),
        }
        let mut steps = initial_headers();
        steps.extend([
            body_step(970892),
            Step::Exact {
                request: bytes(block_request(970893)[3]),
                reply,
            },
            terminal_headers(),
            body_step(970893),
            body_step(970894),
            Step::Closed,
        ]);
        let (address, peer, connections) = counted_server(Profile::Mainnet, steps);
        let result = synchronize(
            address,
            &mut store,
            &mut wallet,
            &fixture.spool,
            &mut ClockMonitor::new(0).unwrap(),
            limit(3),
        );
        if invalid == "body" {
            assert!(matches!(result, Err(synchronization::Error::Body(_))));
        } else {
            assert!(
                matches!(result, Err(synchronization::Error::Acquire(_))),
                "{invalid}"
            );
        }
        assert_eq!(wallet.scan_view().unwrap().scan_tip.unwrap().height, 970892);
        let progress = synchronize(
            address,
            &mut store,
            &mut wallet,
            &fixture.spool,
            &mut ClockMonitor::new(0).unwrap(),
            limit(2),
        )
        .unwrap();
        peer.join().unwrap();
        assert_eq!(connections.load(Ordering::Relaxed), 2, "{invalid}");
        assert_eq!(progress.scanned_blocks, 2);
        assert!(progress.view.scan_complete);
        not_current(&progress.view);
        fixture.no_spool();
    }
}

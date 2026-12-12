use super::*;
use crate::test_fixture::archived_wallet::context_headers;
use crate::{hash::sha256d, peer::wire, wallet_scan::ReceiptEvidence};
use std::{
    net::{TcpListener, TcpStream},
    sync::mpsc,
    thread,
};

const PROFILE: Profile = Profile::Chipnet;

fn read_frame(peer: &mut TcpStream) -> (String, Vec<u8>) {
    let frame = wire::read_header(peer, PROFILE, &mut (2 * 1024 * 1024)).unwrap();
    let payload = wire::read_control_payload(peer, &frame).unwrap();
    (frame.command().to_owned(), payload)
}

fn send(peer: &mut TcpStream, command: &str, payload: &[u8]) {
    wire::write_message(peer, PROFILE, command, payload).unwrap();
}

fn handshake(peer: &mut TcpStream) -> bool {
    peer.set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let (command, client) = read_frame(peer);
    assert_eq!(command, "version");
    let nonce = u64::from_le_bytes(client[72..80].try_into().unwrap());
    let mut version = wire::encode_version(!nonce, 0);
    version[4..12].copy_from_slice(&1u64.to_le_bytes());
    send(peer, "version", &version);
    assert_eq!(read_frame(peer), ("verack".into(), Vec::new()));
    send(peer, "verack", &[]);
    client[100] == 1
}

fn payment_to(script: [u8; 25]) -> Vec<u8> {
    // Syntactically complete unconfirmed evidence. The fake peer does not
    // claim to validate the funding outpoint or add the payment to a block.
    let mut tx = vec![2, 0, 0, 0, 1];
    tx.extend([0x87; 32]);
    tx.extend([0; 4]);
    tx.push(0);
    tx.extend([0xff; 4]);
    tx.push(1);
    tx.extend(546u64.to_le_bytes());
    tx.push(25);
    tx.extend(script);
    tx.extend([0; 4]);
    tx
}

#[test]
fn fresh_receiver_acquires_and_scans_without_a_synchronize_operation() {
    let scratch = fixtures::scratch_directory();
    let mut wallet = Wallet::create(&scratch.path("wallet"), PROFILE, fixtures::PASS).unwrap();
    wallet.unlock(fixtures::PASS).unwrap();
    let account = wallet.info().unwrap().account_id;
    let receive = wallet
        .receive(account, PROFILE, [0x31; 32], system_clock())
        .unwrap();
    let context = context_headers(PROFILE);
    let mut store = ChainStore::create(&scratch.path("headers"), PROFILE, &context).unwrap();
    let peer = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = peer.local_addr().unwrap();
    let (release, released) = mpsc::channel();
    let tx = payment_to(receive.script);
    let id = sha256d(&tx);
    let server = thread::spawn(move || {
        let mut observer = None;
        let mut scanned = false;
        while observer.is_none() || !scanned {
            let (mut socket, _) = peer.accept().unwrap();
            if handshake(&mut socket) {
                let announce: Vec<_> = [1, 1, 0, 0, 0].into_iter().chain(id).collect();
                send(&mut socket, "inv", &announce);
                assert_eq!(read_frame(&mut socket), ("getdata".into(), announce));
                send(&mut socket, "tx", &tx);
                observer = Some(socket);
            } else {
                assert_eq!(read_frame(&mut socket).0, "getheaders");
                send(&mut socket, "headers", &[0]);
                assert_eq!(
                    read_frame(&mut socket),
                    (
                        "getdata".into(),
                        wire::getdata_payload(&PROFILE.checkpoint_hash()).to_vec()
                    )
                );
                send(
                    &mut socket,
                    "block",
                    &fixtures::bytes(include_str!(
                        "../../../../tests/fixtures/chipnet-325627.block.hex"
                    )),
                );
                scanned = true;
            }
        }
        released.recv_timeout(Duration::from_secs(15)).unwrap();
    });
    let commitment = wallet.runtime_owner_commitment().unwrap();
    let mut coordinator = RetainedSynchronizer::open(
        &mut wallet,
        address,
        scratch.path("wallet"),
        SyncLimits::default(),
    )
    .unwrap();
    let mut clock = ClockMonitor::new(wallet.effect_floor().unwrap()).unwrap();
    let until = Instant::now() + Duration::from_secs(15);
    loop {
        coordinator
            .poll_receiving(&mut wallet, &store, commitment)
            .unwrap();
        match coordinator
            .next(&mut wallet, &mut store, &mut clock)
            .unwrap()
        {
            RetainedSyncStep::Acquire(work) => {
                coordinator
                    .accept(work.execute(), &mut wallet, &mut store, &mut clock)
                    .unwrap();
            }
            RetainedSyncStep::Idle => {
                let view = wallet.scan_view().unwrap();
                let state = &wallet.authority().unwrap().state.scan;
                if view.observed_at_utc.is_some()
                    && let Some(receipt) = state.receipts.as_ref().and_then(|book| {
                        book.rows
                            .get(&crate::transaction::Outpoint { txid: id, index: 0 })
                    })
                {
                    assert_eq!(receipt.amount_sat, 546);
                    assert_eq!(receipt.evidence, ReceiptEvidence::Unconfirmed);
                    assert_eq!(view.confirmed_sat, Some(0));
                    assert_eq!(view.eligible_plain_sat, Some(0));
                    assert_eq!(view.scan_tip, Some(view.selected_tip));
                    break;
                }
                thread::sleep(Duration::from_millis(5));
            }
            step => panic!("unexpected receive-only step: {step:?}"),
        }
        assert!(Instant::now() < until, "fresh wallet failed to catch up");
    }
    assert!(sync_details(&wallet).is_empty());
    assert!(!wallet.has_reconciliation_history().unwrap());
    assert!(coordinator.take_reconciliation().is_none());
    drop(coordinator);
    release.send(()).unwrap();
    server.join().unwrap();
}

#[test]
fn words_restore_catches_up_its_watches_in_bounded_background_runs() {
    let scratch = fixtures::scratch_directory();
    let (mut wallet, _) = Wallet::recover_bip39_after_validation(
        || Ok(scratch.path("wallet")),
        PROFILE,
        &[0; 32],
        fixtures::PASS,
    )
    .unwrap();
    wallet.unlock(fixtures::PASS).unwrap();
    let context = context_headers(PROFILE);
    let mut store = ChainStore::create(&scratch.path("headers"), PROFILE, &context).unwrap();
    let second = fixtures::bytes(include_str!(
        "../../../../tests/fixtures/chipnet-325628.block.hex"
    ));
    let second_header: [u8; 80] = second[..80].try_into().unwrap();
    let second_hash = sha256d(&second_header);
    store
        .admit_download_batch(&[second_header], system_clock())
        .unwrap();
    let peer = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = peer.local_addr().unwrap();
    let server = thread::spawn(move || {
        for (hash, body) in [
            (
                PROFILE.checkpoint_hash(),
                fixtures::bytes(include_str!(
                    "../../../../tests/fixtures/chipnet-325627.block.hex"
                )),
            ),
            (second_hash, second),
        ] {
            let (mut socket, _) = peer.accept().unwrap();
            assert!(
                !handshake(&mut socket),
                "recovery must skip unconfirmed relay"
            );
            assert_eq!(read_frame(&mut socket).0, "getheaders");
            send(&mut socket, "headers", &[0]);
            assert_eq!(
                read_frame(&mut socket),
                ("getdata".into(), wire::getdata_payload(&hash).to_vec())
            );
            send(&mut socket, "block", &body);
        }
    });
    let mut coordinator = RetainedSynchronizer::open(
        &mut wallet,
        address,
        scratch.path("wallet"),
        SyncLimits {
            max_blocks: 1,
            ..SyncLimits::default()
        },
    )
    .unwrap();
    let commitment = wallet.runtime_owner_commitment().unwrap();
    let mut clock = ClockMonitor::new(wallet.effect_floor().unwrap()).unwrap();
    let mut scanned = Vec::new();
    for _ in 0..8 {
        coordinator
            .poll_receiving(&mut wallet, &store, commitment)
            .unwrap();
        match coordinator
            .next(&mut wallet, &mut store, &mut clock)
            .unwrap()
        {
            RetainedSyncStep::Acquire(work) => {
                coordinator
                    .accept(work.execute(), &mut wallet, &mut store, &mut clock)
                    .unwrap();
            }
            RetainedSyncStep::Idle => {
                let view = wallet
                    .sync_view_sampled(
                        &store,
                        &clock.sample(wallet.effect_floor().unwrap()).unwrap(),
                    )
                    .unwrap();
                scanned.push((view.scan_tip.unwrap().hash, view.blocker));
                if view.scan_complete {
                    assert!(view.observed_at_utc.is_none() && !view.spend_ready);
                    assert_eq!(
                        coordinator.due_purpose(&wallet, Instant::now()).unwrap(),
                        Some(RunPurpose::Receive)
                    );
                    assert!(matches!(
                        coordinator
                            .next(&mut wallet, &mut store, &mut clock)
                            .unwrap(),
                        RetainedSyncStep::Waiting
                    ));
                    assert!(wallet.scan_view().unwrap().scan_complete);
                    break;
                }
                assert_eq!(
                    coordinator.due_purpose(&wallet, Instant::now()).unwrap(),
                    Some(RunPurpose::Receive)
                );
            }
            step => panic!("unexpected recovery step: {step:?}"),
        }
    }
    server.join().unwrap();
    assert_eq!(
        scanned,
        [
            (PROFILE.checkpoint_hash(), Some(Blocker::ScanIncomplete)),
            (second_hash, Some(Blocker::RecoveryRequired)),
        ],
    );
    let state = &wallet.authority().unwrap().state;
    assert_eq!(
        (state.receive_watch_end(), state.change_watch_end()),
        (20, 64)
    );
    assert!(state.restricted && !state.authority_complete && !state.discovery_complete);
    assert!(state.authority.grants.is_empty() && state.authority.operations.is_empty());
}

#[cfg(target_os = "macos")]
#[test]
fn replacing_a_lost_local_peer_reconnects_without_another_wallet_or_scan_proof() {
    let scratch = fixtures::scratch_directory();
    let mut wallet = Wallet::create(&scratch.path("wallet"), PROFILE, fixtures::PASS).unwrap();
    wallet.unlock(fixtures::PASS).unwrap();
    let before = wallet.info().unwrap();
    let store =
        ChainStore::create(&scratch.path("headers"), PROFILE, &context_headers(PROFILE)).unwrap();
    let disconnected = TcpListener::bind("127.0.0.1:0").unwrap();
    let previous = disconnected.local_addr().unwrap();
    drop(disconnected);
    let mut controller = RetainedSynchronizer::open(
        &mut wallet,
        previous,
        scratch.path("wallet"),
        SyncLimits::default(),
    )
    .unwrap();
    let commitment = wallet.runtime_owner_commitment().unwrap();
    let until = Instant::now() + Duration::from_secs(5);
    while !matches!(
        wallet.receive_peer_status(),
        observe::Status::Offline { .. }
    ) {
        assert!(Instant::now() < until);
        controller
            .poll_receiving(&mut wallet, &store, commitment)
            .unwrap();
        thread::sleep(Duration::from_millis(10));
    }

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let replacement = listener.local_addr().unwrap();
    let (accepted, received) = mpsc::channel();
    let (leave, release) = mpsc::channel();
    let peer = thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        let until = Instant::now() + Duration::from_secs(5);
        loop {
            match listener.accept() {
                Ok((mut socket, _)) => {
                    socket.set_nonblocking(false).unwrap();
                    assert!(handshake(&mut socket));
                    accepted.send(()).unwrap();
                    release.recv_timeout(Duration::from_secs(5)).unwrap();
                    break;
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < until);
                    thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("fixture peer: {error}"),
            }
        }
    });
    assert!(controller.select_local_peer(&mut wallet, replacement));
    assert_eq!(wallet.receive_peer_status(), observe::Status::Connecting);
    controller
        .poll_receiving(&mut wallet, &store, commitment)
        .unwrap();
    received.recv_timeout(Duration::from_secs(5)).unwrap();
    let until = Instant::now() + Duration::from_secs(5);
    while wallet.receive_peer_status() != observe::Status::Online {
        assert!(Instant::now() < until);
        controller
            .poll_receiving(&mut wallet, &store, commitment)
            .unwrap();
        thread::sleep(Duration::from_millis(10));
    }
    let after = wallet.info().unwrap();
    assert_eq!(
        (after.wallet_id, after.account_id, after.recovery_generation),
        (
            before.wallet_id,
            before.account_id,
            before.recovery_generation
        )
    );
    assert!(!wallet.sync_view(&store).unwrap().spend_ready);
    leave.send(()).unwrap();
    peer.join().unwrap();
}

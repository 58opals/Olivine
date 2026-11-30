use super::*;
use crate::chain_https::ChainSource;
use crate::wallet::OwnerSession;

fn mainnet_https_source() -> Source {
    Source::Https(
        ChainSource::new(
            "https://tip.example/info/",
            "https://headers.example/headers/",
            "https://bodies.example/block/{hash}/block.bin",
        )
        .unwrap(),
    )
}

fn authenticate_owner(wallet: &mut Wallet, path: &Path) -> OwnerSession {
    let attempt = wallet.owner_auth_attempt().unwrap();
    let pending = wallet.owner_challenge(attempt, [0x71; 32]).unwrap();
    let owner_key = crate::wallet_disk::read_owner_bootstrap(path).unwrap();
    let answer = pending
        .challenge()
        .client_proof_after_server_check(&owner_key)
        .unwrap();
    wallet.authenticate_owner(pending, answer).unwrap()
}

#[test]
fn mainnet_https_check_completes_coverage_without_minting_spending_proof() {
    let scratch = Scratch::new();
    let (mut wallet, mut store, utc) = fixture(&scratch.0);
    let instant = Instant::now();
    let mut clock = ClockMonitor::start_at(utc, Some(Duration::from_secs(utc)), instant).unwrap();
    let now = clock
        .sample_at(utc, Some(Duration::from_secs(utc)), instant)
        .unwrap();
    let source = mainnet_https_source();
    let mut invalid = SyncRun::for_source(
        source.clone(),
        scratch.0.join("spool"),
        SyncLimits::default(),
        RunPurpose::Passive { resume: None },
        None,
        None,
    )
    .unwrap();
    assert!(matches!(
        invalid.next(&mut store, &mut wallet, &mut clock),
        Err(Error::InvalidWork)
    ));
    let mut run = SyncRun::for_source(
        source,
        scratch.0.join("spool"),
        SyncLimits::default(),
        RunPurpose::Receive,
        None,
        None,
    )
    .unwrap();
    run.start_sampled(&store, &mut wallet, &now).unwrap();
    let cursor = store.download_tip().hash;
    for expected in [Expected::Headers { cursor }, Expected::Probe { cursor }] {
        run.apply_sampled(
            expected,
            Parsed::Headers(&[]),
            now.clone(),
            &now,
            &mut store,
            &mut wallet,
        )
        .unwrap();
    }
    let progress = run.finish_sampled(&store, &mut wallet, &now).unwrap();
    assert!(progress.header_complete && progress.view.scan_complete);
    assert_eq!(progress.view.observed_at_utc, None);
    assert!(!progress.view.spend_ready);
    assert!(run.take_reconciliation().is_none());

    // The accepted clock and eligible coins would support spend readiness if
    // completion were allowed to publish a conventional spending proof.
    wallet.complete_sync(store.chain(), &now, &now).unwrap();
    assert!(wallet.sync_view_sampled(&store, &now).unwrap().spend_ready);
}

#[test]
fn mainnet_https_first_receive_requires_the_starting_body_and_a_new_tip_check() {
    use crate::{
        local_protocol::Command,
        wallet::{OsEntropy, ReadSession, ReceiveRequest},
    };

    let scratch = Scratch::new();
    let profile = Profile::Mainnet;
    let context: Vec<[u8; 80]> =
        include_str!("../../../../tests/fixtures/mainnet-970882-970892.headers.hex")
            .lines()
            .map(|line| bytes(line).try_into().unwrap())
            .collect();
    let raw = bytes(include_str!(
        "../../../../tests/fixtures/mainnet-970893.block.hex"
    ));
    let header: [u8; 80] = raw[..80].try_into().unwrap();
    let utc = u64::from(u32::from_le_bytes(header[68..72].try_into().unwrap()));
    let wallet_path = scratch.0.join("wallet");
    Wallet::create_dedicated(&wallet_path, profile, PASS, true).unwrap();
    // The fixture is historical. Keep the generated pending wallet intact
    // except for its creation-time effect floor, set to the archived block.
    let directory = Directory::open(&wallet_path).unwrap();
    let snapshot = directory.snapshot().unwrap();
    let mut envelope = Header::parse(&snapshot, profile, Kind::Snapshot).unwrap();
    let key = Key::derive(PASS, &envelope.salt).unwrap();
    let mut state =
        crate::wallet_state::State::decode(&key.open(&envelope, &snapshot).unwrap(), &envelope)
            .unwrap();
    state.last_effect = utc;
    envelope.nonce[0] ^= 1;
    directory
        .publish(
            &key.seal(&envelope, &state.encode().unwrap()).unwrap(),
            false,
        )
        .map_err(|failure| failure.error)
        .unwrap();
    drop((directory, state));

    let instant = Instant::now();
    let time = Some(Duration::from_secs(utc));
    let now = ClockMonitor::start_at(utc, time, instant)
        .unwrap()
        .sample_at(utc, time, instant)
        .unwrap();
    let mut wallet = Wallet::open(&wallet_path, profile).unwrap();
    wallet.unlock(PASS).unwrap();
    let mut store = ChainStore::create(&scratch.0.join("headers"), profile, &context).unwrap();
    let info = wallet.info().unwrap();
    let owner = authenticate_owner(&mut wallet, &wallet_path);
    let request = Command::Receive(ReceiveRequest {
        wallet_id: info.wallet_id,
        account_id: info.account_id,
        profile,
        request_key: [0x72; 32],
    });
    let receive = |wallet: &mut Wallet, store: &ChainStore| {
        wallet.runtime_effect(
            ReadSession::Owner(&owner),
            &request,
            Some(store),
            Some(&now),
            &mut OsEntropy,
        )
    };
    let source = mainnet_https_source();
    let new_run = || {
        SyncRun::for_source(
            source.clone(),
            scratch.0.join("spool"),
            SyncLimits::default(),
            RunPurpose::Receive,
            None,
            None,
        )
        .unwrap()
    };
    assert!(matches!(
        receive(&mut wallet, &store),
        Err(wallet::Error::StaleState)
    ));

    let mut run = new_run();
    run.start_sampled(&store, &mut wallet, &now).unwrap();
    let cursor = store.download_tip().hash;
    run.apply_sampled(
        Expected::Headers { cursor },
        Parsed::Headers(&[header]),
        now.clone(),
        &now,
        &mut store,
        &mut wallet,
    )
    .unwrap();
    assert!(wallet.scan_start_pending().unwrap());
    let cursor = store.download_tip().hash;
    run.apply_sampled(
        Expected::Headers { cursor },
        Parsed::Headers(&[]),
        now.clone(),
        &now,
        &mut store,
        &mut wallet,
    )
    .unwrap();
    let (point, observed) = run.terminal.as_ref().unwrap();
    let point = *point;
    assert_eq!(point.height, 970893);
    assert_eq!(point.hash, crate::hash::sha256d(&header));
    // This is the same pre-dispatch binding used by Phase::Blocks. The
    // conformance kernel supplies an accepted historical clock sample.
    wallet
        .bind_scan_start(store.chain(), point, observed, &now)
        .unwrap();
    assert_eq!(next_header(&store, &wallet).unwrap(), Some(header));
    assert!(matches!(
        receive(&mut wallet, &store),
        Err(wallet::Error::StaleState)
    ));

    let body = block::Block::parse(&raw, &header, block::Limits::default()).unwrap();
    run.apply_sampled(
        Expected::Block { header },
        Parsed::Block(body),
        now.clone(),
        &now,
        &mut store,
        &mut wallet,
    )
    .unwrap();
    let complete = run.finish_sampled(&store, &mut wallet, &now).unwrap();
    assert!(complete.view.scan_complete);
    assert!(matches!(
        receive(&mut wallet, &store),
        Err(wallet::Error::StaleState)
    ));

    // A budget-limited pass can finish after the body without a fresh check.
    // The next pass checks the same saved tip without a second body request.
    let mut run = new_run();
    run.start_sampled(&store, &mut wallet, &now).unwrap();
    assert_eq!(next_header(&store, &wallet).unwrap(), None);
    for expected in [Expected::Headers { cursor }, Expected::Probe { cursor }] {
        run.apply_sampled(
            expected,
            Parsed::Headers(&[]),
            now.clone(),
            &now,
            &mut store,
            &mut wallet,
        )
        .unwrap();
    }
    let complete = run.finish_sampled(&store, &mut wallet, &now).unwrap();
    assert!(complete.view.scan_complete);
    assert_eq!(complete.view.scan_tip, Some(point));
    assert_eq!(complete.view.availability, Availability::Unavailable);
    assert_eq!(complete.view.observed_at_utc, None);
    assert!(!complete.view.spend_ready);
    assert!(run.take_reconciliation().is_none());
    receive(&mut wallet, &store).unwrap();
    assert_eq!(wallet.info().unwrap().receive_next, 1);
}

#[test]
fn mainnet_https_refuses_a_pending_scan_start_for_a_payment_wallet() {
    use crate::wallet::{Enrollment, IntegrationHello, ReceiveRequest};

    let scratch = Scratch::new();
    let profile = Profile::Mainnet;
    let context: Vec<[u8; 80]> =
        include_str!("../../../../tests/fixtures/mainnet-970882-970892.headers.hex")
            .lines()
            .map(|line| bytes(line).try_into().unwrap())
            .collect();
    let mut store = ChainStore::create(&scratch.0.join("headers"), profile, &context).unwrap();
    let wallet_path = scratch.0.join("wallet");
    Wallet::create_dedicated(&wallet_path, profile, PASS, true).unwrap();
    let mut wallet = Wallet::open(&wallet_path, profile).unwrap();
    wallet.unlock(PASS).unwrap();
    let info = wallet.info().unwrap();
    let mut clock = ClockMonitor::new(wallet.effect_floor().unwrap()).unwrap();
    let owner = authenticate_owner(&mut wallet, &wallet_path);
    let issue = wallet
        .enroll_integration(
            &owner,
            Enrollment {
                wallet_id: info.wallet_id,
                account_id: info.account_id,
                profile,
                request_key: [0x73; 32],
                capabilities: 1 | 4 | 8 | 16 | 32,
                expires_at: None,
            },
            &mut clock,
        )
        .unwrap();

    let mut run = SyncRun::for_source(
        mainnet_https_source(),
        scratch.0.join("spool"),
        SyncLimits::default(),
        RunPurpose::Receive,
        None,
        None,
    )
    .unwrap();
    assert!(matches!(
        run.next(&mut store, &mut wallet, &mut clock),
        Err(Error::InvalidView)
    ));
    assert_eq!(store.download_tip().hash, profile.checkpoint_hash());
    assert!(wallet.scan_start_pending().unwrap());
    assert_eq!(wallet.scan_first_point().unwrap(), None);
    assert_eq!(wallet.scan_view().unwrap().scan_tip, None);

    let attempt = wallet.integration_auth_attempt().unwrap();
    let pending = wallet
        .integration_challenge(
            attempt,
            &store,
            IntegrationHello {
                principal_id: issue.integration_id,
                credential_generation: issue.credential_generation,
                client_nonce: [0x74; 32],
            },
            &mut clock,
        )
        .unwrap();
    let answer = pending
        .challenge()
        .client_proof_after_server_check(issue.credential_key.as_ref().unwrap().as_bytes())
        .unwrap();
    let client = wallet
        .authenticate_integration(pending, answer, &store, &mut clock)
        .unwrap();
    assert!(matches!(
        wallet.receive_authenticated(
            &client,
            ReceiveRequest {
                wallet_id: info.wallet_id,
                account_id: info.account_id,
                profile,
                request_key: [0x75; 32],
            },
            &store,
            &mut clock,
        ),
        Err(wallet::Error::StaleState)
    ));
    assert_eq!(wallet.info().unwrap().receive_next, 0);
}

fn respond(
    run: &mut SyncRun,
    work: Work,
    response: Acquired,
    store: &mut ChainStore,
    wallet: &mut Wallet,
    clock: &mut ClockMonitor,
) {
    // The HTTPS adapter tests authenticate and bind these public responses.
    // Inject only acquisition output; the real engine owns all effects.
    run.accept(
        Completion {
            marker: work.marker,
            number: work.number,
            outcome: Ok(response),
            receipt: work.dispatch.refresh(work.floor),
            connection: None,
        },
        store,
        wallet,
        clock,
    )
    .unwrap();
}

#[test]
fn https_scan_needs_a_new_tip_check_even_when_the_body_budget_is_exactly_spent() {
    let context: Vec<[u8; 80]> =
        include_str!("../../../../tests/fixtures/chipnet-325617-325627.headers.hex")
            .lines()
            .map(|line| bytes(line).try_into().unwrap())
            .collect();
    let header = context.last().unwrap();
    let raw = bytes(include_str!(
        "../../../../tests/fixtures/chipnet-325627.block.hex"
    ));
    let source = ChainSource::new(
        "https://tip.example/info/",
        "https://headers.example/headers/",
        "https://bodies.example/block/{hash}/block.bin",
    )
    .unwrap();
    for max_header_batches in [1, 2] {
        let scratch = Scratch::new();
        let mut store =
            ChainStore::create(&scratch.0.join("headers"), Profile::Chipnet, &context).unwrap();
        let mut wallet = Wallet::create(&scratch.0.join("wallet"), Profile::Chipnet, PASS).unwrap();
        wallet.unlock(PASS).unwrap();
        let mut clock = ClockMonitor::new(wallet.effect_floor().unwrap()).unwrap();
        let mut run = SyncRun::for_source(
            Source::Https(source.clone()),
            scratch.0.join("spool"),
            SyncLimits {
                max_header_batches,
                max_blocks: 1,
                ..SyncLimits::default()
            },
            RunPurpose::Requested(None),
            None,
            None,
        )
        .unwrap();
        let Step::Acquire(work) = run.next(&mut store, &mut wallet, &mut clock).unwrap() else {
            panic!("initial header request");
        };
        assert!(matches!(work.request, Request::Headers(_)));
        respond(
            &mut run,
            work,
            Acquired::Headers(vec![]),
            &mut store,
            &mut wallet,
            &mut clock,
        );
        let Step::Acquire(work) = run.next(&mut store, &mut wallet, &mut clock).unwrap() else {
            panic!("checkpoint body request");
        };
        assert!(
            matches!(work.request, Request::Block { header: requested, .. } if &requested == header)
        );
        respond(
            &mut run,
            work,
            Acquired::Block(block_download::BlockPayload::from_bytes(raw.clone(), header).unwrap()),
            &mut store,
            &mut wallet,
            &mut clock,
        );
        assert!(wallet.scan_view().unwrap().scan_complete);
        assert!(wallet.scan_view().unwrap().observed_at_utc.is_none());

        let after_scan = run.next(&mut store, &mut wallet, &mut clock).unwrap();
        let progress = if max_header_batches == 2 {
            let Step::Acquire(work) = after_scan else {
                panic!("new HTTPS tip request after scanning");
            };
            assert!(matches!(work.request, Request::Headers(_)));
            respond(
                &mut run,
                work,
                Acquired::Headers(vec![]),
                &mut store,
                &mut wallet,
                &mut clock,
            );
            let Step::Complete(progress) = run.next(&mut store, &mut wallet, &mut clock).unwrap()
            else {
                panic!("completed run after the second tip check");
            };
            progress
        } else {
            let Step::Complete(progress) = after_scan else {
                panic!("incomplete proof when the header budget is exhausted");
            };
            progress
        };
        assert!(progress.view.scan_complete);
        assert_eq!(
            progress.view.observed_at_utc.is_some(),
            max_header_batches == 2
        );
        // Warm observation of a historical fixture still has a stale tip.
        assert!(!progress.view.spend_ready);
        assert!(run.take_reconciliation().is_none());
    }
}

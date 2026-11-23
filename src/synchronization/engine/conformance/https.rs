use super::*;
use crate::chain_https::ChainSource;

#[test]
fn mainnet_https_check_completes_coverage_without_minting_spending_proof() {
    let scratch = Scratch::new();
    let (mut wallet, mut store, utc) = fixture(&scratch.0);
    let instant = Instant::now();
    let mut clock = ClockMonitor::start_at(utc, Some(Duration::from_secs(utc)), instant).unwrap();
    let now = clock
        .sample_at(utc, Some(Duration::from_secs(utc)), instant)
        .unwrap();
    let source = Source::Https(
        ChainSource::new(
            "https://tip.example/info/",
            "https://headers.example/headers/",
            "https://bodies.example/block/{hash}/block.bin",
        )
        .unwrap(),
    );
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

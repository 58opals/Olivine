//! Actual terminal packets and production completion provenance, under private
//! accepted-time premises. Historical fixture tips are not Current at OS time.
use super::*;
use std::{net::TcpListener, thread};

pub(crate) fn contract_seconds(name: &str) -> u64 {
    let crate::json::Value::Object(fields) = crate::json::parse(
        include_bytes!("../../../../tests/fixtures/retry-contract-v1.json"),
        crate::json::Limits::SNAPSHOT,
    )
    .unwrap() else {
        panic!("retry contract")
    };
    let crate::json::Value::Number(value) = &fields.iter().find(|(key, _)| key == name).unwrap().1
    else {
        panic!("retry number")
    };
    value.parse().unwrap()
}

/// This server supplies bytes only: the real acquisition/parser and run decide
/// whether its terminal response reaches the durable selected tip.
pub(crate) fn terminal_peer(profile: Profile) -> (SocketAddr, thread::JoinHandle<()>) {
    headers_peer(profile, Some(vec![0]))
}

fn headers_peer(
    profile: Profile,
    response: Option<Vec<u8>>,
) -> (SocketAddr, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut budget = 2 * 1024 * 1024;
        let version = crate::peer::wire::read_header(&mut stream, profile, &mut budget).unwrap();
        assert_eq!(version.command(), "version");
        let payload = crate::peer::wire::read_control_payload(&mut stream, &version).unwrap();
        let nonce = u64::from_le_bytes(payload[72..80].try_into().unwrap());
        let mut version = crate::peer::wire::encode_version(!nonce, 0);
        version[4..12].copy_from_slice(&1u64.to_le_bytes());
        crate::peer::wire::write_message(&mut stream, profile, "version", &version).unwrap();
        let ack = crate::peer::wire::read_header(&mut stream, profile, &mut budget).unwrap();
        assert_eq!(ack.command(), "verack");
        assert!(
            crate::peer::wire::read_control_payload(&mut stream, &ack)
                .unwrap()
                .is_empty()
        );
        crate::peer::wire::write_message(&mut stream, profile, "verack", &[]).unwrap();
        let request = crate::peer::wire::read_header(&mut stream, profile, &mut budget).unwrap();
        assert_eq!(request.command(), "getheaders");
        crate::peer::wire::read_control_payload(&mut stream, &request).unwrap();
        if let Some(response) = response {
            crate::peer::wire::write_message(&mut stream, profile, "headers", &response).unwrap();
        }
    });
    (address, server)
}

fn started_run(
    wallet: &mut Wallet,
    store: &ChainStore,
    started: &Sample,
    peer: SocketAddr,
    purpose: RunPurpose,
    operation: Option<[u8; 16]>,
) -> SyncRun {
    store.verify_current().unwrap();
    assert_eq!(wallet.info().unwrap().profile, store.chain().profile());
    assert!(crate::wallet_freshness::supports_next(store.chain()));
    let mut run = SyncRun::for_purpose(
        peer,
        PathBuf::new(),
        SyncLimits::default(),
        purpose,
        None,
        operation,
    )
    .unwrap();
    wallet.claim_sync_run(&run.marker).unwrap();
    run.context = Some(wallet.capture_runtime_context().unwrap());
    run.operation_barrier(wallet, started).unwrap();
    run.start_sampled(store, wallet, started).unwrap();
    assert!(run.take_reconciliation().is_none());
    run
}

/// Reusable owning-test support, never a production or fabricated positive
/// constructor. The terminal payload is acquired through actual Work.execute;
/// its actual OS receipt is not used as historical-time authority. The supplied
/// opaque Sample is the explicit conditional historical receipt premise at the
/// existing private apply_sampled accepted-time kernel.
/// This proves packets, Start/terminal/finish/extraction, not present OS Current.
pub(crate) fn completion(
    wallet: &mut Wallet,
    store: &mut ChainStore,
    started: &Sample,
    terminal: &Sample,
    finish: &Sample,
) -> ReconciliationEvidence {
    let (mut run, progress) = finished_run(
        wallet,
        store,
        started,
        terminal,
        finish,
        RunPurpose::Passive { resume: None },
    );
    assert!(progress.header_complete);
    assert_eq!(
        progress.view.availability,
        crate::wallet::ChainAvailability::Current
    );
    let evidence = run.take_reconciliation().expect("actual successful finish");
    assert!(run.take_reconciliation().is_none());
    evidence
}

/// The same real run with the explicit keyless operation selected before
/// actual Start. This creates no completion without acquisition and finish.
pub(crate) fn completion_for_operation(
    wallet: &mut Wallet,
    store: &mut ChainStore,
    started: &Sample,
    terminal: &Sample,
    finish: &Sample,
    operation: [u8; 16],
) -> ReconciliationEvidence {
    let (mut run, progress) = finished_run_for_operation(
        wallet,
        store,
        started,
        terminal,
        finish,
        RunPurpose::Passive { resume: None },
        Some(operation),
    );
    assert!(progress.header_complete);
    assert_eq!(
        progress.view.availability,
        crate::wallet::ChainAvailability::Current
    );
    let evidence = run
        .take_reconciliation()
        .expect("actual scoped successful finish");
    assert!(evidence.relay_target().is_some());
    assert!(run.take_reconciliation().is_none());
    evidence
}

/// The controller's owning tests reuse the same finished run and original
/// progress instead of inventing either a completion outcome or its evidence.
pub(crate) fn finished_run(
    wallet: &mut Wallet,
    store: &mut ChainStore,
    started: &Sample,
    terminal: &Sample,
    finish: &Sample,
    purpose: RunPurpose,
) -> (SyncRun, SyncProgress) {
    finished_run_for_operation(wallet, store, started, terminal, finish, purpose, None)
}

pub(crate) fn finished_run_for_operation(
    wallet: &mut Wallet,
    store: &mut ChainStore,
    started: &Sample,
    terminal: &Sample,
    finish: &Sample,
    purpose: RunPurpose,
    operation: Option<[u8; 16]>,
) -> (SyncRun, SyncProgress) {
    let (peer, server) = terminal_peer(store.chain().profile());
    let mut run = started_run(wallet, store, started, peer, purpose, operation);
    accept_terminal(&mut run, store, wallet, terminal, server);
    let progress = run.finish_sampled(store, wallet, finish).unwrap();
    (run, progress)
}

fn accept_terminal(
    run: &mut SyncRun,
    store: &mut ChainStore,
    wallet: &mut Wallet,
    terminal: &Sample,
    server: thread::JoinHandle<()>,
) {
    let cursor = store.download_tip().hash;
    let request = header_download::Request::prepare(store.chain(), &cursor).unwrap();
    let Step::Acquire(work) = run
        .dispatch(
            Request::Headers(request),
            Expected::Headers { cursor },
            terminal.clone(),
            wallet,
        )
        .unwrap()
    else {
        unreachable!()
    };
    let acquired = work.execute();
    server.join().unwrap();
    assert!(run.is_expected_completion(&acquired));
    let Acquired::Headers(headers) = acquired.outcome.unwrap() else {
        panic!("actual headers")
    };
    let expected = run.flight.take().unwrap().expected;
    run.apply_sampled(
        expected,
        Parsed::Headers(&headers),
        terminal.clone(),
        terminal,
        store,
        wallet,
    )
    .unwrap();
    assert!(run.take_reconciliation().is_none());
}

#[test]
fn completion_requires_actual_start_terminal_success_and_preserves_original_samples() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        for purpose in [
            RunPurpose::Requested(None),
            RunPurpose::Passive { resume: None },
            RunPurpose::Receive,
        ] {
            let scratch = Scratch::new();
            let network = if profile == Profile::Mainnet {
                "mainnet"
            } else {
                "chipnet"
            };
            let (mut wallet, mut store) = super::reconciliation::protected_receive_covered(
                &scratch.0,
                profile,
                &format!("relay-admission-{network}-ended-local-write-plaintext-v1.json"),
                3,
            );
            let utc = wallet.effect_floor().unwrap();
            let anchor = Instant::now();
            let mut clock =
                ClockMonitor::start_at(utc, Some(Duration::from_secs(utc)), anchor).unwrap();
            let started = clock
                .sample_at(utc, Some(Duration::from_secs(utc)), anchor)
                .unwrap();
            let terminal = clock
                .sample_at(
                    utc,
                    Some(Duration::from_secs(utc + 1)),
                    anchor + Duration::from_secs(1),
                )
                .unwrap();
            let finish = clock
                .sample_at(
                    utc,
                    Some(Duration::from_secs(utc + 2)),
                    anchor + Duration::from_secs(2),
                )
                .unwrap();
            let (peer, server) = terminal_peer(profile);
            let mut run = started_run(&mut wallet, &store, &started, peer, purpose, None);
            accept_terminal(&mut run, &mut store, &mut wallet, &terminal, server);
            // No historical-body minimum: a bounded unfinished sweep can
            // finish with coherent complete normal accounting and real terminal.
            assert_eq!(run.body_requests, 0);
            let progress = run.finish_sampled(&store, &mut wallet, &finish).unwrap();
            assert!(
                progress.header_complete
                    && progress.view.scan_complete
                    && progress.view.discovery_complete
            );
            assert_eq!(
                progress.view.availability,
                crate::wallet::ChainAvailability::Current
            );
            if purpose == RunPurpose::Receive {
                assert!(run.relay_target.is_none());
                assert!(
                    run.take_reconciliation().is_none(),
                    "receive-only completion cannot authorize retry work"
                );
                continue;
            }
            let (actual_start, point, original) = run.take_reconciliation().unwrap().into_parts();
            assert_eq!(
                actual_start.elapsed_since(&started),
                Some((Duration::ZERO, Duration::ZERO))
            );
            assert_eq!(point, wallet.scan_view().unwrap().selected_tip);
            assert_eq!(
                original.elapsed_since(&terminal),
                Some((Duration::ZERO, Duration::ZERO))
            );
            assert_eq!(
                finish.elapsed_since(&original),
                Some((Duration::from_secs(1), Duration::from_secs(1)))
            );
            assert!(run.take_reconciliation().is_none());
        }
    }
}

#[test]
fn nonterminal_stale_incomplete_and_failed_finishes_never_mint_completion() {
    for scenario in ["nonterminal", "stale", "incomplete", "failed", "no-start"] {
        let scratch = Scratch::new();
        // The partial scan belongs to the same real validated selected graph
        // as protected()'s Store. The synthetic 970901 discovery fixture needs
        // its owning conditional graph and cannot be paired with this Store.
        let (file, schema, purpose) = if scenario == "incomplete" {
            (
                "reads-mainnet-partial-plaintext-v1.json",
                2,
                RunPurpose::Requested(None),
            )
        } else {
            (
                "relay-admission-mainnet-ended-local-write-plaintext-v1.json",
                3,
                RunPurpose::Passive { resume: None },
            )
        };
        let (mut wallet, mut store) =
            super::reconciliation::protected(&scratch.0, Profile::Mainnet, file, schema);
        let utc = wallet.effect_floor().unwrap();
        let anchor = Instant::now();
        let mut clock =
            ClockMonitor::start_at(utc, Some(Duration::from_secs(utc)), anchor).unwrap();
        let started = clock
            .sample_at(utc, Some(Duration::from_secs(utc)), anchor)
            .unwrap();
        let response = match scenario {
            "failed" => None,
            "nonterminal" => {
                let header = include_str!("../../../../tests/fixtures/mainnet-970893-970900.hex")
                    .lines()
                    .next()
                    .unwrap();
                let mut response = vec![1];
                response.extend(bytes(header));
                response.push(0);
                Some(response)
            }
            _ => Some(vec![0]),
        };
        let (peer, server) = headers_peer(Profile::Mainnet, response);
        let mut run = if scenario == "no-start" {
            let mut run =
                SyncRun::new(peer, scratch.0.join("spool"), SyncLimits::default()).unwrap();
            wallet.claim_sync_run(&run.marker).unwrap();
            run.context = Some(wallet.capture_runtime_context().unwrap());
            run
        } else {
            started_run(&mut wallet, &store, &started, peer, purpose, None)
        };
        if scenario == "failed" {
            let cursor = store.download_tip().hash;
            let request = header_download::Request::prepare(store.chain(), &cursor).unwrap();
            let Step::Acquire(work) = run
                .dispatch(
                    Request::Headers(request),
                    Expected::Headers { cursor },
                    started.clone(),
                    &wallet,
                )
                .unwrap()
            else {
                unreachable!()
            };
            let acquired = work.execute();
            server.join().unwrap();
            assert!(matches!(
                run.accept(acquired, &mut store, &mut wallet, &mut clock),
                Err(Error::Acquire(_))
            ));
        } else {
            accept_terminal(&mut run, &mut store, &mut wallet, &started, server);
            let delay = if scenario == "stale" {
                contract_seconds("fresh_peer_max_age_seconds") + 1
            } else {
                1
            };
            let finish = clock
                .sample_at(
                    utc,
                    Some(Duration::from_secs(utc + delay)),
                    anchor + Duration::from_secs(delay),
                )
                .unwrap();
            let progress = run.finish_sampled(&store, &mut wallet, &finish).unwrap();
            if scenario == "incomplete" {
                assert!(progress.header_complete);
                assert!(!progress.view.scan_complete);
            }
        }
        assert!(run.take_reconciliation().is_none(), "{scenario}");
    }
}

#[test]
fn actual_named_start_selects_owner_target_after_ordinary_budget_is_exhausted() {
    let operation = std::array::from_fn(|i| 0xa0 + i as u8);
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let scratch = Scratch::new();
        let network = if profile == Profile::Mainnet {
            "mainnet"
        } else {
            "chipnet"
        };
        let (mut wallet, mut store) = super::reconciliation::protected(
            &scratch.0,
            profile,
            &format!("owner-relay-{network}-ownerD-ended-plaintext-v1.json"),
            3,
        );
        let utc = wallet.effect_floor().unwrap();
        let anchor = Instant::now();
        let mut clock =
            ClockMonitor::start_at(utc, Some(Duration::from_secs(utc)), anchor).unwrap();
        let at = clock
            .sample_at(utc, Some(Duration::from_secs(utc)), anchor)
            .unwrap();
        // The ordinary selector has no successor at count3. A genuinely
        // completed earlier/unselected run cannot be retrospectively attached.
        let unselected = completion(&mut wallet, &mut store, &at, &at, &at);
        assert!(unselected.relay_target().is_none());
        assert!(
            wallet
                .runtime_owner_relay_candidate(unselected, &store, &at)
                .unwrap()
                .is_none()
        );
        let evidence = completion_for_operation(&mut wallet, &mut store, &at, &at, &at, operation);
        let target = evidence.relay_target().unwrap();
        assert!(wallet.runtime_relay_run_target_current(target));
        let owner = wallet
            .runtime_owner_relay_candidate(evidence, &store, &at)
            .unwrap()
            .unwrap();
        assert!(owner.is_owner());
        assert_eq!(owner.operation_id(), operation);
        // Exact missing selection cannot fall back to another held operation.
        let (mut run, progress) = finished_run_for_operation(
            &mut wallet,
            &mut store,
            &at,
            &at,
            &at,
            RunPurpose::Passive { resume: None },
            Some([0xee; 16]),
        );
        assert!(progress.header_complete);
        let evidence = run.take_reconciliation().unwrap();
        assert!(evidence.relay_target().is_none());
        assert!(
            wallet
                .runtime_owner_relay_candidate(evidence, &store, &at)
                .unwrap()
                .is_none()
        );
    }
}

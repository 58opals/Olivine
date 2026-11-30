//! Sealed scheduling kernels and actual owned historical-body acquisition.
use super::*;
use crate::{
    json::{self, Limits, Value},
    wallet_state::State,
};
use std::{io::Write, net::TcpListener, thread};

fn field<'a>(value: &'a Value, name: &str) -> &'a Value {
    let Value::Object(fields) = value else {
        panic!("reference object")
    };
    &fields.iter().find(|(key, _)| key == name).expect(name).1
}
fn text(value: &Value) -> &str {
    let Value::String(value) = value else {
        panic!("reference string")
    };
    value
}
fn array(value: &Value) -> &[Value] {
    let Value::Array(value) = value else {
        panic!("reference array")
    };
    value
}
fn number(value: &Value) -> u64 {
    match value {
        Value::Number(value) | Value::String(value) => value.parse().unwrap(),
        _ => panic!("reference integer"),
    }
}
fn scheduling() -> Value {
    json::parse(
        include_bytes!("../../../../tests/fixtures/reconciliation-scheduling-v1.json"),
        Limits::SNAPSHOT,
    )
    .unwrap()
}
fn case<'a>(source: &'a Value, id: &str) -> &'a Value {
    array(field(source, "cases"))
        .iter()
        .find(|row| text(field(row, "id")) == id)
        .unwrap()
}
fn logical_point(value: &Value) -> ChainPoint {
    let height: u32 = text(value).strip_prefix('p').unwrap().parse().unwrap();
    let mut hash = [0; 32];
    hash[..4].copy_from_slice(&height.to_le_bytes());
    ChainPoint { height, hash }
}
fn envelope_key(header: &Header) -> [u8; 32] {
    let prefix = if header.profile == Profile::Mainnet {
        "mainnet-snapshot\t"
    } else {
        "chipnet-snapshot\t"
    };
    let row: Vec<_> = include_str!("../../../../tests/fixtures/custody-envelope-v1.tsv")
        .lines()
        .find(|line| line.starts_with(prefix))
        .unwrap()
        .split('\t')
        .collect();
    let root: [u8; 32] = bytes(row[4]).try_into().unwrap();
    let prk = crate::hkdf::hkdf_sha256_extract(&header.wallet_id, &root);
    let mut info = b"olivine/custody/v1/snapshot\0".to_vec();
    info.extend_from_slice(
        &(if header.profile == Profile::Mainnet {
            1u32
        } else {
            2
        })
        .to_le_bytes(),
    );
    info.extend_from_slice(&header.recovery_generation);
    let mut key = [0; 32];
    crate::hkdf::hkdf_sha256_expand(&prk, &info, &mut key).unwrap();
    key
}
pub(super) fn protected(
    root: &Path,
    profile: Profile,
    file: &str,
    schema: u32,
) -> (Wallet, ChainStore) {
    protected_with_receive_scope(root, profile, file, schema, false)
}

pub(super) fn protected_receive_covered(
    root: &Path,
    profile: Profile,
    file: &str,
    schema: u32,
) -> (Wallet, ChainStore) {
    protected_with_receive_scope(root, profile, file, schema, true)
}

fn protected_with_receive_scope(
    root: &Path,
    profile: Profile,
    file: &str,
    schema: u32,
    receive_covered: bool,
) -> (Wallet, ChainStore) {
    use std::os::unix::fs::PermissionsExt;
    let prefix = if profile == Profile::Mainnet {
        "mainnet-snapshot\t"
    } else {
        "chipnet-snapshot\t"
    };
    let row: Vec<_> = include_str!("../../../../tests/fixtures/custody-envelope-v1.tsv")
        .lines()
        .find(|line| line.starts_with(prefix))
        .unwrap()
        .split('\t')
        .collect();
    let mut header = Header::parse(&bytes(row[11]), profile, Kind::Snapshot).unwrap();
    header.sequence = 61;
    header.plaintext_schema = schema;
    header.nonce = [0xe6; 24];
    let raw = fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(file),
    )
    .unwrap();
    let raw = raw.strip_suffix(b"\n").unwrap_or(&raw);
    let mut state = State::decode(raw, &header).expect("sealed conditional wallet input");
    let covered;
    let raw = if receive_covered {
        // This kernel assumes pre-existing coverage of the wider receive
        // range. It does not establish historical backfill or live freshness.
        state.receive_watch_next = Some(64);
        header.plaintext_schema = 4;
        header.nonce = [0xe8; 24];
        covered = state.encode().unwrap();
        State::decode(&covered, &header).unwrap();
        covered.as_slice()
    } else {
        raw
    };
    let mut sealed = header.encode(raw.len()).unwrap().to_vec();
    sealed.extend(
        crate::chacha20poly1305::seal(&envelope_key(&header), &header.nonce, &sealed, raw).unwrap(),
    );
    let directory = Directory::create(&root.join("wallet")).unwrap();
    directory
        .write_new_checked(
            "owner.bootstrap",
            &std::array::from_fn::<_, 32, _>(|i| 0x60 + i as u8),
        )
        .map_err(|error| error.error)
        .unwrap();
    directory
        .publish(&sealed, true)
        .map_err(|error| error.error)
        .unwrap();
    drop(directory);
    fs::create_dir(root.join("spool")).unwrap();
    fs::set_permissions(root.join("spool"), fs::Permissions::from_mode(0o700)).unwrap();
    let mut wallet = Wallet::open(&root.join("wallet"), profile).unwrap();
    wallet.unlock(PASS).unwrap();
    let (context, descendants) = if profile == Profile::Mainnet {
        (
            include_str!("../../../../tests/fixtures/mainnet-970882-970892.headers.hex"),
            include_str!("../../../../tests/fixtures/mainnet-970893-970900.hex"),
        )
    } else {
        (
            include_str!("../../../../tests/fixtures/chipnet-325617-325627.headers.hex"),
            include_str!("../../../../tests/fixtures/chipnet-325628-325635.headers.hex"),
        )
    };
    let headers: Vec<[u8; 80]> = context
        .lines()
        .map(|line| bytes(line).try_into().unwrap())
        .collect();
    let more: Vec<[u8; 80]> = descendants
        .lines()
        .map(|line| bytes(line).try_into().unwrap())
        .collect();
    let mut store = ChainStore::create(&root.join("headers"), profile, &headers).unwrap();
    store.replay_batch(&more).unwrap();
    (wallet, store)
}
fn saved(root: &Path, profile: Profile) -> State {
    let bytes = fs::read(root.join("wallet/wallet.oliv")).unwrap();
    let header = Header::parse(&bytes, profile, Kind::Snapshot).unwrap();
    let plain = crate::chacha20poly1305::open(
        &envelope_key(&header),
        &header.nonce,
        &bytes[..128],
        &bytes[128..],
    )
    .unwrap();
    State::decode(&plain, &header).unwrap()
}
fn historical_run(root: &Path, wallet: &Wallet, clock: &mut ClockMonitor) -> SyncRun {
    let mut run = SyncRun::for_purpose(
        "127.0.0.1:1".parse().unwrap(),
        root.join("spool"),
        SyncLimits::default(),
        RunPurpose::Passive { resume: None },
        None,
        None,
    )
    .unwrap();
    let selected = wallet.scan_view().unwrap().selected_tip;
    run.terminal = Some((
        selected,
        clock.sample(wallet.effect_floor().unwrap()).unwrap(),
    ));
    run.phase = Phase::Evidence;
    run
}

#[test]
fn sealed_successor_rotation_reaches_beyond_one_budget_and_handles_changed_sets() {
    let source = scheduling();
    for id in [
        "mainnet-cursor-wrap",
        "mainnet-cursor-changed-set-successor",
        "mainnet-cursor-changed-set-wrap",
    ] {
        let row = case(&source, id);
        let given = field(row, "given");
        let points = if let Value::Object(fields) = given {
            fields
                .iter()
                .find(|(key, _)| key == "new_sorted_points")
                .map(|(_, value)| value)
                .unwrap_or_else(|| field(given, "sorted_points"))
        } else {
            unreachable!()
        };
        let points: Vec<_> = array(points).iter().map(logical_point).collect();
        let selected = successor(
            &points,
            Some(logical_point(field(given, "cursor_last_dispatched"))),
        );
        let expected = field(field(row, "expected"), "outcome");
        assert_eq!(
            selected,
            logical_point(field(expected, "cursor_last_dispatched")),
            "{id}"
        );
        assert_eq!(
            successor(&points, Some(selected)),
            logical_point(field(expected, "next_scheduled_point")),
            "{id}"
        );
    }
    let row = case(&source, "mainnet-conflict-beyond-first-thirty-two");
    let points: Vec<_> = array(field(field(row, "given"), "sorted_points"))
        .iter()
        .map(logical_point)
        .collect();
    let mut cursor = None;
    for _ in 0..32 {
        cursor = Some(successor(&points, cursor));
    }
    assert_eq!(
        successor(&points, cursor),
        logical_point(field(
            field(field(row, "expected"), "outcome"),
            "run_two_first_point"
        ))
    );
}

#[test]
fn historical_dispatch_charges_shared_budget_and_failure_keeps_advanced_cursor() {
    let scratch = Scratch::new();
    let (mut wallet, mut store) = protected(
        &scratch.0,
        Profile::Mainnet,
        "reconciliation-mainnet-authentic-current-held-plaintext-v1.json",
        3,
    );
    let mut clock = ClockMonitor::new(wallet.effect_floor().unwrap()).unwrap();
    let points = historical_points(&store, &wallet).unwrap();
    assert!(points.len() >= 2);
    let mut run = historical_run(&scratch.0, &wallet, &mut clock);
    let source = scheduling();
    let row = case(
        &source,
        "mainnet-shared-block-budget-normal-plus-historical",
    );
    let given = field(row, "given");
    let expected = field(field(row, "expected"), "outcome");
    run.body_requests = number(field(given, "normal_blocks_used")) as u32;
    run.scanned_blocks = number(field(given, "public_scanned_blocks")) as u32;
    run.admitted_headers = number(field(given, "public_admitted_headers")) as u32;
    let Step::Acquire(work) = run.next(&mut store, &mut wallet, &mut clock).unwrap() else {
        panic!("historical dispatch")
    };
    assert!(matches!(work.request, Request::Block { .. }));
    assert_eq!(
        u64::from(run.body_requests),
        number(field(expected, "block_budget_used"))
    );
    assert_eq!(
        u64::from(run.scanned_blocks),
        number(field(expected, "public_scanned_blocks"))
    );
    assert_eq!(
        u64::from(run.admitted_headers),
        number(field(expected, "public_admitted_headers"))
    );
    assert_eq!(run.evidence_cursor(), Some(points[0]));
    let failure = Completion {
        marker: work.marker.clone(),
        number: work.number,
        outcome: Err(Error::Acquire(crate::peer::AcquireError::NotFound)),
        receipt: Ok(work.dispatch.clone()),
        connection: None,
    };
    assert!(matches!(
        run.accept(failure, &mut store, &mut wallet, &mut clock),
        Err(Error::Acquire(_))
    ));
    let cursor = run.evidence_cursor();
    drop(work);
    drop(run);
    let mut later = historical_run(&scratch.0, &wallet, &mut clock);
    later.evidence_cursor = cursor;
    let Step::Acquire(work) = later.next(&mut store, &mut wallet, &mut clock).unwrap() else {
        panic!("next historical dispatch")
    };
    assert_eq!(later.evidence_cursor(), Some(points[1]));
    drop(work);
}

#[test]
fn each_body_needs_its_probe_and_last_probe_preserves_public_progress() {
    let scratch = Scratch::new();
    let (mut wallet, mut store) = protected(
        &scratch.0,
        Profile::Mainnet,
        "reconciliation-mainnet-authentic-current-held-plaintext-v1.json",
        3,
    );
    let mut clock = ClockMonitor::new(wallet.effect_floor().unwrap()).unwrap();
    let raw = bytes(include_str!(
        "../../../../tests/fixtures/mainnet-970892.block.hex"
    ));
    let header: [u8; 80] = raw[..80].try_into().unwrap();
    let mut first = historical_run(&scratch.0, &wallet, &mut clock);
    first.header_batches = 1;
    let Step::Acquire(work) = first.next(&mut store, &mut wallet, &mut clock).unwrap() else {
        panic!("normal terminal serves first body")
    };
    assert!(matches!(work.request, Request::Block { .. }));
    assert_eq!(first.header_batches, 1);
    let expected = first.flight.take().unwrap().expected;
    let now = clock.sample(wallet.effect_floor().unwrap()).unwrap();
    first
        .apply_sampled(
            expected,
            Parsed::Block(block::Block::parse(&raw, &header, Default::default()).unwrap()),
            now.clone(),
            &now,
            &mut store,
            &mut wallet,
        )
        .unwrap();
    drop(work);
    let Step::Acquire(probe) = first.next(&mut store, &mut wallet, &mut clock).unwrap() else {
        panic!("second body needs its own terminal probe")
    };
    assert!(matches!(probe.request, Request::Headers(_)));
    assert_eq!(first.header_batches, 2);
    drop(probe);
    drop(first);
    let mut run = historical_run(&scratch.0, &wallet, &mut clock);
    run.header_batches = 31;
    run.evidence_probe_needed = true;
    let Step::Acquire(probe) = run.next(&mut store, &mut wallet, &mut clock).unwrap() else {
        panic!("last allowed probe")
    };
    assert!(matches!(probe.request, Request::Headers(_)));
    assert_eq!(run.header_batches, 32);
    run.accept(completion(&probe), &mut store, &mut wallet, &mut clock)
        .unwrap();
    drop(probe);
    let Step::Acquire(work) = run.next(&mut store, &mut wallet, &mut clock).unwrap() else {
        panic!("probe-authorized body")
    };
    assert!(
        matches!(run.flight.as_ref().unwrap().expected, Expected::Historical { header: actual } if actual == header)
    );
    let expected = run.flight.take().unwrap().expected;
    let now = clock.sample(wallet.effect_floor().unwrap()).unwrap();
    run.apply_sampled(
        expected,
        Parsed::Block(block::Block::parse(&raw, &header, Default::default()).unwrap()),
        now.clone(),
        &now,
        &mut store,
        &mut wallet,
    )
    .unwrap();
    assert!(run.evidence_probe_needed);
    assert_eq!(run.scanned_blocks, 0);
    assert_eq!(run.admitted_headers, 0);
    assert_eq!(run.body_requests, 1);
    drop(work);
    let Step::Complete(progress) = run.next(&mut store, &mut wallet, &mut clock).unwrap() else {
        panic!("budget exhausted without header33")
    };
    assert_eq!(progress.scanned_blocks, 0);
    assert_eq!(progress.admitted_headers, 0);
    assert_eq!(run.header_batches, 32);
    drop(run);
    let mut exhausted = historical_run(&scratch.0, &wallet, &mut clock);
    exhausted.body_requests = 32;
    let Step::Complete(_) = exhausted.next(&mut store, &mut wallet, &mut clock).unwrap() else {
        panic!("shared body budget forbids body33")
    };
    assert_eq!(exhausted.body_requests, 32);
    assert_eq!(exhausted.evidence_cursor(), None);
}

fn body_peer(wrong_profile: bool) -> (SocketAddr, thread::JoinHandle<()>) {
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
        let version =
            crate::peer::wire::read_header(&mut stream, Profile::Mainnet, &mut budget).unwrap();
        assert_eq!(version.command(), "version");
        let payload = crate::peer::wire::read_control_payload(&mut stream, &version).unwrap();
        let nonce = u64::from_le_bytes(payload[72..80].try_into().unwrap());
        let mut version = crate::peer::wire::encode_version(!nonce, 0);
        version[4..12].copy_from_slice(&1u64.to_le_bytes());
        crate::peer::wire::write_message(&mut stream, Profile::Mainnet, "version", &version)
            .unwrap();
        let ack =
            crate::peer::wire::read_header(&mut stream, Profile::Mainnet, &mut budget).unwrap();
        assert_eq!(ack.command(), "verack");
        assert!(
            crate::peer::wire::read_control_payload(&mut stream, &ack)
                .unwrap()
                .is_empty()
        );
        crate::peer::wire::write_message(&mut stream, Profile::Mainnet, "verack", &[]).unwrap();
        let request =
            crate::peer::wire::read_header(&mut stream, Profile::Mainnet, &mut budget).unwrap();
        assert_eq!(request.command(), "getdata");
        let request = crate::peer::wire::read_control_payload(&mut stream, &request).unwrap();
        assert_eq!(&request[..5], &[1, 2, 0, 0, 0]);
        let body = bytes(include_str!(
            "../../../../tests/fixtures/mainnet-970892.block.hex"
        ));
        assert_eq!(&request[5..], &crate::hash::sha256d(&body[..80]));
        if wrong_profile {
            let mut frame = Vec::new();
            crate::peer::wire::write_message(&mut frame, Profile::Chipnet, "block", &body).unwrap();
            // A foreign network is rejected from its frame header, before
            // reading or accepting any advertised block payload.
            stream.write_all(&frame[..24]).unwrap();
        } else {
            crate::peer::wire::write_message(&mut stream, Profile::Mainnet, "block", &body)
                .unwrap();
        }
    });
    (address, server)
}

#[test]
fn actual_work_acquires_authentic_body_then_private_current_kernel_matches_conditional_claim() {
    let scratch = Scratch::new();
    let (mut wallet, mut store) = protected(
        &scratch.0,
        Profile::Mainnet,
        "reconciliation-mainnet-authentic-current-held-plaintext-v1.json",
        3,
    );
    let raw = bytes(include_str!(
        "../../../../tests/fixtures/mainnet-970892.block.hex"
    ));
    let header: [u8; 80] = raw[..80].try_into().unwrap();
    let (address, server) = body_peer(false);
    let mut os_clock = ClockMonitor::new(wallet.effect_floor().unwrap()).unwrap();
    let dispatch = os_clock.sample(wallet.effect_floor().unwrap()).unwrap();
    let mut run = SyncRun::for_purpose(
        address,
        scratch.0.join("spool"),
        SyncLimits::default(),
        RunPurpose::Passive { resume: None },
        None,
        None,
    )
    .unwrap();
    let Step::Acquire(work) = run
        .dispatch(
            Request::Block {
                profile: Profile::Mainnet,
                header,
                spool: scratch.0.join("spool"),
            },
            Expected::Historical { header },
            dispatch,
            &wallet,
        )
        .unwrap()
    else {
        unreachable!()
    };
    let result = work.execute();
    server.join().unwrap();
    let Acquired::Block(payload) = result.outcome.unwrap() else {
        panic!("actual complete body")
    };
    crate::wallet_state::fixture_support::assert_exact_bytes(
        payload.bytes(),
        &raw,
        "actual historical acquisition",
    );
    assert!(
        fs::read_dir(scratch.0.join("spool"))
            .unwrap()
            .next()
            .is_none()
    );
    // Actual acquisition/parse is above. Historical Current time and the
    // claimed owned coin below are conditional, not OS freshness or funding.
    let utc = wallet.effect_floor().unwrap();
    let start = Instant::now();
    let mut clock = ClockMonitor::start_at(utc, Some(Duration::from_secs(utc)), start).unwrap();
    let observed = clock
        .sample_at(utc, Some(Duration::from_secs(utc)), start)
        .unwrap();
    let now = clock
        .sample_at(
            utc,
            Some(Duration::from_secs(utc + 1)),
            start + Duration::from_secs(1),
        )
        .unwrap();
    run.terminal = Some((wallet.scan_view().unwrap().selected_tip, observed));
    run.apply_sampled(
        Expected::Historical { header },
        Parsed::Block(payload.parse(Default::default()).unwrap()),
        now.clone(),
        &now,
        &mut store,
        &mut wallet,
    )
    .unwrap();
    let state = saved(&scratch.0, Profile::Mainnet);
    let payment = state
        .authority
        .operations
        .iter()
        .find_map(|op| {
            if let crate::authority::OperationDetail::Payment(payment) = &op.detail {
                Some(payment)
            } else {
                None
            }
        })
        .unwrap();
    assert_eq!(payment.state, crate::authority::PaymentState::Conflicted);
    assert!(!payment.liability_held());
    let before = fs::read(scratch.0.join("wallet/wallet.oliv")).unwrap();
    let (address, server) = body_peer(true);
    let floor = wallet.effect_floor().unwrap();
    let work = Work {
        marker: Arc::new(()),
        number: 0,
        source: Source::Peer(address),
        request: Request::Block {
            profile: Profile::Mainnet,
            header,
            spool: scratch.0.join("spool"),
        },
        deadline: Instant::now() + Duration::from_secs(5),
        dispatch: os_clock.sample(floor).unwrap(),
        floor,
        connection: None,
        https_cancellation: None,
        cache_recovery_body: false,
    };
    assert!(matches!(
        work.execute().outcome,
        Err(Error::Acquire(crate::peer::AcquireError::Protocol(_)))
    ));
    server.join().unwrap();
    crate::wallet_state::fixture_support::assert_exact_bytes(
        &fs::read(scratch.0.join("wallet/wallet.oliv")).unwrap(),
        &before,
        "wrong network has no wallet effect",
    );
}

#[test]
fn historical_apply_keeps_original_terminal_at_sixty_seconds_and_rejects_one_nanosecond_more() {
    let reference = scheduling();
    for (id, excess) in [
        ("mainnet-receipt-age-exact-sixty", Duration::ZERO),
        (
            "mainnet-receipt-age-mono-over-sixty",
            Duration::from_nanos(1),
        ),
    ] {
        let Value::Bool(fresh_release) = field(
            field(field(case(&reference, id), "expected"), "outcome"),
            "fresh_release",
        ) else {
            panic!("sealed release decision")
        };
        let scratch = Scratch::new();
        let (mut wallet, mut store) = protected(
            &scratch.0,
            Profile::Mainnet,
            "reconciliation-mainnet-authentic-current-held-plaintext-v1.json",
            3,
        );
        let before = saved(&scratch.0, Profile::Mainnet)
            .authority
            .operations
            .iter()
            .find_map(|operation| {
                if let crate::authority::OperationDetail::Payment(payment) = &operation.detail {
                    Some(payment.clone())
                } else {
                    None
                }
            })
            .unwrap();
        let raw = bytes(include_str!(
            "../../../../tests/fixtures/mainnet-970892.block.hex"
        ));
        let header = raw[..80].try_into().unwrap();
        let (address, server) = body_peer(false);
        let floor = wallet.effect_floor().unwrap();
        let mut os_clock = ClockMonitor::new(floor).unwrap();
        let mut run = SyncRun::for_purpose(
            address,
            scratch.0.join("spool"),
            SyncLimits::default(),
            RunPurpose::Passive { resume: None },
            None,
            None,
        )
        .unwrap();
        let Step::Acquire(work) = run
            .dispatch(
                Request::Block {
                    profile: Profile::Mainnet,
                    header,
                    spool: scratch.0.join("spool"),
                },
                Expected::Historical { header },
                os_clock.sample(floor).unwrap(),
                &wallet,
            )
            .unwrap()
        else {
            unreachable!()
        };
        let acquired = work.execute();
        server.join().unwrap();
        let Acquired::Block(payload) = acquired.outcome.unwrap() else {
            panic!("authentic acquired body")
        };
        crate::wallet_state::fixture_support::assert_exact_bytes(
            payload.bytes(),
            &raw,
            "receipt-boundary actual acquisition",
        );
        // The body acquisition above is real. These historical accepted times
        // and the owned-coin claim are explicit conditional kernel premises.
        // The frozen negative contract rejects every monotonic excess; use
        // its nearest representable boundary, 60s+1ns, without changing UTC.
        let anchor = Instant::now();
        let mut clock =
            ClockMonitor::start_at(floor, Some(Duration::from_secs(floor)), anchor).unwrap();
        let terminal = clock
            .sample_at(floor, Some(Duration::from_secs(floor)), anchor)
            .unwrap();
        let body_receipt = clock
            .sample_at(
                floor,
                Some(Duration::from_secs(floor + 60)),
                anchor + Duration::from_secs(60),
            )
            .unwrap();
        let now = clock
            .sample_at(
                floor,
                Some(Duration::from_secs(floor + 60)),
                anchor + Duration::from_secs(60) + excess,
            )
            .unwrap();
        assert!(
            now.elapsed_since(&body_receipt)
                .is_some_and(|(_, elapsed)| elapsed <= Duration::from_nanos(1))
        );
        run.terminal = Some((wallet.scan_view().unwrap().selected_tip, terminal));
        run.apply_sampled(
            Expected::Historical { header },
            Parsed::Block(payload.parse(Default::default()).unwrap()),
            body_receipt,
            &now,
            &mut store,
            &mut wallet,
        )
        .unwrap();
        let state = saved(&scratch.0, Profile::Mainnet);
        let payment = state
            .authority
            .operations
            .iter()
            .find_map(|operation| {
                if let crate::authority::OperationDetail::Payment(payment) = &operation.detail {
                    Some(payment)
                } else {
                    None
                }
            })
            .unwrap();
        assert_eq!(
            payment.resolution_history.len(),
            before.resolution_history.len() + usize::from(*fresh_release),
            "{id}"
        );
        assert_eq!(payment.liability_held(), !*fresh_release, "{id}");
        assert_eq!(payment.signed, before.signed);
        assert_eq!(payment.attempts, before.attempts);
        if *fresh_release {
            assert_eq!(payment.state, crate::authority::PaymentState::Conflicted);
        }
    }
}

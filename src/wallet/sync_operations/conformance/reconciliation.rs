//! Actual protected controller state; exact monotonic scheduling is a private
//! production-kernel witness, not an OS elapsed-time or public-host claim.
use super::*;
use crate::{
    custody::{Header, Kind},
    json::{self, Limits, Value},
};

fn field<'a>(value: &'a Value, name: &str) -> &'a Value {
    let Value::Object(fields) = value else {
        panic!("reference object")
    };
    &fields.iter().find(|(key, _)| key == name).expect(name).1
}
fn number(value: &Value) -> u64 {
    match value {
        Value::Number(value) | Value::String(value) => value.parse().unwrap(),
        _ => panic!("reference integer"),
    }
}
fn scheduling_case(id: &str) -> Value {
    let source = json::parse(
        include_bytes!("../../../../tests/fixtures/reconciliation-scheduling-v1.json"),
        Limits::SNAPSHOT,
    )
    .unwrap();
    let Value::Array(cases) = field(&source, "cases") else {
        panic!("reference cases")
    };
    cases
        .iter()
        .find(|row| field(row, "id") == &Value::String(id.to_owned()))
        .unwrap()
        .clone()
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
    let root: [u8; 32] = fixtures::bytes(row[4]).try_into().unwrap();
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
fn known(profile: Profile, legacy: bool) -> (fixtures::Scratch, Wallet, ChainStore) {
    let network = if profile == Profile::Mainnet {
        "mainnet"
    } else {
        "chipnet"
    };
    let file = if legacy {
        format!("relay-passive-{network}-legacy2-nochange-admitted-plaintext-v1.json")
    } else {
        format!("relay-admission-{network}-ended-local-write-plaintext-v1.json")
    };
    protected_source(profile, &file, if legacy { 2 } else { 3 })
}
pub(super) fn protected_source(
    profile: Profile,
    file: &str,
    schema: u32,
) -> (fixtures::Scratch, Wallet, ChainStore) {
    protected_source_with_receive_scope(profile, file, schema, false)
}

pub(super) fn protected_receive_covered_source(
    profile: Profile,
    file: &str,
    schema: u32,
) -> (fixtures::Scratch, Wallet, ChainStore) {
    protected_source_with_receive_scope(profile, file, schema, true)
}

fn protected_source_with_receive_scope(
    profile: Profile,
    file: &str,
    schema: u32,
    receive_covered: bool,
) -> (fixtures::Scratch, Wallet, ChainStore) {
    let scratch = fixtures::Scratch::new();
    let network = if profile == Profile::Mainnet {
        "mainnet"
    } else {
        "chipnet"
    };
    let prefix = format!("{network}-snapshot\t");
    let row: Vec<_> = include_str!("../../../../tests/fixtures/custody-envelope-v1.tsv")
        .lines()
        .find(|line| line.starts_with(&prefix))
        .unwrap()
        .split('\t')
        .collect();
    let mut header = Header::parse(&fixtures::bytes(row[11]), profile, Kind::Snapshot).unwrap();
    header.sequence = 61;
    header.plaintext_schema = schema;
    header.nonce = [0xe7; 24];
    let raw = fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(file),
    )
    .unwrap();
    let raw = raw.strip_suffix(b"\n").unwrap_or(&raw);
    let mut state = State::decode(raw, &header).expect("sealed admitted fixture");
    let covered;
    let raw = if receive_covered {
        // A declared conditional input for scheduling kernels, not a scan or
        // live proof. Retain the independent legacy vector without rewriting it.
        state.receive_watch_next = Some(64);
        header.plaintext_schema = 4;
        header.nonce = [0xe5; 24];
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
    let dir = Directory::create(&scratch.path("wallet")).unwrap();
    dir.write_new_checked(
        "owner.bootstrap",
        &std::array::from_fn::<_, 32, _>(|i| 0x60 + i as u8),
    )
    .map_err(|e| e.error)
    .unwrap();
    dir.publish(&sealed, true).map_err(|e| e.error).unwrap();
    drop(dir);
    let mut wallet = Wallet::open(&scratch.path("wallet"), profile).unwrap();
    wallet.unlock(fixtures::PASS).unwrap();
    let store = fixtures::store(&scratch.path("headers"), profile);
    (scratch, wallet, store)
}
type Scope = (
    u32,
    u32,
    Option<u32>,
    u32,
    Vec<([u8; 16], DerivationChain, u32)>,
);
fn scope(wallet: &Wallet) -> Scope {
    let unlocked = wallet.authority().unwrap();
    let state = &unlocked.state;
    (
        state.receive_next,
        state.change_next,
        state.change_watch_next,
        unlocked.header.plaintext_schema,
        state
            .allocations
            .iter()
            .map(|row| (row.id, row.chain, row.index))
            .collect(),
    )
}

#[test]
fn passive_initialization_preserves_both_scope_encodings_and_direct_owner_still_refills() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        for legacy in [false, true] {
            let (scratch, mut wallet, mut store) = known(profile, legacy);
            let original = scope(&wallet);
            assert_eq!(original.2.is_none(), legacy);
            let mut coordinator = controller(&mut wallet, &scratch);
            let mut clock = ClockMonitor::new(wallet.effect_floor().unwrap()).unwrap();
            let RetainedSyncStep::Acquire(work) = coordinator
                .next(&mut wallet, &mut store, &mut clock)
                .unwrap()
            else {
                panic!("initial immediate passive work")
            };
            assert!(matches!(
                coordinator.active.as_ref().unwrap().purpose,
                RunPurpose::Passive { resume: None }
            ));
            assert_eq!(scope(&wallet), original);
            drop(work);
            drop(coordinator);
            if legacy {
                let mut direct = SyncRun::new(
                    "127.0.0.1:1".parse().unwrap(),
                    scratch.path("spool"),
                    SyncLimits::default(),
                )
                .unwrap();
                let Step::Acquire(work) = direct.next(&mut store, &mut wallet, &mut clock).unwrap()
                else {
                    panic!("direct owner run")
                };
                assert!(
                    wallet
                        .authority()
                        .unwrap()
                        .state
                        .change_watch_next
                        .is_some()
                );
                assert_eq!(wallet.authority().unwrap().state.receive_next, original.0);
                assert_eq!(wallet.authority().unwrap().state.change_next, original.1);
                drop(work);
            }
        }
    }
}

#[test]
fn fixed_monotonic_due_reads_sealed_end_delay_and_does_not_burst() {
    let (scratch, mut wallet, _store) = known(Profile::Mainnet, false);
    let mut coordinator = controller(&mut wallet, &scratch);
    let row = scheduling_case("mainnet-passive-success-end-plus-thirty");
    let Value::Array(inputs) = field(&row, "inputs") else {
        unreachable!()
    };
    let start = Instant::now();
    let ended = start + Duration::from_millis(number(field(&inputs[1], "mono_ms")));
    coordinator.end_passive(&wallet, None, ended);
    let expected = field(field(&row, "expected"), "outcome");
    assert_eq!(
        coordinator.passive_due,
        start + Duration::from_millis(number(field(expected, "next_due_after_end_mono_ms")))
    );
    coordinator
        .select(
            &wallet,
            start + Duration::from_millis(number(field(&inputs[2], "mono_ms"))),
        )
        .unwrap();
    assert!(coordinator.active.is_none());
    coordinator
        .select(
            &wallet,
            start + Duration::from_millis(number(field(&inputs[3], "mono_ms"))),
        )
        .unwrap();
    assert!(matches!(
        coordinator.active.as_ref().unwrap().purpose,
        RunPurpose::Passive { .. }
    ));
    let due = coordinator.passive_due;
    coordinator
        .select(&wallet, due + Duration::from_secs(300))
        .unwrap();
    assert!(
        coordinator.active.as_ref().unwrap().run.is_none(),
        "missed intervals create no run queue"
    );
    coordinator.end_passive(&wallet, None, due + Duration::from_secs(305));
    assert_eq!(coordinator.passive_due, due + Duration::from_secs(335));
}

pub(super) fn two_owner_requests(wallet: &mut Wallet, store: &ChainStore) -> ([u8; 16], [u8; 16]) {
    let utc = wallet.effect_floor().unwrap();
    let (mut clock, start) = fixtures::monitor(utc);
    let at = fixtures::sample(&mut clock, start, utc, 0, utc);
    let mut ae = fixtures::auth_entropy();
    let owner = fixtures::owner_session(wallet, &mut ae);
    let mut entropy = fixtures::FixtureEntropy::new();
    let a = wallet
        .synchronize_owner_with(
            &owner,
            command(wallet, 0xd8),
            store,
            Some(&at),
            &mut entropy,
            ordinary_publish,
        )
        .unwrap();
    let b = wallet
        .synchronize_owner_with(
            &owner,
            command(wallet, 0xd9),
            store,
            Some(&at),
            &mut entropy,
            ordinary_publish,
        )
        .unwrap();
    wallet
        .sync_transition_with(
            a.operation_id,
            SyncState::Running,
            Some(point(store)),
            None,
            Some(&at),
        )
        .unwrap();
    (a.operation_id, b.operation_id)
}

#[test]
fn preacquisition_clock_failure_backs_off_only_passive_then_resumes_original_running_request() {
    let (scratch, mut wallet, mut store) = known(Profile::Mainnet, false);
    let mut coordinator = controller(&mut wallet, &scratch);
    let (a, b) = two_owner_requests(&mut wallet, &store);
    coordinator.active = Some(Active {
        purpose: RunPurpose::Passive { resume: Some(a) },
        run: None,
    });
    let before = fs::read(scratch.path("wallet/wallet.oliv")).unwrap();
    let floor = wallet.effect_floor().unwrap();
    let future = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        + Duration::from_secs(60);
    let mut refused = ClockMonitor::start_at(floor, Some(future), Instant::now()).unwrap();
    let began = Instant::now();
    assert!(matches!(
        coordinator.next(&mut wallet, &mut store, &mut refused),
        Err(synchronization::Error::Clock(_))
    ));
    let ended = Instant::now();
    assert!(coordinator.passive_due >= began + Duration::from_secs(30));
    assert!(coordinator.passive_due <= ended + Duration::from_secs(30));
    assert_eq!(
        wallet.synchronization_view(a).unwrap().state,
        SyncState::Running
    );
    assert_eq!(
        wallet.synchronization_view(b).unwrap().state,
        SyncState::Queued
    );
    assert!(
        matches!(coordinator.active.as_ref().unwrap().purpose, RunPurpose::Requested(Some(id)) if id == a)
    );
    crate::wallet_state::fixture_support::assert_exact_bytes(
        &fs::read(scratch.path("wallet/wallet.oliv")).unwrap(),
        &before,
        "pre-acquisition passive refusal does not rewrite requests",
    );
    // Even another overdue passive turn and queued B cannot displace A.
    coordinator.passive_due = Instant::now() - Duration::from_secs(1);
    let mut clock = ClockMonitor::new(floor).unwrap();
    let RetainedSyncStep::Acquire(work) = coordinator
        .next(&mut wallet, &mut store, &mut clock)
        .unwrap()
    else {
        panic!("A resumes with a new bound run")
    };
    assert!(
        matches!(coordinator.active.as_ref().unwrap().purpose, RunPurpose::Requested(Some(id)) if id == a)
    );
    assert_eq!(
        wallet.synchronization_view(a).unwrap().state,
        SyncState::Running
    );
    assert_eq!(
        wallet.synchronization_view(b).unwrap().state,
        SyncState::Queued
    );
    drop(work);
}

#[test]
fn requested_failure_targets_only_its_canonical_operation() {
    let (scratch, mut wallet, store) = known(Profile::Mainnet, false);
    let mut coordinator = controller(&mut wallet, &scratch);
    let (a, b) = two_owner_requests(&mut wallet, &store);
    coordinator.active = Some(Active {
        purpose: RunPurpose::Requested(Some(a)),
        run: None,
    });
    let due = coordinator.passive_due;
    let error = coordinator.failed(
        &mut wallet,
        synchronization::Error::Acquire(crate::peer::AcquireError::NotFound),
    );
    assert!(matches!(error, synchronization::Error::Acquire(_)));
    assert_eq!(
        wallet.synchronization_view(a).unwrap().state,
        SyncState::Failed
    );
    assert_eq!(
        wallet.synchronization_view(b).unwrap().state,
        SyncState::Queued
    );
    assert_eq!(
        coordinator.passive_due, due,
        "requested traffic does not postpone passive maintenance"
    );
}

#[test]
fn revoked_bookmark_cannot_revive_grant_or_dispatch_resumed_work() {
    let (scratch, mut wallet, mut store) = known(Profile::Mainnet, false);
    let mut coordinator = controller(&mut wallet, &scratch);
    let utc = wallet.effect_floor().unwrap();
    let (mut monitor, start) = fixtures::monitor(utc);
    let at = fixtures::sample(&mut monitor, start, utc, 0, utc);
    let mut ae = fixtures::auth_entropy();
    let owner = fixtures::owner_session(&mut wallet, &mut ae);
    let mut entropy = fixtures::FixtureEntropy::new();
    let (w, account) = fixtures::scope(&wallet);
    let issue = wallet
        .enroll_integration_with(
            &owner,
            Enrollment {
                wallet_id: w,
                account_id: account,
                profile: Profile::Mainnet,
                request_key: [0xea; 32],
                capabilities: 2,
                expires_at: None,
            },
            Some(&at),
            &mut entropy,
            ordinary_publish,
        )
        .unwrap();
    let id = issue.integration_id;
    drop(wallet.final_issue(&owner, issue, Some(&at)).unwrap());
    let session = fixtures::integration(&mut wallet, &store, id, 1, &[0x44; 32], &at, &mut ae);
    let a = wallet
        .synchronize_authenticated_with(
            &session,
            command(&wallet, 0xeb),
            &store,
            &at,
            &mut entropy,
            ordinary_publish,
        )
        .unwrap();
    wallet
        .sync_transition_with(
            a.operation_id,
            SyncState::Running,
            Some(point(&store)),
            None,
            Some(&at),
        )
        .unwrap();
    coordinator.end_passive(&wallet, Some(a.operation_id), Instant::now());
    wallet
        .revoke_integration_with(
            &owner,
            Revocation {
                wallet_id: w,
                request_key: [0xec; 32],
                integration_id: id,
            },
            Some(&at),
            &mut entropy,
            ordinary_publish,
        )
        .unwrap();
    let mut clock = ClockMonitor::new(wallet.effect_floor().unwrap()).unwrap();
    let RetainedSyncStep::Progress(result) = coordinator
        .next(&mut wallet, &mut store, &mut clock)
        .unwrap()
    else {
        panic!("fresh origin refusal before work")
    };
    assert_eq!(result.operation_id, a.operation_id);
    assert_eq!(result.state, SyncState::Failed);
    assert_eq!(
        result.blocker,
        Some(BlockerCode::Error(
            PublicErrorCode::AuthorizationInvalidated
        ))
    );
    assert!(coordinator.active.is_none());
    assert!(wallet.sync_work_lease.upgrade().is_none());
}

fn public_request(listener: &std::net::TcpListener) -> (std::net::TcpStream, String, Vec<u8>) {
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
    crate::peer::wire::write_message(&mut stream, Profile::Mainnet, "version", &version).unwrap();
    let ack = crate::peer::wire::read_header(&mut stream, Profile::Mainnet, &mut budget).unwrap();
    assert_eq!(ack.command(), "verack");
    assert!(
        crate::peer::wire::read_control_payload(&mut stream, &ack)
            .unwrap()
            .is_empty()
    );
    crate::peer::wire::write_message(&mut stream, Profile::Mainnet, "verack", &[]).unwrap();
    let (command, body) = public_next_request(&mut stream);
    (stream, command, body)
}

fn public_next_request(stream: &mut std::net::TcpStream) -> (String, Vec<u8>) {
    let mut budget = 2 * 1024 * 1024;
    let request = crate::peer::wire::read_header(stream, Profile::Mainnet, &mut budget).unwrap();
    let command = request.command().to_owned();
    let body = crate::peer::wire::read_control_payload(stream, &request).unwrap();
    (command, body)
}

#[test]
fn real_requested_budget_completion_yields_once_then_reconstructs_same_running_request() {
    let (scratch, mut wallet, mut store) = protected_receive_covered_source(
        Profile::Mainnet,
        "relay-admission-mainnet-ended-local-write-plaintext-v1.json",
        3,
    );
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, command, _) = public_request(&listener);
        assert_eq!(command, "getheaders");
        // A genuine known, nonterminal response uses the sole header batch.
        // It cannot manufacture terminal proof or complete the requested run.
        let header = include_str!("../../../../tests/fixtures/mainnet-970893-970900.hex")
            .lines()
            .next()
            .unwrap();
        let mut response = vec![1];
        response.extend(fixtures::bytes(header));
        response.push(0);
        crate::peer::wire::write_message(&mut stream, Profile::Mainnet, "headers", &response)
            .unwrap();
        drop(stream);
        let (stream, command, _) = public_request(&listener);
        assert_eq!(command, "getheaders");
        // The one intervening passive pass fails during actual acquisition.
        drop(stream);
    });
    let mut coordinator = RetainedSynchronizer::open(
        &mut wallet,
        address,
        scratch.path("spool"),
        SyncLimits {
            max_header_batches: 1,
            max_blocks: 1,
            ..SyncLimits::default()
        },
    )
    .unwrap();
    let (a, b) = two_owner_requests(&mut wallet, &store);
    assert!(coordinator.take_reconciliation().is_none());
    coordinator.active = Some(Active {
        purpose: RunPurpose::Requested(Some(a)),
        run: None,
    });
    coordinator.passive_due = Instant::now() + Duration::from_secs(30);
    let mut clock = ClockMonitor::new(wallet.effect_floor().unwrap()).unwrap();
    let RetainedSyncStep::Acquire(work) = coordinator
        .next(&mut wallet, &mut store, &mut clock)
        .unwrap()
    else {
        panic!("real requested work")
    };
    assert!(coordinator.take_reconciliation().is_none());
    coordinator.passive_due = Instant::now();
    coordinator
        .accept(work.execute(), &mut wallet, &mut store, &mut clock)
        .unwrap();
    assert!(
        matches!(coordinator.active.as_ref().unwrap().purpose, RunPurpose::Requested(Some(id)) if id == a)
    );
    let RetainedSyncStep::Progress(progress) = coordinator
        .next(&mut wallet, &mut store, &mut clock)
        .unwrap()
    else {
        panic!("bounded requested Step::Complete progress")
    };
    assert!(coordinator.take_reconciliation().is_none());
    assert_eq!(progress.operation_id, a);
    assert_eq!(progress.state, SyncState::Running);
    assert_eq!(
        wallet.synchronization_view(b).unwrap().state,
        SyncState::Queued
    );
    assert!(
        matches!(coordinator.active.as_ref().unwrap().purpose, RunPurpose::Passive { resume: Some(id) } if id == a)
    );
    assert!(coordinator.active.as_ref().unwrap().run.is_none());
    assert!(wallet.sync_work_lease.upgrade().is_none());
    // This is the owning controller boundary. The actor's source/sample/end
    // barrier is separately exercised with actual held descriptors. No order
    // between pure completed-step bookkeeping events is asserted here.
    let RetainedSyncStep::Acquire(passive) = coordinator
        .next(&mut wallet, &mut store, &mut clock)
        .unwrap()
    else {
        panic!("one passive pass after completed boundary")
    };
    assert!(
        matches!(coordinator.active.as_ref().unwrap().purpose, RunPurpose::Passive { resume: Some(id) } if id == a)
    );
    assert!(matches!(
        coordinator.accept(passive.execute(), &mut wallet, &mut store, &mut clock),
        Err(synchronization::Error::Acquire(_))
    ));
    assert!(coordinator.take_reconciliation().is_none());
    server.join().unwrap();
    assert_eq!(
        wallet.synchronization_view(a).unwrap().state,
        SyncState::Running
    );
    assert_eq!(
        wallet.synchronization_view(b).unwrap().state,
        SyncState::Queued
    );
    assert!(
        matches!(coordinator.active.as_ref().unwrap().purpose, RunPurpose::Requested(Some(id)) if id == a)
    );
    assert!(coordinator.active.as_ref().unwrap().run.is_none());
    assert!(wallet.sync_work_lease.upgrade().is_none());
    let RetainedSyncStep::Acquire(resumed) = coordinator
        .next(&mut wallet, &mut store, &mut clock)
        .unwrap()
    else {
        panic!("freshly reconstructed requested run")
    };
    assert!(
        matches!(coordinator.active.as_ref().unwrap().purpose, RunPurpose::Requested(Some(id)) if id == a)
    );
    assert!(coordinator.active.as_ref().unwrap().run.is_some());
    assert_eq!(
        wallet.synchronization_view(b).unwrap().state,
        SyncState::Queued
    );
    assert!(coordinator.take_reconciliation().is_none());
    drop(resumed);
}

#[test]
fn controller_carries_failed_historical_cursor_into_successor_and_wraps_to_authentic_body() {
    let (scratch, mut wallet, mut store) = protected_source(
        Profile::Mainnet,
        "reconciliation-mainnet-authentic-current-held-plaintext-v1.json",
        3,
    );
    let original = wallet.authority().unwrap().state.clone();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let authentic = fixtures::bytes(include_str!(
        "../../../../tests/fixtures/mainnet-970892.block.hex"
    ));
    let first: [u8; 80] = authentic[..80].try_into().unwrap();
    let second: [u8; 80] = fixtures::bytes(
        include_str!("../../../../tests/fixtures/mainnet-970893-970900.hex")
            .lines()
            .nth(1)
            .unwrap(),
    )
    .try_into()
    .unwrap();
    let expected_headers = [first, second, first];
    let server = std::thread::spawn(move || {
        // Tie the last actual packet to the separately sealed positive body
        // relation. The mined coin's ownership remains conditional.
        let controls = json::parse(
            include_bytes!("../../../../tests/fixtures/reconciliation-body-proofs-v1.json"),
            Limits::SNAPSHOT,
        )
        .unwrap();
        let Value::Array(cases) = field(&controls, "cases") else {
            unreachable!()
        };
        let control = cases
            .iter()
            .find(|row| field(row, "id") == &Value::String("authentic-mainnet".into()))
            .unwrap();
        let Value::String(txid) = field(control, "expected_conflicting_transaction_id") else {
            unreachable!()
        };
        let txid: [u8; 32] = fixtures::bytes(txid).try_into().unwrap();
        let input = field(control, "expected_conflicting_input");
        let Value::String(hash) = field(input, "txid") else {
            unreachable!()
        };
        let input = crate::transaction::Outpoint {
            txid: fixtures::bytes(hash).try_into().unwrap(),
            index: number(field(input, "index")) as u32,
        };
        let parsed = crate::block::Block::parse(&authentic, &first, Default::default()).unwrap();
        assert!(parsed.transactions().iter().any(|transaction| {
            transaction.txid() == txid
                && transaction
                    .inputs()
                    .iter()
                    .any(|row| row.previous_output == input)
        }));
        for (index, header) in expected_headers.iter().enumerate() {
            let (mut stream, command, _) = public_request(&listener);
            assert_eq!(command, "getheaders");
            crate::peer::wire::write_message(&mut stream, Profile::Mainnet, "headers", &[0])
                .unwrap();
            let (command, request) = public_next_request(&mut stream);
            assert_eq!(command, "getdata");
            assert_eq!(&request[..5], &[1, 2, 0, 0, 0]);
            assert_eq!(
                &request[5..],
                &crate::hash::sha256d(header),
                "actual controller request {index}"
            );
            if index < 2 {
                crate::peer::wire::write_message(
                    &mut stream,
                    Profile::Mainnet,
                    "notfound",
                    &request,
                )
                .unwrap();
            } else {
                crate::peer::wire::write_message(
                    &mut stream,
                    Profile::Mainnet,
                    "block",
                    &authentic,
                )
                .unwrap();
            }
        }
    });
    let mut coordinator = RetainedSynchronizer::open(
        &mut wallet,
        address,
        scratch.path("wallet"),
        SyncLimits {
            max_header_batches: 1,
            max_blocks: 1,
            ..SyncLimits::default()
        },
    )
    .unwrap();
    let mut clock = ClockMonitor::new(wallet.effect_floor().unwrap()).unwrap();
    for (index, header) in expected_headers.iter().enumerate() {
        // Advance only the scheduling due time to realize the next bounded
        // pass; the cursor is exclusively written by the actual controller.
        coordinator.passive_due = Instant::now();
        let RetainedSyncStep::Acquire(probe) = coordinator
            .next(&mut wallet, &mut store, &mut clock)
            .unwrap()
        else {
            panic!("pass {index} terminal probe")
        };
        coordinator
            .accept(probe.execute(), &mut wallet, &mut store, &mut clock)
            .unwrap();
        let RetainedSyncStep::Acquire(body) = coordinator
            .next(&mut wallet, &mut store, &mut clock)
            .unwrap()
        else {
            panic!("pass {index} historical body")
        };
        let result = coordinator.accept(body.execute(), &mut wallet, &mut store, &mut clock);
        if index < 2 {
            assert!(matches!(
                result,
                Err(synchronization::Error::Acquire(
                    crate::peer::AcquireError::NotFound
                ))
            ));
            assert!(coordinator.active.is_none());
        } else {
            result.unwrap();
            assert!(matches!(
                coordinator
                    .next(&mut wallet, &mut store, &mut clock)
                    .unwrap(),
                RetainedSyncStep::Idle
            ));
        }
        assert_eq!(
            coordinator.evidence_cursor.map(|point| point.hash),
            Some(crate::hash::sha256d(header)),
            "cursor retained from actual dispatch {index}"
        );
        assert!(wallet.sync_work_lease.upgrade().is_none());
    }
    server.join().unwrap();
    // Current historical-tip age is honestly stale under today's actual OS
    // clock. Positive conditional Current publication is proved separately at
    // Historical/apply_sampled, including its original-terminal age boundary.
    let state = &wallet.authority().unwrap().state;
    assert_eq!(
        state.authority.operations.len(),
        original.authority.operations.len()
    );
    let payment = state
        .authority
        .operations
        .iter()
        .find_map(|operation| {
            if let OperationDetail::Payment(payment) = &operation.detail {
                Some(payment)
            } else {
                None
            }
        })
        .unwrap();
    assert!(payment.liability_held());
    assert!(payment.resolution_history.is_empty());
    assert_ne!(
        wallet.scan_view().unwrap().availability,
        ChainAvailability::Current
    );
}

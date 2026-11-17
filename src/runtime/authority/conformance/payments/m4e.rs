//! Mined payment cases with real local transport and fixture time.
use super::*;
use crate::{
    authority::{
        ApprovalStatus, AttemptKind, AttemptPhase, BlockerCode, Operation, OperationDetail,
        PaymentDetail, PaymentState, Resolution, ResolutionKind, TransportOutcome,
    },
    block::{Block, Limits as BlockLimits},
    chainwork::Work,
    custody::Key,
    hash::sha256d,
    local_protocol::{PaymentPolicy, PolicyRequest},
    peer,
    synchronization::conformance::m4e::run_loopback,
    transaction::{AssetKind, Outpoint},
    wallet::{
        Blocker, ChainAvailability, ChainPoint, DerivationChain, ScanView, TransactionRecord, Utxo,
        payments::{liability_ids, reserved_outpoint, reserved_sat, spending_gate_clear},
    },
};
use std::{io::Read, net::TcpStream};

const CHIPNET: Profile = Profile::Chipnet;
// The last fixture timestamp is within the age limit of all three selected tips.
const UTC: u64 = 1_790_837_164;
const RECEIVE_SCRIPT: &str = "76a914a5ef72f023487561f3611a3e8d002689547e7c7388ac";
const RECIPIENT_SCRIPT: &str = "76a9142c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c88ac";
const PREPARE_KEY: [u8; 32] = [0xa2; 32];
const SUBMIT_KEY: [u8; 32] = [0xa3; 32];
const APPROVE_KEY: [u8; 32] = [0xa4; 32];
const CHECKPOINT_PHRASE: &[u8] = b"public m4e final recovery phrase";

struct FixtureTime {
    monitor: ClockMonitor,
    anchor: Instant,
    utc: u64,
    seconds: u64,
}

impl FixtureTime {
    fn new(authority: &Authority) -> Self {
        Self::starting_at(authority, UTC)
    }

    fn starting_at(authority: &Authority, utc: u64) -> Self {
        let utc = utc.max(authority.wallet.effect_floor().unwrap());
        let (monitor, anchor) = clock(authority, utc);
        Self {
            monitor,
            anchor,
            utc,
            seconds: 0,
        }
    }

    fn next(&mut self, authority: &Authority) -> Sample {
        let now = sample(
            &mut self.monitor,
            authority,
            self.utc,
            self.anchor,
            self.seconds * 1_000_000_000,
        );
        self.seconds += 1;
        now
    }

    fn sync(&mut self, authority: &Authority) -> [Sample; 3] {
        std::array::from_fn(|_| self.next(authority))
    }
}

fn point(height: u32, raw: &[u8]) -> ChainPoint {
    ChainPoint {
        height,
        hash: sha256d(&raw[..80]),
    }
}

fn header(raw: &[u8]) -> [u8; 80] {
    raw[..80].try_into().unwrap()
}

fn fixture_work(row: &Value) -> Work {
    let mut encoded: [u8; 32] = bytes(text(row, "relative_work_hex")).try_into().unwrap();
    encoded.reverse();
    Work::from_le_bytes(encoded)
}

fn coin(point: ChainPoint, txid: &str, amount_sat: u64) -> Utxo {
    Utxo {
        outpoint: Outpoint {
            txid: bytes(txid).try_into().unwrap(),
            index: 0,
        },
        amount_sat,
        asset_kind: AssetKind::PlainBch,
        script: bytes(RECEIVE_SCRIPT),
        chain: DerivationChain::Receive,
        child_index: 0,
        creation_point: point,
        coinbase: true,
    }
}

fn coin_history(coin: &Utxo) -> TransactionRecord {
    TransactionRecord {
        txid: coin.outpoint.txid,
        chain_point: coin.creation_point,
        incoming_sat: coin.amount_sat,
        outgoing_sat: 0,
        fee_sat: None,
    }
}

fn assert_totals(view: &ScanView, point: ChainPoint, confirmed: u64, immature: u64, eligible: u64) {
    assert_eq!(view.selected_tip, point);
    assert_eq!(view.scan_tip, Some(point));
    assert!(view.scan_complete && view.discovery_complete);
    assert_eq!(view.confirmed_sat, Some(confirmed));
    assert_eq!(view.immature_sat, Some(immature));
    assert_eq!(view.eligible_plain_sat, Some(eligible));
    assert_eq!(view.unsupported_token_sat, Some(0));
    assert_eq!(view.unsupported_token_output_count, Some(0));
}

fn payment_operation(state: &State) -> &Operation {
    let mut payments = state
        .authority
        .operations
        .iter()
        .filter(|op| matches!(&op.detail, OperationDetail::Payment(_)));
    let operation = payments.next().unwrap();
    assert!(payments.next().is_none());
    operation
}

fn payment(operation: &Operation) -> &PaymentDetail {
    let OperationDetail::Payment(payment) = &operation.detail else {
        panic!("expected the retained payment");
    };
    payment
}

fn assert_same_origin(expected: &Operation, actual: &Operation) {
    assert_eq!(actual.operation_id, expected.operation_id);
    assert_eq!(actual.origin_principal_id, expected.origin_principal_id);
    assert_eq!(actual.origin_grant_id, expected.origin_grant_id);
    assert_eq!(
        actual.origin_credential_generation,
        expected.origin_credential_generation
    );
    assert_eq!(
        actual.origin_recovery_generation,
        expected.origin_recovery_generation
    );
    assert_eq!(actual.account_id, expected.account_id);
    assert_eq!(
        actual.request_binding_digest,
        expected.request_binding_digest
    );
}

fn assert_restored(
    state: &State,
    operation: &Operation,
    coins: &[Utxo; 2],
    history: &[TransactionRecord; 2],
) {
    let id = operation.operation_id;
    assert_eq!(payment_operation(state), operation);
    assert_eq!(liability_ids(state), [id]);
    assert_eq!(reserved_outpoint(state, &coins[0].outpoint), Some(id));
    assert_eq!(reserved_outpoint(state, &coins[1].outpoint), None);
    assert_eq!(reserved_sat(state).unwrap(), 2_002);
    assert!(!spending_gate_clear(state));
    assert_eq!(state.scan.utxos, *coins);
    assert_eq!(state.scan.transaction_history, *history);
}

fn assert_scope(state: &State) {
    assert_eq!(
        (
            state.receive_next,
            state.receive_watch_next,
            state.change_next,
            state.change_watch_next
        ),
        (1, Some(65), 0, Some(64))
    );
    assert!(state.discovery_complete && state.authority_complete && !state.restricted);
    assert_eq!(
        state.snapshot_schema(),
        if state.restore.is_some() { 6 } else { 5 }
    );
}

fn unlock_restored(a: &mut Authority, owner_key: [u8; 32], entropy: &mut FixtureEntropy) {
    let owner = session(a, None, [0; 16], 1, owner_key);
    ok(a.dispatch_with(
        &owner,
        request(Command::Unlock(
            wire::UnlockMaterial::from_raw(PASS.to_vec()).unwrap(),
        )),
        None,
        entropy,
    ));
    assert_eq!(a.phase(), ProcessState::Unlocked);
}

fn funding_bodies() -> Vec<Vec<u8>> {
    [
        include_str!("../../../../../tests/fixtures/chipnet-325627.block.hex"),
        include_str!("../../../../../tests/fixtures/chipnet-325628.block.hex"),
        include_str!("../../../../../tests/fixtures/chipnet-325629-b.block.hex"),
        include_str!("../../../../../tests/fixtures/chipnet-325630-b2.block.hex"),
    ]
    .into_iter()
    .chain(
        include_str!("../../../../../tests/fixtures/chipnet-m4e-maturity-prefix-v1.block.hex")
            .lines(),
    )
    .map(bytes)
    .collect()
}

fn relay_peer(a: &mut Authority, at: &Sample) -> TcpStream {
    let candidate = a
        .wallet
        .runtime_relay_candidate(a.headers.as_ref().unwrap(), at)
        .unwrap()
        .unwrap();
    let frame = a.wallet.runtime_relay_frame(&candidate).unwrap();
    let context = a.wallet.capture_runtime_context().unwrap();
    let (address, server) = relay::handshake_peer(CHIPNET);
    let connection =
        peer::Connection::open(address, CHIPNET, Duration::from_secs(3), 2 * 1024 * 1024).unwrap();
    let remote = server.join().unwrap();
    a.relay = Some(RelaySlot::Ready {
        candidate,
        context,
        sender: connection.into_relay(frame).unwrap(),
    });
    remote
}

fn transmit(
    a: &mut Authority,
    time: &mut FixtureTime,
    admitted_at: &Sample,
    entropy: &mut FixtureEntropy,
    mut remote: TcpStream,
) -> Vec<u8> {
    // Use the conservative post-write checkpoint under historical fixture time.
    a.clock = Some(clock(a, admitted_at.utc()).0);
    assert!(a.sample().is_none());
    let write_at = time.next(a);
    for _ in 0..1_000 {
        ok(a.sources());
        a.pump_relay_with(Some(&write_at), entropy).unwrap();
        if a.relay.is_none() {
            break;
        }
    }
    assert!(a.relay.is_none());
    let mut transmitted = Vec::new();
    remote.read_to_end(&mut transmitted).unwrap();
    transmitted
}

#[test]
fn autonomous_grant_spends_all_eligible_bch_received_after_enrollment_on_loopback() {
    // From the fixture: B matures at 325728 and B2 is still immature.
    // A one-input, one-output Schnorr P2PKH transaction is 185 bytes at 1 sat/byte.
    const ELIGIBLE: u64 = 2_002;
    const FEE: u64 = 185;
    const SEND: u64 = ELIGIBLE - FEE;
    const BEFORE_RECEIPT: u64 = 1_790_714_700;
    let branch = json::parse(
        include_bytes!("../../../../../tests/fixtures/chipnet-m4e-admitted-reorg-v1.json"),
        Limits::SNAPSHOT,
    )
    .unwrap();
    let mature_terminal = bytes(text(field(&branch, "wire"), "mature_terminal_headers_hex"));
    let funding = funding_bodies();
    let headers = funding.iter().map(|raw| header(raw)).collect::<Vec<_>>();
    let mature = point(325_728, funding.last().unwrap());
    let context = include_str!("../../../../../tests/fixtures/chipnet-325617-325627.headers.hex")
        .lines()
        .map(|line| bytes(line).try_into().unwrap())
        .collect::<Vec<[u8; 80]>>();
    let scratch = Scratch::new();
    let wallet_path = scratch.path("w");
    pc::create_m4e_wallet(&wallet_path, BEFORE_RECEIPT);
    let store = ChainStore::create(&scratch.path("headers"), CHIPNET, &context).unwrap();
    let mut runtime = unlock_existing(
        Runtime::open(Config {
            profile: CHIPNET,
            state_dir: wallet_path,
            peer: scratch.1.local_addr().unwrap(),
            headers: Some(store),
        })
        .unwrap(),
    );
    let a = &mut runtime.authority;
    let mut time = FixtureTime::starting_at(a, BEFORE_RECEIPT);
    let mut entropy = FixtureEntropy::new();
    let owner = owner_session(a, None);
    let fresh = saved(a);
    assert_eq!(
        fresh.default_policy,
        crate::authority::Policy::ApprovalRequired
    );
    assert_eq!(fresh.policy_revision, 2);
    let policy_at = time.next(a);
    let (_, recipe) = ok(a.dispatch_with(
        &owner,
        rrequest(Command::SetPaymentPolicy(PolicyRequest {
            wallet_id: WALLET,
            request_key: [0xa8; 32],
            expected_policy_revision: 2,
            policy: PaymentPolicy::Autonomous,
        })),
        Some(&policy_at),
        &mut entropy,
    ));
    ok(a.check_reply_time_with(&owner, &recipe, Some(&policy_at), &mut entropy));
    let enrollment_at = time.next(a);
    let (credential, recipe) = enroll(a, &owner, &enrollment_at, &mut entropy, 0xa1, None);
    ok(a.check_reply_time_with(&owner, &recipe, Some(&enrollment_at), &mut entropy));
    let enrollment = saved(a);
    assert_issue_receipt(&enrollment, 0xa1);
    assert!(enrollment.scan.utxos.is_empty());
    assert_eq!(
        enrollment.default_policy,
        crate::authority::Policy::Autonomous
    );
    assert_eq!(enrollment.policy_revision, 3);

    // Use that same grant to allocate the address before the mined fixture
    // outputs can enter the wallet's scan or become eligible to spend.
    let receive_at = time.next(a);
    let actor = session(
        a,
        Some(&receive_at),
        credential.integration_id,
        credential.credential_generation,
        *credential.credential_key.as_ref().unwrap().as_bytes(),
    );
    let (receive, recipe) = ok(a.dispatch_with(
        &actor,
        rrequest(Command::Receive(ReceiveRequest {
            wallet_id: WALLET,
            account_id: ACCOUNT,
            profile: CHIPNET,
            request_key: [0xa0; 32],
        })),
        Some(&receive_at),
        &mut entropy,
    ));
    ok(a.check_reply_time_with(&actor, &recipe, Some(&receive_at), &mut entropy));
    assert_eq!(
        text(field(&data(&receive), "operation"), "script_hex"),
        RECEIVE_SCRIPT
    );
    let receipt_time = u32::from_le_bytes(headers[2][68..72].try_into().unwrap());
    assert!(receive_at.utc() < u64::from(receipt_time));

    // Advance both fixture clocks to the selected maturity tip's time.
    time.seconds = UTC - BEFORE_RECEIPT;
    let begin = time.next(a);
    let store = a.headers.as_mut().unwrap();
    a.wallet.begin_sync(store.chain(), &begin).unwrap();
    store.admit_batch(&headers[1..], UTC).unwrap();
    for (body, header) in funding.iter().zip(&headers) {
        let block = Block::parse(body, header, BlockLimits::default()).unwrap();
        a.wallet.scan_block(store.chain(), &block).unwrap();
    }
    let mature_samples = time.sync(a);
    let complete = run_loopback(
        &mut a.wallet,
        a.headers.as_mut().unwrap(),
        &a.spool,
        mature_samples.each_ref(),
        &[&mature_terminal],
        |_, _, _| {},
    );
    assert!(complete.view.spend_ready);
    assert_totals(&complete.view, mature, 5_005, 3_003, ELIGIBLE);
    let prepare = wallet::PrepareRequest {
        wallet_id: WALLET,
        account_id: ACCOUNT,
        profile: CHIPNET,
        request_key: PREPARE_KEY,
        recipient_script: bytes(RECIPIENT_SCRIPT).try_into().unwrap(),
        amount_sat: SEND,
    };
    let before = time.next(a);
    let work = a
        .start_prepare_with(&actor, prepare, Some(&before), &mut entropy)
        .unwrap();
    let prepared_at = time.next(a);
    let (prepared, recipe) = ok(a.prepare_reply_with(
        &actor,
        wire::CorrelationId::new("yolo").unwrap(),
        prepare,
        work,
        Some(&prepared_at),
        &mut entropy,
    ));
    ok(a.check_reply_time_with(&actor, &recipe, Some(&prepared_at), &mut entropy));
    let operation_id = bytes(text(field(&data(&prepared), "operation"), "operation_id"))
        .try_into()
        .unwrap();
    let prepared = saved(a);
    let operation = payment_operation(&prepared);
    assert_eq!(operation.origin_grant_id, Some(credential.grant_id));
    let preview = payment(operation).preview.as_ref().unwrap();
    let [input] = preview.inputs.as_slice() else {
        panic!("only the mature receipt is eligible");
    };
    assert_eq!(input.amount_sat, ELIGIBLE);
    assert_eq!(input.creation_point, point(325_629, &funding[2]));
    assert_eq!(
        (preview.amount_sat, preview.fee_sat, preview.serialized_size),
        (SEND, FEE, 185)
    );
    assert!(preview.change.is_none());

    let submit_at = time.next(a);
    let submit = OperationRequest {
        wallet_id: WALLET,
        operation_id,
        request_key: SUBMIT_KEY,
    };
    let (_, recipe) = ok(a.dispatch_with(
        &actor,
        rrequest(Command::SubmitPayment(submit)),
        Some(&submit_at),
        &mut entropy,
    ));
    ok(a.check_reply_time_with(&actor, &recipe, Some(&submit_at), &mut entropy));
    let intended = saved(a);
    let detail = payment(payment_operation(&intended));
    assert_eq!(detail.state, PaymentState::Ready);
    assert!(detail.approval.is_none() && detail.signed.is_none());
    let work = a
        .wallet
        .runtime_sign_ready_start(a.headers.as_ref().unwrap(), &submit_at)
        .unwrap()
        .unwrap();
    let sign_at = time.next(a);
    a.wallet
        .runtime_sign_ready_finish(work, a.headers.as_ref().unwrap(), &sign_at, &mut entropy)
        .unwrap();
    let signed = saved(a);
    let evidence = payment(payment_operation(&signed)).signed.as_ref().unwrap();
    assert_eq!(evidence.bytes.len(), FEE as usize);
    assert_eq!(evidence.txid, sha256d(&evidence.bytes));
    let mut outputs = vec![1]; // One output, followed by the four-byte lock time.
    outputs.extend_from_slice(&SEND.to_le_bytes());
    outputs.push(25);
    outputs.extend_from_slice(&prepare.recipient_script);
    assert_eq!(&evidence.bytes[146..181], outputs.as_slice());

    let admit_at = time.next(a);
    let mut remote = relay_peer(a, &admit_at);
    relay::no_bytes(&mut remote);
    assert!(a.admit_relay_with(Some(&admit_at), &mut entropy).unwrap());
    relay::no_bytes(&mut remote);
    let transmitted = transmit(a, &mut time, &admit_at, &mut entropy, remote);
    assert_eq!(transmitted.len(), 24 + FEE as usize);
    assert_eq!(&transmitted[4..16], b"tx\0\0\0\0\0\0\0\0\0\0");
    assert_eq!(&transmitted[24..], evidence.bytes.as_slice());

    let ended = saved(a);
    assert_eq!(liability_ids(&ended), [operation_id]);
    assert_eq!(reserved_sat(&ended).unwrap(), ELIGIBLE);
    let operation = payment_operation(&ended);
    let detail = payment(operation);
    assert_eq!(detail.state, PaymentState::Uncertain);
    let [attempt] = detail.attempts.as_slice() else {
        panic!("one ordinary attempt");
    };
    assert_eq!(attempt.authority.grant_id, Some(credential.grant_id));
    assert_eq!(attempt.authority.policy_revision, 3);
    assert_eq!(attempt.authority.approval_binding_digest, None);
    assert_eq!(
        attempt.transport_outcome,
        TransportOutcome::LocalWriteComplete
    );
    let before_replay = fs::read(a.spool.join("wallet.oliv")).unwrap();
    let replay_at = time.next(a);
    let (replay, recipe) = ok(a.dispatch_with(
        &actor,
        rrequest(Command::SubmitPayment(submit)),
        Some(&replay_at),
        &mut entropy,
    ));
    ok(a.check_reply_time_with(&actor, &recipe, Some(&replay_at), &mut entropy));
    assert_eq!(
        bytes(text(field(&data(&replay), "operation"), "operation_id")),
        operation_id
    );
    assert_eq!(
        fs::read(a.spool.join("wallet.oliv")).unwrap(),
        before_replay
    );
    assert!(a.relay.is_none());
}

#[test]
fn final_checkpoint_preserves_admitted_liability_and_reconciles_on_loopback() {
    let branch = json::parse(
        include_bytes!("../../../../../tests/fixtures/chipnet-m4e-admitted-reorg-v1.json"),
        Limits::SNAPSHOT,
    )
    .unwrap();
    let wire_answers = field(&branch, "wire");
    let body_answers = field(wire_answers, "block_frames_hex");
    let mature_terminal = bytes(text(wire_answers, "mature_terminal_headers_hex"));
    let inclusion_headers = bytes(text(wire_answers, "inclusion_headers_hex"));
    let inclusion_terminal = bytes(text(wire_answers, "inclusion_terminal_headers_hex"));
    let winner_headers = bytes(text(wire_answers, "winner_headers_hex"));
    let inclusion_frame = bytes(text(body_answers, "inclusion"));
    let alternate_frame = bytes(text(body_answers, "alternate"));
    let extension_frame = bytes(text(body_answers, "extension"));
    let inclusion_body = bytes(include_str!(
        "../../../../../tests/fixtures/chipnet-325729-m4e-inclusion.block.hex"
    ));
    let alternate_body = bytes(include_str!(
        "../../../../../tests/fixtures/chipnet-325729-m4e-alternate.block.hex"
    ));
    let extension_body = bytes(include_str!(
        "../../../../../tests/fixtures/chipnet-325730-m4e-extension.block.hex"
    ));
    for (frame, body) in [
        (&inclusion_frame, &inclusion_body),
        (&alternate_frame, &alternate_body),
        (&extension_frame, &extension_body),
    ] {
        assert_eq!(&frame[24..], body.as_slice());
    }
    let inclusion = point(325_729, &inclusion_body);
    let alternate = point(325_729, &alternate_body);
    let winner = point(325_730, &extension_body);
    let [inclusion_row, alternate_row, winner_row]: &[Value; 3] =
        array(field(&branch, "blocks")).try_into().unwrap();
    let inclusion_work = fixture_work(inclusion_row);
    let winner_work = fixture_work(winner_row);
    assert_eq!(inclusion_work, fixture_work(alternate_row));
    assert!(winner_work > inclusion_work);
    let tx_frame = bytes(include_str!(
        "../../../../../tests/fixtures/chipnet-m4e-payment.tx-frame.hex"
    ));
    let tx = &tx_frame[24..];
    let txid: [u8; 32] = bytes("e6925b4f0f8483cd09bfc6797f8ef628ebcb5ce0dda1866d3a034e8774f4091e")
        .try_into()
        .unwrap();
    assert_eq!(tx.len(), 185);
    assert_eq!(sha256d(tx), txid);
    assert!(inclusion_body.ends_with(tx));

    let funding = funding_bodies();
    assert_eq!(funding.len(), 102);
    let headers = funding.iter().map(|raw| header(raw)).collect::<Vec<_>>();
    let near_mature = point(325_727, &funding[100]);
    let mature = point(325_728, &funding[101]);
    let coins = [
        coin(
            point(325_629, &funding[2]),
            "4220959ea4e405c6edb871a2fd92131c5511aedd8bb6ae32c99959062ca35067",
            2_002,
        ),
        coin(
            point(325_630, &funding[3]),
            "7b4b17fed4254c046d5f726626c6716d08f0f17f497b2f371151d4fdb0984720",
            3_003,
        ),
    ];
    let history = [coin_history(&coins[1]), coin_history(&coins[0])];

    let context = include_str!("../../../../../tests/fixtures/chipnet-325617-325627.headers.hex")
        .lines()
        .map(|line| bytes(line).try_into().unwrap())
        .collect::<Vec<[u8; 80]>>();
    let scratch = Scratch::new();
    let wallet_path = scratch.path("w");
    let store_path = scratch.path("headers");
    pc::create_m4e_wallet(&wallet_path, UTC);
    let config = |headers| Config {
        profile: CHIPNET,
        state_dir: wallet_path.clone(),
        peer: scratch.1.local_addr().unwrap(),
        headers: Some(headers),
    };
    let store = ChainStore::create(&store_path, CHIPNET, &context).unwrap();
    let mut runtime = unlock_existing(Runtime::open(config(store)).unwrap());
    let a = &mut runtime.authority;
    let mut time = FixtureTime::new(a);
    let mut entropy = FixtureEntropy::new();
    let owner = owner_session(a, None);
    let initial = time.next(a);
    let (receive, recipe) = ok(a.dispatch_with(
        &owner,
        rrequest(Command::Receive(ReceiveRequest {
            wallet_id: WALLET,
            account_id: ACCOUNT,
            profile: CHIPNET,
            request_key: [0xa0; 32],
        })),
        Some(&initial),
        &mut entropy,
    ));
    ok(a.check_reply_time_with(&owner, &recipe, Some(&initial), &mut entropy));
    assert_eq!(
        text(field(&data(&receive), "operation"), "script_hex"),
        RECEIVE_SCRIPT
    );
    let enrollment_sample = time.next(a);
    let (credential, recipe) = enroll(a, &owner, &enrollment_sample, &mut entropy, 0xa1, None);
    ok(a.check_reply_time_with(&owner, &recipe, Some(&enrollment_sample), &mut entropy));
    assert_issue_receipt(&saved(a), 0xa1);

    let begin = time.next(a);
    let store = a.headers.as_mut().unwrap();
    a.wallet.begin_sync(store.chain(), &begin).unwrap();
    assert_scope(&saved(a));
    let store = a.headers.as_mut().unwrap();
    store.admit_batch(&headers[1..101], UTC).unwrap();
    for (body, header) in funding[..101].iter().zip(&headers) {
        let block = Block::parse(body, header, BlockLimits::default()).unwrap();
        a.wallet.scan_block(store.chain(), &block).unwrap();
    }
    assert_totals(&a.wallet.scan_view().unwrap(), near_mature, 5_005, 5_005, 0);
    store.admit_batch(&headers[101..], UTC).unwrap();
    let last = Block::parse(&funding[101], &headers[101], BlockLimits::default()).unwrap();
    let view = a.wallet.scan_block(store.chain(), &last).unwrap();
    assert_totals(&view, mature, 5_005, 3_003, 2_002);
    assert_eq!(a.wallet.scanned_utxos().unwrap(), coins);
    assert_eq!(a.wallet.scanned_transactions().unwrap(), history);

    let mature_samples = time.sync(a);
    let complete = run_loopback(
        &mut a.wallet,
        a.headers.as_mut().unwrap(),
        &a.spool,
        mature_samples.each_ref(),
        &[&mature_terminal],
        |_, _, _| {},
    );
    assert!(complete.header_complete && complete.view.spend_ready);
    assert_eq!(complete.view.availability, ChainAvailability::Current);
    assert_totals(&complete.view, mature, 5_005, 3_003, 2_002);

    let prepare_at = time.next(a);
    let actor = session(
        a,
        Some(&prepare_at),
        credential.integration_id,
        credential.credential_generation,
        *credential.credential_key.as_ref().unwrap().as_bytes(),
    );
    let prepare = wallet::PrepareRequest {
        wallet_id: WALLET,
        account_id: ACCOUNT,
        profile: CHIPNET,
        request_key: PREPARE_KEY,
        recipient_script: bytes(RECIPIENT_SCRIPT).try_into().unwrap(),
        amount_sat: 1_700,
    };
    let work = a
        .start_prepare_with(&actor, prepare, Some(&prepare_at), &mut entropy)
        .unwrap();
    let preparing = saved(a);
    let preparation = payment(payment_operation(&preparing));
    assert_eq!(preparation.state, PaymentState::Preparing);
    assert!(!preparation.liability_held() && preparation.attempts.is_empty());
    let prepared_at = time.next(a);
    let (reply, recipe) = ok(a.prepare_reply_with(
        &actor,
        wire::CorrelationId::new("m4e").unwrap(),
        prepare,
        work,
        Some(&prepared_at),
        &mut entropy,
    ));
    ok(a.check_reply_time_with(&actor, &recipe, Some(&prepared_at), &mut entropy));
    let operation_id: [u8; 16] = bytes(text(field(&data(&reply), "operation"), "operation_id"))
        .try_into()
        .unwrap();
    let prepared = saved(a);
    let operation = payment_operation(&prepared);
    assert_same_origin(payment_operation(&preparing), operation);
    assert_eq!(operation.operation_id, operation_id);
    assert_eq!(operation.origin_principal_id, credential.integration_id);
    assert_eq!(operation.origin_grant_id, Some(credential.grant_id));
    assert_eq!(
        operation.origin_credential_generation,
        credential.credential_generation
    );
    let detail = payment(operation);
    assert_eq!(detail.state, PaymentState::Prepared);
    assert!(!detail.liability_held() && detail.attempts.is_empty() && detail.signed.is_none());
    let preview = detail.preview.as_ref().unwrap();
    assert_eq!(
        (preview.amount_sat, preview.fee_sat, preview.serialized_size),
        (1_700, 302, 185)
    );
    assert_eq!(
        preview.recipient,
        "bchtest:qqkzctpv9skzctpv9skzctpv9skzctpv9sm497xggv"
    );
    assert_eq!(preview.recipient_script, prepare.recipient_script);
    assert!(preview.change.is_none());
    let [input] = preview.inputs.as_slice() else {
        panic!("only B is eligible");
    };
    assert_eq!(input.outpoint, coins[0].outpoint);
    assert_eq!(input.creation_point, coins[0].creation_point);
    assert_eq!(input.amount_sat, coins[0].amount_sat);
    assert!(input.coinbase && input.child_index == 0 && input.chain == DerivationChain::Receive);
    assert_eq!(input.script.as_slice(), coins[0].script.as_slice());
    assert_eq!(
        reserved_outpoint(&prepared, &coins[0].outpoint),
        Some(operation_id)
    );
    assert!(!spending_gate_clear(&prepared));

    let submit_at = time.next(a);
    let submit = OperationRequest {
        wallet_id: WALLET,
        operation_id,
        request_key: SUBMIT_KEY,
    };
    let (reply, recipe) = ok(a.dispatch_with(
        &actor,
        rrequest(Command::SubmitPayment(submit)),
        Some(&submit_at),
        &mut entropy,
    ));
    ok(a.check_reply_time_with(&actor, &recipe, Some(&submit_at), &mut entropy));
    assert_eq!(
        bytes(text(field(&data(&reply), "operation"), "operation_id")),
        operation_id
    );
    let pending = saved(a);
    assert_eq!(
        pending.default_policy,
        crate::authority::Policy::ApprovalRequired
    );
    assert_eq!(pending.policy_revision, 2);
    assert_same_origin(operation, payment_operation(&pending));
    let detail = payment(payment_operation(&pending));
    assert_eq!(detail.state, PaymentState::PendingApproval);
    assert!(detail.submission_requested && detail.approval.is_none());
    assert!(!detail.liability_held() && detail.attempts.is_empty() && detail.signed.is_none());
    assert!(
        a.wallet
            .runtime_sign_ready_start(a.headers.as_ref().unwrap(), &submit_at)
            .unwrap()
            .is_none()
    );

    let approve_at = time.next(a);
    let (approved, recipe) = ok(a.dispatch_with(
        &owner,
        rrequest(Command::ApprovePayment(wire::ApprovalRequest {
            wallet_id: WALLET,
            request_key: APPROVE_KEY,
            operation_id,
            preview_digest: detail.preview_digest.unwrap(),
            expected_policy_revision: 2,
            expected_recovery_generation: RECOVERY,
        })),
        Some(&approve_at),
        &mut entropy,
    ));
    ok(a.check_reply_time_with(&owner, &recipe, Some(&approve_at), &mut entropy));
    assert_eq!(
        bytes(text(field(&data(&approved), "operation"), "operation_id")),
        operation_id
    );
    let intended = saved(a);
    assert_same_origin(operation, payment_operation(&intended));
    let detail = payment(payment_operation(&intended));
    assert_eq!(detail.state, PaymentState::Ready);
    assert!(detail.submission_requested);
    assert!(!detail.liability_held() && detail.attempts.is_empty() && detail.signed.is_none());
    let work = a
        .wallet
        .runtime_sign_ready_start(a.headers.as_ref().unwrap(), &approve_at)
        .unwrap()
        .unwrap();
    let sign_at = time.next(a);
    a.wallet
        .runtime_sign_ready_finish(work, a.headers.as_ref().unwrap(), &sign_at, &mut entropy)
        .unwrap();
    let signed = saved(a);
    assert_same_origin(operation, payment_operation(&signed));
    assert_eq!(
        signed.authority.request_bindings,
        intended.authority.request_bindings
    );
    let detail = payment(payment_operation(&signed));
    assert_eq!(detail.state, PaymentState::Ready);
    assert!(!detail.liability_held() && detail.attempts.is_empty());
    assert_eq!(detail.preview.as_ref(), Some(preview));
    assert_eq!(reserved_sat(&signed).unwrap(), 2_002);
    assert!(!spending_gate_clear(&signed));
    let evidence = detail.signed.as_ref().unwrap();
    assert_eq!(evidence.bytes, tx);
    assert_eq!(evidence.txid, txid);
    assert_eq!(evidence.digest, sha256(tx));
    for (effect, key) in [
        (EffectTag::Prepare, PREPARE_KEY),
        (EffectTag::Submit, SUBMIT_KEY),
    ] {
        let binding = signed
            .authority
            .find_binding(&credential.integration_id, effect, &key)
            .unwrap();
        assert_eq!(binding.result, BindingResult::Operation { operation_id });
        if effect == EffectTag::Prepare {
            assert_eq!(binding.payload_digest, operation.request_binding_digest);
        }
    }

    let admit_at = time.next(a);
    let mut remote = relay_peer(a, &admit_at);
    relay::no_bytes(&mut remote);
    ok(a.sources());
    assert!(a.admit_relay_with(Some(&admit_at), &mut entropy).unwrap());
    assert!(matches!(a.relay, Some(RelaySlot::Sending { .. })));
    let admitted = saved(a);
    assert_same_origin(operation, payment_operation(&admitted));
    assert_eq!(
        admitted.authority.request_bindings,
        signed.authority.request_bindings
    );
    let detail = payment(payment_operation(&admitted));
    assert_eq!(detail.state, PaymentState::Submitting);
    assert_eq!(liability_ids(&admitted), [operation_id]);
    let [attempt] = detail.attempts.as_slice() else {
        panic!("one ordinary admission");
    };
    assert_eq!(
        (
            attempt.number,
            attempt.kind,
            attempt.phase,
            attempt.transport_outcome
        ),
        (
            1,
            AttemptKind::Ordinary,
            AttemptPhase::Admitted,
            TransportOutcome::Pending
        )
    );
    assert_eq!(attempt.admitted_at_utc, admit_at.utc());
    assert_eq!(attempt.signed_transaction_digest, evidence.digest);
    assert_eq!(attempt.authority.principal_id, credential.integration_id);
    relay::no_bytes(&mut remote);

    let transmitted = transmit(a, &mut time, &admit_at, &mut entropy, remote);
    assert_eq!(transmitted, tx_frame);
    let ended = saved(a);
    assert_eq!(ended.last_effect, admitted.last_effect);
    let ended_operation = payment_operation(&ended);
    assert_same_origin(operation, ended_operation);
    assert_eq!(
        ended.authority.request_bindings,
        signed.authority.request_bindings
    );
    let detail = payment(ended_operation);
    assert_eq!(detail.state, PaymentState::Uncertain);
    assert_eq!(liability_ids(&ended), [operation_id]);
    let mut ended_attempt = attempt.clone();
    ended_attempt.phase = AttemptPhase::Ended;
    ended_attempt.transport_outcome = TransportOutcome::LocalWriteComplete;
    assert_eq!(detail.attempts, [ended_attempt]);
    assert_eq!(detail.signed.as_ref(), Some(evidence));

    // One exact frame crossed loopback, and the handoff left a liability.
    // Close the writer and use only the released checkpoint for recovery.
    let stopped_at = time.next(a);
    let (_, shutdown) = ok(a.dispatch_with(
        &owner,
        request(Command::Shutdown),
        Some(&stopped_at),
        &mut entropy,
    ));
    assert_eq!(a.phase(), ProcessState::Stopping);
    assert!(shutdown.retires_connection());
    runtime.endpoints.close().unwrap();
    drop(runtime.authority);
    let artifact_path = scratch.path("checkpoint.oliv");
    let point = {
        let store = ChainStore::open(&store_path, CHIPNET, &context).unwrap();
        Wallet::seal_checkpoint(
            &wallet_path,
            &wallet_path,
            &store,
            &artifact_path,
            PASS,
            CHECKPOINT_PHRASE,
        )
        .unwrap()
    };
    fs::remove_dir_all(&wallet_path).unwrap();
    fs::remove_file(&store_path).unwrap();
    assert!(!wallet_path.exists() && !store_path.exists());
    let restored_wallet = scratch.path("restored");
    let restored_store = scratch.path("restored-headers");
    let restored = Wallet::restore_checkpoint(
        || Ok((restored_wallet.clone(), restored_store.clone())),
        CHIPNET,
        &context,
        &artifact_path,
        point,
        (CHECKPOINT_PHRASE, PASS),
    )
    .unwrap();
    assert!(restored.is_locked());
    drop(restored);
    let config = |headers| Config {
        profile: CHIPNET,
        state_dir: restored_wallet.clone(),
        peer: scratch.1.local_addr().unwrap(),
        headers: Some(headers),
    };
    let store = ChainStore::open(&restored_store, CHIPNET, &context).unwrap();
    let mut runtime = Runtime::open(config(store)).unwrap();
    let a = &mut runtime.authority;
    let owner_key = fs::read(restored_wallet.join("owner.bootstrap"))
        .unwrap()
        .try_into()
        .unwrap();
    unlock_restored(a, owner_key, &mut entropy);
    let envelope = fs::read(restored_wallet.join("wallet.oliv")).unwrap();
    let restored_header = Header::parse(&envelope, CHIPNET, Kind::Snapshot).unwrap();
    let restored_key = Key::derive(PASS, &restored_header.salt).unwrap();
    let decode_restored = |envelope: &[u8]| {
        let header = Header::parse(envelope, CHIPNET, Kind::Snapshot).unwrap();
        let mut plaintext = restored_key.open(&header, envelope).unwrap();
        let state = State::decode(&plaintext, &header).unwrap();
        plaintext.fill(0);
        state
    };
    let read_restored =
        |a: &Authority| decode_restored(&fs::read(a.spool.join("wallet.oliv")).unwrap());
    let pending_restore = decode_restored(&envelope);
    let restore = pending_restore.restore.unwrap();
    assert_eq!(restore.point, point);
    assert!(restore.activation.is_none() && pending_restore.restricted);
    assert_eq!(pending_restore.availability, ChainAvailability::Unavailable);
    assert!(
        pending_restore
            .authority
            .grants
            .iter()
            .all(|grant| grant.revoked)
    );
    let mut expected = ended_operation.clone();
    let OperationDetail::Payment(detail) = &mut expected.detail else {
        unreachable!()
    };
    detail.approval.as_mut().unwrap().status = ApprovalStatus::Invalidated;
    assert_restored(&pending_restore, &expected, &coins, &history);
    let ended_operation = &expected;
    for binding in &ended.authority.request_bindings {
        assert_eq!(
            pending_restore.authority.find_binding(
                &binding.principal_id,
                binding.effect_tag,
                &binding.request_key
            ),
            Some(binding)
        );
    }
    assert!(a.relay.is_none());
    let owner = session(a, None, [0; 16], 1, owner_key);
    let status = wire::decode_reply(
        ok(a.dispatch_with(
            &owner,
            request(Command::Read(wallet::ReadRequest::GetRecoveryStatus {
                wallet_id: WALLET,
            })),
            None,
            &mut entropy,
        ))
        .0
        .as_bytes(),
    )
    .unwrap();
    let commitment = status.into_recovery_state_commitment().unwrap();
    let mut time = FixtureTime::new(a);
    let activate_at = time.next(a);
    let enable = wire::EnableRequest {
        wallet_id: WALLET,
        request_key: restore.request_key(commitment),
        expected_recovery_generation: RECOVERY,
        expected_state_commitment: commitment,
    };
    let activate = wire::ActivateRecoveryRequest {
        enable,
        point,
        instance: restore.instance,
        confirm_exclusive: true,
    };
    let (receipt, recipe) = ok(a.dispatch_with(
        &owner,
        request(Command::ActivateRecovery(activate)),
        Some(&activate_at),
        &mut entropy,
    ));
    ok(a.check_reply_time_with(&owner, &recipe, Some(&activate_at), &mut entropy));
    let activated = read_restored(a);
    assert!(!activated.restricted && activated.restore.unwrap().activation.is_some());
    assert_restored(&activated, ended_operation, &coins, &history);
    let activation_snapshot = fs::read(restored_wallet.join("wallet.oliv")).unwrap();
    let (replay, recipe) = ok(a.dispatch_with(
        &owner,
        request(Command::ActivateRecovery(activate)),
        Some(&activate_at),
        &mut entropy,
    ));
    ok(a.check_reply_time_with(&owner, &recipe, Some(&activate_at), &mut entropy));
    assert_eq!(receipt.as_bytes(), replay.as_bytes());
    let (generic, _) = ok(a.dispatch_with(
        &owner,
        request(Command::EnableWallet(enable)),
        Some(&activate_at),
        &mut entropy,
    ));
    assert_eq!(error(&generic), RefusalCode::AccountRestricted);
    assert_eq!(
        fs::read(restored_wallet.join("wallet.oliv")).unwrap(),
        activation_snapshot
    );

    let fresh_samples = time.sync(a);
    let held = run_loopback(
        &mut a.wallet,
        a.headers.as_mut().unwrap(),
        &a.spool,
        fresh_samples.each_ref(),
        &[&mature_terminal],
        |_, _, _| {},
    );
    assert_eq!(held.view.availability, ChainAvailability::Current);
    assert_eq!(held.view.blocker, Some(Blocker::PendingReconciliation));
    assert!(!held.view.spend_ready);
    assert!(
        a.wallet
            .runtime_relay_candidate(a.headers.as_ref().unwrap(), &fresh_samples[2])
            .unwrap()
            .is_none()
    );
    let retained_bindings = activated.authority.request_bindings.clone();

    let inclusion_samples = time.sync(a);
    let complete = run_loopback(
        &mut a.wallet,
        a.headers.as_mut().unwrap(),
        &a.spool,
        inclusion_samples.each_ref(),
        &[&inclusion_headers, &inclusion_terminal, &inclusion_frame],
        |_, _, _| {},
    );
    assert_eq!(
        (
            complete.admitted_headers,
            complete.scanned_blocks,
            complete.header_complete
        ),
        (1, 1, true)
    );
    assert_eq!(complete.view.availability, ChainAvailability::Current);
    assert_eq!(
        a.headers.as_ref().unwrap().chain().selected_tip().work,
        inclusion_work
    );
    assert_totals(&complete.view, inclusion, 3_003, 0, 3_003);
    let confirmed = read_restored(a);
    assert!(complete.view.spend_ready);
    let mut confirmed_operation = ended_operation.clone();
    let OperationDetail::Payment(detail) = &mut confirmed_operation.detail else {
        unreachable!()
    };
    detail.state = PaymentState::Confirmed;
    detail.blocker = None;
    detail.resolution_history.push(Resolution {
        kind: ResolutionKind::Confirmed,
        supporting_point: inclusion,
        transaction_id: txid,
        account_scan_tip: inclusion,
        observed_at_utc: inclusion_samples[2].utc(),
        invalidated_at_view: None,
    });
    assert_eq!(payment_operation(&confirmed), &confirmed_operation);
    assert_eq!(confirmed.authority.request_bindings, retained_bindings);
    assert!(payment(&confirmed_operation).ordinary_eligibility_retired());
    assert!(liability_ids(&confirmed).is_empty() && spending_gate_clear(&confirmed));
    assert_eq!(reserved_sat(&confirmed).unwrap(), 0);
    assert_eq!(confirmed.scan.utxos, [coins[1].clone()]);
    assert_eq!(
        confirmed.scan.transaction_history,
        [
            TransactionRecord {
                txid,
                chain_point: inclusion,
                incoming_sat: 0,
                outgoing_sat: 2_002,
                fee_sat: Some(302)
            },
            history[0].clone(),
            history[1].clone(),
        ]
    );

    let mut restored_operation = confirmed_operation;
    let OperationDetail::Payment(detail) = &mut restored_operation.detail else {
        unreachable!()
    };
    detail.state = PaymentState::Uncertain;
    detail.blocker = Some(BlockerCode::PendingReconciliation);
    detail.resolution_history[0].invalidated_at_view = Some(winner);
    assert!(detail.ordinary_eligibility_retired());
    assert_eq!(detail.next_ordinary_relay_at_utc().unwrap(), None);
    let winner_samples = time.sync(a);
    let snapshot_path = a.spool.join("wallet.oliv");
    let mut saw_header = false;
    let complete = run_loopback(
        &mut a.wallet,
        a.headers.as_mut().unwrap(),
        &a.spool,
        winner_samples.each_ref(),
        &[
            &winner_headers,
            &inclusion_terminal,
            &alternate_frame,
            &extension_frame,
        ],
        |wallet, store, index| {
            if index == 0 {
                let selected = store.chain().selected_tip();
                assert_eq!(
                    (selected.height, selected.hash),
                    (winner.height, winner.hash)
                );
                assert_eq!(selected.work, winner_work);
                assert_eq!(
                    store.chain().tip(&alternate.hash).unwrap().work,
                    inclusion_work
                );
                let view = wallet.scan_view().unwrap();
                assert_eq!((view.selected_tip, view.scan_tip), (winner, Some(mature)));
                assert!(!view.scan_complete && view.confirmed_sat.is_none());
                let durable = decode_restored(&fs::read(&snapshot_path).unwrap());
                assert_eq!(durable.authority.request_bindings, retained_bindings);
                assert_restored(&durable, &restored_operation, &coins, &history);
                saw_header = true;
            }
        },
    );
    assert!(saw_header);
    assert_eq!(
        (
            complete.admitted_headers,
            complete.scanned_blocks,
            complete.header_complete
        ),
        (2, 2, true)
    );
    assert_totals(&complete.view, winner, 5_005, 0, 5_005);
    assert_eq!(complete.view.availability, ChainAvailability::Current);
    assert_eq!(complete.view.blocker, Some(Blocker::PendingReconciliation));
    assert!(!complete.view.spend_ready);
    let restored = read_restored(a);
    assert_scope(&restored);
    assert_restored(&restored, &restored_operation, &coins, &history);
    assert_eq!(restored.authority.request_bindings, retained_bindings);

    drop(runtime);
    let store = ChainStore::open(&restored_store, CHIPNET, &context).unwrap();
    assert!(store.chain().tip(&inclusion.hash).is_some());
    assert_eq!(
        &store.chain().selected_path()[100..],
        &[near_mature.hash, mature.hash, alternate.hash, winner.hash]
    );
    let mut runtime = Runtime::open(config(store)).unwrap();
    let a = &mut runtime.authority;
    unlock_restored(a, owner_key, &mut entropy);
    let reopened = read_restored(a);
    assert_scope(&reopened);
    assert_restored(&reopened, &restored_operation, &coins, &history);
    assert_eq!(reopened.authority.request_bindings, retained_bindings);
    let store = a.headers.as_mut().unwrap();
    let replay = store
        .admit_batch(&[header(&alternate_body), header(&extension_body)], UTC)
        .unwrap();
    assert_eq!(replay.added, 0);
    assert!(replay.detached.is_empty() && replay.attached.is_empty());
    let view = a.wallet.reconcile_chain(store.chain()).unwrap();
    assert_totals(&view, winner, 5_005, 0, 5_005);
    assert!(!view.spend_ready && view.availability != ChainAvailability::Current);
    let replayed = read_restored(a);
    assert_restored(&replayed, &restored_operation, &coins, &history);
    assert_eq!(replayed.authority.request_bindings, retained_bindings);
}

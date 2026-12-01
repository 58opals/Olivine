//! Two independent vaults and competing payments on a mined Chipnet fork.
use super::*;
use crate::{
    contextual::Clock,
    synchronization::conformance::m4e::passive_history_on_loopback,
    wallet::{EffectKind, OperationSelector, ReadRequest},
};
use std::path::Path;

const MAC_VAULT: &[u8] = b"public M4E separate owner vault";
const THIRD_VAULT: &[u8] = b"public M4E independently seeded vault";
const PACKAGE_CODE: &[u8] = b"public M4E pairing archive code";
const BASE: [u8; 32] = [0x81; 32];
const FIRST_SCRIPT: &str = "76a91417a95184b6b158dcb8d576fc182d9b7f14377d0488ac";
const RUNNER_RECEIVE: &str = "76a914d7a392c96ff17d9a75b48d44b4441a5d8ce74b3d88ac";
const OWNER_RECEIVE: &str = "76a914ac8e2263725951ec06b28bb5d79ce611f39b543888ac";
const THIRD_RECEIVE: &str = "76a914b45180ddaa75b196f40348ba1628f89bcfecdc8388ac";
const RUNNER_CHANGE: &str = "76a91433570dae5b273ec96198362f6da6aa0b4139482388ac";
const OWNER_CHANGE: &str = "76a9142e937c33f0f85a41f26bd9df6bffc4abfd06fb5e88ac";
const FUNDING_TXID: &str = "ce1dea5a5fa7c9088447f8f854a8e6b0edd1842d60e54b6352917b19cf335bdb";
const WINNER_TXID: &str = "c28b5b4ddce2b037fa22a7f2ca57f7b5cb3aeae33e60dc2f719b546d60d84f8d";
const LOSER_TXID: &str = "819cf4a005f1bd1feb727f605b708a59608488fc24c0d20b6251f18a88be58b2";
const OWNER_TXID: &str = "15b1dbf6193d35acce8c20d1868651ee874df6320dc27446f5b246514a2a788a";
const PAYOUTS_TXID: &str = "f891b47be8a64754908128dd1051a11a586a44b198b0c034d50fe0d72d1a653b";
const FIRST_PAYMENT_KEYS: [[u8; 32]; 3] = [PREPARE_KEY, SUBMIT_KEY, APPROVE_KEY];
const TERMINAL: &str = "e2b7daaf686561646572730000000000010000001406e05800";

fn open(scratch: &Scratch, path: &Path, store: ChainStore, vault: &[u8]) -> (Runtime, Session) {
    let mut runtime = Runtime::open(Config {
        profile: CHIPNET,
        state_dir: path.to_path_buf(),
        peer: scratch.1.local_addr().unwrap(),
        headers: Some(store),
    })
    .unwrap();
    let a = &mut runtime.authority;
    let key = fs::read(path.join("owner.bootstrap"))
        .unwrap()
        .try_into()
        .unwrap();
    let locked_owner = session(a, None, [0; 16], 1, key);
    let (reply, recipe) = a.kernel_reply(
        &locked_owner,
        Command::Unlock(wire::UnlockMaterial::from_raw(vault.to_vec()).unwrap()),
        None,
        &mut FixtureEntropy::new(),
    );
    assert_eq!(text(&data(&reply), "process_state"), "unlocked");
    assert!(recipe.retires_connection());
    let owner = session(a, None, [0; 16], 1, key);
    (runtime, owner)
}

fn close(runtime: Runtime, owner: &Session, run: &mut PaymentScenario) {
    let Runtime {
        mut authority,
        endpoints,
        ..
    } = runtime;
    let at = run.next(&authority);
    let (_, reply) = authority.kernel_reply(owner, Command::Shutdown, Some(&at), &mut run.entropy);
    assert_eq!(authority.phase(), ProcessState::Stopping);
    assert!(reply.retires_connection());
    endpoints.close().unwrap();
}

fn enrollment(a: &mut Authority, owner: &Session, run: &mut PaymentScenario) -> CredentialIssue {
    let info = a.wallet.info().unwrap();
    let now = run.next(a);
    let reply = run.reply(
        a,
        owner,
        Command::EnrollIntegration(Enrollment {
            wallet_id: info.wallet_id,
            account_id: info.account_id,
            profile: CHIPNET,
            request_key: [0x88; 32],
            capabilities: 63,
            expires_at: None,
        }),
        &now,
    );
    wire::decode_reply(reply.as_bytes())
        .unwrap()
        .into_credential_issue()
        .unwrap()
}

fn integration(
    a: &mut Authority,
    run: &mut PaymentScenario,
    credential: &CredentialIssue,
) -> Session {
    let at = run.next(a);
    session(
        a,
        Some(&at),
        credential.integration_id,
        credential.credential_generation,
        *credential.credential_key.as_ref().unwrap().as_bytes(),
    )
}

fn receive(
    a: &mut Authority,
    owner: &Session,
    run: &mut PaymentScenario,
    key: u8,
    script: &str,
) -> [u8; 16] {
    let info = a.wallet.info().unwrap();
    let now = run.next(a);
    let reply = run.reply(
        a,
        owner,
        Command::Receive(ReceiveRequest {
            wallet_id: info.wallet_id,
            account_id: info.account_id,
            profile: CHIPNET,
            request_key: [key; 32],
        }),
        &now,
    );
    assert_eq!(
        text(field(&data(&reply), "operation"), "script_hex"),
        script
    );
    reply_operation(&reply)
}

fn network_frame(command: &[u8], payload: &[u8]) -> Vec<u8> {
    // Encode this fixture independently of the runtime peer encoder.
    let mut frame = vec![0; 24];
    frame[..4].copy_from_slice(&[0xe2, 0xb7, 0xda, 0xaf]);
    frame[4..4 + command.len()].copy_from_slice(command);
    frame[16..20].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    frame[20..24].copy_from_slice(&sha256d(payload)[..4]);
    frame.extend_from_slice(payload);
    frame
}

fn reconcile_extension(a: &mut Authority, run: &mut PaymentScenario, block: &[u8]) -> ScanView {
    let mut reply = vec![1]; // one header with zero transaction count
    reply.extend_from_slice(&block[..80]);
    reply.push(0);
    let headers = network_frame(b"headers", &reply);
    let body = network_frame(b"block", block);
    let terminal = bytes(TERMINAL);
    let (progress, _) = run.reconcile(a, &[&headers, &terminal, &body], |_, _, _| {});
    assert_eq!(
        (
            progress.admitted_headers,
            progress.scanned_blocks,
            progress.header_complete
        ),
        (1, 1, true)
    );
    assert_eq!(progress.view.availability, ChainAvailability::Current);
    progress.view
}

fn scan_prefix(a: &mut Authority, run: &mut PaymentScenario, prefix: &[Vec<u8>]) {
    let headers = prefix.iter().map(|body| header(body)).collect::<Vec<_>>();
    let start = run.next(a);
    let store = a.headers.as_mut().unwrap();
    a.wallet.begin_sync(store.chain(), &start).unwrap();
    store.admit_batch(&headers[1..], start.utc()).unwrap();
    scan_funding(&mut a.wallet, store.chain(), prefix, &headers);
    assert_eq!(a.wallet.scanned_utxos().unwrap(), []);
}

fn acquire_funding(a: &mut Authority, run: &mut PaymentScenario, funding: &[u8]) {
    scan_prefix(a, run, &funding_bodies());
    let view = reconcile_extension(a, run, funding);
    assert_totals(&view, point(325_729, funding), 1_700, 0, 1_700);
    assert!(view.spend_ready);
    let [coin]: [Utxo; 1] = a.wallet.scanned_utxos().unwrap().try_into().unwrap();
    assert_eq!(
        coin.outpoint,
        Outpoint {
            txid: disk_txid(FUNDING_TXID),
            index: 0
        }
    );
    assert!(!coin.coinbase && coin.child_index == 0 && coin.chain == DerivationChain::Receive);
}

fn disk_txid(display: &str) -> [u8; 32] {
    let mut raw: [u8; 32] = bytes(display).try_into().unwrap();
    raw.reverse();
    raw
}

fn assert_payout(coin: &Utxo, index: u32, child: u32, amount: u64, script: &str) {
    assert_eq!(
        coin.outpoint,
        Outpoint {
            txid: disk_txid(PAYOUTS_TXID),
            index
        }
    );
    assert_eq!(coin.amount_sat, amount);
    assert_eq!(coin.script, bytes(script));
    assert_eq!(
        (coin.chain, coin.child_index),
        (DerivationChain::Receive, child)
    );
    assert!(!coin.coinbase);
}

fn paired_payouts(a: &mut Authority, run: &mut PaymentScenario, block: &[u8]) -> Vec<Utxo> {
    let tip = point(325_732, block);
    let view = reconcile_extension(a, run, block);
    assert_totals(&view, tip, 1_700, 0, 1_700);
    let outputs = a.wallet.scanned_utxos().unwrap();
    let [runner, owner] = outputs.as_slice() else {
        panic!("both new receive requests must be discovered");
    };
    assert_payout(runner, 0, 1, 800, RUNNER_RECEIVE);
    assert_payout(owner, 1, 2, 900, OWNER_RECEIVE);
    assert!(outputs.iter().all(|coin| coin.creation_point == tip));
    outputs
}

struct ExpectedPayment<'a> {
    input: u64,
    amount: u64,
    fee: u64,
    recipient: u8,
    change: Option<(u32, &'a str)>,
    keys: [[u8; 32]; 3],
    signed: &'a [u8],
}

fn pay(
    a: &mut Authority,
    owner: &Session,
    actor: &Session,
    run: &mut PaymentScenario,
    expected: ExpectedPayment<'_>,
) -> OperationRequest {
    let info = a.wallet.info().unwrap();
    let [prepare_key, submit_key, approve_key] = expected.keys;
    let request = wallet::PrepareRequest {
        wallet_id: info.wallet_id,
        account_id: info.account_id,
        profile: CHIPNET,
        request_key: prepare_key,
        recipient_script: crate::cashaddr::p2pkh_script(&[expected.recipient; 20]),
        amount_sat: expected.amount,
        limits: crate::authority::PaymentLimits {
            max_fee_sat: Some(expected.fee),
            max_total_debit_sat: Some(expected.amount + expected.fee),
        },
    };
    let before = run.next(a);
    let work = a
        .start_prepare_with(actor, request, Some(&before), &mut run.entropy)
        .unwrap();
    let after = run.next(a);
    let (reply, recipe) = ok(a.prepare_reply_with(
        actor,
        wire::CorrelationId::new("paired-payment").unwrap(),
        request,
        work,
        Some(&after),
        &mut run.entropy,
    ));
    ok(a.check_reply_time_with(actor, &recipe, Some(&after), &mut run.entropy));
    let operation_id = reply_operation(&reply);
    let current = data(&reply);
    let op = field(&current, "operation");
    let preview = field(op, "preview");
    let change = field(preview, "change");
    assert_eq!(text(preview, "fee_sat"), expected.fee.to_string());
    if let Some((index, script)) = expected.change {
        assert_eq!(
            text(change, "amount_sat"),
            (expected.input - expected.amount - expected.fee).to_string()
        );
        assert_eq!(text(change, "script_hex"), script);
        assert_eq!(a.wallet.info().unwrap().change_next, index + 2);
    } else {
        assert_eq!(change, &Value::Null);
        assert_eq!(a.wallet.info().unwrap().change_next, info.change_next);
    }

    let submit = OperationRequest {
        wallet_id: info.wallet_id,
        operation_id,
        request_key: submit_key,
    };
    let now = run.next(a);
    // Treat this submit reply as lost. The exact later resume uses the original key.
    run.reply(a, actor, Command::SubmitPayment(submit), &now);
    let now = run.next(a);
    let approve = run.reply(
        a,
        owner,
        Command::ApprovePayment(wire::ApprovalRequest {
            wallet_id: info.wallet_id,
            operation_id,
            request_key: approve_key,
            preview_digest: bytes(text(op, "preview_digest")).try_into().unwrap(),
            expected_policy_revision: 2,
            expected_recovery_generation: info.recovery_generation,
        }),
        &now,
    );
    assert_eq!(reply_operation(&approve), operation_id);
    run.sign(a, &now);
    let (admit, mut remote) = run.relay_ready(a);
    assert!(a.admit_relay_with(Some(&admit), &mut run.entropy).unwrap());
    relay::no_bytes(&mut remote);
    assert_eq!(
        run.transmit(a, &admit, remote),
        network_frame(b"tx", expected.signed)
    );
    submit
}

#[test]
fn paired_wallets_advance_while_offline_then_reconcile_one_mined_winner() {
    let funding = bytes(FUNDING_BLOCK);
    let winner = bytes(WINNER_BLOCK);
    let losing_bytes = bytes(LOSING_TRANSACTION);
    assert_eq!(
        sha256d(&funding[funding.len() - 185..]),
        disk_txid(FUNDING_TXID)
    );
    assert_eq!(
        sha256d(&winner[winner.len() - 219..]),
        disk_txid(WINNER_TXID)
    );
    assert_eq!(sha256d(&losing_bytes), disk_txid(LOSER_TXID));

    let context = funding_context();
    let scratch = Scratch::new();
    let runner_path = scratch.path("runner");
    let runner_headers = scratch.path("runner-headers");
    let mac_path = scratch.path("mac");
    let mac_headers = scratch.path("mac-headers");
    let clock = Clock::Healthy(UTC);
    drop(Wallet::create_bip39_fixture(&runner_path, CHIPNET, PASS, [0; 32], clock).unwrap());
    let (mut runner, owner) = open(
        &scratch,
        &runner_path,
        ChainStore::create(&runner_headers, CHIPNET, &context).unwrap(),
        PASS,
    );
    let a = &mut runner.authority;
    let mut run = PaymentScenario::starting_at(a, UTC);
    let runner_credential = enrollment(a, &owner, &mut run);
    let first = receive(a, &owner, &mut run, 0x61, FIRST_SCRIPT);
    let source = a.wallet.pairing_source(first, 80, 80).unwrap();
    let now = Clock::Healthy(run.next(a).utc());
    a.wallet.seal_runner_pair(source, BASE, now).unwrap();
    a.wallet
        .export_recovery("pair.oliv", PACKAGE_CODE, now)
        .unwrap();
    let package = fs::read(runner_path.join("pair.oliv")).unwrap();
    close(runner, &owner, &mut run);
    assert!(!runner_path.join("owner.sock").exists());

    let imported = Wallet::import_paired_owner_at(
        || Ok(mac_path.clone()),
        source,
        BASE,
        &package,
        PACKAGE_CODE,
        MAC_VAULT,
        clock,
    )
    .unwrap();
    drop(imported);
    assert_ne!(
        fs::read(runner_path.join("owner.bootstrap")).unwrap(),
        fs::read(mac_path.join("owner.bootstrap")).unwrap()
    );

    let (mut mac, owner) = open(
        &scratch,
        &mac_path,
        ChainStore::create(&mac_headers, CHIPNET, &context).unwrap(),
        MAC_VAULT,
    );
    let a = &mut mac.authority;
    let mac_identity = a.wallet.info().unwrap();
    assert_ne!(mac_identity.wallet_id, source.wallet_id);
    assert_ne!(mac_identity.account_id, source.account_id);
    assert_ne!(mac_identity.recovery_generation, source.generation);
    let mut mac_run = PaymentScenario::starting_at(a, UTC);
    mac_run.entropy = FixtureEntropy {
        id: 0x51,
        key: 0x65,
        nonce: 0xc1,
    };
    let mac_receive = receive(a, &owner, &mut mac_run, 0x62, OWNER_RECEIVE);
    assert_eq!(a.wallet.info().unwrap().receive_next, 4);
    let now = mac_run.next(a);
    let cross_wallet = mac_run.reply(
        a,
        &owner,
        Command::Read(ReadRequest::GetBalance {
            wallet_id: source.wallet_id,
            account_id: source.account_id,
        }),
        &now,
    );
    assert_eq!(error(&cross_wallet), RefusalCode::Unavailable);
    let mac_credential = enrollment(a, &owner, &mut mac_run);
    assert_ne!(
        mac_credential.integration_id,
        runner_credential.integration_id
    );
    acquire_funding(a, &mut mac_run, &funding);
    let actor = integration(a, &mut mac_run, &mac_credential);
    let losing = pay(
        a,
        &owner,
        &actor,
        &mut mac_run,
        ExpectedPayment {
            input: 1_700,
            amount: 700,
            fee: 219,
            recipient: 0x2d,
            change: Some((1, OWNER_CHANGE)),
            keys: FIRST_PAYMENT_KEYS,
            signed: &losing_bytes,
        },
    );
    close(mac, &owner, &mut mac_run);
    assert!(!mac_path.join("owner.sock").exists());

    let (mut runner, owner) = open(
        &scratch,
        &runner_path,
        ChainStore::open(&runner_headers, CHIPNET, &context).unwrap(),
        PASS,
    );
    let a = &mut runner.authority;
    run.after_restart(a);
    let receive_id = receive(a, &owner, &mut run, 0x62, RUNNER_RECEIVE);
    assert_ne!(receive_id, mac_receive);
    assert_eq!(a.wallet.info().unwrap().receive_next, 3);
    acquire_funding(a, &mut run, &funding);
    let actor = integration(a, &mut run, &runner_credential);
    let winning = pay(
        a,
        &owner,
        &actor,
        &mut run,
        ExpectedPayment {
            input: 1_700,
            amount: 600,
            fee: 219,
            recipient: 0x2c,
            change: Some((0, RUNNER_CHANGE)),
            keys: FIRST_PAYMENT_KEYS,
            signed: &winner[winner.len() - 219..],
        },
    );
    let view = reconcile_extension(a, &mut run, &winner);
    assert_totals(&view, point(325_730, &winner), 881, 0, 881);
    let now = run.next(a);
    let confirmed = run.reply(
        a,
        &actor,
        Command::Read(ReadRequest::GetOperation {
            wallet_id: winning.wallet_id,
            selector: OperationSelector::ById(winning.operation_id),
        }),
        &now,
    );
    assert_eq!(
        text(field(&data(&confirmed), "operation"), "state"),
        "confirmed"
    );
    let expected_history = a.wallet.scanned_transactions().unwrap();
    assert_eq!(expected_history.len(), 2);
    assert_eq!(expected_history[0].txid, disk_txid(WINNER_TXID));
    assert_eq!(
        (
            expected_history[0].incoming_sat,
            expected_history[0].outgoing_sat,
            expected_history[0].fee_sat
        ),
        (881, 1_700, Some(219))
    );
    close(runner, &owner, &mut run);

    let (mut mac, owner) = open(
        &scratch,
        &mac_path,
        ChainStore::open(&mac_headers, CHIPNET, &context).unwrap(),
        MAC_VAULT,
    );
    let a = &mut mac.authority;
    mac_run.after_restart(a);
    let actor = integration(a, &mut mac_run, &mac_credential);
    let saved_path = mac_path.join("wallet.oliv");
    let before = fs::read(&saved_path).unwrap();
    let now = mac_run.next(a);
    let replay = mac_run.reply(a, &actor, Command::SubmitPayment(losing), &now);
    assert_eq!(reply_operation(&replay), losing.operation_id);
    assert_eq!(fs::read(&saved_path).unwrap(), before);
    assert!(a.relay.is_none());

    let view = reconcile_extension(a, &mut mac_run, &winner);
    assert_totals(&view, point(325_730, &winner), 881, 0, 881);
    assert_eq!(a.wallet.scanned_transactions().unwrap(), expected_history);
    // A complete scan alone leaves the liability. Refetch both selected
    // history bodies and their intervening terminal probe on real loopback.
    let samples: [Sample; 6] = std::array::from_fn(|_| mac_run.next(a));
    let reconciled = passive_history_on_loopback(
        &mut a.wallet,
        a.headers.as_mut().unwrap(),
        &a.spool,
        samples.each_ref(),
        &bytes(TERMINAL),
        [
            network_frame(b"block", &funding),
            network_frame(b"block", &winner),
        ]
        .each_ref()
        .map(Vec::as_slice),
    );
    assert!(reconciled.view.spend_ready);
    let now = mac_run.next(a);
    let retained = mac_run.reply(
        a,
        &actor,
        Command::Read(ReadRequest::GetOperation {
            wallet_id: mac_identity.wallet_id,
            selector: OperationSelector::ByRequest {
                effect_kind: EffectKind::SubmitPayment,
                request_key: SUBMIT_KEY,
            },
        }),
        &now,
    );
    assert_eq!(reply_operation(&retained), losing.operation_id);
    assert_eq!(
        text(field(&data(&retained), "operation"), "state"),
        "conflicted"
    );
    assert!(
        a.wallet
            .runtime_relay_candidate(a.headers.as_ref().unwrap(), &now)
            .unwrap()
            .is_none()
    );

    // With the runner still closed, the owner discovers and spends its change.
    assert!(!runner_path.join("owner.sock").exists());
    let [change]: [Utxo; 1] = a.wallet.scanned_utxos().unwrap().try_into().unwrap();
    assert_eq!(
        (
            change.outpoint.txid,
            change.outpoint.index,
            change.amount_sat
        ),
        (disk_txid(WINNER_TXID), 1, 881)
    );
    assert_eq!(
        (change.chain, change.child_index),
        (DerivationChain::Change, 0)
    );
    assert_eq!(change.script, bytes(RUNNER_CHANGE));
    let successor = bytes(OWNER_SUCCESSOR_BLOCK);
    let owner_bytes = &successor[successor.len() - 185..];
    assert_eq!(sha256d(owner_bytes), disk_txid(OWNER_TXID));
    let owner_payment = pay(
        a,
        &owner,
        &actor,
        &mut mac_run,
        ExpectedPayment {
            input: 881,
            amount: 696,
            fee: 185,
            recipient: 0x3a,
            change: None,
            keys: [[0xb2; 32], [0xb3; 32], [0xb4; 32]],
            signed: owner_bytes,
        },
    );
    assert_ne!(owner_payment.operation_id, losing.operation_id);
    mac_run.seconds += 1_201;
    let owner_paid = reconcile_extension(a, &mut mac_run, &successor);
    assert_totals(&owner_paid, point(325_731, &successor), 0, 0, 0);
    let now = mac_run.next(a);
    let confirmed = mac_run.reply(
        a,
        &actor,
        Command::Read(ReadRequest::GetOperation {
            wallet_id: owner_payment.wallet_id,
            selector: OperationSelector::ById(owner_payment.operation_id),
        }),
        &now,
    );
    assert_eq!(
        text(field(&data(&confirmed), "operation"), "state"),
        "confirmed"
    );
    let final_history = a.wallet.scanned_transactions().unwrap();
    assert_eq!(final_history.len(), 3);
    assert_eq!(final_history[0].txid, disk_txid(OWNER_TXID));
    assert_eq!(
        (
            final_history[0].incoming_sat,
            final_history[0].outgoing_sat,
            final_history[0].fee_sat
        ),
        (0, 881, Some(185))
    );
    close(mac, &owner, &mut mac_run);

    let (mut runner, owner) = open(
        &scratch,
        &runner_path,
        ChainStore::open(&runner_headers, CHIPNET, &context).unwrap(),
        PASS,
    );
    let a = &mut runner.authority;
    run.after_restart(a);
    run.seconds += 1_201;
    let reunited = reconcile_extension(a, &mut run, &successor);
    assert_totals(&reunited, point(325_731, &successor), 0, 0, 0);
    assert_eq!(a.wallet.scanned_transactions().unwrap(), final_history);

    let payouts = bytes(PAIRED_PAYOUTS_BLOCK);
    assert_eq!(
        sha256d(&payouts[payouts.len() - 253..]),
        disk_txid(PAYOUTS_TXID)
    );
    assert!(!mac_path.join("owner.sock").exists());
    run.seconds += 1_201;
    let runner_outputs = paired_payouts(a, &mut run, &payouts);
    close(runner, &owner, &mut run);
    assert!(!runner_path.join("owner.sock").exists());

    let (mut mac, owner) = open(
        &scratch,
        &mac_path,
        ChainStore::open(&mac_headers, CHIPNET, &context).unwrap(),
        MAC_VAULT,
    );
    let a = &mut mac.authority;
    mac_run.after_restart(a);
    mac_run.seconds += 1_201;
    assert_eq!(paired_payouts(a, &mut mac_run, &payouts), runner_outputs);
    close(mac, &owner, &mut mac_run);

    // Fund an unrelated account on the same profile, with the paired stores
    // closed. A credential for this wallet still cannot use either foreign ID.
    let third_path = scratch.path("third");
    let third_headers = scratch.path("third-headers");
    drop(Wallet::create_bip39_fixture(&third_path, CHIPNET, THIRD_VAULT, [1; 32], clock).unwrap());
    let (mut third, owner) = open(
        &scratch,
        &third_path,
        ChainStore::create(&third_headers, CHIPNET, &context).unwrap(),
        THIRD_VAULT,
    );
    let a = &mut third.authority;
    let third_identity = a.wallet.info().unwrap();
    assert!(![source.wallet_id, mac_identity.wallet_id].contains(&third_identity.wallet_id));
    assert!(![source.account_id, mac_identity.account_id].contains(&third_identity.account_id));
    let mut third_run = PaymentScenario::starting_at(a, UTC);
    third_run.entropy = FixtureEntropy {
        id: 0x72,
        key: 0x83,
        nonce: 0x60,
    };
    let credential = enrollment(a, &owner, &mut third_run);
    assert!(
        ![
            runner_credential.integration_id,
            mac_credential.integration_id
        ]
        .contains(&credential.integration_id)
    );
    receive(a, &owner, &mut third_run, 0x63, THIRD_RECEIVE);
    let mut recorded = funding_bodies();
    recorded.extend([funding, winner, successor]);
    third_run.seconds += 2_402;
    scan_prefix(a, &mut third_run, &recorded);
    let scope = reconcile_extension(a, &mut third_run, &payouts);
    assert_totals(&scope, point(325_732, &payouts), 1_000, 0, 1_000);
    assert!(scope.spend_ready);
    let [deposit]: [Utxo; 1] = a.wallet.scanned_utxos().unwrap().try_into().unwrap();
    assert_payout(&deposit, 2, 0, 1_000, THIRD_RECEIVE);
    let actor = integration(a, &mut third_run, &credential);
    let snapshots = [runner_path, mac_path, third_path].map(|path| {
        let path = path.join("wallet.oliv");
        let before = fs::read(&path).unwrap();
        (path, before)
    });
    for (key, wallet_id, account_id) in [
        (0x73, mac_identity.wallet_id, mac_identity.account_id),
        (0x74, third_identity.wallet_id, source.account_id),
    ] {
        let now = third_run.next(a);
        let reply = third_run.reply(
            a,
            &actor,
            Command::PreparePayment(wallet::PrepareRequest {
                wallet_id,
                account_id,
                profile: CHIPNET,
                request_key: [key; 32],
                recipient_script: crate::cashaddr::p2pkh_script(&[0x3b; 20]),
                amount_sat: 600,
                limits: Default::default(),
            }),
            &now,
        );
        assert_eq!(error(&reply), RefusalCode::Unavailable);
        for (path, before) in &snapshots {
            assert_eq!(&fs::read(path).unwrap(), before);
        }
        assert!(a.relay.is_none());
    }
    close(third, &owner, &mut third_run);
}

// The original M4E prefix matures the raw-seed fixture coin. A separately
// generated BCH Schnorr spend puts 1,700 satoshis into the BIP39 index-0
// script. Both new headers are actually mined at Chipnet 0x1d00ffff.
// An independent Python signer derived the transfer and both competing
// spends and reproduced the original archived spend before signing these.
const FUNDING_BLOCK: &str = concat!(
    "00000020a1d6ca3258006021f49d963ae22f8b5eba4fadbebd071a212576c82300000000",
    "8f0d9443c99a7f866b4f838c41a0d99aaee96c1413461eab025fff9565f74a80fbfcbd6a",
    "ffff001d4e434b4402020000000100000000000000000000000000000000000000000000",
    "00000000000000000000ffffffff170361f8040d4d34452d696e636c7573696f6e040000",
    "0000ffffffff01010000000000000001510000000002000000014220959ea4e405c6edb8",
    "71a2fd92131c5511aedd8bb6ae32c99959062ca35067000000006441c1ae9b146d18c728",
    "ed3cb808c016ae2a20baad96897607b203b12583481dc1c6fc05abaf5bc7d8a3ef4dd1d3",
    "dd7b604feebc4840454eaef47dde0055fcbf57094121021c5910d4546255d2dc5b778831",
    "17d7afbc907271265057b16a9fc99f840680c2ffffffff01a4060000000000001976a914",
    "17a95184b6b158dcb8d576fc182d9b7f14377d0488ac00000000",
);
const WINNER_BLOCK: &str = concat!(
    "000000207cc6d46c8294d7a6d8cddcdd947d170201bc01a0f2b849f5cc9b413200000000",
    "4b72b62049d0eba256fc9c55f81655dd7be6ce4ad469c44b601361a2e05edfb6ac01be6a",
    "ffff001da3fc500902020000000100000000000000000000000000000000000000000000",
    "00000000000000000000ffffffff170362f8040d4d34452d657874656e73696f6e040100",
    "0000ffffffff0101000000000000000151000000000200000001db5b33cf197b9152634b",
    "e5602d84d1edb0e6a854f8f8478408c9a75f5aea1dce000000006441113e6fcdc2cb3811",
    "4c706a607ac0f78f367af8287651f69bd356dc9ea0dcdd8ec53f6c8eaae81c93790eaca0",
    "839dbfc236091c61558e4fee1f5ce7a7342434b14121035a6f28253f35e2ff1ab0b086b8",
    "c87f731159661157e5be2ca98188369625dc32ffffffff0258020000000000001976a914",
    "2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c88ac71030000000000001976a9143357",
    "0dae5b273ec96198362f6da6aa0b4139482388ac00000000",
);
const LOSING_TRANSACTION: &str = concat!(
    "0200000001db5b33cf197b9152634be5602d84d1edb0e6a854f8f8478408c9a75f5aea1d",
    "ce000000006441f61a47979855436fc42a72ed5112a7117e78ef62d9fd3b81de9bf25446",
    "a39a98dc44d12f4667dbe0a342b5f4f02d1618f940280665d7c56337780b44ceee0d6f41",
    "21035a6f28253f35e2ff1ab0b086b8c87f731159661157e5be2ca98188369625dc32ffff",
    "ffff02bc020000000000001976a9142d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d88",
    "ac0d030000000000001976a9142e937c33f0f85a41f26bd9df6bffc4abfd06fb5e88ac00",
    "000000",
);
const OWNER_SUCCESSOR_BLOCK: &str = concat!(
    "000000205c7b2f4f3e5349f2355cda68dd620db6f3e3c82cbeb3c54ef7627f7900000000",
    "3d0a1f1ab17f960f89a6bc2df81947be6c99ff5bb8860fa731e2e645204f34355d06be6a",
    "ffff001df361b0ba02020000000100000000000000000000000000000000000000000000",
    "00000000000000000000ffffffff170363f8040d4d34452d657874656e73696f6e040000",
    "0000ffffffff01010000000000000001510000000002000000018d4fd8606d549b712fdc",
    "603ee3ea3acbb5f757caf2a722fa37b0e2dc4d5b8bc20100000064411f4d8ad4bf9930f2",
    "59257cbe1a5ffe6a62a56fd4bf06e00f6f5274d0140facc4aa758d1b9bbdeba8440ade5e",
    "aa477577de57cc1af07e2802f3ba5c18f1056de6412103c71cdd713224479fff24b56db5",
    "24c2385acf09725605e7440de0c34272e2abf5ffffffff01b8020000000000001976a914",
    "3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a88ac00000000",
);

// A separate mature fixture coin funds both issued receive children and a
// third account. The proof uses the unchanged Chipnet work target.
const PAIRED_PAYOUTS_BLOCK: &str = concat!(
    "000000202c6029e817c271fbe791affe0e1c308f690e0c7e34bac9d3d943f2f800000000",
    "f75122e3c85f54fd23f9061891b8178b9d4ea2d2fbfe1115109bab9b81b1f98a0e0bbe6a",
    "ffff001d5cb4c04502020000000100000000000000000000000000000000000000000000",
    "00000000000000000000ffffffff170364f8040d4d34452d657874656e73696f6e040200",
    "0000ffffffff01010000000000000001510000000002000000017b4b17fed4254c046d5f",
    "726626c6716d08f0f17f497b2f371151d4fdb0984720000000006441ffff217b333887d5",
    "44166f4b261eaa9be093278835e1d11403545497734887af47409de9bce172d140094957",
    "d7ac866dc6e34c444063fb01c791d63d987054574121021c5910d4546255d2dc5b778831",
    "17d7afbc907271265057b16a9fc99f840680c2ffffffff0320030000000000001976a914",
    "d7a392c96ff17d9a75b48d44b4441a5d8ce74b3d88ac84030000000000001976a914ac8e",
    "2263725951ec06b28bb5d79ce611f39b543888ace8030000000000001976a914b45180dd",
    "aa75b196f40348ba1628f89bcfecdc8388ac00000000",
);

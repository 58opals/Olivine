//! Actual local descriptors and real worker holds; no synthetic scheduler or
//! historical-clock Current claim is inferred from these OS/socket witnesses.
use super::*;
use crate::test_fixture::archived_wallet::{archived_store, decrypt_snapshot, seal_snapshot};
use crate::{
    contextual::Profile,
    custody::{Header, Kind},
    runtime::Config,
    wallet_state::State,
};
use std::os::unix::fs::DirBuilderExt;

fn saved(s: &Scratch) -> State {
    let envelope = fs::read(s.path("w/wallet.oliv")).unwrap();
    let (header, raw) = decrypt_snapshot(Profile::Mainnet, &envelope);
    State::decode(&raw, &header).unwrap()
}
fn passive_runtime(s: &Scratch) -> runtime::Runtime {
    let root = s.path("w");
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let mut header = Header {
        profile: Profile::Mainnet,
        wallet_id: std::array::from_fn(|i| 0x10 + i as u8),
        recovery_generation: std::array::from_fn(|i| 0x30 + i as u8),
        salt: std::array::from_fn(|i| i as u8),
        nonce: [0xe8; 24],
        sequence: 61,
        kind: Kind::Snapshot,
        plaintext_schema: 3,
    };
    let plain = include_bytes!(
        "../../../../tests/fixtures/relay-admission-mainnet-ended-local-write-plaintext-v1.json"
    );
    let plain = plain.strip_suffix(b"\n").unwrap_or(plain);
    let mut state = State::decode(plain, &header).expect("sealed admitted history");
    // The isolated historical-accounting premise is already covered. Receipt
    // migration exercises its own full block replay in the scanner tests.
    state.scan.receipts = Some(crate::wallet_scan::ReceiptBook::default());
    header.plaintext_schema = state.snapshot_schema();
    let plain = state.encode().unwrap();
    let envelope = seal_snapshot(&header, &plain);
    write(&root.join("wallet.oliv"), &envelope);
    write(&root.join("wallet.lock"), b"");
    write(
        &root.join("owner.bootstrap"),
        &std::array::from_fn::<_, 32, _>(|i| 0x60 + i as u8),
    );
    let headers = archived_store(&s.path("headers"), Profile::Mainnet);
    runtime::Runtime::open(Config {
        profile: Profile::Mainnet,
        state_dir: root,
        peer: s.1.local_addr().unwrap(),
        headers: Some(headers),
    })
    .unwrap()
}

#[test]
fn automatic_passive_worker_keeps_owner_controls_available_and_late_results_drain_without_apply() {
    for command in ["lock", "shutdown"] {
        let scratch = Scratch::new();
        let mut rt = passive_runtime(&scratch);
        let ids: Vec<_> = saved(&scratch)
            .authority
            .operations
            .iter()
            .map(|operation| operation.operation_id)
            .collect();
        unlock(&mut rt, &scratch, Profile::Mainnet);
        let (mut peer, _observer) = held_initial_headers(&mut rt, &scratch);
        assert_eq!(
            saved(&scratch)
                .authority
                .operations
                .iter()
                .map(|operation| operation.operation_id)
                .collect::<Vec<_>>(),
            ids,
            "passive work creates no owner synchronization operation"
        );
        let mut owner = authenticated(&mut rt, &scratch, AuthRole::Owner, true);
        owner.request("get_owner_status", "{}");
        assert_eq!(
            owner.receive(&mut rt),
            expected_status(Profile::Mainnet, "unlocked")
        );
        assert!(!rt.authority.drained());
        owner.request(command, "{}");
        assert_eq!(
            owner.receive(&mut rt),
            expected_status(
                Profile::Mainnet,
                if command == "lock" {
                    "locked"
                } else {
                    "stopping"
                }
            )
        );
        owner.expect_closed(&mut rt);
        assert!(
            !rt.authority.drained(),
            "acknowledgment does not pretend a held worker has vanished"
        );
        let wallet = fs::read(scratch.path("w/wallet.oliv")).unwrap();
        let headers = fs::read(scratch.path("headers")).unwrap();
        send_message(&mut peer, "headers", &[0]);
        drop(peer);
        drain(&mut rt);
        crate::wallet_state::fixture_support::assert_exact_bytes(
            &fs::read(scratch.path("w/wallet.oliv")).unwrap(),
            &wallet,
            "late passive result after owner safety",
        );
        crate::wallet_state::fixture_support::assert_exact_bytes(
            &fs::read(scratch.path("headers")).unwrap(),
            &headers,
            "late passive header result after owner safety",
        );
    }
}

#[test]
fn revoking_payment_origin_while_passive_work_is_held_does_not_make_it_a_caller_run() {
    let scratch = Scratch::new();
    let mut rt = passive_runtime(&scratch);
    unlock(&mut rt, &scratch, Profile::Mainnet);
    let (mut peer, _observer) = held_initial_headers(&mut rt, &scratch);
    let mut owner = authenticated(&mut rt, &scratch, AuthRole::Owner, true);
    let (wallet, _) = scope();
    owner.request(
        "revoke_integration",
        &format!(
            "{{\"wallet_id\":\"{wallet}\",\"request_key\":\"{}\",\"integration_id\":\"{}\"}}",
            "ee".repeat(32),
            "11".repeat(16)
        ),
    );
    let reply = owner.receive(&mut rt);
    assert!(
        std::str::from_utf8(&reply)
            .unwrap()
            .contains("resulting_revision")
    );
    assert!(
        saved(&scratch)
            .authority
            .grants
            .iter()
            .any(|grant| grant.integration_id == [0x11; 16] && grant.revoked)
    );
    // A genuine terminal response lets this grant-independent run continue to
    // its historical-body request. No old caller grant is reconstructed.
    let earliest = saved(&scratch)
        .scan
        .transaction_history
        .iter()
        .map(|row| row.chain_point)
        .min()
        .unwrap();
    send_message(&mut peer, "headers", &[0]);
    held_block_request(&mut rt, &mut peer, earliest.hash);
    assert!(saved(&scratch).scan.complete());
    owner.request("lock", "{}");
    assert_eq!(
        owner.receive(&mut rt),
        expected_status(Profile::Mainnet, "locked")
    );
    owner.expect_closed(&mut rt);
    let wallet = fs::read(scratch.path("w/wallet.oliv")).unwrap();
    drop(peer);
    drain(&mut rt);
    crate::wallet_state::fixture_support::assert_exact_bytes(
        &fs::read(scratch.path("w/wallet.oliv")).unwrap(),
        &wallet,
        "held passive body closes without post-lock accounting",
    );
}

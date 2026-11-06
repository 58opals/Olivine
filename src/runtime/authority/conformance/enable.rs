//! Owner frame consumers over independently authenticated, exposed inputs.
//! The accepted fixture clock is a kernel witness, not real-host qualification.
use super::*;
use crate::{
    local_protocol::EnableRequest,
    runtime::conformance::{array, write},
};
use std::{os::unix::fs::DirBuilderExt, path::Path};

fn cases() -> Value {
    json::parse(
        include_bytes!("../../../../tests/fixtures/enable-wallet-v1/cases.json"),
        Limits::SNAPSHOT,
    )
    .unwrap()
}
fn controls() -> Value {
    json::parse(
        include_bytes!("../../../../tests/fixtures/enable-wallet-v1/controls.json"),
        Limits::SNAPSHOT,
    )
    .unwrap()
}
fn profile_name(profile: Profile) -> &'static str {
    if profile == Profile::Mainnet {
        "mainnet"
    } else {
        "chipnet"
    }
}
fn selected<'a>(cases: &'a Value, profile: Profile, name: &str) -> &'a Value {
    field(
        field(cases, "cases"),
        &format!("{}/{name}", profile_name(profile)),
    )
}
fn raw_blob(name: &str) -> Vec<u8> {
    let index = json::parse(
        include_bytes!("../../../../tests/fixtures/enable-wallet-v1/blobs.json"),
        Limits::SNAPSHOT,
    )
    .unwrap();
    let row = field(&index, name);
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/enable-wallet-v1")
        .join(text(row, "path"));
    let raw = fs::read(path).unwrap();
    assert_eq!(sha256(&raw).as_slice(), bytes(text(row, "sha256")));
    raw
}
fn from_source(scratch: &Scratch, profile: Profile, case: &Value) -> Runtime {
    let root = scratch.path("w");
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    write(
        &root.join("wallet.oliv"),
        &raw_blob(text(field(case, "source"), "envelope_blob")),
    );
    write(&root.join("wallet.lock"), b"");
    write(
        &root.join("owner.bootstrap"),
        &std::array::from_fn::<_, 32, _>(|i| 0x60 + i as u8),
    );
    unlock_existing(
        Runtime::open(Config {
            profile,
            state_dir: root,
            peer: scratch.1.local_addr().unwrap(),
            headers: None,
        })
        .unwrap(),
    )
}
fn command(case: &Value) -> EnableRequest {
    let r = field(case, "request");
    EnableRequest {
        wallet_id: WALLET,
        request_key: bytes(text(r, "request_key_hex")).try_into().unwrap(),
        expected_recovery_generation: bytes(text(r, "expected_generation_hex"))
            .try_into()
            .unwrap(),
        expected_state_commitment: bytes(text(r, "expected_commitment_hex"))
            .try_into()
            .unwrap(),
    }
}
fn decoded(profile: Profile, case: &Value) -> Request {
    let r = field(case, "request");
    let raw = format!(
        "{{\"version\":1,\"id\":\"kernel\",\"method\":\"enable_wallet\",\"params\":{{\"wallet_id\":\"101112131415161718191a1b1c1d1e1f\",\"request_key\":\"{}\",\"expected_recovery_generation\":\"{}\",\"expected_state_commitment\":\"{}\"}}}}",
        text(r, "request_key_hex"),
        text(r, "expected_generation_hex"),
        text(r, "expected_commitment_hex"),
    );
    wire::decode_request(raw.as_bytes(), profile).unwrap()
}
fn assert_ack(frame: &Frame, expected_data: &[u8]) {
    let expected = format!(
        "{{\"version\":1,\"id\":\"kernel\",\"result\":{}}}",
        std::str::from_utf8(expected_data).unwrap(),
    );
    assert_eq!(frame.as_bytes(), expected.as_bytes());
    let receipt = wire::decode_reply(frame.as_bytes())
        .unwrap()
        .into_owner_acknowledged()
        .unwrap();
    assert_eq!(receipt.target_id, None);
}
fn read_commitment(
    a: &mut Authority,
    owner: &Session,
    sample: Option<&Sample>,
    entropy: &mut FixtureEntropy,
    case: &Value,
) -> [u8; 32] {
    let (frame, mut recipe) = ok(a.dispatch_with(
        owner,
        request(Command::Read(ReadRequest::GetRecoveryStatus {
            wallet_id: WALLET,
        })),
        sample,
        entropy,
    ));
    let expected = field(case, "projection");
    assert_eq!(
        json::encode(&data(&frame), Limits::WIRE).unwrap(),
        bytes(text(expected, "data_hex"))
    );
    ok(a.check_reply_with(owner, &mut recipe, sample, entropy));
    ok(a.check_reply_time_with(owner, &recipe, sample, entropy));
    let digest = wire::decode_reply(frame.as_bytes())
        .unwrap()
        .into_recovery_state_commitment()
        .unwrap();
    assert_eq!(digest.as_slice(), bytes(text(expected, "digest_hex")));
    digest
}

#[test]
fn enabled_and_complete_restricted_frames_publish_exact_receipts_without_scheduling_effects() {
    let cases = cases();
    let controls = controls();
    let frontier_reference = frontiers_reference();
    let frontier_request =
        frontiers_payload(&frontier_reference, "wire_request_cases", "mainnet-owner");
    let empty_frontiers =
        frontiers_payload(&frontier_reference, "success_cases", "mainnet-fresh-empty");
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        for name in ["empty_noop", "empty_clear"] {
            let case = selected(&cases, profile, name);
            let scratch = Scratch::new();
            let mut runtime = from_source(&scratch, profile, case);
            let a = &mut runtime.authority;
            let before = saved(a);
            assert_eq!(before.sequence, 1);
            assert_eq!(before.restriction_revision, 0);
            let utc = text(field(case, "candidate"), "last_effect_utc")
                .parse()
                .unwrap();
            let (mut monitor, instant) = clock(a, utc);
            let accepted = sample(&mut monitor, a, utc, instant, 0);
            let owner = owner_session(a, Some(&accepted));
            let mut entropy = FixtureEntropy::new();
            assert_eq!(
                read_commitment(a, &owner, Some(&accepted), &mut entropy, case),
                command(case).expected_state_commitment
            );
            let pending_frontiers =
                (profile == Profile::Mainnet && name == "empty_noop").then(|| {
                    let (frame, mut recipe) = ok(a.dispatch_with(
                        &owner,
                        wire::decode_request(frontier_request, profile).unwrap(),
                        None,
                        &mut entropy,
                    ));
                    assert_eq!(frame.as_bytes(), empty_frontiers);
                    ok(a.check_reply_with(&owner, &mut recipe, None, &mut entropy));
                    ok(a.check_reply_time_with(&owner, &recipe, None, &mut entropy));
                    recipe
                });
            let incoming = decoded(profile, case);
            let normalized = incoming.command.normalized().unwrap().unwrap();
            assert_eq!(
                normalized.payload(),
                bytes(text(field(case, "request"), "payload_hex"))
            );
            let (frame, mut recipe) =
                ok(a.dispatch_with(&owner, incoming, Some(&accepted), &mut entropy));
            let ack = bytes(text(field(case, "outcome"), "data_hex"));
            assert_ack(&frame, &ack);
            ok(a.check_reply_with(&owner, &mut recipe, Some(&accepted), &mut entropy));
            ok(a.check_reply_time_with(&owner, &recipe, Some(&accepted), &mut entropy));
            let after = saved(a);
            assert_eq!(after.sequence, 2);
            if let Some(mut pending) = pending_frontiers {
                assert!(matches!(
                    a.check_reply_with(&owner, &mut pending, None, &mut entropy),
                    Err(BoundaryError::Unavailable)
                ));
                // A new reply has the same data. The old reply failed because
                // its sequence is stale while the same owner remains current.
                let (fresh, _) = ok(a.dispatch_with(
                    &owner,
                    wire::decode_request(frontier_request, profile).unwrap(),
                    None,
                    &mut entropy,
                ));
                assert_eq!(fresh.as_bytes(), empty_frontiers);
            }
            assert_eq!(
                after.restriction_revision.to_string(),
                text(field(case, "candidate"), "material")
            );
            assert!(!after.restricted && after.authority_complete && after.discovery_complete);
            assert_eq!(after.authority.request_bindings.len(), 1);
            assert!(after.authority.integrations.is_empty() && after.authority.grants.is_empty());
            assert!(after.authority.operations.is_empty() && after.allocations.is_empty());
            assert_eq!(after.scan, before.scan);
            assert!(a.worker.is_none() && a.relay.is_none());
            assert!(matches!(scratch.1.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock));

            // Losing the positive reply cannot repeat the transition, require
            // a clock or change even the encrypted authoritative bytes.
            drop(frame);
            let disk = fs::read(a.spool.join("wallet.oliv")).unwrap();
            let (replayed, _) =
                ok(a.dispatch_with(&owner, decoded(profile, case), None, &mut entropy));
            assert_ack(&replayed, &ack);
            assert_eq!(fs::read(a.spool.join("wallet.oliv")).unwrap(), disk);
            if name != "empty_clear" {
                continue;
            }

            // All three independently fixed JSON forms share the same old
            // intention and exact 48-byte binding after the source changes.
            let variants = field(field(&controls, "controls"), profile_name(profile));
            for variant in array(field(variants, "request_normalization")) {
                let params = bytes(text(variant, "params_hex"));
                let req = wire::request_from_params(
                    CorrelationId::new("kernel").unwrap(),
                    "enable_wallet",
                    &params,
                    profile,
                )
                .unwrap();
                let n = req.command.normalized().unwrap().unwrap();
                let expected = field(variant, "normalized_request");
                assert_eq!(n.payload(), bytes(text(expected, "payload_hex")));
                assert_eq!(
                    n.binding_digest(&[0; 16]).unwrap().as_slice(),
                    bytes(text(expected, "digest_hex"))
                );
                let (same, _) = ok(a.dispatch_with(&owner, req, None, &mut entropy));
                assert_ack(&same, &ack);
            }
            assert_eq!(fs::read(a.spool.join("wallet.oliv")).unwrap(), disk);

            let enabled = selected(&cases, profile, "empty_noop");
            read_commitment(a, &owner, Some(&accepted), &mut entropy, enabled);
            let (noop, _) = ok(a.dispatch_with(
                &owner,
                decoded(profile, enabled),
                Some(&accepted),
                &mut entropy,
            ));
            assert_ack(&noop, b"{\"target_id\":null,\"resulting_revision\":\"3\"}");
            assert_eq!(saved(a).restriction_revision, 1);
            let published = fs::read(a.spool.join("wallet.oliv")).unwrap();
            let (original, _) =
                ok(a.dispatch_with(&owner, decoded(profile, case), None, &mut entropy));
            assert_ack(&original, &ack);
            let mut changed = command(case);
            changed.expected_state_commitment[0] ^= 1;
            let (conflict, _) = ok(a.dispatch_with(
                &owner,
                request(Command::EnableWallet(changed)),
                None,
                &mut entropy,
            ));
            assert_eq!(error(&conflict), RefusalCode::RequestConflict);
            let mut foreign = command(case);
            foreign.wallet_id = [0xee; 16];
            let (denied, _) = ok(a.dispatch_with(
                &owner,
                request(Command::EnableWallet(foreign)),
                None,
                &mut entropy,
            ));
            assert_eq!(error(&denied), RefusalCode::Unavailable);
            assert_eq!(fs::read(a.spool.join("wallet.oliv")).unwrap(), published);

            ok(a.dispatch_with(&owner, request(Command::Lock), None, &mut entropy));
            assert!(
                a.dispatch_with(&owner, decoded(profile, case), None, &mut entropy)
                    .is_err()
            );
            let locked_owner = owner_session(a, None);
            let (locked, _) =
                ok(a.dispatch_with(&locked_owner, decoded(profile, case), None, &mut entropy));
            assert_eq!(error(&locked), RefusalCode::Unavailable);
            assert_eq!(fs::read(a.spool.join("wallet.oliv")).unwrap(), published);
        }
    }
}

#[test]
fn old_refusals_and_success_on_later_restricted_input_replay_without_clock_or_publication() {
    let cases = cases();
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        for source in ["legacy_refused_replay", "later_restricted_replay"] {
            let case = selected(&cases, profile, source);
            let scratch = Scratch::new();
            let mut runtime = from_source(&scratch, profile, case);
            let a = &mut runtime.authority;
            let owner = owner_session(a, None);
            let mut entropy = FixtureEntropy::new();
            let disk = fs::read(a.spool.join("wallet.oliv")).unwrap();
            if source == "legacy_refused_replay" {
                for (name, code) in [
                    (
                        "legacy_refused_replay",
                        RefusalCode::AuthorizationInvalidated,
                    ),
                    ("legacy_unsupported_replay", RefusalCode::UnsupportedData),
                ] {
                    let legacy = selected(&cases, profile, name);
                    let (frame, mut recipe) =
                        ok(a.dispatch_with(&owner, decoded(profile, legacy), None, &mut entropy));
                    assert_eq!(error(&frame), code);
                    ok(a.check_reply_with(&owner, &mut recipe, None, &mut entropy));
                    ok(a.check_reply_time_with(&owner, &recipe, None, &mut entropy));
                    let mut changed = command(legacy);
                    changed.expected_recovery_generation = [0xee; 16];
                    let (conflict, _) = ok(a.dispatch_with(
                        &owner,
                        request(Command::EnableWallet(changed)),
                        None,
                        &mut entropy,
                    ));
                    assert_eq!(error(&conflict), RefusalCode::RequestConflict);
                }
            } else {
                let (frame, mut recipe) =
                    ok(a.dispatch_with(&owner, decoded(profile, case), None, &mut entropy));
                assert_ack(&frame, &bytes(text(field(case, "outcome"), "data_hex")));
                ok(a.check_reply_with(&owner, &mut recipe, None, &mut entropy));
                ok(a.check_reply_time_with(&owner, &recipe, None, &mut entropy));
                assert!(saved(a).restricted);
                assert_eq!(saved(a).sequence, 3);
                assert_eq!(saved(a).restriction_revision, 2);
            }
            assert_eq!(fs::read(a.spool.join("wallet.oliv")).unwrap(), disk);
            assert!(a.worker.is_none() && a.relay.is_none());
        }
    }
}

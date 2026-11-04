//! Owner-only export over the frozen, permanently exposed cold sources.
//! Random output is checked by properties, never promoted to a ciphertext golden.
use super::*;
use crate::{
    local_protocol::{PaymentPolicy, PolicyRequest},
    runtime::conformance::{array, authenticated, write},
};
use std::{io::Read, os::unix::fs::DirBuilderExt};

fn reference() -> Value {
    json::parse(
        include_bytes!("../../../../tests/fixtures/runtime-owner-export-state-v1.json"),
        Limits::SNAPSHOT,
    )
    .unwrap()
}
fn find_world<'a>(reference: &'a Value, id: &str) -> &'a Value {
    array(field(reference, "worlds"))
        .iter()
        .find(|v| text(v, "id") == id)
        .unwrap()
}
fn profile(world: &Value) -> Profile {
    match text(world, "profile") {
        "mainnet" => Profile::Mainnet,
        "chipnet" => Profile::Chipnet,
        _ => panic!("frozen profile"),
    }
}
fn phrase(reference: &Value, world: &Value) -> Vec<u8> {
    let input = array(field(reference, "recovery_inputs"))
        .iter()
        .find(|v| text(v, "id") == text(world, "recovery_input_id"))
        .unwrap();
    bytes(text(input, "raw_hex"))
}
fn config(scratch: &Scratch, world: &Value) -> Config {
    Config {
        profile: profile(world),
        state_dir: scratch.path("w"),
        peer: scratch.1.local_addr().unwrap(),
        headers: None,
    }
}
fn source(world: &Value) -> Vec<u8> {
    if text(world, "id") == "export-restricted-cold" {
        include_bytes!("../../../../tests/fixtures/enable-wallet-v1/data/chipnet--recovered_incomplete--Y--envelope.bin").to_vec()
    } else {
        let input = field(world, "snapshot_input");
        let row: Vec<_> = include_str!("../../../../tests/fixtures/coverage-input-envelope-v1.tsv")
            .lines()
            .find(|line| line.split('\t').next() == Some(text(input, "row_id")))
            .unwrap()
            .split('\t')
            .collect();
        bytes(row[11])
    }
}
fn prepared(scratch: &Scratch, world: &Value) -> Runtime {
    let root = scratch.path("w");
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let source = source(world);
    assert_eq!(
        sha256(&source).as_slice(),
        bytes(text(world, "source_sha256"))
    );
    write(&root.join("wallet.oliv"), &source);
    write(&root.join("wallet.lock"), b"");
    write(
        &root.join("owner.bootstrap"),
        &bytes(text(world, "owner_bootstrap_key_hex")),
    );
    Runtime::open(config(scratch, world)).unwrap()
}
fn owner_for(a: &mut Authority, world: &Value, sample: Option<&Sample>) -> Session {
    session(
        a,
        sample,
        [0; 16],
        1,
        bytes(text(world, "owner_bootstrap_key_hex"))
            .try_into()
            .unwrap(),
    )
}
fn unlock(runtime: &mut Runtime, world: &Value) {
    let a = &mut runtime.authority;
    let locked = owner_for(a, world, None);
    let (frame, recipe) = ok(a.dispatch_with(
        &locked,
        request(Command::Unlock(
            wire::UnlockMaterial::from_raw(bytes(text(world, "source_unlock_phrase_hex"))).unwrap(),
        )),
        None,
        &mut FixtureEntropy::new(),
    ));
    assert_eq!(text(&data(&frame), "process_state"), "unlocked");
    assert!(recipe.retires_connection() && recipe.retires_others());
    assert!(a.headers.is_none());
    // The fixture contract fixes a stable unavailable/no-active-work startup.
    // A normalization mismatch fails setup; it never becomes a new golden.
    assert_eq!(
        fs::read(a.spool.join("wallet.oliv")).unwrap(),
        source(world)
    );
}
fn at(a: &Authority, utc: u64) -> Sample {
    let (mut monitor, instant) = clock(a, utc);
    sample(&mut monitor, a, utc, instant, 0)
}
fn below_floor(floor: u64) -> Sample {
    let instant = Instant::now();
    let utc = Some(Duration::from_secs(floor - 1));
    let mut monitor = ClockMonitor::start_at(0, utc, instant).unwrap();
    monitor.sample_at(0, utc, instant).unwrap()
}
fn export(phrase: Vec<u8>) -> Command {
    Command::ExportRecovery {
        filename: "backup.oliv".into(),
        material: wire::UnlockMaterial::from_raw(phrase).unwrap(),
    }
}
fn counters(entropy: &FixtureEntropy) -> (u8, u8, u8) {
    (entropy.id, entropy.key, entropy.nonce)
}
fn refused_without_command(recipe: &ReplyRecipe) {
    assert!(matches!(
        recipe.kind,
        ReplyKind::Refused { command: None, .. }
    ));
}

#[test]
fn frozen_sources_export_without_mutation_or_redispatch_including_restricted_cold() {
    let reference = reference();
    for id in [
        "export-mainnet-raw16",
        "export-chipnet-raw1024",
        "export-restricted-cold",
    ] {
        let world = find_world(&reference, id);
        let scratch = Scratch::new();
        let mut runtime = prepared(&scratch, world);
        unlock(&mut runtime, world);
        let a = &mut runtime.authority;
        let floor = text(world, "effect_floor").parse().unwrap();
        let accepted = at(a, floor);
        let owner = owner_for(a, world, Some(&accepted));
        let before = fs::read(a.spool.join("wallet.oliv")).unwrap();
        let mut entropy = FixtureEntropy::new();
        let (frame, mut recipe) = ok(a.dispatch_with(
            &owner,
            request(export(phrase(&reference, world))),
            Some(&accepted),
            &mut entropy,
        ));
        let receipt = wire::decode_reply(frame.as_bytes())
            .unwrap()
            .into_recovery_receipt()
            .unwrap();
        let package = fs::read(a.spool.join("backup.oliv")).unwrap();
        assert_eq!(receipt.filename, "backup.oliv");
        assert_eq!(
            receipt.source_sequence,
            if id == "export-restricted-cold" {
                46
            } else {
                43
            }
        );
        assert_eq!(
            receipt.source_snapshot_hash.as_slice(),
            bytes(text(world, "source_sha256"))
        );
        assert_eq!(receipt.package_hash, sha256(&package));
        assert!(!receipt.authority_history_complete);
        assert!(matches!(recipe.kind, ReplyKind::Export { .. }));
        assert!(!recipe.defers_signing() && !recipe.retires_connection());
        let header = Header::parse(&package, profile(world), Kind::Recovery).unwrap();
        assert_eq!(header.wallet_id, WALLET);
        assert_eq!(header.sequence, receipt.source_sequence);
        assert_eq!(
            header.plaintext_schema,
            if id == "export-restricted-cold" { 3 } else { 2 }
        );
        let used = counters(&entropy);
        for _ in 0..3 {
            assert_eq!(
                ok(a.render(&owner, &mut recipe, Some(&accepted), &mut entropy)).as_bytes(),
                frame.as_bytes()
            );
            ok(a.check_reply_with(&owner, &mut recipe, Some(&accepted), &mut entropy));
            ok(a.check_reply_time_with(&owner, &recipe, Some(&accepted), &mut entropy));
        }
        assert_eq!(
            counters(&entropy),
            used,
            "a receipt never invokes export/entropy again"
        );
        assert!(
            a.check_reply_time_with(&owner, &recipe, None, &mut entropy)
                .is_err()
        );
        assert!(
            a.check_reply_time_with(&owner, &recipe, Some(&below_floor(floor)), &mut entropy)
                .is_err()
        );
        assert_eq!(a.wallet.effect_floor().unwrap(), floor);
        assert_eq!(fs::read(a.spool.join("wallet.oliv")).unwrap(), before);
        assert_eq!(fs::read(a.spool.join("backup.oliv")).unwrap(), package);

        if id == "export-mainnet-raw16" {
            // Deliberate reconnect and retry is create-only refusal, not a
            // request-key replay or automatic redelivery of the first receipt.
            let reconnected = owner_for(a, world, Some(&accepted));
            let (failure, failure_recipe) = ok(a.dispatch_with(
                &reconnected,
                request(export(vec![0x71; 16])),
                Some(&accepted),
                &mut entropy,
            ));
            assert!(
                wire::decode_reply(failure.as_bytes())
                    .unwrap()
                    .into_recovery_receipt()
                    .is_err()
            );
            refused_without_command(&failure_recipe);
            assert_eq!(fs::read(a.spool.join("backup.oliv")).unwrap(), package);
            assert_eq!(fs::read(a.spool.join("wallet.oliv")).unwrap(), before);
            a.wallet.lock();
            assert!(
                a.check_reply_time_with(&owner, &recipe, Some(&accepted), &mut entropy)
                    .is_err()
            );
            drop(runtime);
            let mut reopened = Runtime::open(config(&scratch, world)).unwrap();
            assert_eq!(reopened.authority.phase(), ProcessState::Locked);
            unlock(&mut reopened, world);
            assert_eq!(reopened.authority.wallet.effect_floor().unwrap(), floor);
            assert_eq!(fs::read(scratch.path("w/backup.oliv")).unwrap(), package);
        }
    }
}

#[test]
fn export_denials_require_unlocked_owner_and_healthy_time_and_drop_material() {
    struct NoEntropy;
    impl Entropy for NoEntropy {
        fn fill(&mut self, _: &mut [u8]) -> io::Result<()> {
            Err(io::Error::other("test entropy unavailable"))
        }
    }
    let reference = reference();
    let world = find_world(&reference, "export-mainnet-raw16");
    let scratch = Scratch::new();
    let mut runtime = prepared(&scratch, world);
    let locked = owner_for(&mut runtime.authority, world, None);
    let mut entropy = FixtureEntropy::new();
    let (_, recipe) = ok(runtime.authority.dispatch_with(
        &locked,
        request(export(phrase(&reference, world))),
        None,
        &mut entropy,
    ));
    refused_without_command(&recipe);
    unlock(&mut runtime, world);
    let a = &mut runtime.authority;
    let floor = a.wallet.effect_floor().unwrap();
    let accepted = at(a, floor);
    let owner = owner_for(a, world, Some(&accepted));
    let used = counters(&entropy);
    for time in [None, Some(below_floor(floor))] {
        let (frame, recipe) = ok(a.dispatch_with(
            &owner,
            request(export(phrase(&reference, world))),
            time.as_ref(),
            &mut entropy,
        ));
        assert_eq!(error(&frame), RefusalCode::ClockUncertain);
        refused_without_command(&recipe);
    }
    assert_eq!(
        counters(&entropy),
        used,
        "bad time is rejected before entropy/KDF"
    );
    let (frame, recipe) = ok(a.dispatch_with(
        &owner,
        request(export(phrase(&reference, world))),
        Some(&accepted),
        &mut NoEntropy,
    ));
    assert_eq!(error(&frame), RefusalCode::EntropyUnavailable);
    refused_without_command(&recipe);
    assert!(
        a.dispatch_with(
            &locked,
            request(export(phrase(&reference, world))),
            Some(&accepted),
            &mut entropy
        )
        .is_err()
    );
    assert!(!a.spool.join("backup.oliv").exists());
    assert_eq!(
        fs::read(a.spool.join("wallet.oliv")).unwrap(),
        source(world)
    );

    // Use the existing real integration-session fixture; cold backup itself
    // has no header/peer prerequisite and does not create an integration actor.
    let other = Scratch::new();
    let mut runtime = unlocked(&other, Profile::Mainnet);
    let a = &mut runtime.authority;
    let accepted = at(a, base(Profile::Mainnet));
    let agent = agent_session(a, &accepted);
    let before = fs::read(a.spool.join("wallet.oliv")).unwrap();
    let (_, recipe) = ok(a.dispatch_with(
        &agent,
        request(export(vec![0x71; 16])),
        Some(&accepted),
        &mut entropy,
    ));
    refused_without_command(&recipe);
    assert!(!a.spool.join("backup.oliv").exists());
    assert_eq!(fs::read(a.spool.join("wallet.oliv")).unwrap(), before);
}

#[test]
fn captured_receipt_rejects_a_later_source_publication_without_reexport() {
    let reference = reference();
    let world = find_world(&reference, "export-mainnet-raw16");
    let scratch = Scratch::new();
    let mut runtime = prepared(&scratch, world);
    unlock(&mut runtime, world);
    let a = &mut runtime.authority;
    let accepted = at(a, a.wallet.effect_floor().unwrap());
    let owner = owner_for(a, world, Some(&accepted));
    let mut entropy = FixtureEntropy::new();
    let (_, mut recipe) = ok(a.dispatch_with(
        &owner,
        request(export(phrase(&reference, world))),
        Some(&accepted),
        &mut entropy,
    ));
    let package = fs::read(a.spool.join("backup.oliv")).unwrap();
    ok(a.dispatch_with(
        &owner,
        request(Command::SetPaymentPolicy(PolicyRequest {
            wallet_id: WALLET,
            request_key: [0x79; 32],
            expected_policy_revision: 1,
            policy: PaymentPolicy::ApprovalRequired,
        })),
        Some(&accepted),
        &mut entropy,
    ));
    let used = counters(&entropy);
    assert!(
        a.check_reply_time_with(&owner, &recipe, Some(&accepted), &mut entropy)
            .is_err()
    );
    assert!(
        a.check_reply_with(&owner, &mut recipe, Some(&accepted), &mut entropy)
            .is_err()
    );
    assert_eq!(counters(&entropy), used);
    assert_eq!(fs::read(a.spool.join("backup.oliv")).unwrap(), package);
}

#[test]
fn actual_export_reply_zero_and_four_byte_handoffs_stop_without_body_or_redispatch() {
    let reference = reference();
    let world = find_world(&reference, "export-mainnet-raw16");
    for cut in ["zero-time", "prefix-time", "prefix-source"] {
        let scratch = Scratch::new();
        let mut runtime = prepared(&scratch, world);
        unlock(&mut runtime, world);
        let mut peer = authenticated(&mut runtime, &scratch, AuthRole::Owner, true);
        peer.send(format!("{{\"version\":1,\"id\":\"cli\",\"method\":\"export_recovery\",\"params\":{{\"filename\":\"backup.oliv\",\"passphrase_hex\":\"{}\"}}}}",
            crate::runtime::conformance::hex(&phrase(&reference, world))).as_bytes());
        let until = Instant::now() + Duration::from_secs(3);
        let index = loop {
            for connection in runtime.connections.iter_mut().flatten() {
                connection.poll_input(&mut runtime.authority).unwrap();
            }
            if let Some(index) = runtime
                .connections
                .iter()
                .position(|slot| slot.as_ref().is_some_and(|c| c.has_command()))
            {
                break index;
            }
            assert!(Instant::now() < until, "export request was not queued");
            std::thread::sleep(Duration::from_millis(1));
        };
        let mut connection = runtime.connections[index].take().unwrap();
        assert!(!connection.is_safety());
        assert!(!connection.dispatch(&mut runtime.authority).unwrap());
        let package = fs::read(scratch.path("w/backup.oliv")).unwrap();
        assert_eq!(
            fs::read(scratch.path("w/wallet.oliv")).unwrap(),
            source(world)
        );
        if cut != "zero-time" {
            // FramedStream's first actual write is the four-byte prefix alone.
            assert!(connection.poll_output(&mut runtime.authority).unwrap());
            assert!(!connection.is_closed());
        }
        if cut == "prefix-source" {
            fs::write(scratch.path("w/owner.bootstrap"), [0x77; 32]).unwrap();
            assert!(connection.poll_output(&mut runtime.authority).is_err());
            assert!(runtime.authority.failed());
        } else {
            let floor = runtime.authority.wallet.effect_floor().unwrap();
            runtime.authority.clock = Some(
                ClockMonitor::start_at(
                    floor,
                    Some(Duration::from_secs(u64::MAX / 4)),
                    Instant::now(),
                )
                .unwrap(),
            );
            assert!(connection.poll_output(&mut runtime.authority).unwrap());
            assert!(connection.is_closed());
        }
        drop(connection);
        peer.socket.set_nonblocking(false).unwrap();
        let mut received = Vec::new();
        peer.socket.read_to_end(&mut received).unwrap();
        if cut == "zero-time" {
            assert!(received.is_empty());
        } else {
            // The frozen shape sample has the same id, filename, sequence and
            // fixed-width hashes; only its framing length is expected here.
            let replies = json::parse(
                include_bytes!("../../../../tests/fixtures/runtime-owner-export-replies-v1.json"),
                Limits::SNAPSHOT,
            )
            .unwrap();
            let row = &array(field(&replies, "cases"))[0];
            assert_eq!(received, bytes(text(row, "frame_hex"))[..4]);
        }
        assert_eq!(fs::read(scratch.path("w/backup.oliv")).unwrap(), package);
        assert_eq!(
            fs::read(scratch.path("w/wallet.oliv")).unwrap(),
            source(world)
        );
    }
}

//! Whole authenticated transitions and withheld acknowledgments over exposed
//! independent inputs. Observed salts/ciphertexts are never replacement goldens.
use super::*;
use crate::runtime::conformance::{array, authenticated, write};
use std::{io::Read, os::unix::fs::DirBuilderExt, path::Path};

fn reference() -> Value {
    json::parse(
        include_bytes!("../../../../tests/fixtures/runtime-owner-rotation-state-v1.json"),
        Limits::SNAPSHOT,
    )
    .unwrap()
}
fn world<'a>(reference: &'a Value, id: &str) -> &'a Value {
    array(field(reference, "worlds"))
        .iter()
        .find(|v| text(v, "id") == id)
        .unwrap()
}
fn profile(world: &Value) -> Profile {
    match text(world, "profile") {
        "mainnet" => Profile::Mainnet,
        "chipnet" => Profile::Chipnet,
        _ => panic!("independent profile"),
    }
}
fn number(value: &Value) -> u64 {
    let Value::Number(value) = value else {
        panic!("literal integer")
    };
    value.parse().unwrap()
}
fn file(path: &str) -> Vec<u8> {
    fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join(path)).unwrap()
}
fn selected(spec: &Value) -> Vec<u8> {
    let source = file(text(spec, "path"));
    let Value::Object(fields) = spec else {
        panic!("fixture selector")
    };
    let raw = if let Some((_, Value::String(record))) =
        fields.iter().find(|(name, _)| name == "record")
    {
        let row = std::str::from_utf8(&source)
            .unwrap()
            .lines()
            .find(|line| line.split('\t').next() == Some(record.as_str()))
            .unwrap()
            .split('\t')
            .collect::<Vec<_>>();
        bytes(row[number(field(spec, "hex_column")) as usize])
    } else {
        source
    };
    assert_eq!(raw.len() as u64, number(field(spec, "bytes")));
    assert_eq!(sha256(&raw).as_slice(), bytes(text(spec, "sha256")));
    raw
}
fn credentials(world: &Value) -> (Vec<u8>, [u8; 32]) {
    let spec = field(world, "source_credentials");
    let input = json::parse(&file(text(spec, "path")), Limits::SNAPSHOT).unwrap();
    let row = array(field(&input, text(spec, "array")))
        .iter()
        .find(|row| text(row, "id") == text(spec, "record_id"))
        .unwrap();
    (
        bytes(text(row, text(spec, "old_phrase_field"))),
        bytes(text(row, text(spec, "bootstrap_field")))
            .try_into()
            .unwrap(),
    )
}
fn config(scratch: &Scratch, world: &Value) -> Config {
    Config {
        profile: profile(world),
        state_dir: scratch.path("w"),
        peer: scratch.1.local_addr().unwrap(),
        headers: None,
    }
}
fn prepared(scratch: &Scratch, world: &Value) -> Runtime {
    let path = scratch.path("w");
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    write(
        &path.join("wallet.oliv"),
        &selected(field(world, "source_snapshot")),
    );
    write(&path.join("wallet.lock"), b"");
    write(&path.join("owner.bootstrap"), &credentials(world).1);
    Runtime::open(config(scratch, world)).unwrap()
}
fn owner(a: &mut Authority, world: &Value, sample: Option<&Sample>) -> Session {
    session(a, sample, [0; 16], 1, credentials(world).1)
}
fn unlock(runtime: &mut Runtime, world: &Value) {
    let a = &mut runtime.authority;
    let actor = owner(a, world, None);
    ok(a.dispatch_with(
        &actor,
        request(Command::Unlock(
            wire::UnlockMaterial::from_raw(credentials(world).0).unwrap(),
        )),
        None,
        &mut FixtureEntropy::new(),
    ));
    assert_eq!(a.phase(), ProcessState::Unlocked);
    assert!(a.headers.is_none());
    assert_eq!(
        fs::read(a.spool.join("wallet.oliv")).unwrap(),
        selected(field(world, "source_snapshot"))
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
fn rotate(phrase: Vec<u8>) -> Command {
    Command::RotatePassphrase {
        passphrase: wire::UnlockMaterial::from_raw(phrase).unwrap(),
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
fn opened(world: &Value, envelope: &[u8], phrase: &[u8]) -> (Header, Vec<u8>, State) {
    let header = Header::parse(envelope, profile(world), Kind::Snapshot).unwrap();
    let key = crate::custody::Key::derive(phrase, &header.salt).unwrap();
    let plaintext = key.open(&header, envelope).unwrap();
    let state = State::decode(&plaintext, &header).unwrap();
    (header, plaintext, state)
}

#[test]
fn independent_complete_states_rekey_once_preserve_sessions_and_reject_stale_acknowledgments() {
    let reference = reference();
    for (id, mode) in [
        ("rotate-mainnet-raw16", "increment_floor"),
        ("rotate-chipnet-raw1024", "increment_floor"),
        ("rotate-restricted-cold", "increment_floor"),
        ("rotate-mainnet-raw16", "equality_floor"),
    ] {
        let world = world(&reference, id);
        let scratch = Scratch::new();
        let mut runtime = prepared(&scratch, world);
        unlock(&mut runtime, world);
        let a = &mut runtime.authority;
        let transition = field(world, mode);
        let utc = text(transition, "accepted_utc").parse().unwrap();
        let accepted = at(a, utc);
        let actor = owner(a, world, Some(&accepted));
        let other_owner = owner(a, world, Some(&accepted));
        let before = selected(field(world, "source_snapshot"));
        let before_header = Header::parse(&before, profile(world), Kind::Snapshot).unwrap();
        let bootstrap = fs::read(a.spool.join("owner.bootstrap")).unwrap();
        let status = a.status().unwrap();
        let had_controller = a.controller.is_some();
        let phrase = bytes(text(world, "new_phrase_hex"));
        let mut entropy = FixtureEntropy::new();
        let (frame, mut recipe) = ok(a.dispatch_with(
            &actor,
            request(rotate(phrase.clone())),
            Some(&accepted),
            &mut entropy,
        ));
        let committed = fs::read(a.spool.join("wallet.oliv")).unwrap();
        assert_eq!(
            wire::decode_reply(frame.as_bytes())
                .unwrap()
                .into_owner_status()
                .unwrap(),
            status
        );
        assert!(matches!(recipe.kind, ReplyKind::PassphraseRotation { .. }));
        assert!(
            !recipe.defers_signing() && !recipe.retires_connection() && !recipe.retires_others()
        );
        assert_eq!(a.controller.is_some(), had_controller);
        let used = counters(&entropy);
        for _ in 0..3 {
            assert_eq!(
                ok(a.render(&actor, &mut recipe, Some(&accepted), &mut entropy)).as_bytes(),
                frame.as_bytes()
            );
            ok(a.check_reply_with(&actor, &mut recipe, Some(&accepted), &mut entropy));
            ok(a.check_reply_time_with(&actor, &recipe, Some(&accepted), &mut entropy));
        }
        assert_eq!(
            counters(&entropy),
            used,
            "rendering never invokes KDF/entropy or rotation again"
        );
        assert_eq!(fs::read(a.spool.join("wallet.oliv")).unwrap(), committed);
        assert!(
            a.check_reply_time_with(&actor, &recipe, None, &mut entropy)
                .is_err()
        );
        assert!(
            a.check_reply_time_with(&actor, &recipe, Some(&below_floor(utc)), &mut entropy)
                .is_err()
        );
        a.phase = ProcessState::Locking;
        assert!(
            a.check_reply_time_with(&actor, &recipe, Some(&accepted), &mut entropy)
                .is_err()
        );
        a.phase = ProcessState::Unlocked;
        ok(a.check_session_with(&actor, Some(&accepted), &mut entropy));
        ok(a.check_session_with(&other_owner, Some(&accepted), &mut entropy));
        assert_eq!(
            fs::read(a.spool.join("owner.bootstrap")).unwrap(),
            bootstrap
        );

        // This complete authenticated readback is outside any descriptor's
        // deadline. The expected plaintext was frozen independently before code.
        let (header, plaintext, state) = opened(world, &committed, &phrase);
        let expected = if mode == "equality_floor" {
            selected(field(world, "source_plaintext"))
        } else {
            selected(field(transition, "complete_plaintext"))
        };
        assert_eq!(plaintext, expected);
        assert_eq!(
            header.sequence,
            number(field(transition, "result_sequence"))
        );
        assert_eq!(
            header.plaintext_schema as u64,
            number(field(world, "expected_snapshot_schema"))
        );
        assert_eq!(header.wallet_id, before_header.wallet_id);
        assert_eq!(
            header.recovery_generation,
            before_header.recovery_generation
        );
        assert_ne!(header.salt, before_header.salt);
        assert_ne!(header.nonce, before_header.nonce);
        assert_eq!(state.last_effect, utc);
        assert_eq!(a.wallet.info().unwrap().sequence, header.sequence);

        if mode == "equality_floor" {
            // Same phrase and same accepted time still means a fresh epoch.
            // The first captured reply must not silently follow that epoch.
            let (_, second) = ok(a.dispatch_with(
                &actor,
                request(rotate(phrase)),
                Some(&accepted),
                &mut entropy,
            ));
            let repeated = fs::read(a.spool.join("wallet.oliv")).unwrap();
            let next = Header::parse(&repeated, profile(world), Kind::Snapshot).unwrap();
            assert_eq!(next.sequence, header.sequence + 1);
            assert_ne!(next.salt, header.salt);
            assert_ne!(next.nonce, header.nonce);
            assert!(
                a.check_reply_with(&actor, &mut recipe, Some(&accepted), &mut entropy)
                    .is_err()
            );
            assert!(
                a.check_reply_time_with(&actor, &recipe, Some(&accepted), &mut entropy)
                    .is_err()
            );
            ok(a.check_reply_time_with(&actor, &second, Some(&accepted), &mut entropy));
            assert_eq!(fs::read(a.spool.join("wallet.oliv")).unwrap(), repeated);
        }
    }
}

#[test]
fn denied_rotation_drops_material_before_refusal_without_a_new_epoch() {
    struct NoEntropy;
    impl Entropy for NoEntropy {
        fn fill(&mut self, _: &mut [u8]) -> io::Result<()> {
            Err(io::Error::other("test entropy unavailable"))
        }
    }
    let reference = reference();
    let world = world(&reference, "rotate-mainnet-raw16");
    let scratch = Scratch::new();
    let mut runtime = prepared(&scratch, world);
    let locked = owner(&mut runtime.authority, world, None);
    let mut entropy = FixtureEntropy::new();
    for phase in [ProcessState::Locked, ProcessState::Unlocking] {
        runtime.authority.phase = phase;
        let (_, recipe) = ok(runtime.authority.dispatch_with(
            &locked,
            request(rotate(vec![0x71; 16])),
            None,
            &mut entropy,
        ));
        refused_without_command(&recipe);
    }
    runtime.authority.phase = ProcessState::Locked;
    unlock(&mut runtime, world);
    let a = &mut runtime.authority;
    let floor = a.wallet.effect_floor().unwrap();
    let accepted = at(a, floor);
    let actor = owner(a, world, Some(&accepted));
    let before = fs::read(a.spool.join("wallet.oliv")).unwrap();
    let used = counters(&entropy);
    for time in [None, Some(below_floor(floor))] {
        let (frame, recipe) = ok(a.dispatch_with(
            &actor,
            request(rotate(vec![0x71; 16])),
            time.as_ref(),
            &mut entropy,
        ));
        assert_eq!(error(&frame), RefusalCode::ClockUncertain);
        refused_without_command(&recipe);
    }
    assert_eq!(counters(&entropy), used);
    let (frame, recipe) = ok(a.dispatch_with(
        &actor,
        request(rotate(vec![0x71; 16])),
        Some(&accepted),
        &mut NoEntropy,
    ));
    assert_eq!(error(&frame), RefusalCode::EntropyUnavailable);
    refused_without_command(&recipe);
    assert!(
        a.dispatch_with(
            &locked,
            request(rotate(vec![0x71; 16])),
            Some(&accepted),
            &mut entropy
        )
        .is_err()
    );
    assert_eq!(fs::read(a.spool.join("wallet.oliv")).unwrap(), before);

    let other = Scratch::new();
    let mut runtime = unlocked(&other, Profile::Mainnet);
    let a = &mut runtime.authority;
    let accepted = at(a, base(Profile::Mainnet));
    let integration = agent_session(a, &accepted);
    let before = fs::read(a.spool.join("wallet.oliv")).unwrap();
    let (_, recipe) = ok(a.dispatch_with(
        &integration,
        request(rotate(vec![0x71; 16])),
        Some(&accepted),
        &mut entropy,
    ));
    refused_without_command(&recipe);
    assert_eq!(fs::read(a.spool.join("wallet.oliv")).unwrap(), before);
}

#[test]
fn actual_rotation_zero_and_four_byte_handoffs_preserve_the_committed_epoch() {
    let reference = reference();
    let world = world(&reference, "rotate-mainnet-raw16");
    for cut in ["zero-time", "prefix-time", "prefix-source"] {
        let scratch = Scratch::new();
        let mut runtime = prepared(&scratch, world);
        unlock(&mut runtime, world);
        let mut peer = authenticated(&mut runtime, &scratch, AuthRole::Owner, true);
        peer.send(format!("{{\"version\":1,\"id\":\"cli\",\"method\":\"rotate_passphrase\",\"params\":{{\"passphrase_hex\":\"{}\"}}}}", text(world, "new_phrase_hex")).as_bytes());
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
            assert!(Instant::now() < until, "rotation request was not queued");
            std::thread::sleep(Duration::from_millis(1));
        };
        let mut connection = runtime.connections[index].take().unwrap();
        assert!(!connection.is_safety());
        assert!(!connection.dispatch(&mut runtime.authority).unwrap());
        // Passive capture only while the descriptor is live. No KDF/readback
        // or assertion-heavy observer delays the original write budget.
        let committed = fs::read(scratch.path("w/wallet.oliv")).unwrap();
        if cut != "zero-time" {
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
            let replies = json::parse(
                include_bytes!(
                    "../../../../tests/fixtures/runtime-owner-passphrase-replies-v1.json"
                ),
                Limits::SNAPSHOT,
            )
            .unwrap();
            let row = &array(field(&replies, "cases"))[0];
            assert_eq!(received, bytes(text(row, "frame_hex"))[..4]);
        }
        assert_eq!(fs::read(scratch.path("w/wallet.oliv")).unwrap(), committed);
        let header = Header::parse(&committed, profile(world), Kind::Snapshot).unwrap();
        assert_eq!(header.sequence, 44);
        if cut == "zero-time" {
            let (_, _, state) = opened(world, &committed, &bytes(text(world, "new_phrase_hex")));
            assert_eq!(state.wallet_id, WALLET);
        }
    }
}

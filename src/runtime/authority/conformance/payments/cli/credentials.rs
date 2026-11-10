//! Actual owner children and protected output over independent public inputs.
//! These sampled authority kernels do not qualify live custody or host time.
use super::*;
use crate::runtime::conformance::proof;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};

const REFERENCES: &[u8] =
    include_bytes!("../../../../../../tests/fixtures/runtime-cli-credential-lifecycle-v1.json");
const CASES: &str =
    include_str!("../../../../../../tests/fixtures/runtime-cli-credential-lifecycle-v1.tsv");

fn references() -> Value {
    assert_eq!(
        sha256(REFERENCES).as_slice(),
        pc::bytes("824868e751f7c8b6b1831da05c43323cd4fef14e55d6b338fbdb637cbed59095")
    );
    assert_eq!(
        sha256(CASES.as_bytes()).as_slice(),
        pc::bytes("0d5e43f4f299d17c4c76e91b32f35ac6548b12647807b8c1f440d414785b760d")
    );
    json::parse(REFERENCES, Limits::SNAPSHOT).unwrap()
}

fn named<'a>(refs: &'a Value, group: &str, id: &str) -> &'a Value {
    array(field(refs, group))
        .iter()
        .find(|r| text(r, "id") == id)
        .unwrap()
}

fn number(value: &Value) -> u64 {
    match value {
        Value::Number(value) | Value::String(value) => value.parse().unwrap(),
        _ => panic!("reference integer"),
    }
}

fn string(value: &Value) -> &str {
    let Value::String(value) = value else {
        panic!("reference string")
    };
    value
}

fn optional<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    let Value::Object(fields) = value else {
        panic!("reference object")
    };
    fields
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value)
}

fn snapshot(driver: &Driver) -> (Header, Value) {
    let (header, plain) = pc::disk(&driver.scratch, driver.runtime.authority.profile());
    (header, json::parse(&plain, Limits::SNAPSHOT).unwrap())
}

fn selected_fields(value: &Value, keys: &[Value]) -> Value {
    Value::Object(
        keys.iter()
            .map(|key| {
                let key = string(key);
                (key.to_owned(), field(value, key).clone())
            })
            .collect(),
    )
}

fn assert_hash(value: &Value, expected: &str) {
    assert_eq!(
        sha256(&json::encode(value, Limits::SNAPSHOT).unwrap()).as_slice(),
        pc::bytes(expected)
    );
}

fn assert_state(driver: &Driver, refs: &Value, id: &str, base: &Value) {
    let (header, state) = snapshot(driver);
    let expected = named(refs, "state_projections", id);
    assert_eq!(header.sequence, number(field(expected, "sequence")));
    assert_eq!(
        header.wallet_id.as_slice(),
        pc::bytes(text(expected, "wallet_id"))
    );
    assert_eq!(
        header.recovery_generation.as_slice(),
        pc::bytes(text(expected, "recovery_generation"))
    );
    assert_eq!(
        header.plaintext_schema as u64,
        number(field(expected, "plaintext_schema"))
    );
    if let Some(nonce) = optional(expected, "last_snapshot_nonce_hex") {
        assert_eq!(header.nonce.as_slice(), pc::bytes(string(nonce)));
    }
    let wallet = field(&state, "wallet");
    for key in [
        "account_id",
        "policy_revision",
        "default_policy",
        "recovery_state",
        "receive_next",
        "change_next",
        "change_watch_next",
        "last_effect_utc",
    ] {
        assert_eq!(field(wallet, key), field(expected, key), "{id}: {key}");
    }
    assert_eq!(
        field(wallet, "account_restriction_revision"),
        field(expected, "material")
    );
    let chain = field(&state, "chain_view");
    for key in [
        "selected_tip",
        "wallet_scan_tip",
        "scan_complete",
        "availability",
        "last_peer_observation",
    ] {
        assert_eq!(field(chain, key), field(expected, key), "{id}: {key}");
    }
    for (key, count) in [
        ("integrations", "integration_count"),
        ("grants", "grant_count"),
        ("request_bindings", "binding_count"),
        ("operations", "operations"),
        ("address_allocations", "address_allocations"),
    ] {
        assert_eq!(
            array(field(&state, key)).len() as u64,
            number(field(expected, count)),
            "{id}: {key}"
        );
    }
    for key in ["integrations", "grants", "request_bindings"] {
        let old = array(field(base, key));
        for retained in old {
            assert!(
                array(field(&state, key)).contains(retained),
                "{id}: old {key}"
            );
        }
    }
    let base_ref = array(field(refs, "base_fixtures"))
        .iter()
        .find(|r| text(r, "profile") == pc::name(driver.runtime.authority.profile()))
        .unwrap();
    for key in array(field(base_ref, "preserve_fields")) {
        let key = string(key);
        assert_eq!(
            field(&state, key),
            field(base, key),
            "{id}: unchanged {key}"
        );
    }
    if let Some(integration) = optional(expected, "selected_integration") {
        assert_eq!(
            array(field(&state, "integrations"))
                .iter()
                .find(|r| text(r, "integration_id") == text(integration, "integration_id"))
                .unwrap(),
            integration
        );
        let grant = field(expected, "selected_grant");
        assert_eq!(
            array(field(&state, "grants"))
                .iter()
                .find(|r| text(r, "grant_id") == text(grant, "grant_id"))
                .unwrap(),
            grant
        );
    } else {
        assert!(array(field(&state, "integrations")).iter().all(|r| text(r, "integration_id") != text(expected, "selected_integration_absent")));
    }
    for binding_id in array(field(expected, "added_binding_ids")) {
        let binding = named(refs, "bindings", string(binding_id));
        let actual = array(field(&state, "request_bindings"))
            .iter()
            .find(|r| {
                ["principal_id", "effect_tag", "request_key"]
                    .iter()
                    .all(|key| field(r, key) == field(binding, key))
            })
            .unwrap();
        for key in [
            "principal_id",
            "effect_tag",
            "request_key",
            "request_format",
            "canonical_payload_hex",
            "payload_digest",
            "result",
        ] {
            assert_eq!(
                field(actual, key),
                field(binding, key),
                "{id}: retained {key}"
            );
        }
    }
}

fn driver(profile: Profile, refs: &Value) -> (Driver, Value) {
    // This is the existing exact input43 path, without R11 normalization.
    let (scratch, runtime) = submission_runtime(profile, 63);
    let base_ref = array(field(refs, "base_fixtures"))
        .iter()
        .find(|r| text(r, "profile") == pc::name(profile))
        .unwrap();
    assert_eq!(runtime.authority.wallet.info().unwrap().sequence, 43);
    let utc = number(field(base_ref, "floor_utc"));
    let mut driver = Driver::from_runtime(runtime, scratch, utc);
    let (header, initial) = snapshot(&driver);
    assert_eq!(header.sequence, 43);
    assert_eq!(
        text(field(&initial, "chain_view"), "availability"),
        "unavailable"
    );
    assert_eq!(
        text(field(&initial, "wallet"), "account_restriction_revision"),
        "0"
    );
    assert_hash(
        field(&initial, "request_bindings"),
        text(base_ref, "unchanged_initial_bindings_sha256"),
    );
    assert_hash(
        &selected_fields(&initial, array(field(base_ref, "preserve_fields"))),
        text(base_ref, "unchanged_non_authority_projection_sha256"),
    );
    assert_eq!(
        field(&initial, "integrations"),
        field(base_ref, "unchanged_initial_integrations")
    );
    assert_eq!(
        field(&initial, "grants"),
        field(base_ref, "unchanged_initial_grants")
    );
    let accepted = driver.tick();
    let a = &mut driver.runtime.authority;
    a.wallet
        .sync_reconcile(a.headers.as_ref().unwrap().chain(), &accepted)
        .unwrap();
    assert_eq!(a.wallet.info().unwrap().sequence, 44);
    a.wallet
        .complete_sync(a.headers.as_ref().unwrap().chain(), &accepted, &accepted)
        .unwrap();
    assert_eq!(a.wallet.info().unwrap().sequence, 45);
    driver.advance(1);
    fs::DirBuilder::new()
        .mode(0o700)
        .create(driver.scratch.0.join("out"))
        .unwrap();
    let base = snapshot(&driver).1;
    assert_state(&driver, refs, &format!("{}/base", pc::name(profile)), &base);
    (driver, base)
}

struct EffectEntropy {
    fixed: FixtureEntropy,
    draws: Vec<Vec<u8>>,
}

impl EffectEntropy {
    fn new() -> Self {
        Self {
            fixed: FixtureEntropy {
                id: 0x33,
                key: 0x44,
                nonce: 0xd0,
            },
            draws: Vec::new(),
        }
    }
}

impl Entropy for EffectEntropy {
    fn fill(&mut self, output: &mut [u8]) -> io::Result<()> {
        self.fixed.fill(output)?;
        self.draws.push(output.to_vec());
        Ok(())
    }
}

fn queue(driver: &mut Driver, row: &[&str], support: &Value, refs: &Value) -> Queued {
    let args = json::parse(row[5].as_bytes(), Limits::WIRE).unwrap();
    let args = array(&args).iter().map(string).collect::<Vec<_>>();
    let basename = text(field(support, "expected_fs"), "basename");
    assert_eq!(
        args,
        [
            "runtime",
            "owner",
            "--profile",
            row[1],
            "--state-dir",
            "$STATE",
            "--wallet-id",
            WALLET_HEX,
            "--recovery-generation",
            GENERATION_HEX,
            "--method",
            row[4],
            "--params",
            row[6],
            "--credential-dir",
            "$OUT",
            "--credential-name",
            basename
        ]
    );
    let child = Client::spawn_role_output(
        AuthRole::Owner,
        &driver.scratch.0.join("w"),
        driver.runtime.authority.profile(),
        row[4],
        row[6],
        Some((&driver.scratch.0.join("out"), basename)),
    );
    let queued =
        driver.queue_client_request(child, Some(text(support, "wire_request_json").as_bytes()));
    assert_eq!(
        wire::encode_request(&queued.request, driver.runtime.authority.profile())
            .unwrap()
            .as_bytes(),
        text(support, "wire_request_json").as_bytes()
    );
    let normalized = queued.request.command.normalized().unwrap().unwrap();
    let binding = named(refs, "bindings", row[7]);
    assert_eq!(
        normalized.effect_tag() as u64,
        number(field(binding, "effect_tag"))
    );
    assert_eq!(
        normalized.request_format() as u64,
        number(field(binding, "request_format"))
    );
    assert_eq!(
        normalized.request_key().as_slice(),
        pc::bytes(text(binding, "request_key"))
    );
    assert_eq!(
        normalized.payload(),
        pc::bytes(text(binding, "canonical_payload_hex"))
    );
    assert_eq!(
        normalized.binding_digest(&[0; 16]).unwrap().as_slice(),
        pc::bytes(text(binding, "payload_digest"))
    );
    assert_eq!(
        sha256(&pc::bytes(text(binding, "independent_preimage_hex"))).as_slice(),
        pc::bytes(text(binding, "payload_digest"))
    );
    queued
}

fn assert_output(output: &Output, row: &[&str], base: &Value) {
    let expected_stdout = json::parse(row[13].as_bytes(), Limits::WIRE).unwrap();
    let expected_stderr = json::parse(row[14].as_bytes(), Limits::WIRE).unwrap();
    assert_eq!(
        output.status.code(),
        Some(row[15].parse().unwrap()),
        "{}",
        row[0]
    );
    assert_eq!(
        output.stdout,
        string(&expected_stdout).as_bytes(),
        "{}",
        row[0]
    );
    assert_eq!(
        output.stderr,
        string(&expected_stderr).as_bytes(),
        "{}",
        row[0]
    );
    assert_eq!(output.stdout.last(), Some(&b'\n'));
    for forbidden in [
        vec![0x44; 32],
        vec![0x45; 32],
        pc::bytes(AGENT_KEY),
        (0x60..=0x7f).collect(),
        pc::bytes(text(field(base, "wallet"), "seed")),
    ] {
        let hex = crate::wallet_state::hex(&forbidden);
        for actual in [&output.stdout, &output.stderr] {
            assert!(!actual.windows(forbidden.len()).any(|w| w == forbidden));
            assert!(!actual.windows(hex.len()).any(|w| w == hex.as_bytes()));
        }
    }
    assert!(
        !output
            .stdout
            .windows(b"credential_key".len())
            .any(|w| w == b"credential_key")
    );
}

fn auth(driver: &mut Driver, row: &Value) -> Option<Session> {
    let accepted = driver.tick();
    let a = &mut driver.runtime.authority;
    let attempt = ok(a.begin_auth(AuthRole::Integration));
    let mut entropy = FixtureEntropy {
        id: 0x71,
        key: 0x91,
        nonce: 0xc1,
    };
    let principal = pc::bytes(text(row, "integration_id")).try_into().unwrap();
    let key = pc::bytes(text(row, "key_hex")).try_into().unwrap();
    let pending = a.challenge_with(
        attempt,
        Hello {
            principal_id: principal,
            credential_generation: number(field(row, "credential_generation")),
            client_nonce: [0x65; 32],
        },
        Some(&accepted),
        &mut entropy,
    );
    let Ok(pending) = pending else { return None };
    ok(a.sources());
    let pending_check =
        a.wallet
            .runtime_pending(&pending, a.headers.as_ref(), Some(&accepted), &mut entropy);
    ok(a.sdk(pending_check));
    ok(a.check_challenge_time_with(&pending, Some(&accepted), &mut entropy));
    let challenge = WireChallenge::from(pending.challenge());
    let answer = proof(&challenge, &principal, &key, b"client\0");
    let session = a
        .authenticate_with(pending, answer, Some(&accepted), &mut entropy)
        .ok()?;
    assert_eq!(
        challenge.server_proof,
        proof(&challenge, &principal, &key, b"server\0")
    );
    ok(a.check_session_with(&session, Some(&accepted), &mut entropy));
    ok(a.check_session_time_with(&session, Some(&accepted), &mut entropy));
    Some(session)
}

fn world(profile: Profile, kind: &str, refs: &Value) -> (usize, usize) {
    let (mut driver, base) = driver(profile, refs);
    let id = format!("{}/{kind}", pc::name(profile));
    let world = named(refs, "worlds", &id);
    let cases = rows(CASES).filter(|row| row[2] == id).collect::<Vec<_>>();
    assert_eq!(cases.len(), if kind == "normal" { 8 } else { 3 });
    let mut entropy = EffectEntropy::new();
    let mut published = std::collections::BTreeSet::new();
    let mut old_session = None;
    let mut generation_count = 0;
    for (index, row) in cases.iter().enumerate() {
        assert_eq!(row.len(), 18);
        assert_eq!(string(&array(field(world, "case_ids"))[index]), row[0]);
        assert_eq!(row[3].parse::<usize>().unwrap(), index + 1);
        let support = named(refs, "case_support", row[0]);
        assert_state(&driver, refs, row[8], &base);
        driver.advance(number(field(support, "effect_seconds_after_floor")));
        assert_eq!(
            driver.utc + driver.ns / 1_000_000_000,
            row[11].parse::<u64>().unwrap()
        );
        let before = fs::read(driver.scratch.0.join("w/wallet.oliv")).unwrap();
        let draws_before = entropy.draws.len();
        let queued = queue(&mut driver, row, support, refs);
        let response = driver.dispatch(queued, &mut entropy);
        assert_eq!(response.frame.as_bytes(), row[12].as_bytes(), "{}", row[0]);
        let framed = pc::bytes(text(support, "wire_reply_frame_hex"));
        assert_eq!(
            u32::from_be_bytes(framed[..4].try_into().unwrap()) as usize,
            response.frame.as_bytes().len()
        );
        assert_eq!(&framed[4..], response.frame.as_bytes());
        let filesystem = field(support, "expected_fs");
        let basename = text(filesystem, "basename");
        let destination = driver.scratch.0.join("out").join(basename);
        // The real child has completed local preflight and authentication;
        // dispatch has already consumed remote delivery before this winner.
        let winner = if row[16] == "preserved late-collision regular file" {
            assert_eq!(driver.runtime.authority.wallet.info().unwrap().sequence, 46);
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&destination)
                .unwrap();
            file.write_all(&pc::bytes(row[17])).unwrap();
            file.sync_all().unwrap();
            let metadata = file.metadata().unwrap();
            published.insert(basename.to_owned());
            Some((
                metadata.dev(),
                metadata.ino(),
                metadata.mode(),
                metadata.uid(),
            ))
        } else {
            None
        };
        let output = driver.deliver(response, &mut entropy);
        assert_output(&output, row, &base);
        if row[10] == "0" {
            assert_eq!(
                fs::read(driver.scratch.0.join("w/wallet.oliv")).unwrap(),
                before,
                "{}: whole Snapshot unchanged",
                row[0]
            );
        }
        assert_state(&driver, refs, row[9], &base);
        let expected_draws = array(field(support, "effect_entropy_draws"));
        assert_eq!(entropy.draws.len() - draws_before, expected_draws.len());
        for (actual, expected) in entropy.draws[draws_before..].iter().zip(expected_draws) {
            assert_eq!(actual.len() as u64, number(field(expected, "width")));
            assert_eq!(actual, &pc::bytes(text(expected, "hex")));
        }
        if row[16] == "absent" {
            assert!(fs::symlink_metadata(&destination).is_err());
        } else {
            let metadata = fs::symlink_metadata(&destination).unwrap();
            assert!(metadata.file_type().is_file());
            assert_eq!(metadata.mode() & 0o777, 0o600);
            assert_eq!(
                metadata.uid(),
                fs::metadata(driver.scratch.0.join("out")).unwrap().uid()
            );
            assert_eq!(
                fs::read(&destination).unwrap(),
                pc::bytes(row[17]),
                "{}: independent raw payload",
                row[0]
            );
            if let Some(winner) = winner {
                assert_eq!(
                    (
                        metadata.dev(),
                        metadata.ino(),
                        metadata.mode(),
                        metadata.uid()
                    ),
                    winner
                );
            }
            published.insert(basename.to_owned());
        }
        let files = fs::read_dir(driver.scratch.0.join("out"))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(
            files, published,
            "{}: no additional file or owned temp",
            row[0]
        );
        for check in array(field(refs, "generation_checks"))
            .iter()
            .filter(|check| text(check, "after_case") == row[0])
        {
            let before = fs::read(driver.scratch.0.join("w/wallet.oliv")).unwrap();
            if text(check, "id").ends_with("old-generation-retired") {
                let current = driver.tick();
                assert!(
                    driver
                        .runtime
                        .authority
                        .check_session_with(
                            old_session.as_ref().unwrap(),
                            Some(&current),
                            &mut entropy
                        )
                        .is_err()
                );
            }
            let session = auth(&mut driver, check);
            assert_eq!(
                session.is_some(),
                field(check, "expected_current_authentication") == &Value::Bool(true),
                "{}",
                text(check, "id")
            );
            if text(check, "id").ends_with("issued-generation-current") {
                old_session = session;
            }
            assert_eq!(
                fs::read(driver.scratch.0.join("w/wallet.oliv")).unwrap(),
                before
            );
            generation_count += 1;
        }
    }
    (cases.len(), generation_count)
}

#[test]
fn actual_owner_cli_credential_lifecycle_and_current_generation_both_profiles() {
    let refs = references();
    let mut count = 0;
    let mut generations = 0;
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let (cases, checks) = world(profile, "normal", &refs);
        count += cases;
        generations += checks;
    }
    assert_eq!((count, generations), (16, 8));
}

#[test]
fn actual_owner_cli_post_commit_collision_is_consumed_then_explicitly_rotated() {
    let refs = references();
    let mut count = 0;
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let (cases, checks) = world(profile, "loss", &refs);
        count += cases;
        assert_eq!(checks, 0);
    }
    assert_eq!(count, 6);
}

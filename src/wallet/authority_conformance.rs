//! Permanent public fixture credentials; no public wallet/key enrollment is invoked.
use super::*;
use crate::{json, runtime_clock::ClockMonitor};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

const BASE_UTC: u64 = 1_790_790_309;
const PASS: &[u8] = b"olivine synthetic passphrase";
static NEXT: AtomicU64 = AtomicU64::new(0);

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir().join(format!(
            "olivine-authority-conformance-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }
    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn bytes(hex: &str) -> Vec<u8> {
    hex.trim()
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

struct FixtureEntropy {
    identity: u8,
    key: u8,
    nonce: u8,
}
impl FixtureEntropy {
    fn new() -> Self {
        Self {
            identity: 0x33,
            key: 0x44,
            nonce: 0xa0,
        }
    }
}
impl Entropy for FixtureEntropy {
    fn fill(&mut self, out: &mut [u8]) -> io::Result<()> {
        let counter = match out.len() {
            16 => &mut self.identity,
            32 => &mut self.key,
            24 => &mut self.nonce,
            _ => panic!("unexpected production entropy request {}", out.len()),
        };
        out.fill(*counter);
        *counter = counter.checked_add(1).unwrap();
        Ok(())
    }
}

fn protected_fixture(path: &Path, profile: Profile, funded: bool) -> Wallet {
    let case = if profile == Profile::Mainnet {
        "mainnet-snapshot\t"
    } else {
        "chipnet-snapshot\t"
    };
    let line = include_str!("../../tests/fixtures/custody-envelope-v1.tsv")
        .lines()
        .find(|line| line.starts_with(case))
        .unwrap();
    let columns: Vec<_> = line.split('\t').collect();
    let mut header = Header::parse(&bytes(columns[11]), profile, Kind::Snapshot).unwrap();
    header.sequence = 9;
    header.plaintext_schema = 2;
    header.nonce = [if funded { 0xb0 } else { 0xb1 }; 24];
    let plaintext: &[u8] = if funded {
        assert_eq!(profile, Profile::Mainnet);
        include_bytes!("../../tests/fixtures/schema2-plaintext-v1.json")
    } else if profile == Profile::Mainnet {
        include_bytes!("../../tests/fixtures/authority-mainnet-plaintext-v1.json")
    } else {
        include_bytes!("../../tests/fixtures/authority-chipnet-plaintext-v1.json")
    };
    let plaintext = plaintext.strip_suffix(b"\n").unwrap();
    let key = Key::derive(PASS, &header.salt).unwrap();
    let sealed = key.seal(&header, plaintext).unwrap();
    let directory = Directory::create(path).unwrap();
    directory
        .write_new_checked(
            OWNER_FILE,
            &std::array::from_fn::<_, 32, _>(|i| 0x60 + i as u8),
        )
        .map_err(|error| error.error)
        .unwrap();
    directory
        .publish(&sealed, true)
        .map_err(|error| error.error)
        .unwrap();
    drop(directory);
    Wallet::open(path, profile).unwrap()
}

fn chain_store(path: &Path, profile: Profile) -> ChainStore {
    let text = if profile == Profile::Mainnet {
        include_str!("../../tests/fixtures/mainnet-970882-970892.headers.hex")
    } else {
        include_str!("../../tests/fixtures/chipnet-325617-325627.headers.hex")
    };
    let context: Vec<[u8; 80]> = text
        .lines()
        .map(|line| bytes(line).try_into().unwrap())
        .collect();
    ChainStore::create(path, profile, &context).unwrap()
}

fn monitor() -> (ClockMonitor, Instant) {
    let instant = Instant::now();
    (
        ClockMonitor::start_at(BASE_UTC, Some(Duration::from_secs(BASE_UTC)), instant).unwrap(),
        instant,
    )
}
fn observed(clock: &mut ClockMonitor, start: Instant, seconds: u64) -> Sample {
    clock
        .sample_at(
            BASE_UTC + seconds,
            Some(Duration::from_secs(BASE_UTC + seconds)),
            start + Duration::from_secs(seconds),
        )
        .unwrap()
}

#[test]
fn original_authentication_reference_remains_bound_to_independent_bytes() {
    use crate::json::{Limits, Value};
    let reference = json::parse(
        include_bytes!("../../Documentation/References/interfaces.json"),
        Limits::SNAPSHOT,
    )
    .unwrap();
    let member = |key: &str| {
        let Value::Object(fields) = &reference else {
            panic!("expected reference object")
        };
        &fields.iter().find(|(name, _)| name == key).unwrap().1
    };
    let Value::Array(vectors) = member("local_auth_vectors") else {
        panic!("expected auth vectors")
    };
    assert_eq!(vectors.len(), 1);
    let Value::Object(fields) = &vectors[0] else {
        panic!("expected auth vector")
    };
    let rows: Vec<_> = include_str!("../../tests/fixtures/auth-context-v1.tsv")
        .lines()
        .skip(1)
        .collect();
    assert_eq!(rows.len(), 15);
    let columns: Vec<_> = rows[0].split('\t').collect();
    assert_eq!(columns.len(), 14);
    for (column, name) in [(2, "role_byte"), (3, "network")] {
        let Value::Number(value) = &fields.iter().find(|(key, _)| key == name).unwrap().1 else {
            panic!("expected primary integer")
        };
        assert_eq!(columns[column], value);
    }
    for (column, name) in [
        (1, "credential_key_hex"),
        (4, "wallet_id"),
        (5, "recovery_generation"),
        (6, "principal_id"),
        (7, "credential_generation"),
        (8, "runtime_epoch"),
        (9, "client_nonce"),
        (10, "server_nonce"),
        (11, "transcript_hex"),
        (12, "server_proof"),
        (13, "client_proof"),
    ] {
        let Value::String(value) = &fields.iter().find(|(key, _)| key == name).unwrap().1 else {
            panic!("expected auth string")
        };
        assert_eq!(columns[column], value);
    }
}

fn auth_entropy() -> FixtureEntropy {
    FixtureEntropy {
        identity: 0xc0,
        key: 0x90,
        nonce: 0xd0,
    }
}

// A tiny independent client: field packing follows LocalProtocol, never the
// implementation's transcript/proof helper. The separate fixed vectors qualify HMAC.
fn client_proof(challenge: &auth::Challenge, key: &[u8; 32]) -> [u8; 32] {
    let mut transcript = b"OLIVINE-LOCAL-AUTH-V1\0".to_vec();
    transcript.push(match challenge.role {
        auth::AuthRole::Owner => 0,
        auth::AuthRole::Integration => 1,
    });
    transcript.extend_from_slice(&crate::custody::network(challenge.profile).to_le_bytes());
    for part in [
        &challenge.wallet_id[..],
        &challenge.recovery_generation,
        &challenge.principal_id,
    ] {
        transcript.extend_from_slice(part);
    }
    transcript.extend_from_slice(&challenge.credential_generation.to_le_bytes());
    for part in [
        &challenge.runtime_epoch,
        &challenge.client_nonce,
        &challenge.server_nonce,
    ] {
        transcript.extend_from_slice(part);
    }
    assert_eq!(transcript.len(), 179);
    let mut mac = crate::hmac::HmacSha256::new(key);
    mac.update(b"client\0");
    mac.update(&transcript);
    mac.finalize()
}
fn owner_session(wallet: &mut Wallet, entropy: &mut FixtureEntropy) -> auth::OwnerSession {
    let attempt = wallet
        .auth_attempt_with(auth::AuthRole::Owner, entropy, Instant::now())
        .unwrap();
    let pending = wallet
        .owner_challenge_with(attempt, [0x60; 32], entropy)
        .unwrap();
    let key = std::array::from_fn(|i| 0x60 + i as u8);
    let response = client_proof(pending.challenge(), &key);
    wallet.authenticate_owner(pending, response).unwrap()
}
fn integration(
    wallet: &mut Wallet,
    store: &ChainStore,
    principal: [u8; 16],
    generation: u64,
    key: &[u8; 32],
    sample: &Sample,
    entropy: &mut FixtureEntropy,
) -> auth::IntegrationSession {
    let attempt = wallet
        .auth_attempt_with(auth::AuthRole::Integration, entropy, Instant::now())
        .unwrap();
    let pending = wallet
        .integration_challenge_with(
            attempt,
            store,
            auth::IntegrationHello {
                principal_id: principal,
                credential_generation: generation,
                client_nonce: [0x61; 32],
            },
            sample,
            entropy,
            ordinary_publish,
        )
        .unwrap();
    let response = client_proof(pending.challenge(), key);
    wallet
        .authenticate_integration_with(pending, response, store, sample, entropy, ordinary_publish)
        .unwrap()
}
fn enrollment(wallet: &Wallet, key: u8, expires_at: Option<u64>) -> integrations::Enrollment {
    let state = &wallet.authority().unwrap().state;
    integrations::Enrollment {
        wallet_id: state.wallet_id,
        account_id: state.account,
        profile: state.profile,
        request_key: [key; 32],
        capabilities: 7,
        expires_at,
    }
}
fn raw(wallet: &Wallet) -> Vec<u8> {
    wallet.current_bytes().unwrap()
}
fn before(_: &Directory, _: &[u8], _: bool) -> std::result::Result<(), PublishError> {
    Err(PublishError {
        error: io::Error::other("public fixture before publication"),
        uncertain: false,
    })
}
fn after(
    directory: &Directory,
    data: &[u8],
    create: bool,
) -> std::result::Result<(), PublishError> {
    directory.publish(data, create)?;
    // Actual post-rename sync failure is owned by wallet_disk's separate proof.
    Err(PublishError {
        error: io::Error::other("public fixture uncertain publication"),
        uncertain: true,
    })
}

#[test]
fn endpoint_roles_locked_context_and_current_source_barriers() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let scratch = Scratch::new();
        let path = scratch.path("wallet");
        let mut wallet = protected_fixture(&path, profile, false);
        let store = chain_store(&scratch.path("headers"), profile);
        let mut entropy = auth_entropy();
        let (mut clock, start) = monitor();
        let sample = observed(&mut clock, start, 0);
        let attempt = wallet
            .auth_attempt_with(auth::AuthRole::Owner, &mut entropy, Instant::now())
            .unwrap();
        let pending = wallet
            .owner_challenge_with(attempt, [0x60; 32], &mut entropy)
            .unwrap();
        assert_eq!(pending.challenge().wallet_id, [0; 16]);
        assert_eq!(pending.challenge().recovery_generation, [0; 16]);
        assert_eq!(pending.challenge().principal_id, [0; 16]);
        assert_eq!(pending.challenge().credential_generation, 1);
        let epoch = pending.challenge().runtime_epoch;
        let response = client_proof(
            pending.challenge(),
            &std::array::from_fn(|i| 0x60 + i as u8),
        );
        let locked_owner = wallet.authenticate_owner(pending, response).unwrap();
        let attempt = wallet
            .auth_attempt_with(auth::AuthRole::Integration, &mut entropy, Instant::now())
            .unwrap();
        assert!(matches!(
            wallet.integration_challenge_with(
                attempt,
                &store,
                auth::IntegrationHello {
                    principal_id: [0x11; 16],
                    credential_generation: 2,
                    client_nonce: [0x61; 32],
                },
                &sample,
                &mut entropy,
                ordinary_publish
            ),
            Err(Error::AuthorityUnavailable)
        ));
        wallet.unlock(PASS).unwrap();
        assert!(matches!(
            auth::validate_owner(&wallet, &locked_owner),
            Err(Error::AuthorityUnavailable)
        ));
        let attempt = wallet
            .auth_attempt_with(auth::AuthRole::Owner, &mut entropy, Instant::now())
            .unwrap();
        let pending = wallet
            .owner_challenge_with(attempt, [0x62; 32], &mut entropy)
            .unwrap();
        assert_eq!(
            pending.challenge().runtime_epoch,
            epoch,
            "one authority instance has a stable epoch"
        );
        assert_eq!(
            pending.challenge().wallet_id,
            std::array::from_fn(|i| 0x10 + i as u8)
        );
        let response = client_proof(
            pending.challenge(),
            &std::array::from_fn(|i| 0x60 + i as u8),
        );
        let unlocked_owner = wallet.authenticate_owner(pending, response).unwrap();
        let attempt = wallet
            .auth_attempt_with(auth::AuthRole::Integration, &mut entropy, Instant::now())
            .unwrap();
        assert!(matches!(
            wallet.owner_challenge_with(attempt, [0; 32], &mut entropy),
            Err(Error::AuthorityUnavailable)
        ));
        let source = raw(&wallet);
        for (principal, generation) in [
            ([0; 16], 2),
            ([0x55; 16], 2),
            ([0x22; 16], 2),
            ([0x11; 16], 1),
        ] {
            let attempt = wallet
                .auth_attempt_with(auth::AuthRole::Integration, &mut entropy, Instant::now())
                .unwrap();
            assert!(matches!(
                wallet.integration_challenge_with(
                    attempt,
                    &store,
                    auth::IntegrationHello {
                        principal_id: principal,
                        credential_generation: generation,
                        client_nonce: [0x63; 32],
                    },
                    &sample,
                    &mut entropy,
                    ordinary_publish
                ),
                Err(Error::AuthorityUnavailable)
            ));
            assert_eq!(raw(&wallet), source);
        }
        let session = integration(
            &mut wallet,
            &store,
            [0x11; 16],
            2,
            &std::array::from_fn(|i| 0xe0 + i as u8),
            &sample,
            &mut entropy,
        );
        assert!(
            wallet.authority().unwrap().state.scan.scan_tip.is_none(),
            "receive authentication does not manufacture a scan"
        );
        assert!(wallet.authority().unwrap().proof.is_none());
        assert!(auth::validate_integration(&wallet, &store, &session, &sample, 4).is_ok());
        let attempt = wallet
            .auth_attempt_with(auth::AuthRole::Integration, &mut entropy, Instant::now())
            .unwrap();
        let pending = wallet
            .integration_challenge_with(
                attempt,
                &store,
                auth::IntegrationHello {
                    principal_id: [0x11; 16],
                    credential_generation: 2,
                    client_nonce: [0x65; 32],
                },
                &sample,
                &mut entropy,
                ordinary_publish,
            )
            .unwrap();
        let response = client_proof(
            pending.challenge(),
            &std::array::from_fn(|i| 0xe0 + i as u8),
        );
        let mut corrupted = source.clone();
        *corrupted.last_mut().unwrap() ^= 1;
        fs::write(path.join("wallet.oliv"), &corrupted).unwrap();
        assert!(matches!(
            auth::validate_integration(&wallet, &store, &session, &sample, 4),
            Err(Error::AuthorityUnavailable)
        ));
        assert!(matches!(
            wallet.authenticate_integration_with(
                pending,
                response,
                &store,
                &sample,
                &mut entropy,
                ordinary_publish
            ),
            Err(Error::AuthorityUnavailable)
        ));
        assert_eq!(fs::read(path.join("wallet.oliv")).unwrap(), corrupted);
        fs::write(path.join("wallet.oliv"), source).unwrap();
        let attempt = wallet
            .auth_attempt_with(auth::AuthRole::Integration, &mut entropy, Instant::now())
            .unwrap();
        let pending = wallet
            .integration_challenge_with(
                attempt,
                &store,
                auth::IntegrationHello {
                    principal_id: [0x11; 16],
                    credential_generation: 2,
                    client_nonce: [0x65; 32],
                },
                &sample,
                &mut entropy,
                ordinary_publish,
            )
            .unwrap();
        let response = client_proof(
            pending.challenge(),
            &std::array::from_fn(|i| 0xe0 + i as u8),
        );
        let header_bytes = fs::read(scratch.path("headers")).unwrap();
        let mut corrupted = header_bytes.clone();
        *corrupted.last_mut().unwrap() ^= 1;
        fs::write(scratch.path("headers"), &corrupted).unwrap();
        assert!(matches!(
            auth::validate_integration(&wallet, &store, &session, &sample, 4),
            Err(Error::AuthorityUnavailable)
        ));
        assert!(matches!(
            wallet.authenticate_integration_with(
                pending,
                response,
                &store,
                &sample,
                &mut entropy,
                ordinary_publish
            ),
            Err(Error::AuthorityUnavailable)
        ));
        fs::write(scratch.path("headers"), header_bytes).unwrap();
        wallet.lock();
        assert!(matches!(
            auth::validate_owner(&wallet, &unlocked_owner),
            Err(Error::AuthorityUnavailable)
        ));
        wallet.unlock(PASS).unwrap();
        assert!(matches!(
            auth::validate_integration(&wallet, &store, &session, &sample, 4),
            Err(Error::AuthorityUnavailable)
        ));
    }
}

fn receive_command(wallet: &Wallet, key: [u8; 32]) -> ReceiveRequest {
    let state = &wallet.authority().unwrap().state;
    ReceiveRequest {
        wallet_id: state.wallet_id,
        account_id: state.account,
        profile: state.profile,
        request_key: key,
    }
}
fn accepted_receive(
    wallet: &mut Wallet,
    session: &auth::IntegrationSession,
    command: ReceiveRequest,
    store: &ChainStore,
    sample: &Sample,
    entropy: &mut FixtureEntropy,
) -> Receive {
    let result = wallet
        .receive_authenticated_with(session, command, store, sample, entropy, ordinary_publish)
        .unwrap();
    wallet
        .finish_receive_disclosure(session, store, sample, entropy, ordinary_publish)
        .unwrap();
    result
}
fn receive_index(wallet: &Wallet, receive: &Receive) -> u32 {
    wallet
        .authority()
        .unwrap()
        .state
        .allocations
        .iter()
        .find(|row| row.id == receive.allocation_id)
        .unwrap()
        .index
}
fn assert_receive_literal(profile: Profile, index: u32, result: &Receive) {
    let row = include_str!("../../tests/fixtures/credential-receive-paths-v1.tsv")
        .lines()
        .skip(1)
        .find(|line| {
            let c: Vec<_> = line.split('\t').collect();
            c[0].parse::<u32>().unwrap() == crate::custody::network(profile)
                && c[1].parse::<u32>().unwrap() == index
        })
        .unwrap();
    let columns: Vec<_> = row.split('\t').collect();
    assert_eq!(result.script.as_slice(), bytes(columns[3]));
}
fn lifecycle(
    wallet: &Wallet,
    id: &str,
    principal: [u8; 16],
    sequence_before: u64,
    key_disclosed: bool,
) {
    let line = include_str!("../../tests/fixtures/credential-lifecycle-v1.tsv")
        .lines()
        .skip(1)
        .find(|line| line.starts_with(&format!("{id}\t")))
        .unwrap();
    let c: Vec<_> = line.split('\t').collect();
    let state = &wallet.authority().unwrap().state;
    let integration = state
        .authority
        .integrations
        .iter()
        .find(|row| row.integration_id == principal)
        .unwrap();
    let grant = state
        .authority
        .grants
        .iter()
        .find(|row| row.grant_id == principal)
        .unwrap();
    assert_eq!(
        integration.credential_generation,
        c[3].parse::<u64>().unwrap(),
        "{id}"
    );
    assert_eq!(integration.status.as_str(), c[4], "{id}");
    assert_eq!(grant.revoked, c[5] == "true", "{id}");
    assert_eq!(grant.expired, c[6] == "true", "{id}");
    assert_eq!(grant.revision, c[7].parse::<u64>().unwrap(), "{id}");
    assert_eq!(key_disclosed, c[8] == "true", "{id}");
    assert_eq!(
        state.sequence - sequence_before,
        c[9].parse::<u64>().unwrap(),
        "{id}"
    );
}
fn assert_command_digest(wallet: &Wallet, id: &str) {
    let state = &wallet.authority().unwrap().state;
    let line = include_str!("../../tests/fixtures/credential-command-bindings-v1.tsv")
        .lines()
        .skip(1)
        .find(|line| {
            let c: Vec<_> = line.split('\t').collect();
            c[0].parse::<u32>().unwrap() == crate::custody::network(state.profile) && c[1] == id
        })
        .unwrap();
    let c: Vec<_> = line.split('\t').collect();
    let binding = state
        .authority
        .request_bindings
        .iter()
        .find(|row| {
            row.principal_id == [0; 16]
                && row.effect_tag.as_u16() == c[2].parse::<u16>().unwrap()
                && row.request_key.as_slice() == bytes(c[3])
        })
        .unwrap();
    assert_eq!(binding.canonical_payload, bytes(c[4]));
    assert_eq!(binding.payload_digest.as_slice(), bytes(c[6]));
}
fn delivered(
    wallet: &mut Wallet,
    owner: &auth::OwnerSession,
    command: integrations::Enrollment,
    sample: &Sample,
    entropy: &mut FixtureEntropy,
) -> integrations::CredentialIssue {
    let issue = wallet
        .enroll_integration_with(owner, command, Some(sample), entropy, ordinary_publish)
        .unwrap();
    wallet
        .maintain_expiry_with(sample, entropy, ordinary_publish)
        .unwrap();
    wallet.final_issue(owner, issue, Some(sample)).unwrap()
}

#[test]
fn both_network_lifecycle_namespace_retirement_and_consumed_delivery() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let scratch = Scratch::new();
        let path = scratch.path("wallet");
        let mut wallet = protected_fixture(&path, profile, false);
        wallet.unlock(PASS).unwrap();
        let store = chain_store(&scratch.path("headers"), profile);
        let mut auth_entropy = auth_entropy();
        let owner = owner_session(&mut wallet, &mut auth_entropy);
        let mut entropy = FixtureEntropy::new();
        let mut receive_entropy = FixtureEntropy {
            identity: 0x50,
            key: 0x70,
            nonce: 0x80,
        };
        let (mut clock, start) = monitor();
        let now = observed(&mut clock, start, 0);
        let old_enrollment = integrations::Enrollment {
            request_key: [0x91; 32],
            ..enrollment(&wallet, 1, None)
        };
        let original = wallet
            .enroll_integration_with(&owner, old_enrollment, None, &mut entropy, ordinary_publish)
            .unwrap();
        assert_eq!(original.integration_id, [0x11; 16]);
        assert_eq!(original.credential_generation, 1);
        assert!(original.credential_key.is_none());
        let command = enrollment(&wallet, 1, None);
        let sequence = wallet.authority().unwrap().state.sequence;
        let issue = delivered(&mut wallet, &owner, command, &now, &mut entropy);
        assert_eq!(issue.integration_id, [0x33; 16]);
        assert_eq!(issue.grant_id, [0x33; 16]);
        assert_eq!(
            issue.credential_key.as_ref().unwrap().as_bytes(),
            &[0x44; 32]
        );
        assert!(!format!("{issue:?}").contains(&"44".repeat(32)));
        assert!(
            !format!("{issue:?}").contains(&format!("{:?}", [0x44u8; 32])),
            "Debug must not expose the raw byte-array key either"
        );
        lifecycle(&wallet, "enroll-c", [0x33; 16], sequence, true);
        assert_command_digest(&wallet, "enroll-c");
        drop(issue); // Delivery consumption is already durable, independent of a reply acknowledgment.
        let source = raw(&wallet);
        let sequence = wallet.authority().unwrap().state.sequence;
        let replay = wallet
            .enroll_integration_with(&owner, command, None, &mut entropy, ordinary_publish)
            .unwrap();
        assert!(replay.credential_key.is_none());
        lifecycle(&wallet, "enroll-c-replay", [0x33; 16], sequence, false);
        assert_eq!(raw(&wallet), source);
        assert!(matches!(
            wallet.enroll_integration_with(
                &owner,
                integrations::Enrollment {
                    capabilities: 5,
                    ..command
                },
                Some(&now),
                &mut entropy,
                ordinary_publish
            ),
            Err(Error::RequestConflict)
        ));
        assert_eq!(raw(&wallet), source);
        let shared = std::array::from_fn(|i| 0x80 + i as u8);
        let a = integration(
            &mut wallet,
            &store,
            [0x11; 16],
            2,
            &std::array::from_fn(|i| 0xe0 + i as u8),
            &now,
            &mut auth_entropy,
        );
        let c = integration(
            &mut wallet,
            &store,
            [0x33; 16],
            1,
            &[0x44; 32],
            &now,
            &mut auth_entropy,
        );
        let request = receive_command(&wallet, shared);
        let ar = accepted_receive(&mut wallet, &a, request, &store, &now, &mut receive_entropy);
        assert_eq!(receive_index(&wallet, &ar), 1);
        let cr = accepted_receive(&mut wallet, &c, request, &store, &now, &mut receive_entropy);
        assert_eq!(receive_index(&wallet, &cr), 3);
        assert_receive_literal(profile, 3, &cr);
        let account = wallet.authority().unwrap().state.account;
        let or = wallet
            .receive_with(
                account,
                profile,
                shared,
                Clock::Healthy(BASE_UTC),
                &mut receive_entropy,
                ordinary_publish,
            )
            .unwrap();
        assert_eq!(receive_index(&wallet, &or), 0);
        let owner_new = wallet
            .receive_with(
                account,
                profile,
                [0x82; 32],
                Clock::Healthy(BASE_UTC),
                &mut receive_entropy,
                ordinary_publish,
            )
            .unwrap();
        assert_eq!(receive_index(&wallet, &owner_new), 4);
        assert_receive_literal(profile, 4, &owner_new);
        let held_replay = wallet
            .receive_authenticated_with(
                &c,
                request,
                &store,
                &now,
                &mut receive_entropy,
                ordinary_publish,
            )
            .unwrap();
        let rotation = integrations::Rotation {
            wallet_id: command.wallet_id,
            request_key: [2; 32],
            integration_id: [0x33; 16],
            expected_credential_generation: 1,
        };
        let sequence = wallet.authority().unwrap().state.sequence;
        let issue = wallet
            .rotate_integration_with(&owner, rotation, Some(&now), &mut entropy, ordinary_publish)
            .unwrap();
        wallet
            .maintain_expiry_with(&now, &mut entropy, ordinary_publish)
            .unwrap();
        let issue = wallet.final_issue(&owner, issue, Some(&now)).unwrap();
        assert_eq!(
            issue.credential_key.as_ref().unwrap().as_bytes(),
            &[0x45; 32]
        );
        lifecycle(&wallet, "rotate-c", [0x33; 16], sequence, true);
        assert_command_digest(&wallet, "rotate-c");
        no_disclosure(
            "receive-rotation-after-commit",
            wallet.finish_receive_disclosure(
                &c,
                &store,
                &now,
                &mut receive_entropy,
                ordinary_publish,
            ),
            true,
        );
        assert!(
            wallet
                .authority()
                .unwrap()
                .state
                .authority
                .operations
                .iter()
                .any(|row| row.operation_id == held_replay.operation_id)
        );

        assert!(matches!(
            wallet.receive_authenticated_with(
                &c,
                request,
                &store,
                &now,
                &mut receive_entropy,
                ordinary_publish
            ),
            Err(Error::AuthorityUnavailable)
        ));
        let sequence = wallet.authority().unwrap().state.sequence;
        assert!(
            wallet
                .rotate_integration_with(&owner, rotation, None, &mut entropy, ordinary_publish)
                .unwrap()
                .credential_key
                .is_none()
        );
        lifecycle(&wallet, "rotate-c-replay", [0x33; 16], sequence, false);
        let c2 = integration(
            &mut wallet,
            &store,
            [0x33; 16],
            2,
            &[0x45; 32],
            &now,
            &mut auth_entropy,
        );
        let replay = accepted_receive(
            &mut wallet,
            &c2,
            request,
            &store,
            &now,
            &mut receive_entropy,
        );
        assert_eq!(replay.operation_id, cr.operation_id);
        assert_eq!(replay.allocation_id, cr.allocation_id);
        let stored = wallet
            .authority()
            .unwrap()
            .state
            .authority
            .operations
            .iter()
            .find(|row| row.operation_id == cr.operation_id)
            .unwrap();
        assert_eq!(stored.origin_credential_generation, 1);
        let held = wallet
            .receive_authenticated_with(
                &c2,
                request,
                &store,
                &now,
                &mut receive_entropy,
                ordinary_publish,
            )
            .unwrap();
        let source = raw(&wallet);
        let mut corrupted = source.clone();
        *corrupted.last_mut().unwrap() ^= 1;
        fs::write(path.join("wallet.oliv"), &corrupted).unwrap();
        no_disclosure(
            "receive-wallet-source-change",
            wallet.finish_receive_disclosure(
                &c2,
                &store,
                &now,
                &mut receive_entropy,
                ordinary_publish,
            ),
            true,
        );
        assert_eq!(fs::read(path.join("wallet.oliv")).unwrap(), corrupted);
        fs::write(path.join("wallet.oliv"), source).unwrap();
        let source = fs::read(scratch.path("headers")).unwrap();
        let mut corrupted = source.clone();
        *corrupted.last_mut().unwrap() ^= 1;
        fs::write(scratch.path("headers"), &corrupted).unwrap();
        no_disclosure(
            "receive-header-source-change",
            wallet.finish_receive_disclosure(
                &c2,
                &store,
                &now,
                &mut receive_entropy,
                ordinary_publish,
            ),
            true,
        );
        fs::write(scratch.path("headers"), source).unwrap();
        assert!(
            wallet
                .authority()
                .unwrap()
                .state
                .authority
                .operations
                .iter()
                .any(|row| row.operation_id == held.operation_id)
        );
        let revoke = integrations::Revocation {
            wallet_id: command.wallet_id,
            request_key: [3; 32],
            integration_id: [0x33; 16],
        };
        let sequence = wallet.authority().unwrap().state.sequence;
        let ack = wallet
            .revoke_integration_with(&owner, revoke, None, &mut entropy, ordinary_publish)
            .unwrap();
        assert_eq!(ack.resulting_revision, 2);
        lifecycle(
            &wallet,
            "revoke-c-clock-unavailable",
            [0x33; 16],
            sequence,
            false,
        );
        assert_command_digest(&wallet, "revoke-c");
        assert_eq!(wallet.authority().unwrap().state.last_effect, BASE_UTC);
        assert!(matches!(
            wallet.receive_authenticated_with(
                &c2,
                request,
                &store,
                &now,
                &mut receive_entropy,
                ordinary_publish
            ),
            Err(Error::AuthorityUnavailable)
        ));
        let sequence = wallet.authority().unwrap().state.sequence;
        assert_eq!(
            wallet
                .revoke_integration_with(&owner, revoke, None, &mut entropy, ordinary_publish)
                .unwrap(),
            ack
        );
        lifecycle(&wallet, "revoke-c-replay", [0x33; 16], sequence, false);
        let sequence = wallet.authority().unwrap().state.sequence;
        wallet
            .revoke_integration_with(
                &owner,
                integrations::Revocation {
                    request_key: [4; 32],
                    ..revoke
                },
                None,
                &mut entropy,
                ordinary_publish,
            )
            .unwrap();
        lifecycle(&wallet, "revoke-c-new-key", [0x33; 16], sequence, false);
        assert_command_digest(&wallet, "revoke-c-new-key");
        let sequence = wallet.authority().unwrap().state.sequence;
        assert!(
            wallet
                .rotate_integration_with(
                    &owner,
                    integrations::Rotation {
                        request_key: [5; 32],
                        expected_credential_generation: 2,
                        ..rotation
                    },
                    Some(&now),
                    &mut entropy,
                    ordinary_publish
                )
                .is_err()
        );
        lifecycle(&wallet, "rotate-c-terminal", [0x33; 16], sequence, false);
        assert!(
            wallet
                .rotate_integration_with(&owner, rotation, None, &mut entropy, ordinary_publish)
                .unwrap()
                .credential_key
                .is_none(),
            "historical receipt stays keyless after retirement"
        );
        let dcommand = enrollment(&wallet, 6, Some(BASE_UTC + 10));
        let sequence = wallet.authority().unwrap().state.sequence;
        let issue = delivered(&mut wallet, &owner, dcommand, &now, &mut entropy);
        assert_eq!(issue.integration_id, [0x34; 16]);
        assert_eq!(
            issue.credential_key.as_ref().unwrap().as_bytes(),
            &[0x46; 32]
        );
        lifecycle(&wallet, "enroll-d-expiring", [0x34; 16], sequence, true);
        assert_command_digest(&wallet, "enroll-d-expiring");
        let before = observed(&mut clock, start, 9);
        let sequence = wallet.authority().unwrap().state.sequence;
        wallet
            .maintain_expiry_with(&before, &mut entropy, ordinary_publish)
            .unwrap();
        lifecycle(
            &wallet,
            "expiry-d-before-boundary",
            [0x34; 16],
            sequence,
            false,
        );
        let attempt = wallet
            .auth_attempt_with(
                auth::AuthRole::Integration,
                &mut auth_entropy,
                Instant::now(),
            )
            .unwrap();
        let pending = wallet
            .integration_challenge_with(
                attempt,
                &store,
                auth::IntegrationHello {
                    principal_id: [0x34; 16],
                    credential_generation: 1,
                    client_nonce: [0x64; 32],
                },
                &before,
                &mut auth_entropy,
                ordinary_publish,
            )
            .unwrap();
        let at = observed(&mut clock, start, 10);
        let sequence = wallet.authority().unwrap().state.sequence;
        no_disclosure(
            "challenge-expiry-boundary",
            wallet.disclose_challenge_with(pending, &store, &at, &mut entropy, ordinary_publish),
            false,
        );
        lifecycle(&wallet, "expiry-d-at-boundary", [0x34; 16], sequence, false);
        let later = observed(&mut clock, start, 11);
        let sequence = wallet.authority().unwrap().state.sequence;
        wallet
            .maintain_expiry_with(&later, &mut entropy, ordinary_publish)
            .unwrap();
        lifecycle(&wallet, "expiry-d-repeat", [0x34; 16], sequence, false);
        let sequence = wallet.authority().unwrap().state.sequence;
        assert!(
            wallet
                .rotate_integration_with(
                    &owner,
                    integrations::Rotation {
                        wallet_id: command.wallet_id,
                        request_key: [7; 32],
                        integration_id: [0x34; 16],
                        expected_credential_generation: 1
                    },
                    Some(&later),
                    &mut entropy,
                    ordinary_publish
                )
                .is_err()
        );
        lifecycle(&wallet, "rotate-d-terminal", [0x34; 16], sequence, false);
        let expired = enrollment(&wallet, 8, Some(BASE_UTC + 20));
        let issue = delivered(&mut wallet, &owner, expired, &later, &mut entropy);
        assert_eq!(issue.integration_id, [0x35; 16]);
        let e = integration(
            &mut wallet,
            &store,
            [0x35; 16],
            1,
            &[0x47; 32],
            &later,
            &mut auth_entropy,
        );
        let before = observed(&mut clock, start, 19);
        let erequest = receive_command(&wallet, [9; 32]);
        let retained = wallet
            .receive_authenticated_with(
                &e,
                erequest,
                &store,
                &before,
                &mut receive_entropy,
                ordinary_publish,
            )
            .unwrap();
        assert_eq!(receive_index(&wallet, &retained), 5);
        assert_receive_literal(profile, 5, &retained);
        let at = observed(&mut clock, start, 20);
        no_disclosure(
            "receive-expiry-boundary",
            wallet.finish_receive_disclosure(&e, &store, &at, &mut entropy, ordinary_publish),
            true,
        );
        assert!(
            wallet
                .authority()
                .unwrap()
                .state
                .authority
                .operations
                .iter()
                .any(|row| row.operation_id == retained.operation_id)
        );
        assert_eq!(wallet.authority().unwrap().state.receive_next, 6);
        assert!(matches!(
            wallet.receive_authenticated_with(
                &e,
                erequest,
                &store,
                &at,
                &mut receive_entropy,
                ordinary_publish
            ),
            Err(Error::AuthorityUnavailable)
        ));
        let fcommand = enrollment(&wallet, 10, Some(BASE_UTC + 30));
        let issue = wallet
            .enroll_integration_with(&owner, fcommand, Some(&at), &mut entropy, ordinary_publish)
            .unwrap();
        let at = observed(&mut clock, start, 30);
        wallet
            .maintain_expiry_with(&at, &mut entropy, ordinary_publish)
            .unwrap();
        no_disclosure(
            "issue-expiry-boundary",
            wallet.final_issue(&owner, issue, Some(&at)),
            true,
        );
        assert!(
            wallet
                .enroll_integration_with(&owner, fcommand, None, &mut entropy, ordinary_publish)
                .unwrap()
                .credential_key
                .is_none()
        );
        let gcommand = enrollment(&wallet, 11, None);
        let issue = wallet
            .enroll_integration_with(&owner, gcommand, Some(&at), &mut entropy, ordinary_publish)
            .unwrap();
        no_disclosure(
            "issue-clock-loss",
            wallet.final_issue(&owner, issue, None),
            true,
        );
        assert!(
            wallet
                .enroll_integration_with(&owner, gcommand, None, &mut entropy, ordinary_publish)
                .unwrap()
                .credential_key
                .is_none()
        );
        let hcommand = integrations::Enrollment {
            capabilities: 1,
            ..enrollment(&wallet, 12, None)
        };
        let issue = delivered(&mut wallet, &owner, hcommand, &at, &mut entropy);
        assert_eq!(issue.integration_id, [0x38; 16]);
        let h = integration(
            &mut wallet,
            &store,
            [0x38; 16],
            1,
            &[0x4a; 32],
            &at,
            &mut auth_entropy,
        );
        let source = raw(&wallet);
        let command_h = receive_command(&wallet, shared);
        assert!(matches!(
            wallet.receive_authenticated_with(
                &h,
                command_h,
                &store,
                &at,
                &mut receive_entropy,
                ordinary_publish
            ),
            Err(Error::AuthorityUnavailable)
        ));
        assert_eq!(
            raw(&wallet),
            source,
            "lack of receive capability blocks even another retained key before lookup"
        );
        let floor = wallet.authority().unwrap().state.last_effect;
        assert_eq!(floor, BASE_UTC + 30);
        assert!(now.utc() < floor, "use the earlier real accepted sample");
        let sequence = wallet.authority().unwrap().state.sequence;
        let key_counter = entropy.key;
        let ack = wallet
            .revoke_integration_with(
                &owner,
                integrations::Revocation {
                    wallet_id: command.wallet_id,
                    request_key: [13; 32],
                    integration_id: [0x38; 16],
                },
                Some(&now),
                &mut entropy,
                ordinary_publish,
            )
            .unwrap();
        assert_eq!(ack.target_id, [0x38; 16]);
        assert_eq!(ack.resulting_revision, 2);
        lifecycle(
            &wallet,
            "revoke-h-regressing-sample",
            [0x38; 16],
            sequence,
            false,
        );
        assert_eq!(wallet.authority().unwrap().state.last_effect, floor);
        assert_eq!(entropy.key, key_counter, "revocation creates no key");
        assert!(
            wallet
                .authority()
                .unwrap()
                .state
                .authority
                .integrations
                .iter()
                .find(|row| row.integration_id == [0x38; 16])
                .unwrap()
                .mac_key
                .is_none()
        );
        assert!(auth::validate_owner(&wallet, &owner).is_ok());
        let snapshot = raw(&wallet);
        drop(wallet);
        let mut wallet = Wallet::open(&path, profile).unwrap();
        assert!(wallet.is_locked());
        wallet.unlock(PASS).unwrap();
        assert!(wallet.authority().unwrap().proof.is_none());
        assert_eq!(raw(&wallet), snapshot);
        let owner = owner_session(&mut wallet, &mut auth_entropy);
        assert!(
            wallet
                .enroll_integration_with(&owner, command, None, &mut entropy, ordinary_publish)
                .unwrap()
                .credential_key
                .is_none()
        );
        assert!(
            wallet
                .rotate_integration_with(&owner, rotation, None, &mut entropy, ordinary_publish)
                .unwrap()
                .credential_key
                .is_none()
        );
        assert_eq!(wallet.authority().unwrap().state.receive_next, 6);
        let retained_authority = wallet.authority().unwrap().state.authority.clone();
        let rotated_phrase = b"public rotated authority passphrase";
        wallet
            .rotate_with(
                rotated_phrase,
                Clock::Healthy(BASE_UTC + 30),
                &mut entropy,
                ordinary_publish,
            )
            .unwrap();
        assert_eq!(
            wallet.authority().unwrap().state.authority,
            retained_authority
        );
        assert!(
            wallet
                .enroll_integration_with(&owner, command, None, &mut entropy, ordinary_publish)
                .unwrap()
                .credential_key
                .is_none()
        );
        let receipt = wallet
            .export_with(
                "public-recovery.oliv",
                PASS,
                Clock::Healthy(BASE_UTC + 30),
                &mut entropy,
            )
            .unwrap();
        assert!(!receipt.authority_history_complete);
        let package = fs::read(path.join("public-recovery.oliv")).unwrap();
        let mut recovered = Wallet::recover_with(
            &scratch.path("recovered"),
            profile,
            &package,
            PASS,
            PASS,
            &mut entropy,
            Clock::Healthy(BASE_UTC + 30),
        )
        .unwrap();
        assert!(recovered.is_locked());
        recovered.unlock(PASS).unwrap();
        let restored = &recovered.authority().unwrap().state;
        assert!(restored.restricted);
        assert!(!restored.authority_complete);
        assert_eq!(restored.receive_next, 6);
        assert_eq!(restored.authority, AuthorityState::default());
        assert!(recovered.authority().unwrap().proof.is_none());
        metadata_case("recovery-no-proof", false, "unavailable");

        assert!(matches!(
            auth::validate_integration(&recovered, &store, &a, &at, 4),
            Err(Error::AuthorityUnavailable)
        ));
        drop(wallet);
        let mut reopened = Wallet::open(&path, profile).unwrap();
        reopened.unlock(rotated_phrase).unwrap();
        assert_eq!(
            reopened.authority().unwrap().state.authority,
            retained_authority
        );
    }
}

#[test]
fn a_new_rotation_at_expiry_persists_retirement_before_refusing() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let scratch = Scratch::new();
        let path = scratch.path("wallet");
        let mut wallet = protected_fixture(&path, profile, false);
        wallet.unlock(PASS).unwrap();
        let mut auth_entropy = auth_entropy();
        let owner = owner_session(&mut wallet, &mut auth_entropy);
        let mut entropy = FixtureEntropy::new();
        let (mut clock, start) = monitor();
        let before = observed(&mut clock, start, 0);
        let command = enrollment(&wallet, 1, Some(BASE_UTC + 10));
        let issued = delivered(&mut wallet, &owner, command, &before, &mut entropy);
        assert_eq!(issued.integration_id, [0x33; 16]);
        let at_expiry = observed(&mut clock, start, 10);
        let sequence = wallet.authority().unwrap().state.sequence;
        let rotation = integrations::Rotation {
            wallet_id: command.wallet_id,
            request_key: [2; 32],
            integration_id: issued.integration_id,
            expected_credential_generation: 1,
        };
        assert!(matches!(
            wallet.rotate_integration_with(
                &owner,
                rotation,
                Some(&at_expiry),
                &mut entropy,
                ordinary_publish
            ),
            Err(Error::AuthorityUnavailable)
        ));
        lifecycle(
            &wallet,
            "rotation-observed-expiry",
            [0x33; 16],
            sequence,
            false,
        );
        assert!(
            wallet
                .authority()
                .unwrap()
                .state
                .authority
                .integrations
                .iter()
                .find(|row| row.integration_id == [0x33; 16])
                .unwrap()
                .mac_key
                .is_none()
        );
        assert!(
            wallet
                .authority()
                .unwrap()
                .state
                .authority
                .find_binding(&[0; 16], EffectTag::RotateIntegration, &[2; 32])
                .is_none()
        );
        assert!(wallet.authority().unwrap().state.last_effect >= BASE_UTC + 10);
        assert_eq!(
            entropy.key, 0x45,
            "an observed terminal grant produces no replacement key"
        );
        let committed = raw(&wallet);
        drop(wallet);
        let mut wallet = Wallet::open(&path, profile).unwrap();
        wallet.unlock(PASS).unwrap();
        assert_eq!(raw(&wallet), committed);
        let owner = owner_session(&mut wallet, &mut auth_entropy);
        let (mut corrected, start) = monitor();
        let earlier = observed(&mut corrected, start, 1);
        assert!(
            wallet
                .rotate_integration_with(
                    &owner,
                    rotation,
                    Some(&earlier),
                    &mut entropy,
                    ordinary_publish
                )
                .is_err()
        );
        assert_eq!(raw(&wallet), committed);
        let grant = wallet
            .authority()
            .unwrap()
            .state
            .authority
            .grants
            .iter()
            .find(|row| row.grant_id == [0x33; 16])
            .unwrap();
        assert!(grant.expired);
        assert_eq!(grant.revision, 2);
    }
}

fn metadata_case(id: &str, proof: bool, availability: &str) {
    let line = include_str!("../../tests/fixtures/authority-metadata-proof-v1.tsv")
        .lines()
        .skip(1)
        .find(|line| line.starts_with(&format!("{id}\t")))
        .unwrap();
    let c: Vec<_> = line.split('\t').collect();
    assert_eq!(proof, c[4] == "true", "{id}");
    assert_eq!(availability, c[5], "{id}");
}
fn non_authority(state: &State) -> json::Value {
    let mut root = json::parse(&state.encode().unwrap(), json::Limits::SNAPSHOT).unwrap();
    let json::Value::Object(fields) = &mut root else {
        unreachable!()
    };
    fields.retain(|(name, _)| {
        !["integrations", "grants", "request_bindings", "operations"].contains(&name.as_str())
    });
    let json::Value::Object(wallet) = &mut fields
        .iter_mut()
        .find(|(name, _)| name == "wallet")
        .unwrap()
        .1
    else {
        unreachable!()
    };
    wallet
        .iter_mut()
        .find(|(name, _)| name == "last_effect_utc")
        .unwrap()
        .1 = json::Value::String("0".into());
    root
}

#[test]
fn metadata_publication_preserves_only_existing_original_proof() {
    for mode in ["preserve", "before", "after", "receive", "cold"] {
        let scratch = Scratch::new();
        let path = scratch.path("wallet");
        let mut wallet = protected_fixture(&path, Profile::Mainnet, true);
        wallet.unlock(PASS).unwrap();
        let store = chain_store(&scratch.path("headers"), Profile::Mainnet);
        let mut entropy = FixtureEntropy::new();
        let (mut clock, start) = monitor();
        let initial = observed(&mut clock, start, 0);
        wallet
            .complete_sync_with(
                store.chain(),
                &initial,
                &initial,
                &mut entropy,
                ordinary_publish,
            )
            .unwrap();
        let original = wallet
            .authority()
            .unwrap()
            .proof
            .as_ref()
            .unwrap()
            .observation();
        assert_eq!(original.observed_utc, BASE_UTC);
        if mode == "cold" {
            wallet.lock();
            wallet.unlock(PASS).unwrap();
        }
        let mut ae = auth_entropy();
        let owner = owner_session(&mut wallet, &mut ae);
        let baseline = non_authority(&wallet.authority().unwrap().state);
        let source = raw(&wallet);
        let now = observed(&mut clock, start, 2);
        let command = enrollment(&wallet, 1, None);
        if mode == "before" {
            assert!(matches!(
                wallet.enroll_integration_with(&owner, command, Some(&now), &mut entropy, before),
                Err(Error::Storage(_))
            ));
            assert_eq!(raw(&wallet), source);
            metadata_case(
                "live-prepublication-error",
                wallet.authority().unwrap().proof.is_some(),
                "unavailable",
            );
            assert_eq!(
                wallet.authority().unwrap().state.observation,
                Some(original)
            );
            continue;
        }
        if mode == "after" {
            assert!(matches!(
                wallet.enroll_integration_with(&owner, command, Some(&now), &mut entropy, after),
                Err(Error::DurabilityUncertain(_))
            ));
            assert!(wallet.is_locked());
            assert!(wallet.unlocked.is_none());
            metadata_case("live-postpublication-uncertain", false, "locked");
            drop(wallet);
            let mut reopened = Wallet::open(&path, Profile::Mainnet).unwrap();
            reopened.unlock(PASS).unwrap();
            assert!(reopened.authority().unwrap().proof.is_none());
            assert_eq!(
                reopened.authority().unwrap().state.observation,
                Some(original)
            );
            let owner = owner_session(&mut reopened, &mut ae);
            assert!(
                reopened
                    .enroll_integration_with(&owner, command, None, &mut entropy, ordinary_publish)
                    .unwrap()
                    .credential_key
                    .is_none()
            );
            continue;
        }
        let issued = delivered(&mut wallet, &owner, command, &now, &mut entropy);
        assert_eq!(issued.integration_id, [0x33; 16]);
        assert_eq!(
            non_authority(&wallet.authority().unwrap().state),
            baseline,
            "all nonauthority state remains identical"
        );
        assert_eq!(
            wallet.authority().unwrap().state.observation,
            Some(original)
        );
        if mode == "receive" {
            let state = &wallet.authority().unwrap().state;
            let account = state.account;
            wallet
                .receive_with(
                    account,
                    Profile::Mainnet,
                    [0x77; 32],
                    Clock::Healthy(BASE_UTC + 2),
                    &mut entropy,
                    ordinary_publish,
                )
                .unwrap();
            metadata_case(
                "receive-watch-change",
                wallet.authority().unwrap().proof.is_some(),
                "unavailable",
            );
            assert!(wallet.authority().unwrap().state.scan.scan_tip.is_none());
            continue;
        }
        let unlocked = wallet.authority().unwrap();
        let eligible = unlocked.state.scan.totals().unwrap().eligible_plain_sat;
        if mode == "cold" {
            let result = wallet_freshness::evaluate_at(
                store.chain(),
                freshness_context(&unlocked.state, eligible, unlocked.watch_cache.as_ref()),
                unlocked.proof.as_ref(),
                &now,
            );
            metadata_case(
                "cold-metadata-never-mints",
                unlocked.proof.is_some(),
                result.availability.as_str(),
            );
            continue;
        }
        assert_eq!(unlocked.proof.as_ref().unwrap().observation(), original);
        let at = clock
            .sample_at(
                BASE_UTC + 2,
                Some(Duration::from_secs(BASE_UTC + 60)),
                start + Duration::from_secs(60),
            )
            .unwrap();
        let result = wallet_freshness::evaluate_at(
            store.chain(),
            freshness_context(&unlocked.state, eligible, unlocked.watch_cache.as_ref()),
            unlocked.proof.as_ref(),
            &at,
        );
        metadata_case(
            "live-metadata-publish-60s",
            unlocked.proof.is_some(),
            result.availability.as_str(),
        );
        let at = clock
            .sample_at(
                BASE_UTC + 2,
                Some(Duration::from_secs(BASE_UTC + 60) + Duration::from_nanos(1)),
                start + Duration::from_secs(60) + Duration::from_nanos(1),
            )
            .unwrap();
        let result = wallet_freshness::evaluate_at(
            store.chain(),
            freshness_context(&unlocked.state, eligible, unlocked.watch_cache.as_ref()),
            unlocked.proof.as_ref(),
            &at,
        );
        metadata_case(
            "live-metadata-publish-60s-plus1ns",
            unlocked.proof.is_some(),
            result.availability.as_str(),
        );
        drop(wallet);
        let mut reopened = Wallet::open(&path, Profile::Mainnet).unwrap();
        reopened.unlock(PASS).unwrap();
        metadata_case(
            "locked-reopen",
            reopened.authority().unwrap().proof.is_some(),
            "unavailable",
        );
    }
}

#[test]
fn expiry_maintenance_publication_failures_preserve_receipts_and_error_types() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        for disclosure in [false, true] {
            let scratch = Scratch::new();
            let path = scratch.path("wallet");
            let mut wallet = protected_fixture(&path, profile, false);
            wallet.unlock(PASS).unwrap();
            let store = chain_store(&scratch.path("headers"), profile);
            let mut ae = auth_entropy();
            let owner = owner_session(&mut wallet, &mut ae);
            let mut entropy = FixtureEntropy::new();
            let mut re = FixtureEntropy {
                identity: 0x50,
                key: 0x70,
                nonce: 0x80,
            };
            let (mut clock, start) = monitor();
            let initial = observed(&mut clock, start, 0);
            let command = enrollment(&wallet, 1, Some(BASE_UTC + 10));
            delivered(&mut wallet, &owner, command, &initial, &mut entropy);
            let session = integration(
                &mut wallet,
                &store,
                [0x33; 16],
                1,
                &[0x44; 32],
                &initial,
                &mut ae,
            );
            let request = receive_command(&wallet, [0x0f; 32]);
            let retained = if disclosure {
                let prior = observed(&mut clock, start, 9);
                Some(
                    wallet
                        .receive_authenticated_with(
                            &session,
                            request,
                            &store,
                            &prior,
                            &mut re,
                            ordinary_publish,
                        )
                        .unwrap(),
                )
            } else {
                None
            };
            let source = raw(&wallet);
            let frontier = wallet.authority().unwrap().state.receive_next;
            let sequence = wallet.authority().unwrap().state.sequence;
            let at = observed(&mut clock, start, 10);
            let failed = if disclosure {
                wallet.finish_receive_disclosure(&session, &store, &at, &mut entropy, before)
            } else {
                wallet
                    .receive_authenticated_with(
                        &session,
                        request,
                        &store,
                        &at,
                        &mut entropy,
                        before,
                    )
                    .map(|_| ())
            };
            let phase = if disclosure {
                "receiveDisclosure"
            } else {
                "receiveAdmission"
            };
            no_disclosure(
                &format!("receive-{phase}-expiry-before-publication"),
                failed,
                disclosure,
            );
            assert_eq!(raw(&wallet), source);
            assert_eq!(wallet.authority().unwrap().state.sequence, sequence);
            let failed = if disclosure {
                wallet.finish_receive_disclosure(&session, &store, &at, &mut entropy, after)
            } else {
                wallet
                    .receive_authenticated_with(&session, request, &store, &at, &mut entropy, after)
                    .map(|_| ())
            };
            no_disclosure(
                &format!("receive-{phase}-expiry-after-publication"),
                failed,
                disclosure,
            );
            assert!(wallet.is_locked());
            assert!(wallet.unlocked.is_none());
            assert_ne!(fs::read(path.join("wallet.oliv")).unwrap(), source);
            drop(wallet);
            let mut wallet = Wallet::open(&path, profile).unwrap();
            wallet.unlock(PASS).unwrap();
            let state = &wallet.authority().unwrap().state;
            assert_eq!(state.receive_next, frontier);
            let grant = state
                .authority
                .grants
                .iter()
                .find(|row| row.grant_id == [0x33; 16])
                .unwrap();
            assert!(grant.expired);
            assert_eq!(grant.revision, 2);
            assert!(
                state
                    .authority
                    .integrations
                    .iter()
                    .find(|row| row.integration_id == [0x33; 16])
                    .unwrap()
                    .mac_key
                    .is_none()
            );
            if let Some(retained) = retained {
                assert!(
                    state
                        .authority
                        .operations
                        .iter()
                        .any(|row| row.operation_id == retained.operation_id)
                );
            } else {
                assert!(
                    state
                        .authority
                        .find_binding(&[0x33; 16], EffectTag::Receive, &[0x0f; 32])
                        .is_none()
                );
            }
            let owner = owner_session(&mut wallet, &mut ae);
            assert!(
                wallet
                    .enroll_integration_with(&owner, command, None, &mut entropy, ordinary_publish)
                    .unwrap()
                    .credential_key
                    .is_none()
            );
        }
    }
}

struct CandidateEntropy {
    identity: [u8; 16],
    key: [u8; 32],
    unavailable: bool,
}
impl Entropy for CandidateEntropy {
    fn fill(&mut self, out: &mut [u8]) -> io::Result<()> {
        if self.unavailable {
            return Err(io::Error::other("fixed unavailable credential entropy"));
        }
        match out.len() {
            16 => out.copy_from_slice(&self.identity),
            32 => out.copy_from_slice(&self.key),
            24 => out.fill(0xc1),
            _ => panic!("unexpected entropy size"),
        };
        Ok(())
    }
}
#[test]
fn invalid_credential_entropy_discloses_no_key_and_publishes_no_record() {
    let scratch = Scratch::new();
    let mut wallet = protected_fixture(&scratch.path("wallet"), Profile::Mainnet, false);
    wallet.unlock(PASS).unwrap();
    let mut ae = auth_entropy();
    let owner = owner_session(&mut wallet, &mut ae);
    let (mut clock, start) = monitor();
    let sample = observed(&mut clock, start, 0);
    let command = enrollment(&wallet, 1, None);
    let source = raw(&wallet);
    let mut count = 0;
    for line in include_str!("../../tests/fixtures/credential-entropy-refusals-v1.tsv")
        .lines()
        .skip(1)
    {
        let c: Vec<_> = line.split('\t').collect();
        let mut entropy = CandidateEntropy {
            identity: bytes(c[1]).try_into().unwrap(),
            key: bytes(c[2]).try_into().unwrap(),
            unavailable: c[3] == "true",
        };
        let failed = wallet.enroll_integration_with(
            &owner,
            command,
            Some(&sample),
            &mut entropy,
            ordinary_publish,
        );
        match c[4] {
            "InvalidRandomIdentity" => assert!(
                matches!(failed, Err(Error::InvalidRandomIdentity)),
                "{}",
                c[0]
            ),
            "Entropy" => assert!(matches!(failed, Err(Error::Entropy(_)))),
            _ => panic!("unknown frozen failure"),
        }
        assert_eq!(raw(&wallet), source, "{}", c[0]);
        count += 1;
    }
    assert_eq!(count, 7);
}

fn no_disclosure<T: fmt::Debug>(id: &str, result: Result<T>, committed: bool) {
    let error = result.expect_err("the frozen post-admission barrier must suppress the result");
    let line = include_str!("../../tests/fixtures/authority-disclosure-v1.tsv")
        .lines()
        .skip(1)
        .find(|line| line.starts_with(&format!("{id}\t")))
        .unwrap();
    let c: Vec<_> = line.split('\t').collect();
    assert_eq!(committed, c[3] == "true", "{id}");
    assert_eq!(c[4], "unavailable");
    assert_eq!(c[5], "false");
    if id.ends_with("before-publication") {
        assert!(matches!(error, Error::Storage(_)), "{id}: {error:?}");
    } else if id.ends_with("after-publication") {
        assert!(
            matches!(error, Error::DurabilityUncertain(_)),
            "{id}: {error:?}"
        );
    } else if id.contains("source-change") {
        assert!(
            matches!(
                error,
                Error::AuthorityUnavailable | Error::ExternalChange | Error::Storage(_)
            ),
            "{id}: {error:?}"
        );
    } else {
        assert!(
            matches!(error, Error::AuthorityUnavailable),
            "{id}: {error:?}"
        );
    }
}

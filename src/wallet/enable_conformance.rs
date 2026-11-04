//! Enable consumes independently prepared, permanently exposed snapshots.
use super::*;
use crate::{
    authority::Policy,
    json::{self, Limits, Value},
    local_protocol::{Command, EnableRequest, NormalizedEffect, PaymentPolicy, PolicyRequest},
    runtime_clock::ClockMonitor,
    wallet::payments::conformance as pc,
    wallet_state::fixture_support::{assert_exact_bytes, field},
};
use std::{
    collections::VecDeque,
    fs,
    path::PathBuf,
    time::{Duration, Instant},
};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/enable-wallet-v1")
}
fn metadata(name: &str) -> Value {
    json::parse(&fs::read(root().join(name)).unwrap(), Limits::SNAPSHOT).unwrap()
}
fn get<'a>(value: &'a Value, key: &str) -> &'a Value {
    field(value, key).unwrap()
}
fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    let Value::String(s) = get(value, key) else {
        panic!("string {key}")
    };
    s
}
fn number(value: &Value, key: &str) -> u64 {
    text(value, key).parse().unwrap()
}
fn case(profile: Profile, id: &str) -> Value {
    get(
        get(&metadata("cases.json"), "cases"),
        &format!("{}/{id}", pc::name(profile)),
    )
    .clone()
}
fn blob(id: &str) -> Vec<u8> {
    let manifest = metadata("blobs.json");
    let row = get(&manifest, id);
    let bytes = fs::read(root().join(text(row, "path"))).unwrap();
    assert_eq!(wallet_state::hex(&sha256(&bytes)), text(row, "sha256"));
    bytes
}
fn referred(value: &Value, key: &str) -> Vec<u8> {
    blob(text(value, key))
}
fn command(wallet_id: [u8; 16], row: &Value) -> NormalizedEffect {
    Command::EnableWallet(EnableRequest {
        wallet_id,
        request_key: pc::bytes(text(row, "request_key_hex")).try_into().unwrap(),
        expected_recovery_generation: pc::bytes(text(row, "expected_generation_hex"))
            .try_into()
            .unwrap(),
        expected_state_commitment: pc::bytes(text(row, "expected_commitment_hex"))
            .try_into()
            .unwrap(),
    })
    .normalized()
    .unwrap()
    .unwrap()
}
fn request(wallet: &Wallet, row: &Value) -> NormalizedEffect {
    command(wallet.info().unwrap().wallet_id, get(row, "request"))
}
fn sample(utc: u64) -> Sample {
    let instant = Instant::now();
    ClockMonitor::start_at(utc, Some(Duration::from_secs(utc)), instant)
        .unwrap()
        .sample_at(utc, Some(Duration::from_secs(utc)), instant)
        .unwrap()
}
struct EntropyBytes(VecDeque<Vec<u8>>, usize);
impl EntropyBytes {
    fn nonce(bytes: [u8; 24]) -> Self {
        Self(VecDeque::from([bytes.to_vec()]), 0)
    }
}
impl Entropy for EntropyBytes {
    fn fill(&mut self, out: &mut [u8]) -> io::Result<()> {
        let next = self.0.pop_front().expect("unexpected entropy request");
        assert_eq!(out.len(), next.len());
        out.copy_from_slice(&next);
        self.1 += 1;
        Ok(())
    }
}
struct Fixture {
    wallet: Wallet,
    scratch: pc::Scratch,
    _store: ChainStore,
}
impl Fixture {
    fn open(profile: Profile, input: &[u8]) -> Self {
        let (scratch, store) = pc::directory(profile, false);
        fs::write(scratch.0.join("w/wallet.oliv"), input).unwrap();
        let mut wallet = Wallet::open(&scratch.0.join("w"), profile).unwrap();
        assert!(wallet.is_locked());
        wallet
            .unlock_with(pc::PASS, &mut pc::FixedEntropy::new(), ordinary_publish)
            .unwrap();
        assert_eq!(
            fs::read(scratch.0.join("w/wallet.oliv")).unwrap(),
            input,
            "ordinary intact unlock itself is not an Enable publication"
        );
        Self {
            wallet,
            scratch,
            _store: store,
        }
    }
    fn from_case(profile: Profile, row: &Value) -> Self {
        Self::open(profile, &referred(get(row, "source"), "envelope_blob"))
    }
    fn raw(&self) -> Vec<u8> {
        fs::read(self.scratch.0.join("w/wallet.oliv")).unwrap()
    }
}
fn expected_entropy(profile: Profile, row: &Value) -> EntropyBytes {
    let raw = referred(get(row, "candidate"), "envelope_blob");
    EntropyBytes::nonce(Header::parse(&raw, profile, Kind::Snapshot).unwrap().nonce)
}
fn assert_candidate(f: &Fixture, row: &Value) {
    assert_exact_bytes(
        &f.raw(),
        &referred(get(row, "candidate"), "envelope_blob"),
        "Enable encrypted publication",
    );
    assert_exact_bytes(
        &pc::disk(&f.scratch, f.wallet.profile).1,
        &referred(get(row, "candidate"), "body_blob"),
        "Enable complete retained state",
    );
}

#[test]
fn complete_restricted_empty_and_mixed_inputs_open_unlock_and_publish_exact_answers() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        for id in ["empty_clear", "mixed_clear"] {
            let row = case(profile, id);
            let mut f = Fixture::from_case(profile, &row);
            let before = f.wallet.authority().unwrap().state.clone();
            assert!(before.restricted && before.authority_complete && before.discovery_complete);
            assert_eq!(
                reads::recovery_commitment(&before).unwrap(),
                pc::bytes(text(get(&row, "projection"), "digest_hex")).as_slice()
            );
            let owner = pc::owner(&mut f.wallet);
            let req = request(&f.wallet, &row);
            let now = sample(number(get(&row, "candidate"), "last_effect_utc"));
            let mut entropy = expected_entropy(profile, &row);
            let receipt = f
                .wallet
                .enable_command_with(&owner, &req, Some(&now), &mut entropy, ordinary_publish)
                .unwrap();
            assert_eq!(
                receipt,
                OwnerAcknowledged {
                    target_id: None,
                    resulting_revision: number(get(&row, "outcome"), "ack_sequence")
                }
            );
            assert_candidate(&f, &row);
            assert_eq!(entropy.1, 1);
            let state = &f.wallet.authority().unwrap().state;
            assert_eq!(state.authority.operations, before.authority.operations);
            assert_eq!(
                payments::liability_ids(state),
                payments::liability_ids(&before)
            );
            assert!(state.authority_complete && state.discovery_complete && !state.restricted);
            assert!(f.wallet.authority().unwrap().relay_wait.is_none());
            assert_eq!(state.restriction_revision, before.restriction_revision + 1);
        }
    }
}

#[test]
fn fresh_generation_time_and_stale_refusal_order_keep_distinct_key_outcomes() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let row = case(profile, "wrong_commitment");
        let mut f = Fixture::from_case(profile, &row);
        let owner = pc::owner(&mut f.wallet);
        let req = request(&f.wallet, &row);
        let before = f.raw();
        let mut entropy = expected_entropy(profile, &row);
        assert!(matches!(
            f.wallet
                .enable_command_with(&owner, &req, None, &mut entropy, ordinary_publish),
            Err(Error::ClockUnavailable)
        ));
        let backwards = sample(f.wallet.effect_floor().unwrap() - 1);
        assert!(matches!(
            f.wallet.enable_command_with(
                &owner,
                &req,
                Some(&backwards),
                &mut entropy,
                ordinary_publish
            ),
            Err(Error::ClockBackwards)
        ));
        let wrong_gen = case(profile, "fresh_wrong_generation");
        let bad = request(&f.wallet, &wrong_gen);
        assert!(matches!(
            f.wallet
                .enable_command_with(&owner, &bad, None, &mut entropy, ordinary_publish),
            Err(Error::StaleState)
        ));
        assert_eq!(f.raw(), before);
        assert_eq!(entropy.1, 0);
        assert!(
            f.wallet
                .authority()
                .unwrap()
                .state
                .authority
                .find_binding(&[0; 16], EffectTag::EnableWallet, &bad.request_key())
                .is_none()
        );
        let now = sample(number(get(&row, "candidate"), "last_effect_utc"));
        assert!(matches!(
            f.wallet
                .enable_command_with(&owner, &req, Some(&now), &mut entropy, ordinary_publish),
            Err(Error::RetainedRefusal(RefusalCode::StaleState))
        ));
        assert_candidate(&f, &row);
        assert_eq!(entropy.1, 1);
        let retained = f.raw();
        assert!(matches!(
            f.wallet
                .enable_command_with(&owner, &req, None, &mut entropy, ordinary_publish),
            Err(Error::RetainedRefusal(RefusalCode::StaleState))
        ));
        assert_eq!(f.raw(), retained);
        assert_eq!(entropy.1, 1);
    }
}

fn before_publication(_: &Directory, _: &[u8], _: bool) -> std::result::Result<(), PublishError> {
    Err(PublishError {
        uncertain: false,
        error: io::Error::other("before publication"),
    })
}
fn uncertain_after(
    directory: &Directory,
    bytes: &[u8],
    replace: bool,
) -> std::result::Result<(), PublishError> {
    ordinary_publish(directory, bytes, replace)?;
    Err(PublishError {
        uncertain: true,
        error: io::Error::other("after publication"),
    })
}
#[test]
fn enable_publication_faults_preserve_old_head_or_reopen_one_authoritative_receipt() {
    let profile = Profile::Mainnet;
    let row = case(profile, "empty_clear");
    let mut f = Fixture::from_case(profile, &row);
    let owner = pc::owner(&mut f.wallet);
    let req = request(&f.wallet, &row);
    let now = sample(number(get(&row, "candidate"), "last_effect_utc"));
    let before = f.raw();
    let before_state = f.wallet.authority().unwrap().state.encode().unwrap();
    assert!(matches!(
        f.wallet.enable_command_with(
            &owner,
            &req,
            Some(&now),
            &mut expected_entropy(profile, &row),
            before_publication
        ),
        Err(Error::Storage(_))
    ));
    assert_eq!(f.raw(), before);
    assert_eq!(
        f.wallet.authority().unwrap().state.encode().unwrap(),
        before_state
    );
    assert!(!f.wallet.is_locked() && !f.wallet.durability_uncertain());
    assert!(matches!(
        f.wallet.enable_command_with(
            &owner,
            &req,
            Some(&now),
            &mut expected_entropy(profile, &row),
            uncertain_after
        ),
        Err(Error::DurabilityUncertain(_))
    ));
    assert!(f.wallet.is_locked() && f.wallet.durability_uncertain());
    assert_candidate(&f, &row);
    assert!(
        f.wallet
            .enable_command_with(
                &owner,
                &req,
                None,
                &mut pc::FixedEntropy::new(),
                ordinary_publish
            )
            .is_err()
    );
    drop(f.wallet);
    let mut wallet = Wallet::open(&f.scratch.0.join("w"), profile).unwrap();
    assert!(wallet.is_locked());
    wallet
        .unlock_with(pc::PASS, &mut pc::FixedEntropy::new(), ordinary_publish)
        .unwrap();
    let owner = pc::owner(&mut wallet);
    let mut no_entropy = EntropyBytes(VecDeque::new(), 0);
    assert_eq!(
        wallet
            .enable_command_with(&owner, &req, None, &mut no_entropy, ordinary_publish)
            .unwrap()
            .resulting_revision,
        2
    );
    assert_eq!(
        fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(),
        referred(get(&row, "candidate"), "envelope_blob")
    );
    assert_eq!(no_entropy.1, 0);
}

#[test]
fn common_writer_rejects_unbound_or_incoherent_clears_and_retained_receipt_edits() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let row = case(profile, "empty_clear");
        let mut f = Fixture::from_case(profile, &row);
        let candidate_raw = referred(get(&row, "candidate"), "envelope_blob");
        let header = Header::parse(&candidate_raw, profile, Kind::Snapshot).unwrap();
        let clean = State::decode(&referred(get(&row, "candidate"), "body_blob"), &header).unwrap();
        let original = f.raw();
        for attack in [
            "missing_cause",
            "refused_cause",
            "wrong_ack_sequence",
            "wrong_publication_sequence",
            "nonnull_target",
            "wrong_effect_tag",
            "wrong_candidate_profile",
            "wrong_candidate_wallet",
            "wrong_candidate_generation",
            "coherent_profile",
            "header_profile_only",
            "header_wallet_only",
            "header_generation_only",
            "header_kind",
            "wrong_payload_generation",
            "wrong_payload_commitment",
            "rewritten_flag",
            "dropped_history",
        ] {
            let mut candidate = clean.clone();
            let mut attack_header = header.clone();
            match attack {
                "missing_cause" => candidate.authority.request_bindings.clear(),
                "refused_cause" => {
                    candidate.authority.request_bindings[0].result = BindingResult::Refused {
                        code: RefusalCode::StaleState,
                    }
                }
                "wrong_ack_sequence" => {
                    candidate.authority.request_bindings[0].result = BindingResult::Acknowledged {
                        target_id: None,
                        resulting_revision: Some(3),
                    }
                }
                "wrong_publication_sequence" => candidate.sequence = 3,
                "nonnull_target" => {
                    candidate.authority.request_bindings[0].result = BindingResult::Acknowledged {
                        target_id: Some([1; 16]),
                        resulting_revision: Some(2),
                    }
                }
                "wrong_effect_tag" => {
                    candidate.authority.request_bindings[0].effect_tag = EffectTag::SetPaymentPolicy
                }
                "wrong_candidate_profile" => {
                    candidate.profile = if profile == Profile::Mainnet {
                        Profile::Chipnet
                    } else {
                        Profile::Mainnet
                    }
                }
                "wrong_candidate_wallet" => candidate.wallet_id[0] ^= 1,
                "wrong_candidate_generation" => candidate.generation[0] ^= 1,
                "coherent_profile" => {
                    candidate.profile = if profile == Profile::Mainnet {
                        Profile::Chipnet
                    } else {
                        Profile::Mainnet
                    };
                    attack_header.profile = candidate.profile;
                }
                "header_profile_only" => {
                    attack_header.profile = if profile == Profile::Mainnet {
                        Profile::Chipnet
                    } else {
                        Profile::Mainnet
                    }
                }
                "header_wallet_only" => attack_header.wallet_id[0] ^= 1,
                "header_generation_only" => attack_header.recovery_generation[0] ^= 1,
                "header_kind" => attack_header.kind = Kind::Recovery,
                "wrong_payload_generation" | "wrong_payload_commitment" => {
                    let binding = &mut candidate.authority.request_bindings[0];
                    binding.canonical_payload[if attack == "wrong_payload_generation" {
                        0
                    } else {
                        16
                    }] ^= 1;
                    binding.payload_digest = authority::binding_digest(
                        &candidate.wallet_id,
                        &[0; 16],
                        binding.effect_tag,
                        &binding.request_key,
                        binding.request_format,
                        &binding.canonical_payload,
                    )
                    .unwrap();
                }
                "rewritten_flag" => candidate.discovery_complete = false,
                "dropped_history" => candidate.receive_next += 1,
                _ => unreachable!(),
            }
            if matches!(
                attack,
                "wrong_candidate_wallet" | "wrong_candidate_generation"
            ) {
                assert_eq!(
                    candidate.encode().unwrap(),
                    clean.encode().unwrap(),
                    "header-owned identity is absent from canonical body: {attack}"
                );
            }
            assert!(
                matches!(
                    f.wallet
                        .commit(candidate, attack_header, None, ordinary_publish),
                    Err(Error::InvalidState)
                ),
                "{attack}"
            );
            assert_eq!(f.raw(), original, "{attack}");
        }
        // A historical success may be below the current sequence, but a writer
        // cannot rewrite that old receipt to the next publication's value.
        drop(f.wallet);
        let next_raw = blob(&format!(
            "controls/{}/new-key-noop/Y/body",
            pc::name(profile)
        ));
        let source_raw = referred(get(&row, "candidate"), "envelope_blob");
        let mut f = Fixture::open(profile, &source_raw);
        let mut next_header = header;
        next_header.sequence = 3;
        next_header.nonce = [0xc7; 24];
        let next = State::decode(&next_raw, &next_header).unwrap();
        let before = f.raw();
        for delete in [false, true] {
            let mut changed = next.clone();
            if delete {
                changed.authority.request_bindings.remove(0);
            } else {
                changed.authority.request_bindings[0].result = BindingResult::Acknowledged {
                    target_id: None,
                    resulting_revision: Some(3),
                };
            }
            assert!(matches!(
                f.wallet
                    .commit(changed, next_header.clone(), None, ordinary_publish),
                Err(Error::InvalidState)
            ));
            assert_eq!(f.raw(), before);
        }
    }
}

#[test]
fn real_package_recovery_cannot_enable_with_matching_or_wrong_commitment() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        for id in ["recovered_incomplete", "recovered_wrong_commitment"] {
            let row = case(profile, id);
            let raw = referred(get(&row, "source"), "envelope_blob");
            let header = Header::parse(&raw, profile, Kind::Snapshot).unwrap();
            let (scratch, _store) = pc::directory(profile, false);
            let owner_key: [u8; 32] = std::array::from_fn(|i| 0x80 + i as u8);
            let mut entropy = EntropyBytes(
                VecDeque::from([
                    header.recovery_generation.to_vec(),
                    owner_key.to_vec(),
                    header.salt.to_vec(),
                    header.nonce.to_vec(),
                ]),
                0,
            );
            let path = scratch.0.join("recovered");
            let package = blob(&format!("{}/recovery-package", pc::name(profile)));
            let mut wallet = Wallet::recover_with(
                &path,
                profile,
                &package,
                b"olivine rotated passphrase",
                pc::PASS,
                &mut entropy,
                Clock::Healthy(number(get(&row, "source"), "last_effect_utc")),
            )
            .unwrap();
            assert!(wallet.is_locked());
            assert_eq!(entropy.1, 4);
            assert_exact_bytes(
                &fs::read(path.join("wallet.oliv")).unwrap(),
                &raw,
                "actual recovery snapshot",
            );
            wallet
                .unlock_with(pc::PASS, &mut pc::FixedEntropy::new(), ordinary_publish)
                .unwrap();
            let state = &wallet.authority().unwrap().state;
            assert!(state.restricted && !state.authority_complete && state.discovery_complete);
            assert!(
                state.authority.request_bindings.is_empty()
                    && state.authority.operations.is_empty()
            );
            let mut auth_entropy = pc::FixedEntropy::new();
            let attempt = wallet
                .auth_attempt_with(AuthRole::Owner, &mut auth_entropy, Instant::now())
                .unwrap();
            let pending = wallet
                .owner_challenge_with(attempt, [0x71; 32], &mut auth_entropy)
                .unwrap();
            let answer = pending
                .challenge()
                .client_proof_after_server_check(&owner_key)
                .unwrap();
            let owner = wallet.authenticate_owner(pending, answer).unwrap();
            let req = request(&wallet, &row);
            let now = sample(number(get(&row, "candidate"), "last_effect_utc"));
            assert!(matches!(
                wallet.enable_command_with(
                    &owner,
                    &req,
                    Some(&now),
                    &mut expected_entropy(profile, &row),
                    ordinary_publish
                ),
                Err(Error::RetainedRefusal(RefusalCode::StaleState))
            ));
            assert_exact_bytes(
                &fs::read(path.join("wallet.oliv")).unwrap(),
                &referred(get(&row, "candidate"), "envelope_blob"),
                "actual incomplete recovery refusal",
            );
            let state = &wallet.authority().unwrap().state;
            assert!(state.restricted && !state.authority_complete && state.discovery_complete);
            assert_eq!(state.restriction_revision, 1);
            assert!(state.authority.operations.is_empty());
        }
    }
}

#[test]
fn actual_live_expiry_and_enable_noop_share_one_publication() {
    let profile = Profile::Mainnet;
    let row = case(profile, "maintenance_noop");
    let mut f = pc::Fixture::new(profile);
    let owner = pc::owner(&mut f.wallet);
    let mut entropy = pc::FixedEntropy::new();
    let start = f.sample(1_000_000_000);
    let integration = pc::agent(&mut f.wallet, &f.store, &start);
    let payments::PrepareAdmission::Planned(work) = f
        .wallet
        .prepare_start_with(
            &integration,
            pc::request(profile, "no-change"),
            &f.store,
            &start,
            &mut entropy,
            ordinary_publish,
        )
        .unwrap()
    else {
        panic!("real preparation")
    };
    let finish = f.sample(2_000_000_000);
    f.wallet
        .finish_prepare_with(
            &integration,
            work,
            &f.store,
            &finish,
            &mut entropy,
            ordinary_publish,
        )
        .unwrap();
    assert!(f.wallet.authority().unwrap().live_preparation.is_some());
    assert_eq!(
        pc::disk(&f.scratch, profile).1,
        referred(get(&row, "source"), "body_blob")
    );
    assert_eq!(f.wallet.info().unwrap().sequence, 46);
    let req = request(&f.wallet, &row);
    let now = f.sample(301_000_000_000);
    assert_eq!(now.utc(), number(get(&row, "candidate"), "last_effect_utc"));
    assert_exact_bytes(
        &f.wallet.enable_base(now.utc()).unwrap().encode().unwrap(),
        &referred(get(&row, "normalized"), "body_blob"),
        "actual live expiry normalized base",
    );
    let receipt = f
        .wallet
        .enable_command_with(
            &owner,
            &req,
            Some(&now),
            &mut EntropyBytes::nonce([0xe2; 24]),
            ordinary_publish,
        )
        .unwrap();
    assert_eq!(receipt.resulting_revision, 47);
    assert_exact_bytes(
        &pc::disk(&f.scratch, profile).1,
        &referred(get(&row, "candidate"), "body_blob"),
        "real expiry + Enable noop",
    );
    assert_eq!(f.wallet.info().unwrap().sequence, 47);
    assert_eq!(f.wallet.authority().unwrap().state.restriction_revision, 3);
    assert!(f.wallet.authority().unwrap().live_preparation.is_none());
    assert!(f.wallet.authority().unwrap().relay_wait.is_none());
}

#[test]
fn owner_metadata_namespaces_include_effect_tag_and_retain_both_receipts() {
    let profile = Profile::Mainnet;
    let row = case(profile, "empty_clear");
    let mut f = Fixture::from_case(profile, &row);
    let owner = pc::owner(&mut f.wallet);
    let req = request(&f.wallet, &row);
    let policy = Command::SetPaymentPolicy(PolicyRequest {
        wallet_id: req.wallet_id(),
        request_key: req.request_key(),
        expected_policy_revision: 1,
        policy: PaymentPolicy::Autonomous,
    })
    .normalized()
    .unwrap()
    .unwrap();
    assert_eq!(
        f.wallet.authority().unwrap().state.default_policy,
        Policy::Autonomous
    );
    let mut entropy = pc::FixedEntropy::new();
    assert_eq!(
        f.wallet
            .policy_command_with(&owner, &policy, None, &mut entropy, ordinary_publish)
            .unwrap()
            .resulting_revision,
        1
    );
    let now = sample(number(get(&row, "candidate"), "last_effect_utc"));
    let receipt = f
        .wallet
        .enable_command_with(&owner, &req, Some(&now), &mut entropy, ordinary_publish)
        .unwrap();
    assert_eq!(receipt.resulting_revision, 3);
    let bindings = &f.wallet.authority().unwrap().state.authority;
    assert_eq!(
        bindings
            .find_binding(&[0; 16], EffectTag::SetPaymentPolicy, &req.request_key())
            .unwrap()
            .result,
        BindingResult::Acknowledged {
            target_id: None,
            resulting_revision: Some(1)
        }
    );
    assert_eq!(
        bindings
            .find_binding(&[0; 16], EffectTag::EnableWallet, &req.request_key())
            .unwrap()
            .result,
        BindingResult::Acknowledged {
            target_id: None,
            resulting_revision: Some(3)
        }
    );
    let before = f.raw();
    assert_eq!(
        f.wallet
            .policy_command_with(&owner, &policy, None, &mut entropy, ordinary_publish)
            .unwrap()
            .resulting_revision,
        1
    );
    assert_eq!(
        f.wallet
            .enable_command_with(&owner, &req, None, &mut entropy, ordinary_publish)
            .unwrap(),
        receipt
    );
    assert_eq!(f.raw(), before);
}

#[test]
fn historical_enable_ack_bounds_are_separate_from_exact_fresh_writer_causality() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let row = case(profile, "empty_clear");
        let header = Header::parse(
            &referred(get(&row, "candidate"), "envelope_blob"),
            profile,
            Kind::Snapshot,
        )
        .unwrap();
        let clean = State::decode(&referred(get(&row, "candidate"), "body_blob"), &header).unwrap();
        for (revision, target, principal, tag, accepted) in [
            (0, None, [0; 16], EffectTag::EnableWallet, false),
            (1, None, [0; 16], EffectTag::EnableWallet, false),
            (2, None, [0; 16], EffectTag::EnableWallet, true),
            (3, None, [0; 16], EffectTag::EnableWallet, false),
            (2, Some([1; 16]), [0; 16], EffectTag::EnableWallet, false),
            (2, None, [0; 16], EffectTag::SetPaymentPolicy, false),
            (2, None, [1; 16], EffectTag::EnableWallet, false),
        ] {
            let mut candidate = clean.clone();
            let binding = &mut candidate.authority.request_bindings[0];
            binding.principal_id = principal;
            binding.effect_tag = tag;
            binding.result = BindingResult::Acknowledged {
                target_id: target,
                resulting_revision: Some(revision),
            };
            // Invalid-tag payloads need not be constructible as normalized
            // requests; the closed decoder rejects them as well.
            if let Ok(digest) = authority::binding_digest(
                &candidate.wallet_id,
                &principal,
                tag,
                &binding.request_key,
                binding.request_format,
                &binding.canonical_payload,
            ) {
                binding.payload_digest = digest;
            }
            assert_eq!(
                State::decode(&candidate.encode().unwrap(), &header).is_ok(),
                accepted,
                "ACK {revision}, {tag:?}"
            );
        }
    }
}

fn owner_pending_fixture() -> (pc::Fixture, OwnerSession, Box<payments::AdmissionTicket>) {
    let profile = Profile::Mainnet;
    let (scratch, store) = pc::directory(profile, false);
    let mut header = Header::parse(&blob("mainnet/E/envelope"), profile, Kind::Snapshot).unwrap();
    header.sequence = 80;
    header.nonce = [0xf8; 24];
    let literal = fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/relay-admission-mainnet-ended-local-write-plaintext-v1.json"),
    )
    .unwrap();
    let decoded = json::parse(&literal, Limits::SNAPSHOT).unwrap();
    let Value::Number(schema) = get(&decoded, "schema_version") else {
        panic!("frozen snapshot schema")
    };
    header.plaintext_schema = schema.parse().unwrap();
    // Existing independently frozen old body, locally rewrapped at an explicit
    // sequence premise; this is not a performed eighty-publication history.
    let key = Key::derive(pc::PASS, &header.salt).unwrap();
    fs::write(
        scratch.0.join("w/wallet.oliv"),
        key.seal(&header, &literal).unwrap(),
    )
    .unwrap();
    let mut wallet = Wallet::open(&scratch.0.join("w"), profile).unwrap();
    wallet
        .unlock_with(pc::PASS, &mut pc::FixedEntropy::new(), ordinary_publish)
        .unwrap();
    let utc = wallet.effect_floor().unwrap();
    let instant = Instant::now();
    let clock = ClockMonitor::start_at(utc, Some(Duration::from_secs(utc)), instant).unwrap();
    let mut f = pc::Fixture {
        wallet,
        store,
        clock,
        scratch,
        instant,
        utc,
        profile,
    };
    let anchor = f.sample(0);
    f.wallet.runtime_relay_wait(Some(&anchor)).unwrap();
    let started = f.sample(4_000_000_000);
    let terminal = f.sample(4_250_000_000);
    let finished = f.sample(4_500_000_000);
    let evidence = crate::synchronization::conformance::retry::completion_for_operation(
        &mut f.wallet,
        &mut f.store,
        &started,
        &terminal,
        &finished,
        pc::OP,
    );
    let candidate = f
        .wallet
        .runtime_owner_relay_candidate(evidence, &f.store, &finished)
        .unwrap()
        .unwrap();
    assert!(candidate.is_owner());
    let frame = f.wallet.prepare_relay_frame(&candidate).unwrap();
    let owner = pc::owner(&mut f.wallet);
    let values = json::parse(
        include_bytes!("../../tests/fixtures/owner-relay-results-v1.json"),
        Limits::SNAPSHOT,
    )
    .unwrap();
    let Value::Array(values) = values else {
        panic!("owner result corpus")
    };
    let result = values
        .iter()
        .find(|row| text(row, "id") == "mainnet/ownerA")
        .unwrap();
    let state = &f.wallet.authority().unwrap().state;
    let operation = state
        .authority
        .operations
        .iter()
        .find(|row| row.operation_id == pc::OP)
        .unwrap();
    let OperationDetail::Payment(payment) = &operation.detail else {
        panic!("payment")
    };
    let request = Command::AuthorizePaymentRelay(crate::local_protocol::OwnerRelayRequest {
        wallet_id: state.wallet_id,
        request_key: pc::bytes(text(result, "request_key")).try_into().unwrap(),
        operation_id: pc::OP,
        transaction_digest: payment.signed.as_ref().unwrap().digest,
        expected_policy_revision: state.policy_revision,
        expected_recovery_generation: state.generation,
        expected_account_restriction_revision: state.restriction_revision,
    })
    .normalized()
    .unwrap()
    .unwrap();
    assert_eq!(
        request.payload(),
        pc::bytes(text(result, "canonical_payload_hex"))
    );
    let mut entropy = EntropyBytes(
        VecDeque::from([
            pc::bytes(text(result, "consumed_attempt_id")),
            vec![0xe9; 24],
        ]),
        0,
    );
    let now = f.sample(5_000_000_000);
    let payments::OwnerRelayOutcome::Admitted { ticket, .. } = f
        .wallet
        .owner_relay_with(
            &owner,
            &request,
            Some((&candidate, &frame.identity())),
            Some(&f.store),
            Some(&now),
            &mut entropy,
            ordinary_publish,
        )
        .unwrap()
    else {
        panic!("actual owner admission")
    };
    assert_eq!(
        f.wallet.authority().unwrap().state.encode().unwrap(),
        blob("mainnet/ownerA-admitted-fold/body")
    );
    (f, owner, ticket)
}

#[test]
fn actual_pending_owner_admission_keeps_both_checkpoint_reserves_through_enable_noop() {
    use crate::authority::{AttemptKind, AttemptPhase, TransportOutcome};
    for refuses in [false, true] {
        let (mut f, owner, ticket) = owner_pending_fixture();
        let mut projected = f.wallet.authority().unwrap().state.clone();
        // Only the counter is a declared conditional premise. Admission and its
        // live ticket above were actually acquired; no phase is relabeled.
        projected.sequence = u64::MAX - if refuses { 2 } else { 3 };
        let mut header = f.wallet.authority().unwrap().header.clone();
        header.sequence = projected.sequence;
        header.nonce = [0xe8; 24];
        f.wallet
            .commit(projected, header, None, ordinary_publish)
            .unwrap();
        let before = pc::disk(&f.scratch, Profile::Mainnet).1;
        let source_sequence = f.wallet.info().unwrap().sequence;
        let growth = metadata("growth.json");
        let Value::Array(rows) = get(&growth, "counter_intersections") else {
            panic!("counter rows")
        };
        let recipe = rows
            .iter()
            .find(|row| {
                text(row, "root") == "ownerA-admitted"
                    && number(row, "source_sequence") == source_sequence
            })
            .unwrap();
        let req = command(f.wallet.info().unwrap().wallet_id, get(recipe, "request"));
        let now = f.sample(6_000_000_000);
        let mut entropy = EntropyBytes::nonce([0xe7; 24]);
        let outcome =
            f.wallet
                .enable_command_with(&owner, &req, Some(&now), &mut entropy, ordinary_publish);
        if refuses {
            assert!(matches!(outcome, Err(Error::ResourceUnavailable)));
            assert_eq!(pc::disk(&f.scratch, Profile::Mainnet).1, before);
            assert_eq!(f.wallet.info().unwrap().sequence, source_sequence);
            assert!(
                f.wallet
                    .authority()
                    .unwrap()
                    .state
                    .authority
                    .find_binding(&[0; 16], EffectTag::EnableWallet, &req.request_key())
                    .is_none()
            );
            continue;
        }
        assert_eq!(outcome.unwrap().resulting_revision, u64::MAX - 2);
        assert_exact_bytes(
            &pc::disk(&f.scratch, Profile::Mainnet).1,
            &referred(get(recipe, "hypothetical_candidate"), "body_blob"),
            "admitted owner + Enable noop",
        );
        assert_eq!(f.wallet.authority().unwrap().state.restriction_revision, 6);
        for (checkpoint, nonce) in [
            (payments::RelayCheckpoint::HandedOff, [0xe6; 24]),
            (
                payments::RelayCheckpoint::Ended(TransportOutcome::Unknown),
                [0xe5; 24],
            ),
        ] {
            f.wallet
                .checkpoint_relay_with(
                    &ticket,
                    checkpoint,
                    None,
                    &mut EntropyBytes::nonce(nonce),
                    ordinary_publish,
                )
                .unwrap();
        }
        assert_eq!(f.wallet.info().unwrap().sequence, u64::MAX);
        let operation = f
            .wallet
            .authority()
            .unwrap()
            .state
            .authority
            .operations
            .iter()
            .find(|row| row.operation_id == pc::OP)
            .unwrap();
        let OperationDetail::Payment(payment) = &operation.detail else {
            panic!("payment")
        };
        let last = payment.attempts.last().unwrap();
        assert_eq!(last.kind, AttemptKind::Owner);
        assert_eq!(last.phase, AttemptPhase::Ended);
        assert_eq!(last.transport_outcome, TransportOutcome::Unknown);
        assert!(payment.liability_held());
        assert_eq!(payment.owner_admissions(), 1);
        assert_eq!(payment.ordinary_admissions(), 1);
    }
}

#[test]
fn enable_clear_material_overflow_is_atomic_while_enabled_noop_adds_zero() {
    for restricted in [false, true] {
        let profile = Profile::Mainnet;
        let row = case(
            profile,
            if restricted {
                "empty_clear"
            } else {
                "empty_noop"
            },
        );
        let mut f = Fixture::from_case(profile, &row);
        let owner = pc::owner(&mut f.wallet);
        let mut projected = f.wallet.authority().unwrap().state.clone();
        projected.restriction_revision = u64::MAX;
        projected.sequence += 1;
        let mut header = f.wallet.authority().unwrap().header.clone();
        header.sequence = projected.sequence;
        header.nonce = [0xe4; 24];
        f.wallet
            .commit(projected, header, None, ordinary_publish)
            .unwrap();
        let before = f.raw();
        let req = request(&f.wallet, &row);
        let now = sample(f.wallet.effect_floor().unwrap() + 1);
        let mut entropy = EntropyBytes::nonce([0xe3; 24]);
        let result =
            f.wallet
                .enable_command_with(&owner, &req, Some(&now), &mut entropy, ordinary_publish);
        if restricted {
            assert!(matches!(result, Err(Error::SequenceExhausted)));
            assert_eq!(entropy.1, 0);
            assert_eq!(f.raw(), before);
            assert!(
                f.wallet
                    .authority()
                    .unwrap()
                    .state
                    .authority
                    .find_binding(&[0; 16], EffectTag::EnableWallet, &req.request_key())
                    .is_none()
            );
        } else {
            assert_eq!(result.unwrap().resulting_revision, 3);
            assert_eq!(
                f.wallet.authority().unwrap().state.restriction_revision,
                u64::MAX
            );
            assert_eq!(entropy.1, 1);
        }
    }
}

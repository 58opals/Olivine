//! Actual payment owner/publisher over independent, permanently exposed inputs.
//! Canonical accepted samples qualify private policy only, never live funding.
use super::*;
use crate::test_fixture::archived_wallet::{archived_store, decrypt_snapshot, seal_snapshot};
pub(crate) use crate::test_fixture::hex_pairs as bytes;
mod lifecycle;
mod submission;
use crate::{
    hmac::HmacSha256,
    json::{self, Limits, Value},
};
use std::{
    collections::VecDeque,
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    time::Instant,
};
pub(crate) use submission::relay_ready_with_start;

pub(crate) const PASS: &[u8] = b"olivine synthetic passphrase";
pub(crate) const OP: [u8; 16] = [
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
];

/// Initialize the ordinary unrestricted Chipnet wallet for the mined-payment fixture.
pub(crate) fn create_m4e_wallet(path: &Path, utc: u64) {
    struct CreationEntropy<'a>(VecDeque<&'a [u8]>);
    impl Entropy for CreationEntropy<'_> {
        fn fill(&mut self, out: &mut [u8]) -> io::Result<()> {
            out.copy_from_slice(self.0.pop_front().expect("wallet creation entropy"));
            Ok(())
        }
    }

    // Permanently exposed fixture seed and existing disposable identity/KDF inputs.
    let seed = std::array::from_fn::<_, 32, _>(|i| i as u8);
    let wallet_id = std::array::from_fn::<_, 16, _>(|i| 0x10 + i as u8);
    let recovery_generation = std::array::from_fn::<_, 16, _>(|i| 0x30 + i as u8);
    let account_id = std::array::from_fn::<_, 16, _>(|i| 0x20 + i as u8);
    let bootstrap = std::array::from_fn::<_, 32, _>(|i| 0x60 + i as u8);
    let salt = std::array::from_fn::<_, 16, _>(|i| i as u8);
    let mut entropy = CreationEntropy(VecDeque::from([
        seed.as_slice(),
        &wallet_id,
        &recovery_generation,
        &account_id,
        &bootstrap,
        &salt,
        &[0xf7; 24],
    ]));
    drop(
        Wallet::create_with(
            path,
            Profile::Chipnet,
            PASS,
            &mut entropy,
            Clock::Healthy(utc),
        )
        .unwrap(),
    );
    assert!(entropy.0.is_empty());
}

static NEXT: AtomicU64 = AtomicU64::new(0);
pub(crate) struct Scratch(pub(crate) PathBuf);
impl Scratch {
    fn new() -> Self {
        let p = PathBuf::from(format!(
            "/tmp/o-m4a-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
        Self(p)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
pub(crate) fn name(p: Profile) -> &'static str {
    if p == Profile::Mainnet {
        "mainnet"
    } else {
        "chipnet"
    }
}
pub(crate) fn literal(p: Profile, stage: &str) -> Vec<u8> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
        "tests/fixtures/payment-{}-{stage}-plaintext-v1.json",
        name(p)
    ));
    fs::read(p).unwrap().strip_suffix(b"\n").unwrap().to_vec()
}
fn file(p: &Path, b: &[u8]) {
    fs::write(p, b).unwrap();
    fs::set_permissions(p, fs::Permissions::from_mode(0o600)).unwrap();
}
pub(crate) fn directory(profile: Profile, prepared: bool) -> (Scratch, ChainStore) {
    let s = Scratch::new();
    let w = s.0.join("w");
    fs::DirBuilder::new().mode(0o700).create(&w).unwrap();
    file(&w.join("wallet.lock"), &[]);
    file(
        &w.join("owner.bootstrap"),
        &std::array::from_fn::<_, 32, _>(|i| 0x60 + i as u8),
    );
    if prepared {
        let raw = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
            "tests/fixtures/payment-{}-prepared-envelope-v1.hex",
            name(profile)
        )))
        .unwrap();
        file(&w.join("wallet.oliv"), &bytes(raw.trim()));
    } else {
        let plaintext = literal(profile, "initial");
        let h = Header {
            profile,
            wallet_id: std::array::from_fn(|i| 16 + i as u8),
            recovery_generation: std::array::from_fn(|i| 48 + i as u8),
            salt: std::array::from_fn(|i| i as u8),
            nonce: [0xf2; 24],
            sequence: 43,
            kind: Kind::Snapshot,
            plaintext_schema: 2,
        };
        let envelope = seal_snapshot(&h, &plaintext);
        file(&w.join("wallet.oliv"), &envelope);
    }
    let store = archived_store(&s.0.join("headers"), profile);
    (s, store)
}
pub(crate) fn disk(s: &Scratch, profile: Profile) -> (Header, Vec<u8>) {
    let raw = fs::read(s.0.join("w/wallet.oliv")).unwrap();
    decrypt_snapshot(profile, &raw)
}
pub(crate) struct FixedEntropy {
    ids: VecDeque<[u8; 16]>,
    nonce: u8,
}
impl FixedEntropy {
    pub(crate) fn new() -> Self {
        Self {
            ids: VecDeque::from([OP, std::array::from_fn(|i| 0xb0 + i as u8)]),
            nonce: 0xc0,
        }
    }
}
impl Entropy for FixedEntropy {
    fn fill(&mut self, b: &mut [u8]) -> io::Result<()> {
        match b.len() {
            16 => b.copy_from_slice(&self.ids.pop_front().expect("unexpected new identity")),
            24 => {
                b.fill(self.nonce);
                self.nonce = self.nonce.checked_add(1).unwrap()
            }
            32 => b.fill(0x91),
            _ => panic!("unexpected entropy width"),
        };
        Ok(())
    }
}
fn proof(c: &Challenge, key: &[u8; 32]) -> [u8; 32] {
    let mut t = b"OLIVINE-LOCAL-AUTH-V1\0".to_vec();
    t.push(if c.role == AuthRole::Owner { 0 } else { 1 });
    t.extend(
        (if c.profile == Profile::Mainnet {
            1u32
        } else {
            2u32
        })
        .to_le_bytes(),
    );
    t.extend(c.wallet_id);
    t.extend(c.recovery_generation);
    t.extend(c.principal_id);
    t.extend(c.credential_generation.to_le_bytes());
    t.extend(c.runtime_epoch);
    t.extend(c.client_nonce);
    t.extend(c.server_nonce);
    assert_eq!(t.len(), 179);
    let mut h = HmacSha256::new(key);
    h.update(b"client\0");
    h.update(&t);
    h.finalize()
}
pub(crate) fn owner(w: &mut Wallet) -> OwnerSession {
    let mut e = FixedEntropy::new();
    let attempt = w
        .auth_attempt_with(AuthRole::Owner, &mut e, Instant::now())
        .unwrap();
    let pending = w.owner_challenge_with(attempt, [0x71; 32], &mut e).unwrap();
    let answer = proof(
        pending.challenge(),
        &std::array::from_fn(|i| 0x60 + i as u8),
    );
    w.authenticate_owner(pending, answer).unwrap()
}
pub(crate) fn agent(w: &mut Wallet, store: &ChainStore, now: &Sample) -> IntegrationSession {
    let mut e = FixedEntropy::new();
    let attempt = w
        .auth_attempt_with(AuthRole::Integration, &mut e, Instant::now())
        .unwrap();
    let pending = w
        .integration_challenge_with(
            attempt,
            store,
            IntegrationHello {
                principal_id: [0x11; 16],
                credential_generation: 2,
                client_nonce: [0x72; 32],
            },
            now,
            &mut e,
            ordinary_publish,
        )
        .unwrap();
    let answer = proof(
        pending.challenge(),
        &std::array::from_fn(|i| 0xe0 + i as u8),
    );
    w.authenticate_integration_with(pending, answer, store, now, &mut e, ordinary_publish)
        .unwrap()
}
pub(crate) struct Fixture {
    pub(crate) wallet: Wallet,
    pub(crate) store: ChainStore,
    pub(crate) clock: ClockMonitor,
    pub(crate) scratch: Scratch,
    pub(crate) instant: Instant,
    pub(crate) utc: u64,
    pub(crate) profile: Profile,
}
impl Fixture {
    pub(crate) fn new(profile: Profile) -> Self {
        let (s, store) = directory(profile, false);
        let mut wallet = Wallet::open(&s.0.join("w"), profile).unwrap();
        wallet
            .unlock_with(PASS, &mut FixedEntropy::new(), ordinary_publish)
            .unwrap();
        let utc = wallet.effect_floor().unwrap();
        let instant = Instant::now();
        let mut clock =
            ClockMonitor::start_at(utc, Some(Duration::from_secs(utc)), instant).unwrap();
        let zero = clock
            .sample_at(utc, Some(Duration::from_secs(utc)), instant)
            .unwrap();
        wallet.complete_sync(store.chain(), &zero, &zero).unwrap();
        assert_eq!(disk(&s, profile).1, literal(profile, "current-base"));
        Self {
            wallet,
            store,
            clock,
            scratch: s,
            instant,
            utc,
            profile,
        }
    }
    pub(crate) fn sample(&mut self, ns: u64) -> Sample {
        self.clock
            .sample_at(
                self.wallet.effect_floor().unwrap(),
                Some(Duration::from_secs(self.utc) + Duration::from_nanos(ns)),
                self.instant + Duration::from_nanos(ns),
            )
            .unwrap()
    }

    fn prepare_payment(
        &mut self,
        actor: &IntegrationSession,
        command: PrepareRequest,
        now: &Sample,
        entropy: &mut dyn Entropy,
    ) -> Result<PrepareAdmission> {
        self.wallet
            .prepare_start_with(actor, command, &self.store, now, entropy, ordinary_publish)
    }

    fn submit_payment(
        &mut self,
        actor: &IntegrationSession,
        command: OperationRequest,
        now: &Sample,
        entropy: &mut dyn Entropy,
    ) -> Result<[u8; 16]> {
        self.wallet
            .submit_intent_with(actor, command, &self.store, now, entropy, ordinary_publish)
    }

    fn cancel_payment(
        &mut self,
        actor: ReadSession<'_>,
        command: OperationRequest,
        now: &Sample,
        entropy: &mut dyn Entropy,
    ) -> Result<[u8; 16]> {
        self.wallet.cancel_with(
            actor,
            command,
            Some(&self.store),
            Some(now),
            entropy,
            ordinary_publish,
        )
    }

    fn expect(&self, stage: &str, sequence: u64) {
        let (h, p) = disk(&self.scratch, self.profile);
        assert_eq!(h.sequence, sequence);
        assert_eq!(p, literal(self.profile, stage));
    }
}
pub(crate) fn request(profile: Profile, case: &str) -> PrepareRequest {
    let rows = json::parse(
        include_bytes!("../../../tests/fixtures/payment-previews-v1.json"),
        Limits::SNAPSHOT,
    )
    .unwrap();
    let r = match &rows {
        Value::Object(a) => a.iter().find(|(k, _)| k == "cases").unwrap().1.clone(),
        _ => unreachable!(),
    };
    let Value::Array(rows) = r else {
        unreachable!()
    };
    let target = format!("{}-{case}", name(profile));
    let get = |v: &Value, k: &str| {
        let Value::Object(a) = v else { unreachable!() };
        a.iter().find(|(n, _)| n == k).unwrap().1.clone()
    };
    let r = rows
        .iter()
        .find(|r| get(r, "id") == Value::String(target.clone()))
        .unwrap();
    let Value::Object(p) = get(r, "preview") else {
        unreachable!()
    };
    let str_field = |k: &str| {
        let Value::String(s) = &p.iter().find(|(n, _)| n == k).unwrap().1 else {
            unreachable!()
        };
        s.clone()
    };
    PrepareRequest {
        wallet_id: std::array::from_fn(|i| 16 + i as u8),
        account_id: std::array::from_fn(|i| 32 + i as u8),
        profile,
        request_key: std::array::from_fn(|i| 0xd0 + i as u8),
        recipient_script: bytes(&str_field("recipient_script_hex"))
            .try_into()
            .unwrap(),
        amount_sat: str_field("amount_sat").parse().unwrap(),
        limits: Default::default(),
    }
}
fn before(_: &Directory, _: &[u8], _: bool) -> std::result::Result<(), PublishError> {
    Err(PublishError {
        error: io::Error::other("exposed fixture before publication"),
        uncertain: false,
    })
}
fn after(d: &Directory, b: &[u8], create: bool) -> std::result::Result<(), PublishError> {
    d.publish(b, create)?;
    Err(PublishError {
        error: io::Error::other("exposed fixture uncertain publication"),
        uncertain: true,
    })
}

#[test]
fn payment_planning_uses_selected_coinbase_ticks_at_equal_block_depth() {
    let f = Fixture::new(Profile::Chipnet);
    let mut state = f.wallet.authority().unwrap().state.clone();
    let mut graph = f.store.chain().clone();
    let parent = graph.selected_tip();
    let coin = state
        .scan
        .utxos
        .iter_mut()
        .find(|coin| coin.asset_kind == AssetKind::PlainBch)
        .unwrap();
    // Exercise payment selection with a hypothetical coinbase and nodes
    // already past header validation. Neither fixture is published.
    coin.coinbase = true;
    let outpoint = coin.outpoint;
    let descendants = coin.creation_point.height + 99 - parent.height;
    assert!((2..=99).contains(&descendants));

    for (branch, work) in [(1, 1), (2, 2)] {
        let mut tip = parent;
        for offset in 1..=descendants {
            let mut hash = [branch; 32];
            hash[..4].copy_from_slice(&offset.to_le_bytes());
            tip = graph.insert_chipnet_test_node(tip.hash, hash, work, branch == 2 && offset == 1);
        }
        assert_eq!(graph.selected_tip(), tip);
        let point = ChainPoint {
            height: tip.height,
            hash: tip.hash,
        };
        state.scan.selected_tip = point;
        state.scan.scan_tip = Some(point);
        state.scan.chipnet_activation_height = graph.selected_chipnet_activation_height();
        let eligible = available_coins(&state)
            .iter()
            .any(|coin| coin.previous_output == outpoint);
        assert_eq!(eligible, branch == 1);
    }
}

#[test]
fn both_profiles_durable_two_phase_preview_cancel_and_replay_match_literals() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let mut f = Fixture::new(profile);
        let first = f.sample(1_000_000_000);
        let session = agent(&mut f.wallet, &f.store, &first);
        let mut e = FixedEntropy::new();
        let cmd = request(profile, "change");
        let admission = f.prepare_payment(&session, cmd, &first, &mut e).unwrap();
        f.expect("preparing", 45);
        let PrepareAdmission::Planned(work) = admission else {
            panic!("new intention")
        };
        let now = f.sample(2_000_000_000);
        assert_eq!(
            f.wallet
                .finish_prepare_with(&session, work, &f.store, &now, &mut e, ordinary_publish)
                .unwrap(),
            OP
        );
        f.expect("prepared", 46);
        let before = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
        assert!(
            matches!(f.prepare_payment(&session, cmd, &now, &mut e).unwrap(),PrepareAdmission::Retained(id) if id==OP)
        );
        let changed = PrepareRequest {
            amount_sat: cmd.amount_sat + 1,
            ..cmd
        };
        assert!(matches!(
            f.prepare_payment(&session, changed, &now, &mut e),
            Err(Error::RequestConflict)
        ));
        assert_eq!(fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(), before);
        let own = owner(&mut f.wallet);
        let now = f.sample(3_000_000_000);
        let cancel = OperationRequest {
            wallet_id: cmd.wallet_id,
            operation_id: OP,
            request_key: std::array::from_fn(|i| 0xe0 + i as u8),
        };
        assert_eq!(
            f.cancel_payment(ReadSession::Owner(&own), cancel, &now, &mut e)
                .unwrap(),
            OP
        );
        f.expect("cancelled", 47);
        let before = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
        assert_eq!(
            f.wallet
                .cancel_with(
                    ReadSession::Owner(&own),
                    cancel,
                    Some(&f.store),
                    None,
                    &mut e,
                    ordinary_publish
                )
                .unwrap(),
            OP
        );
        assert_eq!(fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(), before);

        // A pre-upgrade no-effect receipt remains definitive after this
        // handler exists, including cold proof loss. The independent literal
        // installs historical metadata; successful prepare never creates it.
        let row = include_str!("../../../tests/fixtures/payment-retained-refusal-v1.tsv")
            .lines()
            .find(|r| {
                r.split('\t').next()
                    == Some(if profile == Profile::Mainnet {
                        "1"
                    } else {
                        "2"
                    })
            })
            .unwrap()
            .split('\t')
            .collect::<Vec<_>>();
        assert_eq!(&row[5..], &["unsupportedData", "requestConflict", "0"]);
        let binding = json::parse(&bytes(row[1]), Limits::SNAPSHOT).unwrap();
        let Value::Object(fields) = binding else {
            panic!("fixed binding object")
        };
        assert_eq!(
            fields.iter().find(|(k, _)| k == "result").unwrap().1,
            json::parse(
                br#"{"kind":"refused","code":"unsupportedData"}"#,
                Limits::SNAPSHOT
            )
            .unwrap()
        );
        let text = |key: &str| match &fields.iter().find(|(k, _)| k == key).unwrap().1 {
            Value::String(s) => s.as_str(),
            _ => panic!("fixed binding string"),
        };
        let retained = crate::authority::RequestBinding {
            principal_id: bytes(text("principal_id")).try_into().unwrap(),
            effect_tag: crate::authority::EffectTag::Prepare,
            request_key: bytes(text("request_key")).try_into().unwrap(),
            request_format: text("request_format").parse().unwrap(),
            canonical_payload: bytes(text("canonical_payload_hex")),
            payload_digest: bytes(text("payload_digest")).try_into().unwrap(),
            result: crate::authority::BindingResult::Refused {
                code: PublicErrorCode::UnsupportedData,
            },
        };
        assert_eq!(
            crate::authority::binding_digest(
                &cmd.wallet_id,
                &retained.principal_id,
                retained.effect_tag,
                &retained.request_key,
                retained.request_format,
                &bytes(row[3]),
            )
            .unwrap(),
            <[u8; 32]>::try_from(bytes(row[4])).unwrap()
        );
        let mut legacy = Fixture::new(profile);
        let at = legacy.sample(1_000_000_000);
        let mut authority = legacy.wallet.authority().unwrap().state.authority.clone();
        authority.request_bindings.push(retained);
        authority
            .request_bindings
            .sort_by_key(crate::authority::RequestBinding::namespace);
        let mut e = FixedEntropy::new();
        legacy
            .wallet
            .commit_authority_candidate(authority, Some(at.utc()), &mut e, ordinary_publish)
            .unwrap();
        legacy.wallet.lock();
        legacy
            .wallet
            .unlock_with(PASS, &mut e, ordinary_publish)
            .unwrap();
        assert!(legacy.wallet.authority().unwrap().proof.is_none());
        let now = legacy.sample(2_000_000_000);
        let session = agent(&mut legacy.wallet, &legacy.store, &now);
        let before = fs::read(legacy.scratch.0.join("w/wallet.oliv")).unwrap();
        assert!(matches!(
            legacy.prepare_payment(&session, cmd, &now, &mut e),
            Err(Error::RetainedRefusal(PublicErrorCode::UnsupportedData))
        ));
        let changed = PrepareRequest {
            amount_sat: row[2].parse().unwrap(),
            ..cmd
        };
        assert!(matches!(
            legacy.prepare_payment(&session, changed, &now, &mut e),
            Err(Error::RequestConflict)
        ));
        assert_eq!(
            fs::read(legacy.scratch.0.join("w/wallet.oliv")).unwrap(),
            before
        );
        let state = &legacy.wallet.authority().unwrap().state;
        assert_eq!(state.sequence, 45);
        assert_eq!(state.change_next, 0);
        assert_eq!(active_id(state), None);
        assert!(
            state
                .authority
                .operations
                .iter()
                .all(|r| r.operation_id != OP)
        );
    }
}

#[test]
fn prepublication_and_uncertain_failures_keep_identity_and_restart_safely() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let mut f = Fixture::new(profile);
        let now = f.sample(1_000_000_000);
        let session = agent(&mut f.wallet, &f.store, &now);
        let mut e = FixedEntropy::new();
        let cmd = request(profile, "change");
        let old = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
        assert!(matches!(
            f.wallet
                .prepare_start_with(&session, cmd, &f.store, &now, &mut e, before),
            Err(Error::Storage(_))
        ));
        assert_eq!(fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(), old);
        // A conservative failed publication may discard the ephemeral live proof.
        // The next independent fault scenario starts with a genuinely minted proof
        // in a new fixture, retaining the original literal phase sequences.
        drop(f);
        let mut f = Fixture::new(profile);
        let now = f.sample(1_000_000_000);
        let session = agent(&mut f.wallet, &f.store, &now);
        let mut e = FixedEntropy::new();
        let PrepareAdmission::Planned(work) =
            f.prepare_payment(&session, cmd, &now, &mut e).unwrap()
        else {
            panic!("new intention")
        };
        f.expect("preparing", 45);
        let before_bytes = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
        let now = f.sample(2_000_000_000);
        assert!(matches!(
            f.wallet
                .finish_prepare_with(&session, work, &f.store, &now, &mut e, before),
            Err(Error::Storage(_))
        ));
        assert_eq!(
            fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(),
            before_bytes
        );
        assert!(
            matches!(f.prepare_payment(&session, cmd, &now, &mut e).unwrap(),PrepareAdmission::Retained(id) if id==OP)
        );
        let own = owner(&mut f.wallet);
        let cancel = OperationRequest {
            wallet_id: cmd.wallet_id,
            operation_id: OP,
            request_key: [0xf1; 32],
        };
        assert!(matches!(
            f.wallet.cancel_with(
                ReadSession::Owner(&own),
                cancel,
                Some(&f.store),
                None,
                &mut e,
                after
            ),
            Err(Error::DurabilityUncertain(_))
        ));
        assert!(f.wallet.is_locked());
        assert!(matches!(
            f.wallet.receive(
                cmd.account_id,
                profile,
                [0xf2; 32],
                Clock::Healthy(now.utc())
            ),
            Err(Error::Locked) | Err(Error::DurabilityUncertain(_))
        ));
        reopen_and_replay(f, "preparing-cancelled", 46);
    }
}

fn reopen_and_replay(f: Fixture, expected: &str, sequence: u64) {
    let profile = f.profile;
    let Fixture {
        wallet,
        store,
        scratch,
        ..
    } = f;
    drop(wallet);
    let mut wallet = Wallet::open(&scratch.0.join("w"), profile).unwrap();
    assert!(wallet.is_locked());
    assert!(wallet.info().is_err());
    let mut entropy = FixedEntropy::new();
    entropy.nonce = 0xe7;
    wallet
        .unlock_with(PASS, &mut entropy, ordinary_publish)
        .unwrap();
    let (h, plain) = disk(&scratch, profile);
    assert_eq!(h.sequence, sequence);
    assert_eq!(plain, literal(profile, expected));
    assert!(wallet.authority().unwrap().proof.is_none());
    assert!(wallet.authority().unwrap().live_preparation.is_none());
    let floor = wallet.effect_floor().unwrap();
    let anchor = Instant::now();
    let mut clock =
        ClockMonitor::start_at(floor, Some(Duration::from_secs(floor)), anchor).unwrap();
    let now = clock
        .sample_at(floor, Some(Duration::from_secs(floor)), anchor)
        .unwrap();
    let session = agent(&mut wallet, &store, &now);
    let before = fs::read(scratch.0.join("w/wallet.oliv")).unwrap();
    assert!(
        matches!(wallet.prepare_start_with(&session,request(profile,"change"),&store,&now,&mut entropy,ordinary_publish).unwrap(),PrepareAdmission::Retained(id) if id==OP)
    );
    assert_eq!(
        fs::read(scratch.0.join("w/wallet.oliv")).unwrap(),
        before,
        "reopen never reruns plan or frees original request key"
    );
    assert!(active_id(&wallet.authority().unwrap().state).is_none());
}

#[test]
fn each_prepare_publication_uncertainty_reopens_locked_and_closes_original_operation() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        for stage in ["preparing", "prepared"] {
            let mut f = Fixture::new(profile);
            let first = f.sample(1_000_000_000);
            let session = agent(&mut f.wallet, &f.store, &first);
            let mut entropy = FixedEntropy::new();
            let command = request(profile, "change");
            if stage == "preparing" {
                assert!(matches!(
                    f.wallet.prepare_start_with(
                        &session,
                        command,
                        &f.store,
                        &first,
                        &mut entropy,
                        after
                    ),
                    Err(Error::DurabilityUncertain(_))
                ));
                assert!(f.wallet.is_locked());
                f.expect("preparing", 45);
                reopen_and_replay(f, "preparing-restart", 46);
            } else {
                let PrepareAdmission::Planned(work) = f
                    .prepare_payment(&session, command, &first, &mut entropy)
                    .unwrap()
                else {
                    panic!("new intention")
                };
                let now = f.sample(2_000_000_000);
                assert!(matches!(
                    f.wallet.finish_prepare_with(
                        &session,
                        work,
                        &f.store,
                        &now,
                        &mut entropy,
                        after
                    ),
                    Err(Error::DurabilityUncertain(_))
                ));
                assert!(f.wallet.is_locked());
                f.expect("prepared", 46);
                reopen_and_replay(f, "restart", 47);
            }
        }
    }
}

#[test]
fn failed_unlock_publication_keeps_locked_context_and_no_tentative_key_authority() {
    let profile = Profile::Mainnet;
    let (s, _store) = directory(profile, true);
    let mut wallet = Wallet::open(&s.0.join("w"), profile).unwrap();
    let own = owner(&mut wallet);
    let before_bytes = fs::read(s.0.join("w/wallet.oliv")).unwrap();
    assert!(matches!(
        wallet.unlock_with(PASS, &mut FixedEntropy::new(), before),
        Err(Error::Storage(_))
    ));
    assert!(wallet.is_locked());
    assert_eq!(fs::read(s.0.join("w/wallet.oliv")).unwrap(), before_bytes);
    assert!(auth::validate_owner_control(&wallet, &own, auth::OwnerControl::Status).is_ok());
    assert!(wallet.info().is_err());
}

#[test]
fn local_payment_intent_reopens_the_original_journal_and_keeps_owner_review() {
    use crate::{
        local_protocol::{Command, PaymentPolicy, PolicyRequest, mcp::IntentOrigin},
        wallet_state::hex,
    };

    let profile = Profile::Chipnet;
    // Archived chain and accepted clock isolate fixture spending authority from live peers.
    let mut fixture = Fixture::new(profile);
    let now = fixture.sample(1_000_000_000);
    let mut entropy = FixedEntropy::new();
    let owner = owner(&mut fixture.wallet);
    let mut command = request(profile, "no-change");
    let revision = fixture.wallet.authority().unwrap().state.policy_revision;
    fixture
        .wallet
        .runtime_effect(
            ReadSession::Owner(&owner),
            &Command::SetPaymentPolicy(PolicyRequest {
                wallet_id: command.wallet_id,
                request_key: [0x3e; 32],
                expected_policy_revision: revision,
                policy: PaymentPolicy::ApprovalRequired,
            }),
            Some(&fixture.store),
            Some(&now),
            &mut entropy,
        )
        .unwrap();

    // Use the archived first allocation to exercise the writer's local-mode
    // guards. The subprocess tests separately verify real enrollment and reservation.
    let state = &fixture.wallet.authority().unwrap().state;
    let allocation = state
        .allocations
        .iter()
        .find(|row| row.index == 0 && row.chain == DerivationChain::Receive)
        .unwrap();
    let binding = state
        .authority
        .find_binding_by_digest(&allocation.binding_digest)
        .unwrap();
    let BindingResult::Operation { operation_id } = binding.result else {
        panic!("first receive must have a retained operation");
    };
    let reserved = LocalReceive {
        operation: operation_id,
        request: binding.request_key,
        hash: cashaddr::hash160(&allocation.public_key),
    };
    let principal = binding.principal_id;
    fixture
        .wallet
        .configure_local_receive(reserved, principal)
        .unwrap();

    let origin = IntentOrigin::local([0x30; 32], command.request_key);
    let other = IntentOrigin::local([0x30; 32], [0x32; 32]);
    let mut prepared = Command::PreparePayment(command);
    origin.scope(&mut prepared);
    let Command::PreparePayment(scoped) = prepared else {
        unreachable!()
    };
    command = scoped;
    let client = agent(&mut fixture.wallet, &fixture.store, &now);
    let admission = fixture
        .wallet
        .runtime_prepare_start(&client, command, &fixture.store, &now, &mut entropy)
        .unwrap();
    let PrepareAdmission::Planned(work) = admission else {
        panic!("expected original quote");
    };
    let now = fixture.sample(2_000_000_000);
    let operation = fixture
        .wallet
        .runtime_prepare_finish(&client, work, &fixture.store, &now, &mut entropy)
        .unwrap();
    let journal = fixture.scratch.0.join("w/wallet.oliv");
    let original = fs::read(&journal).unwrap();

    let other_client = agent(&mut fixture.wallet, &fixture.store, &now);
    assert!(
        matches!(fixture.wallet.runtime_prepare_start(&other_client, command, &fixture.store, &now, &mut entropy), Ok(PrepareAdmission::Retained(id)) if id == operation)
    );
    let conflict = PrepareRequest {
        amount_sat: command.amount_sat + 1,
        ..command
    };
    assert!(matches!(
        fixture.wallet.runtime_prepare_start(
            &other_client,
            conflict,
            &fixture.store,
            &now,
            &mut entropy
        ),
        Err(Error::RequestConflict)
    ));

    let effect = OperationRequest {
        wallet_id: command.wallet_id,
        operation_id: operation,
        request_key: [0x3f; 32],
    };
    let mut wrong = Command::CancelOperation(effect);
    other.scope(&mut wrong);
    let Command::CancelOperation(wrong) = wrong else {
        unreachable!()
    };
    assert!(matches!(
        fixture.wallet.runtime_cancel(
            ReadSession::Integration(&other_client),
            wrong,
            Some(&fixture.store),
            Some(&now),
            &mut entropy
        ),
        Err(Error::AuthorityUnavailable)
    ));
    assert!(
        fs::read(&journal).unwrap() == original,
        "duplicate and rejected effects did not publish"
    );

    let mut submit = Command::SubmitPayment(effect);
    origin.scope(&mut submit);
    let Command::SubmitPayment(submit) = submit else {
        unreachable!()
    };
    assert_eq!(
        fixture
            .wallet
            .runtime_submit_intent(&other_client, submit, &fixture.store, &now, &mut entropy)
            .unwrap(),
        operation
    );
    assert!(
        fixture
            .wallet
            .runtime_sign_ready_start(&fixture.store, &now)
            .unwrap()
            .is_none()
    );
    let retained = fs::read(&journal).unwrap();
    assert!(retained != original);
    drop(fixture.wallet);
    fixture.wallet = Wallet::open(&fixture.scratch.0.join("w"), profile).unwrap();
    fixture
        .wallet
        .runtime_unlock(PASS, Some(fixture.store.chain()), &mut entropy)
        .unwrap();
    fixture
        .wallet
        .configure_local_receive(reserved, principal)
        .unwrap();
    let reopened = fs::read(&journal).unwrap();
    let now = fixture.sample(3_000_000_000);
    let replacement = agent(&mut fixture.wallet, &fixture.store, &now);
    let lookup = ReadRequest::GetOperation {
        wallet_id: command.wallet_id,
        selector: OperationSelector::ByRequest {
            effect_kind: EffectKind::SubmitPayment,
            request_key: submit.request_key,
        },
    };
    let session = ReadSession::Integration(&replacement);
    let barrier = fixture
        .wallet
        .runtime_read_begin(session, Some(&fixture.store), Some(&now), &mut entropy)
        .unwrap();
    let record = fixture
        .wallet
        .project_read(session, Some(&fixture.store), &barrier, &lookup)
        .unwrap()
        .into_data();
    let rendered = json::encode(&record, Limits::WIRE).unwrap();
    assert!(
        rendered
            .windows(32)
            .any(|value| value == hex(&operation).as_bytes())
    );
    assert_eq!(
        fixture
            .wallet
            .runtime_submit_intent(&replacement, submit, &fixture.store, &now, &mut entropy)
            .unwrap(),
        operation
    );
    assert!(
        fs::read(&journal).unwrap() == reopened,
        "durable reply recovery did not repeat submission"
    );
}

//! Actual payment owner/publisher over independent, permanently exposed inputs.
//! Canonical accepted samples qualify private policy only, never live funding.
use super::*;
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
pub(crate) fn bytes(s: &str) -> Vec<u8> {
    s.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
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
fn root_key(profile: Profile) -> [u8; 32] {
    let prefix = format!("{}-snapshot\t", name(profile));
    let r = include_str!("../../../tests/fixtures/custody-envelope-v1.tsv")
        .lines()
        .find(|s| s.starts_with(&prefix))
        .unwrap()
        .split('\t')
        .collect::<Vec<_>>();
    bytes(r[4]).try_into().unwrap()
}
fn key(header: &Header) -> [u8; 32] {
    let prk = crate::hkdf::hkdf_sha256_extract(&header.wallet_id, &root_key(header.profile));
    let mut info = b"olivine/custody/v1/snapshot\0".to_vec();
    info.extend(
        (if header.profile == Profile::Mainnet {
            1u32
        } else {
            2u32
        })
        .to_le_bytes(),
    );
    info.extend(header.recovery_generation);
    let mut key = [0; 32];
    crate::hkdf::hkdf_sha256_expand(&prk, &info, &mut key).unwrap();
    key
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
        let mut envelope = h.encode(plaintext.len()).unwrap().to_vec();
        envelope.extend(
            crate::chacha20poly1305::seal(&key(&h), &h.nonce, &envelope, &plaintext).unwrap(),
        );
        file(&w.join("wallet.oliv"), &envelope);
    }
    let (context, desc) = if profile == Profile::Mainnet {
        (
            include_str!("../../../tests/fixtures/mainnet-970882-970892.headers.hex"),
            include_str!("../../../tests/fixtures/mainnet-970893-970900.hex"),
        )
    } else {
        (
            include_str!("../../../tests/fixtures/chipnet-325617-325627.headers.hex"),
            include_str!("../../../tests/fixtures/chipnet-325628-325635.headers.hex"),
        )
    };
    let parse = |s: &str| {
        s.lines()
            .map(|l| bytes(l).try_into().unwrap())
            .collect::<Vec<[u8; 80]>>()
    };
    let mut store = ChainStore::create(&s.0.join("headers"), profile, &parse(context)).unwrap();
    store.replay_batch(&parse(desc)).unwrap();
    (s, store)
}
pub(crate) fn disk(s: &Scratch, profile: Profile) -> (Header, Vec<u8>) {
    let raw = fs::read(s.0.join("w/wallet.oliv")).unwrap();
    let h = Header::parse(&raw, profile, Kind::Snapshot).unwrap();
    let plain =
        crate::chacha20poly1305::open(&key(&h), &h.nonce, &raw[..128], &raw[128..]).unwrap();
    (h, plain)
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
        let admission = f
            .wallet
            .prepare_start_with(&session, cmd, &f.store, &first, &mut e, ordinary_publish)
            .unwrap();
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
            matches!(f.wallet.prepare_start_with(&session,cmd,&f.store,&now,&mut e,ordinary_publish).unwrap(),PrepareAdmission::Retained(id) if id==OP)
        );
        let changed = PrepareRequest {
            amount_sat: cmd.amount_sat + 1,
            ..cmd
        };
        assert!(matches!(
            f.wallet.prepare_start_with(
                &session,
                changed,
                &f.store,
                &now,
                &mut e,
                ordinary_publish
            ),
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
            f.wallet
                .cancel_with(
                    ReadSession::Owner(&own),
                    cancel,
                    Some(&f.store),
                    Some(&now),
                    &mut e,
                    ordinary_publish
                )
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
            legacy.wallet.prepare_start_with(
                &session,
                cmd,
                &legacy.store,
                &now,
                &mut e,
                ordinary_publish
            ),
            Err(Error::RetainedRefusal(PublicErrorCode::UnsupportedData))
        ));
        let changed = PrepareRequest {
            amount_sat: row[2].parse().unwrap(),
            ..cmd
        };
        assert!(matches!(
            legacy.wallet.prepare_start_with(
                &session,
                changed,
                &legacy.store,
                &now,
                &mut e,
                ordinary_publish
            ),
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
        let PrepareAdmission::Planned(work) = f
            .wallet
            .prepare_start_with(&session, cmd, &f.store, &now, &mut e, ordinary_publish)
            .unwrap()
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
            matches!(f.wallet.prepare_start_with(&session,cmd,&f.store,&now,&mut e,ordinary_publish).unwrap(),PrepareAdmission::Retained(id) if id==OP)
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
                    .wallet
                    .prepare_start_with(
                        &session,
                        command,
                        &f.store,
                        &first,
                        &mut entropy,
                        ordinary_publish,
                    )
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

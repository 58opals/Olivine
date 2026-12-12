//! Independent read/cursor/retained-sync acceptance using only exposed fixtures.
use super::*;
use crate::test_fixture::archived_wallet::{publish_snapshot, snapshot_header};
pub(super) use crate::test_fixture::{
    archived_wallet::{archived_store as store, checkpoint_store},
    trimmed_hex_pairs as bytes,
};
use crate::{json, runtime_clock::ClockMonitor, test_fixture::ScratchDirectory};
use std::{
    fs,
    path::Path,
    time::{Duration, Instant},
};
pub(super) const PASS: &[u8] = b"olivine synthetic passphrase";
pub(super) fn scratch_directory() -> ScratchDirectory {
    ScratchDirectory::new("olivine-read-sync-conformance")
}

pub(super) struct FixtureEntropy {
    pub(super) identity: u8,
    pub(super) key: u8,
    pub(super) nonce: u8,
}
impl FixtureEntropy {
    fn admit_read(
        &mut self,
        wallet: &mut Wallet,
        actor: ReadSession<'_>,
        store: Option<&ChainStore>,
        at: Option<&Sample>,
    ) -> Result<reads::ReadContext> {
        wallet.read_barrier_with(actor, store, at, self, ordinary_publish)
    }

    fn finish_read(
        &mut self,
        wallet: &mut Wallet,
        actor: ReadSession<'_>,
        store: Option<&ChainStore>,
        prior: (&reads::ReadContext, reads::ReadResponse),
        at: Option<&Sample>,
    ) -> Result<reads::ReadResponse> {
        wallet.finish_read_with(actor, store, prior, at, self, ordinary_publish)
    }

    #[track_caller]
    fn complete_scan(&mut self, wallet: &mut Wallet, store: &ChainStore, at: &Sample) {
        wallet
            .complete_sync_with(store.chain(), at, at, self, ordinary_publish)
            .unwrap();
    }

    pub(super) fn new() -> Self {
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

pub(super) fn auth_entropy() -> FixtureEntropy {
    FixtureEntropy {
        identity: 0xc0,
        key: 0x90,
        nonce: 0xd0,
    }
}

// A tiny independent client: field packing follows LocalProtocol, never the
// implementation's transcript/proof helper. The separate fixed vectors qualify HMAC.
pub(super) fn client_proof(challenge: &auth::Challenge, key: &[u8; 32]) -> [u8; 32] {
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
pub(super) fn owner_session(
    wallet: &mut Wallet,
    entropy: &mut FixtureEntropy,
) -> auth::OwnerSession {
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
pub(super) fn integration(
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

fn fixture(profile: Profile, partial: bool) -> (&'static [u8], Header, u64) {
    let data: &[u8] = match (profile, partial) {
        (Profile::Mainnet, false) => {
            include_bytes!("../../tests/fixtures/reads-mainnet-complete-plaintext-v1.json")
        }
        (Profile::Mainnet, true) => {
            include_bytes!("../../tests/fixtures/reads-mainnet-partial-plaintext-v1.json")
        }
        (Profile::Chipnet, false) => {
            include_bytes!("../../tests/fixtures/reads-chipnet-complete-plaintext-v1.json")
        }
        (Profile::Chipnet, true) => {
            include_bytes!("../../tests/fixtures/reads-chipnet-partial-plaintext-v1.json")
        }
    };
    let mut header = snapshot_header(profile);
    header.sequence = 42;
    header.plaintext_schema = 2;
    header.nonce = [0xc2; 24];
    let data = data.strip_suffix(b"\n").unwrap();
    let state =
        State::decode(data, &header).expect("independent coherent logical projection ledger");
    (data, header, state.last_effect)
}
pub(super) fn protected_fixture(path: &Path, profile: Profile, partial: bool) -> (Wallet, u64) {
    let (data, header, utc) = fixture(profile, partial);
    let key = Key::derive(PASS, &header.salt).unwrap();
    let sealed = key.seal(&header, data).unwrap();
    (open_protected_envelope(path, profile, &sealed), utc)
}

pub(super) fn open_locked_envelope(path: &Path, profile: Profile, sealed: &[u8]) -> Wallet {
    publish_snapshot(path, || sealed);
    Wallet::open(path, profile).unwrap()
}

fn open_protected_envelope(path: &Path, profile: Profile, sealed: &[u8]) -> Wallet {
    let mut wallet = open_locked_envelope(path, profile, sealed);
    wallet.unlock(PASS).unwrap();
    wallet
}

fn protected_receive_covered_fixture(path: &Path, profile: Profile) -> (Wallet, u64) {
    let name = if profile == Profile::Mainnet {
        "mainnet"
    } else {
        "chipnet"
    };
    let prefix = format!("{name}-schema3-input\t");
    let columns = include_str!("../../tests/fixtures/coverage-input-envelope-v1.tsv")
        .lines()
        .find(|line| line.starts_with(&prefix))
        .unwrap()
        .split('\t')
        .collect::<Vec<_>>();
    assert_eq!(columns.len(), 13);
    let sealed = bytes(columns[11]);
    let mut header = Header::parse(&sealed, profile, Kind::Snapshot).unwrap();
    assert_eq!(header.plaintext_schema, 3);
    assert_eq!(header.sequence, 43);
    // Conditional controller premise: the wider receive range was already
    // scanned. The frozen schema3 vector stays unchanged, and this synthetic
    // schema4 input is not evidence of historical funding or actual backfill.
    let mut state = State::decode(&bytes(columns[10]), &header).unwrap();
    state.receive_watch_next = Some(64);
    header.plaintext_schema = 4;
    header.nonce = [0xe4; 24];
    let plain = state.encode().unwrap();
    State::decode(&plain, &header).unwrap();
    let sealed = Key::derive(PASS, &header.salt)
        .unwrap()
        .seal(&header, &plain)
        .unwrap();
    let (_, _, utc) = fixture(profile, false);
    let wallet = open_protected_envelope(path, profile, &sealed);
    let state = &wallet.authority().unwrap().state;
    assert_eq!(state.last_effect, utc);
    assert_eq!(state.change_watch_next, Some(64));
    assert_eq!(state.receive_watch_next, Some(64));
    assert!(state.scan.complete());
    (wallet, utc)
}
pub(super) fn monitor(utc: u64) -> (ClockMonitor, Instant) {
    let start = Instant::now();
    (
        ClockMonitor::start_at(utc, Some(Duration::from_secs(utc)), start).unwrap(),
        start,
    )
}
pub(super) fn sample(
    clock: &mut ClockMonitor,
    start: Instant,
    utc: u64,
    elapsed: u64,
    floor: u64,
) -> Sample {
    clock
        .sample_at(
            floor,
            Some(Duration::from_secs(utc) + Duration::from_nanos(elapsed)),
            start + Duration::from_nanos(elapsed),
        )
        .unwrap()
}
pub(super) fn scope(wallet: &Wallet) -> ([u8; 16], [u8; 16]) {
    let s = &wallet.authority().unwrap().state;
    (s.wallet_id, s.account)
}
fn cursor(
    wallet: [u8; 16],
    account: [u8; 16],
    collection: u8,
    sequence: u64,
    offset: u32,
) -> String {
    // Independent M0 byte packing, not the production cursor encoder.
    let mut data = wallet.to_vec();
    data.extend_from_slice(&account);
    data.push(collection);
    data.extend_from_slice(&sequence.to_le_bytes());
    data.extend_from_slice(&offset.to_le_bytes());
    wallet_state::hex(&data)
}
fn request(wallet: &Wallet, method: &str, offset: &str, sequence: u64) -> ReadRequest {
    let (w, a) = scope(wallet);
    let c = |collection| {
        if offset == "-" || offset == "0" {
            None
        } else {
            Some(cursor(w, a, collection, sequence, offset.parse().unwrap()))
        }
    };
    match method {
        "list_wallets" => ReadRequest::ListWallets,
        "list_accounts" => ReadRequest::ListAccounts { wallet_id: w },
        "get_balance" => ReadRequest::GetBalance {
            wallet_id: w,
            account_id: a,
        },
        "get_sync_status" => ReadRequest::GetSyncStatus {
            wallet_id: w,
            account_id: a,
        },
        "list_transactions" => ReadRequest::ListTransactions {
            wallet_id: w,
            account_id: a,
            cursor: c(1),
        },
        "list_utxos" => ReadRequest::ListUtxos {
            wallet_id: w,
            account_id: a,
            cursor: c(2),
        },
        _ => panic!("unknown fixed request"),
    }
}
#[test]
fn both_network_exact_read_json_preserves_null_subsets_pages_and_final_freshness() {
    let mut checked = 0;
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        for partial in [false, true] {
            let scratch = scratch_directory();
            let path = scratch.path("wallet");
            let (mut wallet, utc) = protected_fixture(&path, profile, partial);
            let store = store(&scratch.path("headers"), profile);
            let mut ae = auth_entropy();
            let (mut clock, start) = monitor(utc);
            let initial = sample(&mut clock, start, utc, 0, utc);
            let session = integration(
                &mut wallet,
                &store,
                [0x11; 16],
                2,
                &std::array::from_fn(|i| 0xe0 + i as u8),
                &initial,
                &mut ae,
            );
            let mut entropy = FixtureEntropy::new();
            for phase in if partial {
                vec!["partial"]
            } else {
                vec!["stale", "current", "expired"]
            } {
                let at = if phase == "current" {
                    entropy.complete_scan(&mut wallet, &store, &initial);
                    initial.clone()
                } else if phase == "expired" {
                    sample(&mut clock, start, utc, 61_000_000_000, utc)
                } else {
                    initial.clone()
                };
                let rs = ReadSession::Integration(&session);
                let context = entropy
                    .admit_read(&mut wallet, rs, Some(&store), Some(&at))
                    .unwrap();
                let before = wallet.current_bytes().unwrap();
                for line in include_str!("../../tests/fixtures/reads-public-json-v1.tsv")
                    .lines()
                    .skip(1)
                {
                    let c: Vec<_> = line.split('\t').collect();
                    if c[1].parse::<u32>().unwrap() != custody::network(profile) || c[2] != phase {
                        continue;
                    }
                    let request = request(
                        &wallet,
                        c[3],
                        c[4],
                        if phase == "current" || phase == "expired" {
                            43
                        } else {
                            42
                        },
                    );
                    let response = wallet
                        .project_read(rs, Some(&store), &context, &request)
                        .unwrap();
                    let expected = format!("{{\"ok\":true,\"data\":{}}}", c[5]);
                    assert_eq!(response.to_json().unwrap(), expected.as_bytes(), "{}", c[0]);
                    assert_eq!(wallet.current_bytes().unwrap(), before, "pure{}", c[0]);
                    let response = entropy
                        .finish_read(
                            &mut wallet,
                            rs,
                            Some(&store),
                            (&context, response),
                            Some(&at),
                        )
                        .unwrap();
                    assert_eq!(
                        response.to_json().unwrap(),
                        expected.as_bytes(),
                        "final{}",
                        c[0]
                    );
                    checked += 1;
                }
            }
        }
    }
    assert_eq!(checked, 80);
}

pub(super) fn protected_extra(path: &Path, profile: Profile, variant: &str) -> (Wallet, u64) {
    let (_, header, utc) = fixture(profile, false);
    let data: &[u8] = match (profile, variant) {
        (Profile::Mainnet, "zero") => {
            include_bytes!("../../tests/fixtures/reads-mainnet-zero-plaintext-v1.json")
        }
        (Profile::Chipnet, "zero") => {
            include_bytes!("../../tests/fixtures/reads-chipnet-zero-plaintext-v1.json")
        }
        (Profile::Mainnet, "refused") => {
            include_bytes!("../../tests/fixtures/reads-mainnet-refused-plaintext-v1.json")
        }
        (Profile::Chipnet, "refused") => {
            include_bytes!("../../tests/fixtures/reads-chipnet-refused-plaintext-v1.json")
        }
        _ => panic!("unknown independent extra fixture"),
    };
    let data = data.strip_suffix(b"\n").unwrap();
    State::decode(data, &header).unwrap();
    let key = Key::derive(PASS, &header.salt).unwrap();
    publish_snapshot(path, || key.seal(&header, data).unwrap());
    let mut wallet = Wallet::open(path, profile).unwrap();
    wallet.unlock(PASS).unwrap();
    (wallet, utc)
}
#[test]
fn current_zero_is_known_zero_and_empty_pages_are_not_unknown() {
    let mut count = 0;
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let scratch = scratch_directory();
        let (mut wallet, utc) = protected_extra(&scratch.path("wallet"), profile, "zero");
        let store = store(&scratch.path("headers"), profile);
        let (mut clock, start) = monitor(utc);
        let at = sample(&mut clock, start, utc, 0, utc);
        let mut ae = auth_entropy();
        let session = integration(
            &mut wallet,
            &store,
            [0x11; 16],
            2,
            &std::array::from_fn(|i| 0xe0 + i as u8),
            &at,
            &mut ae,
        );
        let mut entropy = FixtureEntropy::new();
        entropy.complete_scan(&mut wallet, &store, &at);
        let actor = ReadSession::Integration(&session);
        let context = entropy
            .admit_read(&mut wallet, actor, Some(&store), Some(&at))
            .unwrap();
        for line in include_str!("../../tests/fixtures/reads-zero-json-v1.tsv")
            .lines()
            .skip(1)
        {
            let c: Vec<_> = line.split('\t').collect();
            if c[0].parse::<u32>().unwrap() != custody::network(profile) {
                continue;
            }
            let response = wallet
                .project_read(
                    actor,
                    Some(&store),
                    &context,
                    &request(&wallet, c[1], "-", 43),
                )
                .unwrap();
            assert_eq!(
                response.to_json().unwrap(),
                format!("{{\"ok\":true,\"data\":{}}}", c[2]).as_bytes()
            );
            count += 1;
        }
    }
    assert_eq!(count, 8);
}
#[test]
fn exact_operations_keep_origin_scope_and_all_five_refused_selectors() {
    let mut cases = 0;
    let mut refusals = 0;
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let scratch = scratch_directory();
        let (mut wallet, utc) = protected_fixture(&scratch.path("wallet"), profile, false);
        let store = store(&scratch.path("headers"), profile);
        let (mut clock, start) = monitor(utc);
        let at = sample(&mut clock, start, utc, 0, utc);
        let mut ae = auth_entropy();
        let owner = owner_session(&mut wallet, &mut ae);
        let a = integration(
            &mut wallet,
            &store,
            [0x11; 16],
            2,
            &std::array::from_fn(|i| 0xe0 + i as u8),
            &at,
            &mut ae,
        );
        let mut entropy = FixtureEntropy::new();
        let (w, _) = scope(&wallet);
        for line in include_str!("../../tests/fixtures/reads-operations-v1.tsv")
            .lines()
            .skip(1)
        {
            let c: Vec<_> = line.split('\t').collect();
            if c[0].parse::<u32>().unwrap() != custody::network(profile) {
                continue;
            }
            let actor = if c[1] == "owner" {
                ReadSession::Owner(&owner)
            } else {
                ReadSession::Integration(&a)
            };
            let context = entropy
                .admit_read(&mut wallet, actor, Some(&store), Some(&at))
                .unwrap();
            let id = wallet_state::unhex(c[2]).unwrap();
            let by_id = ReadRequest::GetOperation {
                wallet_id: w,
                selector: OperationSelector::ById(id),
            };
            let expected = format!("{{\"ok\":true,\"data\":{}}}", c[5]);
            assert_eq!(
                wallet
                    .project_read(actor, Some(&store), &context, &by_id)
                    .unwrap()
                    .to_json()
                    .unwrap(),
                expected.as_bytes()
            );
            let origin = wallet
                .authority()
                .unwrap()
                .state
                .authority
                .operations
                .iter()
                .find(|row| row.operation_id == id)
                .unwrap()
                .origin_principal_id;
            if c[1] != "owner" || origin == [0; 16] {
                let by_key = ReadRequest::GetOperation {
                    wallet_id: w,
                    selector: OperationSelector::ByRequest {
                        effect_kind: EffectKind::try_from(c[3]).unwrap(),
                        request_key: wallet_state::unhex(c[4]).unwrap(),
                    },
                };
                assert_eq!(
                    wallet
                        .project_read(actor, Some(&store), &context, &by_key)
                        .unwrap()
                        .to_json()
                        .unwrap(),
                    expected.as_bytes()
                );
            }
            cases += 1;
        }
        let context = wallet
            .read_barrier_with(
                ReadSession::Integration(&a),
                Some(&store),
                Some(&at),
                &mut entropy,
                ordinary_publish,
            )
            .unwrap();
        for id in [
            std::array::from_fn(|i| 0x70 + i as u8),
            [0x85; 16],
            [0x99; 16],
        ] {
            assert!(matches!(
                wallet.project_read(
                    ReadSession::Integration(&a),
                    Some(&store),
                    &context,
                    &ReadRequest::GetOperation {
                        wallet_id: w,
                        selector: OperationSelector::ById(id)
                    }
                ),
                Err(Error::AuthorityUnavailable)
            ));
        }
        let context = wallet
            .read_barrier_with(
                ReadSession::Owner(&owner),
                Some(&store),
                None,
                &mut entropy,
                ordinary_publish,
            )
            .unwrap();
        assert!(matches!(
            wallet.project_read(
                ReadSession::Owner(&owner),
                Some(&store),
                &context,
                &ReadRequest::GetOperation {
                    wallet_id: w,
                    selector: OperationSelector::ByRequest {
                        effect_kind: EffectKind::CreateReceiveRequest,
                        request_key: [0x82; 32]
                    }
                }
            ),
            Err(Error::AuthorityUnavailable)
        ));
        assert!(matches!(
            wallet.project_read(
                ReadSession::Owner(&owner),
                Some(&store),
                &context,
                &ReadRequest::GetOperation {
                    wallet_id: w,
                    selector: OperationSelector::ByRequest {
                        effect_kind: EffectKind::CreateReceiveRequest,
                        request_key: [0x95; 32]
                    }
                }
            ),
            Err(Error::RetainedRefusal(RefusalCode::AllocationExhausted))
        ));
        let (mut wallet, utc) = protected_extra(&scratch.path("tombstones"), profile, "refused");
        let (mut clock, start) = monitor(utc);
        let at = sample(&mut clock, start, utc, 0, utc);
        let owner = owner_session(&mut wallet, &mut ae);
        let c_session = integration(
            &mut wallet,
            &store,
            [0x33; 16],
            1,
            &[0x44; 32],
            &at,
            &mut ae,
        );
        for line in include_str!("../../tests/fixtures/reads-refused-lookups-v1.tsv")
            .lines()
            .skip(1)
        {
            let c: Vec<_> = line.split('\t').collect();
            if c[0].parse::<u32>().unwrap() != custody::network(profile) {
                continue;
            }
            let actor = if c[1] == "owner" {
                ReadSession::Owner(&owner)
            } else {
                ReadSession::Integration(&c_session)
            };
            let context = entropy
                .admit_read(&mut wallet, actor, Some(&store), Some(&at))
                .unwrap();
            let req = ReadRequest::GetOperation {
                wallet_id: w,
                selector: OperationSelector::ByRequest {
                    effect_kind: EffectKind::try_from(c[2]).unwrap(),
                    request_key: wallet_state::unhex(c[3]).unwrap(),
                },
            };
            assert!(matches!(
                wallet.project_read(actor, Some(&store), &context, &req),
                Err(Error::RetainedRefusal(
                    RefusalCode::AuthorizationInvalidated
                ))
            ));
            refusals += 1;
        }
        let actor = ReadSession::Integration(&c_session);
        let context = entropy
            .admit_read(&mut wallet, actor, Some(&store), Some(&at))
            .unwrap();
        for effect_kind in [
            EffectKind::PreparePayment,
            EffectKind::SubmitPayment,
            EffectKind::CancelOperation,
        ] {
            let result = wallet.project_read(
                actor,
                Some(&store),
                &context,
                &ReadRequest::GetOperation {
                    wallet_id: w,
                    selector: OperationSelector::ByRequest {
                        effect_kind,
                        request_key: [0xff; 32],
                    },
                },
            );
            // Implemented effect selectors report unknown keys as unavailable.
            // Historical retained refusals above keep their original results.
            assert!(matches!(result, Err(Error::AuthorityUnavailable)));
        }
        for invalid in [
            "receive",
            "synchronize",
            "payment",
            "1",
            "SYNCHRONIZE_ACCOUNT",
        ] {
            assert!(matches!(
                EffectKind::try_from(invalid),
                Err(Error::InvalidArguments)
            ));
        }
    }
    assert_eq!(cases, 22);
    assert_eq!(refusals, 20);
}
#[test]
fn final_read_reprojects_age_and_rejects_metadata_or_authority_changes() {
    let scratch = scratch_directory();
    let path = scratch.path("wallet");
    let (mut wallet, utc) = protected_fixture(&path, Profile::Mainnet, false);
    let store = store(&scratch.path("headers"), Profile::Mainnet);
    let (mut clock, start) = monitor(utc);
    let initial = sample(&mut clock, start, utc, 0, utc);
    let mut ae = auth_entropy();
    let owner = owner_session(&mut wallet, &mut ae);
    let a = integration(
        &mut wallet,
        &store,
        [0x11; 16],
        2,
        &std::array::from_fn(|i| 0xe0 + i as u8),
        &initial,
        &mut ae,
    );
    let mut entropy = FixtureEntropy::new();
    entropy.complete_scan(&mut wallet, &store, &initial);
    let actor = ReadSession::Integration(&a);
    let at60 = sample(&mut clock, start, utc, 60_000_000_000, utc);
    let context = entropy
        .admit_read(&mut wallet, actor, Some(&store), Some(&at60))
        .unwrap();
    let balance = request(&wallet, "get_balance", "-", 43);
    let response = wallet
        .project_read(actor, Some(&store), &context, &balance)
        .unwrap();
    let expired = sample(&mut clock, start, utc, 60_000_000_001, utc);
    let response = entropy
        .finish_read(
            &mut wallet,
            actor,
            Some(&store),
            (&context, response),
            Some(&expired),
        )
        .unwrap();
    let row = include_str!("../../tests/fixtures/reads-public-json-v1.tsv")
        .lines()
        .find(|line| line.starts_with("mainnet-expired-get_balance\t"))
        .unwrap();
    let c: Vec<_> = row.split('\t').collect();
    assert_eq!(
        response.to_json().unwrap(),
        format!("{{\"ok\":true,\"data\":{}}}", c[5]).as_bytes()
    );
    let context = entropy
        .admit_read(&mut wallet, actor, Some(&store), Some(&expired))
        .unwrap();
    let response = wallet
        .project_read(actor, Some(&store), &context, &balance)
        .unwrap();
    let (w, account) = scope(&wallet);
    let old_cursor = cursor(w, account, 2, 43, 40);
    let original_obs = wallet
        .authority()
        .unwrap()
        .proof
        .as_ref()
        .unwrap()
        .observation();
    wallet
        .revoke_integration_with(
            &owner,
            Revocation {
                wallet_id: w,
                request_key: [0x90; 32],
                integration_id: [0x22; 16],
            },
            Some(&expired),
            &mut entropy,
            ordinary_publish,
        )
        .unwrap();
    assert_eq!(
        wallet
            .authority()
            .unwrap()
            .proof
            .as_ref()
            .unwrap()
            .observation(),
        original_obs
    );
    assert!(matches!(
        entropy.finish_read(
            &mut wallet,
            actor,
            Some(&store),
            (&context, response),
            Some(&expired)
        ),
        Err(Error::StaleState)
    ));
    let fresh = entropy
        .admit_read(&mut wallet, actor, Some(&store), Some(&expired))
        .unwrap();
    assert!(matches!(
        wallet.project_read(
            actor,
            Some(&store),
            &fresh,
            &ReadRequest::ListUtxos {
                wallet_id: w,
                account_id: account,
                cursor: Some(old_cursor)
            }
        ),
        Err(Error::StaleCursor)
    ));
    let data_before = wallet.current_bytes().unwrap();
    let header_path = scratch.path("headers");
    let header_before = fs::read(&header_path).unwrap();
    let mut changed = header_before.clone();
    *changed.last_mut().unwrap() ^= 1;
    fs::write(&header_path, &changed).unwrap();
    let own = ReadSession::Owner(&owner);
    let context = entropy
        .admit_read(&mut wallet, own, Some(&store), None)
        .unwrap();
    assert!(
        wallet
            .project_read(
                own,
                Some(&store),
                &context,
                &ReadRequest::ListIntegrations { wallet_id: w }
            )
            .is_ok()
    );
    assert!(
        wallet
            .project_read(
                own,
                Some(&store),
                &context,
                &ReadRequest::GetRecoveryStatus { wallet_id: w }
            )
            .is_ok()
    );
    assert!(
        wallet
            .project_read(
                own,
                Some(&store),
                &context,
                &ReadRequest::GetOperation {
                    wallet_id: w,
                    selector: OperationSelector::ById([0x83; 16])
                }
            )
            .is_ok()
    );
    assert!(
        wallet
            .project_read(own, Some(&store), &context, &balance)
            .is_err()
    );
    assert_eq!(wallet.current_bytes().unwrap(), data_before);
    assert_eq!(fs::read(&header_path).unwrap(), changed);
    fs::write(&header_path, header_before).unwrap();
    store.verify_current().unwrap();
    let context = entropy
        .admit_read(&mut wallet, actor, Some(&store), Some(&expired))
        .unwrap();
    let response = wallet
        .project_read(actor, Some(&store), &context, &balance)
        .unwrap();
    wallet
        .revoke_integration_with(
            &owner,
            Revocation {
                wallet_id: w,
                request_key: [0x91; 32],
                integration_id: [0x11; 16],
            },
            Some(&expired),
            &mut entropy,
            ordinary_publish,
        )
        .unwrap();
    assert!(matches!(
        entropy.finish_read(
            &mut wallet,
            actor,
            Some(&store),
            (&context, response),
            Some(&expired)
        ),
        Err(Error::AuthorityUnavailable)
    ));
}

#[test]
fn effect_only_grants_can_lookup_their_own_receipts_without_read_capability() {
    let mut checked = 0;
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let scratch = scratch_directory();
        let (mut wallet, utc) = protected_fixture(&scratch.path("wallet"), profile, false);
        let store = store(&scratch.path("headers"), profile);
        let (mut clock, start) = monitor(utc);
        let at = sample(&mut clock, start, utc, 0, utc);
        let mut ae = auth_entropy();
        let owner = owner_session(&mut wallet, &mut ae);
        let mut entropy = FixtureEntropy::new();
        let (w, account) = scope(&wallet);
        let enroll = Enrollment {
            wallet_id: w,
            account_id: account,
            profile,
            request_key: [0x61; 32],
            capabilities: 2,
            expires_at: None,
        };
        let issue = wallet
            .enroll_integration_with(&owner, enroll, Some(&at), &mut entropy, ordinary_publish)
            .unwrap();
        let issue = wallet.final_issue(&owner, issue, Some(&at)).unwrap();
        assert_eq!(issue.integration_id, [0x33; 16]);
        let sync_only = integration(
            &mut wallet,
            &store,
            [0x33; 16],
            1,
            &[0x44; 32],
            &at,
            &mut ae,
        );
        let mut se = FixtureEntropy {
            identity: 0x40,
            key: 0x80,
            nonce: 0x70,
        };
        let queued = wallet
            .synchronize_authenticated_with(
                &sync_only,
                SynchronizeRequest {
                    wallet_id: w,
                    account_id: account,
                    profile,
                    request_key: [0x70; 32],
                },
                &store,
                &at,
                &mut se,
                ordinary_publish,
            )
            .unwrap();
        assert_eq!(queued.operation_id, [0x40; 16]);
        let actor = ReadSession::Integration(&sync_only);
        let context = entropy
            .admit_read(&mut wallet, actor, Some(&store), Some(&at))
            .unwrap();
        assert!(matches!(
            wallet.project_read(
                actor,
                Some(&store),
                &context,
                &ReadRequest::GetBalance {
                    wallet_id: w,
                    account_id: account
                }
            ),
            Err(Error::AuthorityUnavailable)
        ));
        let expected = include_str!("../../tests/fixtures/reads-effect-only-operations-v1.tsv")
            .lines()
            .skip(1)
            .find(|line| line.starts_with(&format!("{}\tsync-only\t", custody::network(profile))))
            .unwrap()
            .split('\t')
            .nth(2)
            .unwrap();
        for selector in [
            OperationSelector::ById([0x40; 16]),
            OperationSelector::ByRequest {
                effect_kind: EffectKind::SynchronizeAccount,
                request_key: [0x70; 32],
            },
        ] {
            assert_eq!(
                wallet
                    .project_read(
                        actor,
                        Some(&store),
                        &context,
                        &ReadRequest::GetOperation {
                            wallet_id: w,
                            selector
                        }
                    )
                    .unwrap()
                    .to_json()
                    .unwrap(),
                format!("{{\"ok\":true,\"data\":{expected}}}").as_bytes()
            );
        }
        checked += 1;
        let issue = wallet
            .enroll_integration_with(
                &owner,
                Enrollment {
                    request_key: [0x62; 32],
                    capabilities: 4,
                    ..enroll
                },
                Some(&at),
                &mut entropy,
                ordinary_publish,
            )
            .unwrap();
        let issue = wallet.final_issue(&owner, issue, Some(&at)).unwrap();
        assert_eq!(issue.integration_id, [0x34; 16]);
        let receive_only = integration(
            &mut wallet,
            &store,
            [0x34; 16],
            1,
            &[0x45; 32],
            &at,
            &mut ae,
        );
        let mut re = FixtureEntropy {
            identity: 0x50,
            key: 0x80,
            nonce: 0x80,
        };
        let received = wallet
            .receive_authenticated_with(
                &receive_only,
                ReceiveRequest {
                    wallet_id: w,
                    account_id: account,
                    profile,
                    request_key: [0x71; 32],
                },
                &store,
                &at,
                &mut re,
                ordinary_publish,
            )
            .unwrap();
        wallet
            .finish_receive_disclosure(&receive_only, &store, &at, &mut re, ordinary_publish)
            .unwrap();
        assert_eq!(received.operation_id, [0x51; 16]);
        let actor = ReadSession::Integration(&receive_only);
        let context = entropy
            .admit_read(&mut wallet, actor, Some(&store), Some(&at))
            .unwrap();
        assert!(matches!(
            wallet.project_read(
                actor,
                Some(&store),
                &context,
                &ReadRequest::GetSyncStatus {
                    wallet_id: w,
                    account_id: account
                }
            ),
            Err(Error::AuthorityUnavailable)
        ));
        let expected = include_str!("../../tests/fixtures/reads-effect-only-operations-v1.tsv")
            .lines()
            .skip(1)
            .find(|line| {
                line.starts_with(&format!("{}\treceive-only\t", custody::network(profile)))
            })
            .unwrap()
            .split('\t')
            .nth(2)
            .unwrap();
        for selector in [
            OperationSelector::ById([0x51; 16]),
            OperationSelector::ByRequest {
                effect_kind: EffectKind::CreateReceiveRequest,
                request_key: [0x71; 32],
            },
        ] {
            assert_eq!(
                wallet
                    .project_read(
                        actor,
                        Some(&store),
                        &context,
                        &ReadRequest::GetOperation {
                            wallet_id: w,
                            selector
                        }
                    )
                    .unwrap()
                    .to_json()
                    .unwrap(),
                format!("{{\"ok\":true,\"data\":{expected}}}").as_bytes()
            );
        }
        // A live writer must recheck the owner’s decision after a read was
        // prepared. The address journal itself remains intact.
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        let allowed = Arc::new(AtomicBool::new(true));
        let check = Arc::clone(&allowed);
        wallet.set_receive_publication(move || check.load(Ordering::Acquire));
        let journal = wallet.info().unwrap();
        allowed.store(false, Ordering::Release);
        for request in [
            ReadRequest::GetOperation {
                wallet_id: w,
                selector: OperationSelector::ById(received.operation_id),
            },
            ReadRequest::GetOperation {
                wallet_id: w,
                selector: OperationSelector::ByRequest {
                    effect_kind: EffectKind::CreateReceiveRequest,
                    request_key: [0x71; 32],
                },
            },
            ReadRequest::FundingAddress {
                wallet_id: w,
                account_id: account,
                operation_id: received.operation_id,
            },
        ] {
            assert!(matches!(
                wallet.project_read(actor, Some(&store), &context, &request),
                Err(Error::AuthorityUnavailable)
            ));
            assert!(matches!(
                wallet.runtime_read_time(Some(&store), &context, &request, Some(&at)),
                Err(Error::AuthorityUnavailable)
            ));
        }
        for request_key in [[0x71; 32], [0x72; 32]] {
            assert!(matches!(
                wallet.receive_authenticated_with(
                    &receive_only,
                    ReceiveRequest {
                        wallet_id: w,
                        account_id: account,
                        profile,
                        request_key
                    },
                    &store,
                    &at,
                    &mut re,
                    ordinary_publish,
                ),
                Err(Error::AuthorityUnavailable)
            ));
        }
        assert_eq!(wallet.info().unwrap(), journal);
        #[cfg(target_os = "macos")]
        if profile == Profile::Mainnet {
            allowed.store(true, Ordering::Release);
            wallet.require_local_funding(|_| false);
            let context = entropy
                .admit_read(&mut wallet, actor, Some(&store), Some(&at))
                .unwrap();
            for selector in [
                OperationSelector::ById(received.operation_id),
                OperationSelector::ByRequest {
                    effect_kind: EffectKind::CreateReceiveRequest,
                    request_key: [0x71; 32],
                },
            ] {
                assert!(matches!(
                    wallet.project_read(
                        actor,
                        Some(&store),
                        &context,
                        &ReadRequest::GetOperation {
                            wallet_id: w,
                            selector
                        },
                    ),
                    Err(Error::StaleState)
                ));
            }
            let hidden = wallet
                .project_read(
                    actor,
                    Some(&store),
                    &context,
                    &ReadRequest::FundingAddress {
                        wallet_id: w,
                        account_id: account,
                        operation_id: received.operation_id,
                    },
                )
                .unwrap()
                .to_json()
                .unwrap();
            let hidden = std::str::from_utf8(&hidden).unwrap();
            assert!(hidden.contains("\"reason\":\"firstFundingPending\""));
            assert!(!hidden.contains("\"address\":"));
            assert!(matches!(
                wallet.receive_authenticated_with(
                    &receive_only,
                    ReceiveRequest {
                        wallet_id: w,
                        account_id: account,
                        profile,
                        request_key: [0x71; 32],
                    },
                    &store,
                    &at,
                    &mut re,
                    ordinary_publish,
                ),
                Err(Error::StaleState)
            ));
            assert_eq!(wallet.info().unwrap(), journal);
        }
        checked += 1;
    }
    assert_eq!(checked, 4);
}

fn wire_row(data: &'static str, id: &str, column: usize) -> Vec<u8> {
    let row = data
        .lines()
        .filter(|l| !l.starts_with('#'))
        .find(|l| l.split('\t').next() == Some(id))
        .unwrap();
    bytes(row.split('\t').nth(column).unwrap())
}
fn receive_frame(stream: &mut std::net::TcpStream, profile: Profile) -> Vec<u8> {
    use std::io::Read;
    let mut header = [0; 24];
    stream.read_exact(&mut header).unwrap();
    let magic = if profile == Profile::Mainnet {
        [0xe3, 0xe1, 0xf3, 0xe8]
    } else {
        [0xe2, 0xb7, 0xda, 0xaf]
    };
    assert_eq!(header[..4], magic);
    let n = u32::from_le_bytes(header[16..20].try_into().unwrap()) as usize;
    assert!(n <= 4096);
    let mut frame = header.to_vec();
    frame.resize(24 + n, 0);
    stream.read_exact(&mut frame[24..]).unwrap();
    assert_eq!(frame[20..24], crate::hash::sha256d(&frame[24..])[..4]);
    frame
}
type HeldPeer = (
    std::net::SocketAddr,
    std::sync::mpsc::Receiver<()>,
    std::sync::mpsc::Sender<()>,
    std::thread::JoinHandle<()>,
);
fn held_peer(profile: Profile) -> HeldPeer {
    use std::{
        io::Write,
        net::{Ipv4Addr, TcpListener},
        sync::mpsc,
        thread,
    };
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let (ready_tx, ready) = mpsc::channel();
    let (release, release_rx) = mpsc::channel();
    let handle = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline);
                    thread::sleep(Duration::from_millis(1));
                }
                Err(e) => panic!("{e}"),
            }
        };
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let network = if profile == Profile::Mainnet {
            "mainnet"
        } else {
            "chipnet"
        };
        let received = receive_frame(&mut stream, profile);
        assert_eq!(&received[4..16], b"version\0\0\0\0\0");
        let mut client = wire_row(
            include_str!("../../tests/fixtures/transport-frames-v1.tsv"),
            &format!("{network}-version-client-fixed"),
            3,
        );
        client[12..20].copy_from_slice(&received[36..44]);
        client[72..80].copy_from_slice(&received[96..104]);
        assert_eq!(&received[24..], client);
        let mut peer = wire_row(
            include_str!("../../tests/fixtures/transport-frames-v1.tsv"),
            &format!("{network}-version-peer-fixed"),
            4,
        );
        for i in 0..8 {
            peer[96 + i] = received[96 + i] ^ 255;
        }
        let checksum = crate::hash::sha256d(&peer[24..]);
        peer[20..24].copy_from_slice(&checksum[..4]);
        stream.write_all(&peer).unwrap();
        let verack = wire_row(
            include_str!("../../tests/fixtures/transport-frames-v1.tsv"),
            &format!("{network}-verack"),
            4,
        );
        assert_eq!(receive_frame(&mut stream, profile), verack);
        stream.write_all(&verack).unwrap();
        assert_eq!(
            receive_frame(&mut stream, profile),
            wire_row(
                include_str!("../../tests/fixtures/headers-wire-v1.tsv"),
                &format!("{network}-getheaders-advanced8"),
                5
            )
        );
        ready_tx.send(()).unwrap();
        release_rx.recv_timeout(Duration::from_secs(20)).unwrap();
        stream
            .write_all(&wire_row(
                include_str!("../../tests/fixtures/headers-wire-v1.tsv"),
                &format!("{network}-headers-empty"),
                5,
            ))
            .unwrap();
    });
    (address, ready, release, handle)
}
#[test]
fn detached_loopback_keeps_owner_available_and_rechecks_origin_before_applying() {
    use crate::synchronization::{Error as SyncError, SyncLimits};
    for (profile, event) in [
        (Profile::Mainnet, "revoke"),
        (Profile::Chipnet, "lock"),
        (Profile::Mainnet, "disconnect"),
        (Profile::Chipnet, "metadata"),
    ] {
        let scratch = scratch_directory();
        let (mut wallet, utc) = protected_receive_covered_fixture(&scratch.path("wallet"), profile);
        let mut store = store(&scratch.path("headers"), profile);
        let (mut literal_clock, start) = monitor(utc);
        let at = sample(&mut literal_clock, start, utc, 0, utc);
        let mut ae = auth_entropy();
        let owner = owner_session(&mut wallet, &mut ae);
        let (w, account) = scope(&wallet);
        let (peer, ready, release, server) = held_peer(profile);
        let limits = SyncLimits {
            timeout: Duration::from_secs(20),
            ..Default::default()
        };
        let mut controller =
            RetainedSynchronizer::open(&mut wallet, peer, scratch.path("spool"), limits).unwrap();
        let mut entropy = FixtureEntropy {
            identity: 0x55,
            key: 0x90,
            nonce: 0x90,
        };
        let queued = {
            let session = integration(
                &mut wallet,
                &store,
                [0x11; 16],
                2,
                &std::array::from_fn(|i| 0xe0 + i as u8),
                &at,
                &mut ae,
            );
            let queued = wallet
                .synchronize_authenticated_with(
                    &session,
                    SynchronizeRequest {
                        wallet_id: w,
                        account_id: account,
                        profile,
                        request_key: [0xab; 32],
                    },
                    &store,
                    &at,
                    &mut entropy,
                    ordinary_publish,
                )
                .unwrap();
            wallet
                .finish_sync_disclosure(&session, &store, &at, &mut entropy, ordinary_publish)
                .unwrap();
            queued
        };
        let mut clock = ClockMonitor::new(wallet.effect_floor().unwrap()).unwrap();
        let RetainedSyncStep::Acquire(work) = controller
            .next(&mut wallet, &mut store, &mut clock)
            .unwrap()
        else {
            panic!("must yield owned header work")
        };
        assert!(matches!(
            controller
                .next(&mut wallet, &mut store, &mut clock)
                .unwrap(),
            RetainedSyncStep::Waiting
        ));
        let worker = std::thread::spawn(move || work.execute());
        ready.recv_timeout(Duration::from_secs(10)).unwrap();
        assert!(
            !worker.is_finished(),
            "peer deliberately holds the response outside the authority"
        );
        assert!(matches!(
            RetainedSynchronizer::open(&mut wallet, peer, scratch.path("other-spool"), limits),
            Err(SyncError::Wallet(Error::Busy))
        ));
        let before_headers = fs::read(scratch.path("headers")).unwrap();
        let before_scan = wallet.authority().unwrap().state.scan.clone();
        // No worker wallet/store borrow exists. These owner actions return while
        // the peer remains held; this is bounded loopback evidence, not a host
        // scheduling guarantee for a future server.
        if event == "revoke" {
            wallet
                .revoke_integration_with(
                    &owner,
                    Revocation {
                        wallet_id: w,
                        request_key: [0xac; 32],
                        integration_id: [0x11; 16],
                    },
                    None,
                    &mut entropy,
                    ordinary_publish,
                )
                .unwrap();
        } else if event == "metadata" {
            wallet
                .revoke_integration_with(
                    &owner,
                    Revocation {
                        wallet_id: w,
                        request_key: [0xad; 32],
                        integration_id: [0x22; 16],
                    },
                    None,
                    &mut entropy,
                    ordinary_publish,
                )
                .unwrap();
        } else if event == "lock" {
            wallet.lock();
        }
        assert!(!worker.is_finished());
        release.send(()).unwrap();
        let completion = worker.join().unwrap();
        server.join().unwrap();
        let result = controller.accept(completion, &mut wallet, &mut store, &mut clock);
        match event {
            "revoke" => {
                assert!(matches!(
                    result,
                    Err(SyncError::Wallet(Error::AuthorityUnavailable))
                ));
                let op = {
                    let s = &wallet.authority().unwrap().state;
                    reads::sync_operation_view(
                        s,
                        s.authority
                            .operations
                            .iter()
                            .find(|o| o.operation_id == queued.operation_id)
                            .unwrap(),
                    )
                    .unwrap()
                };
                assert_eq!(op.state, crate::authority::SyncState::Failed);
                assert_eq!(
                    op.blocker,
                    Some(crate::authority::BlockerCode::Error(
                        crate::authority::PublicErrorCode::AuthorizationInvalidated
                    ))
                );
                assert_eq!(wallet.authority().unwrap().state.scan, before_scan);
            }
            "lock" => {
                assert!(result.is_err());
                drop(controller);
                let sealed = fs::read(scratch.path("wallet/wallet.oliv")).unwrap();
                wallet.unlock(PASS).unwrap();
                assert_eq!(
                    fs::read(scratch.path("wallet/wallet.oliv")).unwrap(),
                    sealed
                );
                assert_eq!(wallet.authority().unwrap().state.scan, before_scan);
            }
            "disconnect" | "metadata" => {
                result.unwrap();
                let RetainedSyncStep::Progress(progress) = controller
                    .next(&mut wallet, &mut store, &mut clock)
                    .unwrap()
                else {
                    panic!("complete historical coverage gives terminal status")
                };
                assert_eq!(progress.operation_id, queued.operation_id);
                assert_eq!(progress.state, crate::authority::SyncState::Failed);
                assert_eq!(
                    progress.blocker,
                    Some(crate::authority::BlockerCode::Error(
                        crate::authority::PublicErrorCode::StaleState
                    ))
                );
                assert_ne!(
                    wallet.scan_view().unwrap().availability,
                    ChainAvailability::Current
                );
            }
            _ => unreachable!(),
        }
        assert_eq!(fs::read(scratch.path("headers")).unwrap(), before_headers);
    }
}

#[test]
fn cold_owner_metadata_has_no_header_handle_but_data_and_integration_reads_require_it() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let scratch = scratch_directory();
        let (mut wallet, utc) = protected_fixture(&scratch.path("wallet"), profile, false);
        let store = store(&scratch.path("headers"), profile);
        let (mut clock, start) = monitor(utc);
        let at = sample(&mut clock, start, utc, 0, utc);
        let mut ae = auth_entropy();
        let owner = owner_session(&mut wallet, &mut ae);
        let integration = integration(
            &mut wallet,
            &store,
            [0x11; 16],
            2,
            &std::array::from_fn(|i| 0xe0 + i as u8),
            &at,
            &mut ae,
        );
        let mut entropy = FixtureEntropy::new();
        let (w, account) = scope(&wallet);
        let actor = ReadSession::Owner(&owner);
        let original = wallet.current_bytes().unwrap();
        // A failed cold open genuinely supplies no ChainStore. These requests
        // have no chain dependency, while the same None cannot authorize View.
        let mut bad = fs::read(scratch.path("headers")).unwrap();
        bad[0] ^= 1;
        fs::write(scratch.path("headers"), bad).unwrap();
        let context_headers = store.chain().context().to_vec();
        drop(store);
        assert!(ChainStore::open(&scratch.path("headers"), profile, &context_headers).is_err());
        for method in ["list_integrations", "get_recovery_status"] {
            let request = if method == "list_integrations" {
                ReadRequest::ListIntegrations { wallet_id: w }
            } else {
                ReadRequest::GetRecoveryStatus { wallet_id: w }
            };
            let expected = include_str!("../../tests/fixtures/reads-owner-inspection-v1.tsv")
                .lines()
                .skip(1)
                .find(|l| {
                    let c: Vec<_> = l.split('\t').collect();
                    c[0] == custody::network(profile).to_string()
                        && c[1] == "enabled"
                        && c[2] == method
                })
                .unwrap()
                .split('\t')
                .nth(3)
                .unwrap();
            let context = entropy.admit_read(&mut wallet, actor, None, None).unwrap();
            let response = wallet
                .project_read(actor, None, &context, &request)
                .unwrap();
            assert_eq!(
                response.to_json().unwrap(),
                format!("{{\"ok\":true,\"data\":{expected}}}").as_bytes()
            );
            let response = entropy
                .finish_read(&mut wallet, actor, None, (&context, response), None)
                .unwrap();
            assert_eq!(
                response.to_json().unwrap(),
                format!("{{\"ok\":true,\"data\":{expected}}}").as_bytes()
            );
        }
        let row = include_str!("../../tests/fixtures/reads-operations-v1.tsv")
            .lines()
            .skip(1)
            .find(|l| {
                let c: Vec<_> = l.split('\t').collect();
                c[0] == custody::network(profile).to_string() && c[1] == "owner"
            })
            .unwrap();
        let c: Vec<_> = row.split('\t').collect();
        let operation_id = bytes(c[2]).try_into().unwrap();
        let context = entropy.admit_read(&mut wallet, actor, None, None).unwrap();
        let response = wallet
            .project_read(
                actor,
                None,
                &context,
                &ReadRequest::GetOperation {
                    wallet_id: w,
                    selector: OperationSelector::ById(operation_id),
                },
            )
            .unwrap();
        assert_eq!(
            response.to_json().unwrap(),
            format!("{{\"ok\":true,\"data\":{}}}", c[5]).as_bytes()
        );
        assert!(matches!(
            wallet.project_read(
                actor,
                None,
                &context,
                &ReadRequest::GetBalance {
                    wallet_id: w,
                    account_id: account
                }
            ),
            Err(Error::AuthorityUnavailable)
        ));
        assert!(matches!(
            entropy.admit_read(
                &mut wallet,
                ReadSession::Integration(&integration),
                None,
                Some(&at)
            ),
            Err(Error::AuthorityUnavailable)
        ));
        assert_eq!(wallet.current_bytes().unwrap(), original);
    }
}

#[test]
fn published_selector_and_cursor_contracts_remain_exact_independent_inputs() {
    fn field<'a>(value: &'a json::Value, name: &str) -> &'a json::Value {
        let json::Value::Object(fields) = value else {
            panic!("object")
        };
        &fields.iter().find(|(k, _)| k == name).unwrap().1
    }
    let interfaces = json::parse(
        include_bytes!("../../Documentation/References/interfaces.json"),
        json::Limits::SNAPSHOT,
    )
    .unwrap();
    let json::Value::Array(tools) = field(&interfaces, "tool_catalogue") else {
        panic!("catalogue")
    };
    let get = tools
        .iter()
        .find(|row| field(row, "name") == &json::Value::String("get_operation".into()))
        .unwrap();
    let json::Value::Array(choices) = field(field(get, "inputSchema"), "oneOf") else {
        panic!("oneOf")
    };
    assert_eq!(choices.len(), 2);
    for choice in choices {
        assert_eq!(
            field(choice, "additionalProperties"),
            &json::Value::Bool(false)
        );
    }
    let expected = [
        "synchronize_account",
        "create_receive_request",
        "prepare_payment",
        "submit_payment",
        "cancel_operation",
    ];
    assert_eq!(
        field(
            field(field(&choices[1], "properties"), "effect_kind"),
            "enum"
        ),
        &json::Value::Array(
            expected
                .iter()
                .map(|s| json::Value::String((*s).into()))
                .collect()
        )
    );
    for value in expected {
        assert!(EffectKind::try_from(value).is_ok());
    }
    for invalid in [
        "synchronize",
        "receive",
        "payment",
        "SynchronizeAccount",
        "",
    ] {
        assert!(matches!(
            EffectKind::try_from(invalid),
            Err(Error::InvalidArguments)
        ));
    }
    let json::Value::Array(cursors) = field(&interfaces, "cursor_vectors") else {
        panic!("cursors")
    };
    let published = field(&cursors[0], "cursor_hex");
    assert_eq!(published,&json::Value::String("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f012a0000000000000028000000".into()));
    assert_eq!(
        cursor(
            std::array::from_fn(|i| i as u8),
            std::array::from_fn(|i| 0x10 + i as u8),
            1,
            42,
            40
        ),
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f012a0000000000000028000000"
    );
}

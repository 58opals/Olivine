//! Scope-specific owner/publisher checks over independently frozen exposed
//! ledger inputs. Private accepted times are policy evidence, never live funds.
use crate::test_fixture::{array, field, integer as number, text};
mod receive;
use super::payments::conformance as old;
use super::*;
use crate::test_fixture::archived_wallet::seal_with_root;
use crate::{
    hash::sha256,
    json::{self, Limits, Value},
    runtime_clock::ClockMonitor,
};
use std::{
    collections::VecDeque,
    fs,
    path::Path,
    time::{Duration, Instant},
};

#[test]
fn public_watch_scripts_match_private_derivation_across_wallet_profiles() {
    let words = bip32::Seed::Words([37; 32]);
    let configured = bip32::Seed::from_mnemonic(
        bip39::Entropy::from_slice(&[38; 20]).unwrap(),
        "fixture seed passphrase",
        Some("m/11'/2/7'".parse().unwrap()),
        false,
    );
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let chipnet = profile == Profile::Chipnet;
        let delegated = bip32::Seed::Delegated(Box::new(words.delegate(chipnet).unwrap()));
        for seed in [&bip32::Seed::Raw([33; 32]), &words, &configured, &delegated] {
            for chain in [DerivationChain::Receive, DerivationChain::Change] {
                let branch = seed
                    .account(chipnet, chain == DerivationChain::Change)
                    .unwrap();
                for start in [0, wallet_scan::RECOVERY_BRANCH_LIMIT - 16] {
                    let range = start..start + 16;
                    let expected: Vec<_> = range
                        .clone()
                        .filter_map(|index| match branch.child(index) {
                            Ok(key) => Some((
                                index,
                                cashaddr::p2pkh_script(&cashaddr::hash160(&key.public_key())),
                            )),
                            Err(bip32::Error::InvalidChild) => None,
                            Err(error) => {
                                panic!("unexpected private derivation failure: {error:?}")
                            }
                        })
                        .collect();
                    let mut watches = Vec::new();
                    append_watch_scripts(seed, profile, chain, range, &mut watches).unwrap();
                    assert_eq!(watches.len(), expected.len());
                    assert!(
                        watches
                            .iter()
                            .zip(expected)
                            .all(|(watch, (index, script))| {
                                watch.chain == chain
                                    && watch.child_index == index
                                    && watch.script == script
                            })
                    );
                }
            }
        }
    }
}

fn bytes(s: &str) -> Vec<u8> {
    old::bytes(s.trim())
}
fn input(profile: Profile) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
        "tests/fixtures/coverage-{}-input-plaintext-v1.json",
        old::name(profile)
    ));
    fs::read(path)
        .unwrap()
        .strip_suffix(b"\n")
        .unwrap()
        .to_vec()
}
fn wrap_input(profile: Profile, plain: &[u8]) -> Vec<u8> {
    // Test-input wrapping only, using the independently recorded production
    // root key. Literal expected records/ciphertexts are not obtained here.
    let prefix = format!("coverage-{}-snapshot3\t", old::name(profile));
    let row = include_str!("../../tests/fixtures/coverage-custody-envelope-v1.tsv")
        .lines()
        .find(|line| line.starts_with(&prefix))
        .unwrap()
        .split('\t')
        .collect::<Vec<_>>();
    let header = Header {
        profile,
        wallet_id: std::array::from_fn(|i| 16 + i as u8),
        recovery_generation: std::array::from_fn(|i| 48 + i as u8),
        salt: std::array::from_fn(|i| i as u8),
        nonce: [0xf3; 24],
        sequence: 43,
        kind: Kind::Snapshot,
        plaintext_schema: 3,
    };
    seal_with_root(&header, &bytes(row[4]), plain)
}

struct Fixture {
    wallet: Wallet,
    store: ChainStore,
    clock: ClockMonitor,
    scratch: old::Scratch,
    instant: Instant,
    utc: u64,
    profile: Profile,
}
impl Fixture {
    fn new(profile: Profile, scoped: bool) -> Self {
        let (scratch, store) = old::directory(profile, false);
        if scoped {
            fs::write(
                scratch.0.join("w/wallet.oliv"),
                wrap_input(profile, &input(profile)),
            )
            .unwrap();
        }
        let mut wallet = Wallet::open(&scratch.0.join("w"), profile).unwrap();
        wallet
            .unlock_with(old::PASS, &mut Entropy::new(), ordinary_publish)
            .unwrap();
        let utc = wallet.effect_floor().unwrap();
        let instant = Instant::now();
        let clock = ClockMonitor::start_at(utc, Some(Duration::from_secs(utc)), instant).unwrap();
        Self {
            wallet,
            store,
            clock,
            scratch,
            instant,
            utc,
            profile,
        }
    }
    fn at(&mut self, ns: u64) -> Sample {
        self.clock
            .sample_at(
                self.wallet.effect_floor().unwrap(),
                Some(Duration::from_secs(self.utc) + Duration::from_nanos(ns)),
                self.instant + Duration::from_nanos(ns),
            )
            .unwrap()
    }
    fn raw(&self) -> Vec<u8> {
        fs::read(self.scratch.0.join("w/wallet.oliv")).unwrap()
    }

    fn warm(&mut self) {
        let state = self.wallet.authority().unwrap().state.clone();
        self.wallet.ensure_watch_cache(&state).unwrap();
    }

    fn current(&mut self) {
        self.warm();
        let now = self.at(0);
        self.wallet
            .complete_sync(self.store.chain(), &now, &now)
            .unwrap();
        assert_eq!(self.wallet.info().unwrap().sequence, 44);
    }
}
struct Entropy {
    ids: VecDeque<[u8; 16]>,
    nonce: u64,
}
impl Entropy {
    fn new() -> Self {
        Self {
            ids: VecDeque::from([old::OP, std::array::from_fn(|i| 0xb0 + i as u8)]),
            nonce: 1,
        }
    }
}
impl super::Entropy for Entropy {
    fn fill(&mut self, out: &mut [u8]) -> io::Result<()> {
        match out.len() {
            16 => out.copy_from_slice(
                &self
                    .ids
                    .pop_front()
                    .expect("unexpected identity allocation"),
            ),
            24 => {
                out.fill(0xc0);
                out[..8].copy_from_slice(&self.nonce.to_le_bytes());
                self.nonce += 1;
            }
            32 => out.fill(0x91),
            _ => panic!("unexpected entropy width"),
        }
        Ok(())
    }
}

fn sdk(data: &str) -> Vec<u8> {
    format!("{{\"ok\":true,\"data\":{data}}}").into_bytes()
}
fn cases() -> Value {
    json::parse(
        include_bytes!("../../tests/fixtures/coverage-state-cases-v1.json"),
        Limits::SNAPSHOT,
    )
    .unwrap()
}
fn case(data: &Value, profile: Profile) -> &Value {
    array(field(data, "snapshot_cases"))
        .iter()
        .find(|r| number(field(r, "network")) == if profile == Profile::Mainnet { 1 } else { 2 })
        .unwrap()
}
fn expected(profile: Profile, stage: &str) -> Vec<u8> {
    fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
        "tests/fixtures/coverage-{}-{stage}-plaintext-v1.json",
        old::name(profile)
    )))
    .unwrap()
    .strip_suffix(b"\n")
    .unwrap()
    .to_vec()
}
fn plain(f: &Fixture) -> (Header, Vec<u8>) {
    old::disk(&f.scratch, f.profile)
}
fn operation(f: &Fixture, id: [u8; 16]) -> &crate::authority::PaymentDetail {
    match &f
        .wallet
        .authority()
        .unwrap()
        .state
        .authority
        .operations
        .iter()
        .find(|o| o.operation_id == id)
        .unwrap()
        .detail
    {
        OperationDetail::Payment(p) => p,
        _ => panic!("payment"),
    }
}
fn prepared(f: &mut Fixture, entropy: &mut Entropy) -> IntegrationSession {
    let first = f.at(1_000_000_000);
    let session = old::agent(&mut f.wallet, &f.store, &first);
    let payments::PrepareAdmission::Planned(work) = f
        .wallet
        .prepare_start_with(
            &session,
            old::request(f.profile, "change"),
            &f.store,
            &first,
            entropy,
            ordinary_publish,
        )
        .unwrap()
    else {
        panic!("new operation")
    };
    let after = f.at(2_000_000_000);
    f.wallet
        .finish_prepare_with(&session, work, &f.store, &after, entropy, ordinary_publish)
        .unwrap();
    session
}
fn public_operation(
    f: &mut Fixture,
    session: &IntegrationSession,
    id: [u8; 16],
    now: &Sample,
    entropy: &mut Entropy,
) -> Vec<u8> {
    let actor = ReadSession::Integration(session);
    let context = f
        .wallet
        .read_barrier_with(actor, Some(&f.store), Some(now), entropy, ordinary_publish)
        .unwrap();
    let request = ReadRequest::GetOperation {
        wallet_id: old::request(f.profile, "change").wallet_id,
        selector: OperationSelector::ById(id),
    };
    f.wallet
        .project_read(actor, Some(&f.store), &context, &request)
        .unwrap()
        .to_json()
        .unwrap()
}

#[test]
fn covered_allocation_keeps_exact_accounting_and_original_peer_age() {
    let data = cases();
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let mut f = Fixture::new(profile, true);
        assert!(
            f.wallet.authority().unwrap().proof.is_none(),
            "stored complete label is not live evidence"
        );
        f.current();
        let original_scan = f.wallet.authority().unwrap().state.scan.clone();
        let original_observation = f.wallet.authority().unwrap().state.observation;
        let mut entropy = Entropy::new();
        let session = prepared(&mut f, &mut entropy);
        let state = &f.wallet.authority().unwrap().state;
        assert_eq!(state.scan, original_scan);
        assert_eq!(state.observation, original_observation);
        assert_eq!((state.change_next, state.change_watch_next), (1, Some(64)));
        assert_eq!(plain(&f).1, expected(profile, "prepared"));
        let now = f.at(2_000_000_000);
        assert_eq!(
            public_operation(&mut f, &session, old::OP, &now, &mut entropy),
            sdk(text(field(case(&data, profile), "public_prepared_json")))
        );
        let own = old::owner(&mut f.wallet);
        let command = OperationRequest {
            wallet_id: old::request(profile, "change").wallet_id,
            operation_id: old::OP,
            request_key: std::array::from_fn(|i| 0xe0 + i as u8),
        };
        let now = f.at(3_000_000_000);
        f.wallet
            .cancel_with(
                ReadSession::Owner(&own),
                command,
                None,
                Some(&now),
                &mut entropy,
                ordinary_publish,
            )
            .unwrap();
        assert_eq!(
            f.wallet
                .cancellation_response(ReadSession::Owner(&own), &command, None, Some(&now))
                .unwrap()
                .to_json()
                .unwrap(),
            sdk(text(field(case(&data, profile), "public_cancelled_json")))
        );
        assert_eq!(f.wallet.authority().unwrap().state.scan, original_scan);
        assert_eq!(
            f.wallet.authority().unwrap().state.observation,
            original_observation
        );
        let at60 = f.at(60_000_000_000);
        assert_eq!(
            f.wallet
                .sync_view_sampled(&f.store, &at60)
                .unwrap()
                .availability,
            Availability::Current
        );
        let after60 = f.at(60_000_000_001);
        assert_eq!(
            f.wallet
                .sync_view_sampled(&f.store, &after60)
                .unwrap()
                .availability,
            Availability::Unavailable,
            "allocation/cancellation cannot renew the original terminal observation"
        );
    }
    let mut f = Fixture::new(Profile::Mainnet, true);
    f.current();
    let mut entropy = Entropy::new();
    let _ = prepared(&mut f, &mut entropy);
    let before = f.raw();
    let just_before = f.at(300_999_999_999);
    f.wallet
        .maintain_preparation_with(Some(&just_before), &mut entropy, ordinary_publish)
        .unwrap();
    assert_eq!(f.raw(), before);
    let deadline = f.at(301_000_000_000);
    f.wallet
        .maintain_preparation_with(Some(&deadline), &mut entropy, ordinary_publish)
        .unwrap();
    assert_eq!(
        operation(&f, old::OP).closure_reason,
        Some(crate::authority::ClosureReason::Expired)
    );
    assert!(f.wallet.authority().unwrap().state.scan.complete());
}

#[test]
fn funded_unallocated_change_input_is_selected_without_a_fabricated_allocation() {
    let answers = json::parse(
        include_bytes!("../../tests/fixtures/coverage-selected-input-v1.json"),
        Limits::SNAPSHOT,
    )
    .unwrap();
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let mut f = Fixture::new(profile, true);
        f.current();
        let mut entropy = Entropy::new();
        let first = f.at(1_000_000_000);
        let session = old::agent(&mut f.wallet, &f.store, &first);
        let mut request = old::request(profile, "change");
        request.amount_sat = 73_670;
        let payments::PrepareAdmission::Planned(work) = f
            .wallet
            .prepare_start_with(
                &session,
                request,
                &f.store,
                &first,
                &mut entropy,
                ordinary_publish,
            )
            .unwrap()
        else {
            panic!("new operation")
        };
        let after = f.at(2_000_000_000);
        f.wallet
            .finish_prepare_with(
                &session,
                work,
                &f.store,
                &after,
                &mut entropy,
                ordinary_publish,
            )
            .unwrap();
        let preview = operation(&f, old::OP).preview.as_ref().unwrap();
        assert_eq!(preview.inputs.len(), 81);
        assert!(
            preview
                .inputs
                .iter()
                .any(|i| i.chain == DerivationChain::Change && i.child_index == 1)
        );
        assert_eq!((preview.fee_sat, preview.serialized_size), (11_499, 11_499));
        assert_eq!(preview.change.as_ref().unwrap().amount_sat, 825);
        let state = &f.wallet.authority().unwrap().state;
        assert_eq!(state.change_next, 1);
        assert_eq!(
            state
                .allocations
                .iter()
                .filter(|a| a.chain == DerivationChain::Change)
                .count(),
            1
        );
        assert!(
            state
                .allocations
                .iter()
                .all(|a| a.chain != DerivationChain::Change || a.index == 0)
        );
        // The independent full answer below also binds every selected outpoint,
        // amount, path, public preview and canonical original request identity.
        let rows = match &answers {
            Value::Object(_) => array(field(&answers, "cases")),
            _ => panic!("case table"),
        };
        let answer = rows
            .iter()
            .find(|r| {
                number(field(r, "network")) == if profile == Profile::Mainnet { 1 } else { 2 }
            })
            .unwrap();
        assert_eq!(
            public_operation(&mut f, &session, old::OP, &after, &mut entropy),
            sdk(text(field(answer, "public_operation_json")))
        );
    }
}

#[test]
fn cache_has_exact_public_scope_and_never_creates_scan_or_peer_evidence() {
    let answers = json::parse(
        include_bytes!("../../tests/fixtures/coverage-watch-v1.json"),
        Limits::SNAPSHOT,
    )
    .unwrap();
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let mut f = Fixture::new(profile, true);
        let state = f.wallet.authority().unwrap().state.clone();
        let before = f.raw();
        let (backing, mut watches) = {
            let watches = &f.wallet.ensure_watch_cache(&state).unwrap().watches;
            (watches.as_ptr(), watches.to_vec())
        };
        watches.sort_unstable_by_key(|w| (w.chain, w.child_index));
        let mut encoded = Vec::new();
        for w in &watches {
            encoded.push(if w.chain == DerivationChain::Receive {
                0
            } else {
                1
            });
            encoded.extend(w.child_index.to_le_bytes());
            encoded.extend(w.script);
        }
        let answer = array(field(&answers, "rows"))
            .iter()
            .find(|r| {
                number(field(r, "network")) == if profile == Profile::Mainnet { 1 } else { 2 }
            })
            .unwrap();
        assert_eq!(watches.len(), 67);
        assert_eq!(
            sha256(&encoded).as_slice(),
            bytes(text(field(
                field(answer, "complete_receive3_change64_scope"),
                "sha256"
            )))
        );
        // Observe retention of the actual public Vec allocation, with no raw
        // pointer dereference. A storage refactor needs equivalent reuse proof;
        // this observation alone is not a derivation counter or timing claim.
        assert_eq!(
            f.wallet
                .ensure_watch_cache(&state)
                .unwrap()
                .watches
                .as_ptr(),
            backing,
            "same-scope lookup retains the existing public-script allocation"
        );
        assert_eq!(f.raw(), before);
        assert!(f.wallet.authority().unwrap().proof.is_none());
        let mut wrong = state.clone();
        wrong.seed.clear();
        wrong.seed = bip32::Seed::Raw([0x42; 32]);
        assert!(matches!(
            f.wallet.ensure_watch_cache(&wrong),
            Err(Error::InvalidState)
        ));
        let mut grown = state.clone();
        grown.change_watch_next = Some(128);
        f.wallet.ensure_watch_cache(&grown).unwrap();
        let cache = f.wallet.authority().unwrap().watch_cache.as_ref().unwrap();
        assert!(!cache.matches(&state));
        assert!(cache.matches(&grown));
        assert!(!freshness_context(&state, 1, Some(cache)).change_covered);
        assert!(
            f.wallet.authority().unwrap().proof.is_none(),
            "a candidate's public cache is not coverage evidence"
        );
        f.wallet.ensure_watch_cache(&state).unwrap();
        f.wallet.lock();
        assert!(f.wallet.is_locked());
        f.wallet.unlock(old::PASS).unwrap();
        assert!(f.wallet.authority().unwrap().watch_cache.is_none());
        assert!(f.wallet.authority().unwrap().proof.is_none());
    }
}

#[test]
fn last_covered_child_keeps_active_sync_and_exhaustion_checks_follow_retained_lookup() {
    let mut f = Fixture::new(Profile::Mainnet, true);
    f.current();
    let first = f.at(1_000_000_000);
    let session = old::agent(&mut f.wallet, &f.store, &first);
    let own = old::owner(&mut f.wallet);
    let mut entropy = Entropy::new();
    let mut last_request = old::request(f.profile, "change");
    let mut last_id = old::OP;
    for index in 0u8..64 {
        let mut command = old::request(f.profile, "change");
        let mut cancel_key = std::array::from_fn(|i| 0xe0 + i as u8);
        let (id, allocation) = if index == 0 {
            (old::OP, std::array::from_fn(|i| 0xb0 + i as u8))
        } else {
            command.request_key = [0xd7; 32];
            command.request_key[..4].copy_from_slice(&u32::from(index).to_le_bytes());
            cancel_key = [0xe7; 32];
            cancel_key[..4].copy_from_slice(&u32::from(index).to_le_bytes());
            let mut id = [0xa4; 16];
            id[..4].copy_from_slice(&u32::from(index).to_le_bytes());
            let mut allocation = [0xb4; 16];
            allocation[..4].copy_from_slice(&u32::from(index).to_le_bytes());
            (id, allocation)
        };
        entropy.ids = VecDeque::from([id, allocation]);
        let start = if index == 0 {
            first.clone()
        } else {
            f.at(2_000_000_000)
        };
        let payments::PrepareAdmission::Planned(work) = f
            .wallet
            .prepare_start_with(
                &session,
                command,
                &f.store,
                &start,
                &mut entropy,
                ordinary_publish,
            )
            .unwrap()
        else {
            panic!("new window slot")
        };
        let after = f.at(2_000_000_000);
        f.wallet
            .finish_prepare_with(
                &session,
                work,
                &f.store,
                &after,
                &mut entropy,
                ordinary_publish,
            )
            .unwrap();
        assert_eq!(
            f.wallet.authority().unwrap().state.change_next,
            u32::from(index) + 1
        );
        assert_eq!(
            f.wallet.authority().unwrap().state.change_watch_next,
            Some(64)
        );
        assert!(f.wallet.authority().unwrap().state.scan.complete());
        let cancel_at = if index == 63 {
            let sync_at = f.at(3_000_000_000);
            let scan = f.wallet.authority().unwrap().state.scan.clone();
            let original_marker = f
                .wallet
                .authority()
                .unwrap()
                .live_preparation
                .as_ref()
                .unwrap()
                .1
                .clone();
            let before = f.wallet.info().unwrap().sequence;
            f.wallet.begin_sync(f.store.chain(), &sync_at).unwrap();
            assert_eq!(f.wallet.authority().unwrap().state.scan, scan);
            assert_eq!(
                f.wallet.authority().unwrap().state.change_watch_next,
                Some(64)
            );
            f.wallet
                .complete_sync(f.store.chain(), &sync_at, &sync_at)
                .unwrap();
            assert_eq!(
                f.wallet.info().unwrap().sequence,
                before + 2,
                "explicit begin and completed observation are two additional publications"
            );
            assert_eq!(
                f.wallet
                    .authority()
                    .unwrap()
                    .live_preparation
                    .as_ref()
                    .unwrap()
                    .1
                    .elapsed_since(&original_marker),
                Some((Duration::ZERO, Duration::ZERO))
            );
            assert_eq!(
                f.wallet
                    .sync_view_sampled(&f.store, &sync_at)
                    .unwrap()
                    .availability,
                Availability::Current
            );
            // This operation already owns child63 and its fixed inputs. The
            // missing65th child blocks another plan, not this submit/sign.
            let command = OperationRequest {
                wallet_id: command.wallet_id,
                operation_id: id,
                request_key: [0x79; 32],
            };
            let before = f.wallet.authority().unwrap().state.clone();
            assert!(
                !f.wallet
                    .sync_view_sampled(&f.store, &sync_at)
                    .unwrap()
                    .spend_ready
            );
            f.wallet
                .submit_intent_with(
                    &session,
                    command,
                    &f.store,
                    &sync_at,
                    &mut entropy,
                    ordinary_publish,
                )
                .unwrap();
            let work = f
                .wallet
                .sign_ready_start(&f.store, &sync_at)
                .unwrap()
                .unwrap();
            let after_work = f.at(3_000_000_000);
            f.wallet
                .finish_sign_ready_with(work, &f.store, &after_work, &mut entropy, ordinary_publish)
                .unwrap();
            let state = &f.wallet.authority().unwrap().state;
            assert_eq!((state.change_next, state.change_watch_next), (64, Some(64)));
            assert_eq!(state.scan, before.scan);
            assert_eq!(state.observation, before.observation);
            assert_eq!(state.sequence, before.sequence + 2);
            assert_eq!(state.restriction_revision, before.restriction_revision + 2);
            assert!(
                matches!(&state.authority.operations.iter().find(|op| op.operation_id == id).unwrap().detail,
                OperationDetail::Payment(payment) if payment.state == crate::authority::PaymentState::Ready && payment.signed.is_some())
            );
            assert_eq!(
                f.wallet
                    .authority()
                    .unwrap()
                    .live_preparation
                    .as_ref()
                    .unwrap()
                    .1
                    .elapsed_since(&original_marker),
                Some((Duration::ZERO, Duration::ZERO))
            );
            sync_at
        } else {
            after
        };
        f.wallet
            .cancel_with(
                ReadSession::Owner(&own),
                OperationRequest {
                    wallet_id: command.wallet_id,
                    operation_id: id,
                    request_key: cancel_key,
                },
                None,
                Some(&cancel_at),
                &mut entropy,
                ordinary_publish,
            )
            .unwrap();
        last_request = command;
        last_id = id;
    }
    let after = f.at(3_000_000_000);
    let recipe = cases();
    let recipe = field(&recipe, "exhausted_window_recipe");
    assert_eq!(
        f.wallet.info().unwrap().sequence,
        number(field(recipe, "final_sequence")) + 4
    );
    assert_eq!(
        f.wallet.authority().unwrap().state.restriction_revision,
        number(field(recipe, "final_restriction")) + 2
    );
    assert_eq!(
        (
            f.wallet.authority().unwrap().state.change_next,
            f.wallet.authority().unwrap().state.change_watch_next
        ),
        (64, Some(64))
    );
    let view = f.wallet.sync_view_sampled(&f.store, &after).unwrap();
    assert!(view.scan_complete);
    assert_eq!(view.availability, Availability::Current);
    assert!(!view.spend_ready);
    assert_eq!(view.blocker, Some(Blocker::ScanIncomplete));
    let before = f.raw();
    let bindings = f
        .wallet
        .authority()
        .unwrap()
        .state
        .authority
        .request_bindings
        .len();
    assert!(
        matches!(f.wallet.prepare_start_with(&session,last_request,&f.store,&after,&mut entropy,ordinary_publish).unwrap(),payments::PrepareAdmission::Retained(id) if id==last_id)
    );
    let mut conflict = last_request;
    conflict.amount_sat += 1;
    assert!(matches!(
        f.wallet.prepare_start_with(
            &session,
            conflict,
            &f.store,
            &after,
            &mut entropy,
            ordinary_publish
        ),
        Err(Error::RequestConflict)
    ));
    for case_name in ["change", "no-change"] {
        let mut fresh = old::request(f.profile, case_name);
        fresh.request_key = [0xfe; 32];
        assert!(matches!(
            f.wallet.prepare_start_with(
                &session,
                fresh,
                &f.store,
                &after,
                &mut entropy,
                ordinary_publish
            ),
            Err(Error::PaymentBlocked(RefusalCode::ScanIncomplete))
        ));
    }
    assert_eq!(f.raw(), before);
    assert_eq!(
        f.wallet
            .authority()
            .unwrap()
            .state
            .authority
            .request_bindings
            .len(),
        bindings
    );
    let at3 = f.at(4_000_000_000);
    let sequence = f.wallet.info().unwrap().sequence;
    f.wallet.begin_sync(f.store.chain(), &at3).unwrap();
    let state = &f.wallet.authority().unwrap().state;
    assert_eq!(
        (state.change_next, state.change_watch_next),
        (64, Some(128))
    );
    assert!(
        state.scan.scan_tip.is_none()
            && state.scan.utxos.is_empty()
            && state.scan.transaction_history.is_empty()
            && state.scan.undo.is_empty()
    );
    assert_eq!(state.sequence, sequence + 1);
    // First submit intent and signed fixation add two material transitions
    // to the independent original 64-preparation/cancellation baseline.
    assert_eq!(
        state.restriction_revision,
        number(field(recipe, "final_restriction")) + 2
    );
    assert_eq!(state.authority.request_bindings.len(), bindings);
    assert!(f.wallet.authority().unwrap().proof.is_none());
}

fn before(_: &Directory, _: &[u8], _: bool) -> std::result::Result<(), PublishError> {
    Err(PublishError {
        error: io::Error::other("exposed scope fixture before publication"),
        uncertain: false,
    })
}
fn uncertain(
    directory: &Directory,
    bytes: &[u8],
    create: bool,
) -> std::result::Result<(), PublishError> {
    directory.publish(bytes, create)?;
    Err(PublishError {
        error: io::Error::other("exposed scope fixture uncertain publication"),
        uncertain: true,
    })
}

#[test]
fn failed_scope_publication_and_reopen_never_promote_cache_or_stored_currentness() {
    let mut f = Fixture::new(Profile::Mainnet, true);
    f.current();
    let before_bytes = f.raw();
    let old = f.wallet.authority().unwrap().state.clone();
    let mut candidate = old.clone();
    candidate.change_watch_next = Some(128);
    candidate.scan.reset();
    candidate.availability = Availability::CatchingUp;
    f.wallet.ensure_watch_cache(&candidate).unwrap();
    assert!(matches!(
        f.wallet.commit_scan(candidate, &mut Entropy::new(), before),
        Err(Error::Storage(_))
    ));
    assert_eq!(f.raw(), before_bytes);
    assert_eq!(
        f.wallet.authority().unwrap().state.change_watch_next,
        Some(64)
    );
    assert!(f.wallet.authority().unwrap().proof.is_none());
    assert!(
        !freshness_context(
            &f.wallet.authority().unwrap().state,
            1,
            f.wallet.authority().unwrap().watch_cache.as_ref()
        )
        .change_covered
    );

    f.warm();
    let now = f.at(1_000_000_000);
    f.wallet.complete_sync(f.store.chain(), &now, &now).unwrap();
    let session = old::agent(&mut f.wallet, &f.store, &now);
    let mut entropy = Entropy::new();
    entropy.nonce = 10;
    let payments::PrepareAdmission::Planned(work) = f
        .wallet
        .prepare_start_with(
            &session,
            old::request(f.profile, "change"),
            &f.store,
            &now,
            &mut entropy,
            ordinary_publish,
        )
        .unwrap()
    else {
        panic!("new operation")
    };
    let after = f.at(2_000_000_000);
    assert!(matches!(
        f.wallet
            .finish_prepare_with(&session, work, &f.store, &after, &mut entropy, uncertain),
        Err(Error::DurabilityUncertain(_))
    ));
    assert!(f.wallet.is_locked());
    assert!(f.wallet.unlocked.is_none());
    let Fixture {
        wallet,
        scratch,
        profile,
        ..
    } = f;
    drop(wallet);
    let raw = fs::read(scratch.0.join("w/wallet.oliv")).unwrap();
    let header = Header::parse(&raw, profile, Kind::Snapshot).unwrap();
    assert_eq!(header.plaintext_schema, 3);
    let mut reopened = Wallet::open(&scratch.0.join("w"), profile).unwrap();
    // A recovery-words check on this active wallet must leave the retained
    // preparation for ordinary startup to reconcile.
    assert!(matches!(
        reopened.verify_words_receive_address(
            old::PASS,
            profile,
            0,
            &[0; 20],
            &bip32::Seed::Words([0; 32]),
        ),
        Err(Error::AuthorityUnavailable)
    ));
    assert!(reopened.is_locked());
    assert_eq!(fs::read(scratch.0.join("w/wallet.oliv")).unwrap(), raw);
    reopened.unlock(old::PASS).unwrap();
    let state = &reopened.authority().unwrap().state;
    assert_eq!((state.change_next, state.change_watch_next), (1, Some(64)));
    assert_eq!(state.scan, old.scan);
    let payment = match &state
        .authority
        .operations
        .iter()
        .find(|o| o.operation_id == old::OP)
        .unwrap()
        .detail
    {
        OperationDetail::Payment(p) => p,
        _ => panic!("payment"),
    };
    assert_eq!(
        payment.closure_reason,
        Some(crate::authority::ClosureReason::RestartInvalidated)
    );
    assert!(reopened.authority().unwrap().proof.is_none());
    assert!(reopened.authority().unwrap().watch_cache.is_none());
}

#[test]
fn recovery2_preserves_actual_and_watched_frontiers_as_distinct_restricted_inputs() {
    let mut f = Fixture::new(Profile::Mainnet, true);
    f.current();
    let mut entropy = Entropy::new();
    let _ = prepared(&mut f, &mut entropy);
    let source = f.raw();
    let sequence = f.wallet.info().unwrap().sequence;
    let mut export = Entropy::new();
    export.ids = VecDeque::from([[0x7d; 16]]);
    export.nonce = 20;
    let receipt = f
        .wallet
        .export_with(
            "covered.recovery",
            old::PASS,
            Clock::Healthy(f.utc + 2),
            &mut export,
        )
        .unwrap();
    assert_eq!(receipt.source_sequence, sequence);
    assert_eq!(receipt.source_snapshot_hash, sha256(&source));
    assert_eq!(f.raw(), source);
    let package = fs::read(f.scratch.0.join("w/covered.recovery")).unwrap();
    let header = Header::parse(&package, f.profile, Kind::Recovery).unwrap();
    assert_eq!(header.plaintext_schema, 2);
    let mut recovery_entropy = Entropy::new();
    recovery_entropy.nonce = 30;
    let mut restored = Wallet::recover_with(
        &f.scratch.0.join("restored"),
        f.profile,
        &package,
        old::PASS,
        old::PASS,
        &mut recovery_entropy,
        Clock::Healthy(f.utc + 3),
    )
    .unwrap();
    assert!(restored.is_locked());
    restored.unlock(old::PASS).unwrap();
    let state = &restored.authority().unwrap().state;
    assert_eq!((state.change_next, state.change_watch_next), (1, Some(64)));
    assert_eq!(state.snapshot_schema(), 3);
    assert!(state.restricted && !state.authority_complete);
    assert!(state.authority.operations.is_empty() && state.authority.integrations.is_empty());
    assert!(
        state.scan.scan_tip.is_none()
            && state.scan.utxos.is_empty()
            && state.scan.transaction_history.is_empty()
    );
    assert!(state.observation.is_none() && restored.authority().unwrap().proof.is_none());

    let reference = json::parse(
        include_bytes!("../../tests/fixtures/runtime-owner-frontiers-v1.json"),
        Limits::WIRE,
    )
    .unwrap();
    let request = ReadRequest::GetAllocationFrontiers {
        wallet_id: state.wallet_id,
    };
    let before = restored.current_bytes().unwrap();
    let attempt = restored
        .auth_attempt_with(AuthRole::Owner, &mut recovery_entropy, Instant::now())
        .unwrap();
    let pending = restored
        .owner_challenge_with(attempt, [0x65; 32], &mut recovery_entropy)
        .unwrap();
    let proof = pending
        .challenge()
        .client_proof_after_server_check(&[0x91; 32])
        .unwrap();
    let owner = restored.authenticate_owner(pending, proof).unwrap();
    let actor = ReadSession::Owner(&owner);
    let mut check_frontiers = |wallet: &mut Wallet, id: &str| {
        let row = array(field(&reference, "success_cases"))
            .iter()
            .find(|row| text(field(row, "id")) == id)
            .unwrap();
        let context = wallet
            .read_barrier_with(actor, None, None, &mut recovery_entropy, ordinary_publish)
            .unwrap();
        let projected = wallet
            .project_read(actor, None, &context, &request)
            .unwrap();
        let frame = crate::local_protocol::encode_read_reply(
            &crate::local_protocol::CorrelationId::new("cli").unwrap(),
            projected,
        )
        .unwrap();
        assert_eq!(
            frame.as_bytes(),
            text(field(row, "payload_utf8")).as_bytes()
        );
        assert_eq!(wallet.current_bytes().unwrap(), before);
    };
    check_frontiers(&mut restored, "mainnet-restored-static");

    // Validate the synthetic projection operand without persisting it or deriving
    // the exhausted ranges. The actual restored store remains byte-identical.
    let unlocked = restored.unlocked.as_mut().unwrap();
    let mut exhausted = unlocked.state.clone();
    exhausted.receive_next = crate::bip32::EXHAUSTED;
    exhausted.change_next = crate::bip32::EXHAUSTED;
    exhausted.change_watch_next = None;
    exhausted.discovery_complete = false;
    let mut header = unlocked.header.clone();
    header.plaintext_schema = exhausted.snapshot_schema();
    unlocked.state = State::decode(&exhausted.encode().unwrap(), &header).unwrap();
    check_frontiers(&mut restored, "mainnet-restricted-exhausted");
}

#[test]
fn legacy_catching_up_upgrade_is_a_real_publication_when_old_fields_match() {
    let mut f = Fixture::new(Profile::Mainnet, false);
    let mut entropy = Entropy::new();
    let mut state = f.wallet.authority().unwrap().state.clone();
    state.scan.reset();
    state.availability = Availability::CatchingUp;
    f.wallet
        .commit_scan(state, &mut entropy, ordinary_publish)
        .unwrap();
    let before = f.wallet.info().unwrap().sequence;
    let bytes_before = f.raw();
    let now = f.at(0);
    f.wallet.begin_sync(f.store.chain(), &now).unwrap();
    assert_eq!(
        f.wallet.info().unwrap().sequence,
        before + 1,
        "new scope is a durable transition even when every legacy comparison field matches"
    );
    let header = Header::parse(&f.raw(), f.profile, Kind::Snapshot).unwrap();
    assert_eq!(header.plaintext_schema, 4);
    assert_eq!(
        f.wallet.authority().unwrap().state.change_watch_next,
        Some(64)
    );
    assert_ne!(f.raw(), bytes_before);
    assert!(f.wallet.authority().unwrap().proof.is_none());
    assert!(f.wallet.authority().unwrap().state.scan.scan_tip.is_none());
}

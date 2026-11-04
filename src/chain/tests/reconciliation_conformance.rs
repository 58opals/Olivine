//! Actual wallet producers over an explicitly conditional selected graph.
//! Synthetic header insertion is a private post-validation premise, not PoW,
//! mined ownership, a winning fork, a serialized Store or network evidence.
use super::*;
use crate::{
    block::{Block, Limits as BlockLimits},
    custody::{Header, Key, Kind},
    json::{self, Limits, Value},
    runtime_clock::{ClockMonitor, Sample},
    wallet::{Wallet, payments::conformance as pc},
    wallet_state::fixture_support::{assert_exact_bytes, reference_metadata},
};
use std::{
    fs,
    path::Path,
    time::{Duration, Instant},
};

fn field<'a>(value: &'a Value, key: &str) -> &'a Value {
    let Value::Object(fields) = value else {
        panic!("object")
    };
    &fields.iter().find(|(name, _)| name == key).unwrap().1
}
fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    let Value::String(value) = field(value, key) else {
        panic!("string")
    };
    value
}
fn number(value: &Value, key: &str) -> u64 {
    match field(value, key) {
        Value::Number(value) | Value::String(value) => value.parse().unwrap(),
        _ => panic!("number"),
    }
}
fn cases(value: &Value) -> &[Value] {
    let Value::Array(cases) = field(value, "cases") else {
        panic!("cases")
    };
    cases
}
fn case<'a>(index: &'a Value, id: &str) -> &'a Value {
    cases(index)
        .iter()
        .find(|row| text(row, "id") == id)
        .unwrap()
}
fn fixture(path: &str) -> Vec<u8> {
    fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join(path)).unwrap()
}
fn metadata(path: &str) -> Value {
    reference_metadata(&fixture(path)).unwrap()
}
fn snapshot(states: &Value, id: &str) -> Value {
    json::parse(
        &fixture(text(case(states, id), "snapshot_path")),
        Limits::SNAPSHOT,
    )
    .unwrap()
}
fn effect_utc(states: &Value, id: &str) -> u64 {
    number(field(&snapshot(states, id), "wallet"), "last_effect_utc")
}
fn body(index: &Value, id: &str) -> (Vec<u8>, [u8; 80]) {
    let row = case(index, id);
    let encoded = fixture(text(row, "body_path"));
    let bytes = pc::bytes(std::str::from_utf8(&encoded).unwrap().trim());
    let header = pc::bytes(text(row, "header_hex")).try_into().unwrap();
    (bytes, header)
}

/// No production validation entry point can insert these synthetic headers.
/// Only this module can supply the selected-node premise to the real wallet.
fn select_conditional_body(chain: &mut Chain, bodies: &Value, id: &str) {
    let row = case(bodies, id);
    let header: [u8; 80] = pc::bytes(text(row, "header_hex")).try_into().unwrap();
    let hash: Hash = pc::bytes(text(row, "header_hash_raw")).try_into().unwrap();
    assert_eq!(sha256d(&header), hash);
    if chain.indices.contains_key(&hash) {
        assert_eq!(chain.header(&hash), Some(&header));
        return;
    }
    let parent_hash: Hash = pc::bytes(text(field(row, "parent"), "hash"))
        .try_into()
        .unwrap();
    assert_eq!(&header[4..36], &parent_hash);
    if !chain.indices.contains_key(&parent_hash) {
        let ancestor = cases(bodies)
            .iter()
            .find(|entry| text(entry, "header_hash_raw") == text(field(row, "parent"), "hash"))
            .unwrap();
        select_conditional_body(chain, bodies, text(ancestor, "id"));
    }
    let mut checked = chain.clone();
    assert!(checked.replay_batch(&[header]).is_err(), "{id}");
    assert_eq!(checked, *chain);
    let parent = chain.indices[&parent_hash];
    let height = chain.nodes[parent].tip.height + 1;
    assert_eq!(u64::from(height), number(field(row, "point"), "height"));
    let mut one = [0; 32];
    one[0] = 1;
    let work = chain
        .selected_tip()
        .work
        .checked_add(Work::from_le_bytes(one))
        .unwrap();
    chain.insert_validated(Node {
        header,
        tip: Tip { height, hash, work },
        parent: Some(parent),
        validator: chain.nodes[parent].validator.clone(),
    });
    assert_eq!(chain.selected_tip().hash, hash);
}

struct Fixture {
    wallet: Wallet,
    scratch: pc::Scratch,
    chain: Chain,
    profile: Profile,
    clock: ClockMonitor,
    anchor: Instant,
    initial_utc: u64,
}
impl Fixture {
    fn open(
        states: &Value,
        bodies: &Value,
        profile: Profile,
        id: &str,
        selected_body: Option<&str>,
        key: &Key,
    ) -> Self {
        Self::open_at_sequence(
            states,
            bodies,
            profile,
            id,
            selected_body,
            key,
            number(case(states, id), "sequence"),
        )
    }
    /// Conditional authenticated-header recipe; the sealed plaintext is kept
    /// byte-for-byte while its legal counter position is supplied explicitly.
    fn open_at_sequence(
        states: &Value,
        bodies: &Value,
        profile: Profile,
        id: &str,
        selected_body: Option<&str>,
        key: &Key,
        sequence: u64,
    ) -> Self {
        let row = case(states, id);
        let bytes = fixture(text(row, "snapshot_path"));
        let root = json::parse(&bytes, Limits::SNAPSHOT).unwrap();
        let initial_utc = number(field(&root, "wallet"), "last_effect_utc");
        let header = Header {
            profile,
            wallet_id: std::array::from_fn(|i| 16 + i as u8),
            recovery_generation: std::array::from_fn(|i| 48 + i as u8),
            salt: std::array::from_fn(|i| i as u8),
            nonce: [0xd8; 24],
            sequence,
            kind: Kind::Snapshot,
            plaintext_schema: number(&root, "schema_version") as u32,
        };
        let (scratch, store) = pc::directory(profile, false);
        let mut chain = store.chain().clone();
        if let Some(id) = selected_body {
            select_conditional_body(&mut chain, bodies, id);
        }
        fs::write(
            scratch.0.join("w/wallet.oliv"),
            key.seal(&header, &bytes).unwrap(),
        )
        .unwrap();
        let mut wallet = Wallet::open(&scratch.0.join("w"), profile).unwrap();
        wallet
            .runtime_unlock(pc::PASS, Some(&chain), &mut pc::FixedEntropy::new())
            .unwrap();
        let anchor = Instant::now();
        let clock =
            ClockMonitor::start_at(initial_utc, Some(Duration::from_secs(initial_utc)), anchor)
                .unwrap();
        let result = Self {
            wallet,
            scratch,
            chain,
            profile,
            clock,
            anchor,
            initial_utc,
        };
        result.expect_at_sequence(states, id, sequence);
        result
    }
    fn sample(&mut self, utc: u64) -> Sample {
        self.clock
            .sample_at(
                self.wallet.effect_floor().unwrap(),
                Some(Duration::from_secs(utc)),
                self.anchor + Duration::from_secs(utc.checked_sub(self.initial_utc).unwrap()),
            )
            .unwrap()
    }
    fn expect(&self, states: &Value, id: &str) {
        self.expect_at_sequence(states, id, number(case(states, id), "sequence"));
    }
    fn expect_at_sequence(&self, states: &Value, id: &str, sequence: u64) {
        let row = case(states, id);
        let (header, bytes) = pc::disk(&self.scratch, self.profile);
        assert_eq!(header.sequence, sequence, "{id}");
        assert_exact_bytes(&bytes, &fixture(text(row, "snapshot_path")), id);
    }
    fn reopen_without_publication(&mut self) {
        self.wallet.lock();
        let path = self.scratch.0.join("w/wallet.oliv");
        let retained = fs::read(&path).unwrap();
        self.wallet
            .runtime_unlock(pc::PASS, Some(&self.chain), &mut pc::FixedEntropy::new())
            .unwrap();
        assert_exact_bytes(
            &fs::read(path).unwrap(),
            &retained,
            "retained known support",
        );
    }
    fn expect_clockless_support_loss(&self, states: &Value, id: &str) {
        self.expect_clockless_support_loss_at_sequence(
            states,
            id,
            number(case(states, id), "sequence"),
        );
    }
    fn expect_clockless_support_loss_at_sequence(&self, states: &Value, id: &str, sequence: u64) {
        let row = case(states, id);
        let mut expected = fixture(text(row, "snapshot_path"));
        // Declared before execution: ordinary owner reconciliation has no
        // clock sample, so it preserves the preceding conflicted literal's
        // effect floor. The sampled transition remains unchanged on disk.
        // These four comparisons are projected controls, not additional
        // literal fixture or sampled-clock evidence.
        let sampled_root = json::parse(&expected, Limits::SNAPSHOT).unwrap();
        let sampled_utc = number(field(&sampled_root, "wallet"), "last_effect_utc");
        let conflicted_id = format!("{}-conflicted", id.strip_suffix("-support-lost").unwrap());
        let retained = fixture(text(case(states, &conflicted_id), "snapshot_path"));
        let retained_root = json::parse(&retained, Limits::SNAPSHOT).unwrap();
        let retained_utc = number(field(&retained_root, "wallet"), "last_effect_utc");
        assert_eq!(sampled_utc, retained_utc.checked_add(1).unwrap(), "{id}");
        let sampled = format!("\"last_effect_utc\":\"{sampled_utc}\"");
        let clockless = format!("\"last_effect_utc\":\"{retained_utc}\"");
        assert_eq!(sampled.len(), clockless.len(), "{id}");
        let offsets: Vec<_> = expected
            .windows(sampled.len())
            .enumerate()
            .filter_map(|(offset, bytes)| (bytes == sampled.as_bytes()).then_some(offset))
            .collect();
        assert_eq!(offsets.len(), 1, "{id}");
        expected[offsets[0]..offsets[0] + sampled.len()].copy_from_slice(clockless.as_bytes());
        let (header, actual) = pc::disk(&self.scratch, self.profile);
        assert_eq!(header.sequence, sequence, "{id}");
        assert_exact_bytes(&actual, &expected, id);
    }
}

#[test]
fn reconciliation_wallet_produces_retains_and_reopens_conflict_through_owner_boundaries() {
    let states = metadata("tests/fixtures/reconciliation-states-v1.json");
    let bodies = metadata("tests/fixtures/reconciliation-bodies-v1.json");
    let key = Key::derive(pc::PASS, &std::array::from_fn(|i| i as u8)).unwrap();
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        for variant in ["one-input", "max100"] {
            let prefix = format!("{}-{variant}", pc::name(profile));
            let mut f = Fixture::open(
                &states,
                &bodies,
                profile,
                &format!("{prefix}-origin-held"),
                None,
                &key,
            );
            let body_id = format!("{prefix}-evidence");
            select_conditional_body(&mut f.chain, &bodies, &body_id);
            let selected_utc = effect_utc(&states, &format!("{prefix}-selected-before-body"));
            assert_eq!(selected_utc, f.initial_utc.checked_add(1).unwrap());
            let selected = f.sample(selected_utc);
            f.wallet.sync_reconcile(&f.chain, &selected).unwrap();
            f.expect(&states, &format!("{prefix}-selected-before-body"));
            // With a reconciled CatchingUp candidate, passive initialization
            // preserves the exact frontiers and does not publish an extra row.
            f.wallet.begin_passive_sync(&f.chain, &selected).unwrap();
            f.expect(&states, &format!("{prefix}-selected-before-body"));
            let (bytes, header) = body(&bodies, &body_id);
            let parsed = Block::parse(&bytes, &header, BlockLimits::default()).unwrap();
            let accounted_utc = effect_utc(&states, &format!("{prefix}-accounted-held"));
            assert_eq!(accounted_utc, selected_utc.checked_add(1).unwrap());
            let current_root = snapshot(&states, &format!("{prefix}-current-held"));
            let current_utc = number(field(&current_root, "wallet"), "last_effect_utc");
            let observed_utc = number(
                field(field(&current_root, "chain_view"), "last_peer_observation"),
                "observed_utc",
            );
            assert_eq!(observed_utc, accounted_utc);
            assert_eq!(current_utc, accounted_utc);
            // Keep the sealed original peer receipt; accepting its body does
            // not renew that observation's UTC or monotonic origin.
            let observed = f.sample(observed_utc);
            f.wallet
                .sync_scan_block(&f.chain, &parsed, &observed)
                .unwrap();
            f.expect(&states, &format!("{prefix}-accounted-held"));
            let current = f.sample(current_utc);
            f.wallet
                .complete_sync(&f.chain, &observed, &current)
                .unwrap();
            f.expect(&states, &format!("{prefix}-current-held"));
            let conflicted_utc = effect_utc(&states, &format!("{prefix}-conflicted"));
            assert_eq!(conflicted_utc, current_utc.checked_add(1).unwrap());
            let now = f.sample(conflicted_utc);
            f.wallet
                .complete_sync_evidence(&f.chain, &parsed, &observed, &now)
                .unwrap();
            f.expect(&states, &format!("{prefix}-conflicted"));
            f.reopen_without_publication();
            f.expect(&states, &format!("{prefix}-conflicted"));
            select_conditional_body(&mut f.chain, &bodies, &format!("{prefix}-competing-empty"));
            f.wallet.reconcile_chain(&f.chain).unwrap();
            f.expect_clockless_support_loss(&states, &format!("{prefix}-support-lost"));
            let retained = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
            f.wallet.reconcile_chain(&f.chain).unwrap();
            assert_exact_bytes(
                &fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(),
                &retained,
                "repeated support loss cannot invalidate twice",
            );
        }
    }
}

#[test]
fn reconciliation_wallet_produces_and_consumes_later_priors_without_reactivating_history() {
    let states = metadata("tests/fixtures/reconciliation-states-v1.json");
    let bodies = metadata("tests/fixtures/reconciliation-bodies-v1.json");
    let key = Key::derive(pc::PASS, &std::array::from_fn(|i| i as u8)).unwrap();
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        for (before, body_id, after, competing, undone) in [
            (
                "one-input-later-selected",
                "one-input-later-spend",
                "one-input-later-conflict-prior",
                "one-input-later-empty-branch",
                "one-input-later-undo",
            ),
            (
                "zero-later-later-selected",
                "zero-later-later-spend",
                "zero-later-later-conflict-prior",
                "zero-later-later-empty-branch",
                "zero-later-later-undo",
            ),
            (
                "confirmed-later-selected",
                "confirmed-later-spend",
                "confirmed-later-prior",
                "confirmed-later-empty-branch",
                "confirmed-later-undo",
            ),
        ] {
            let network = pc::name(profile);
            let body_id = format!("{network}-{body_id}");
            let mut f = Fixture::open(
                &states,
                &bodies,
                profile,
                &format!("{network}-{before}"),
                Some(&body_id),
                &key,
            );
            let (bytes, header) = body(&bodies, &body_id);
            let parsed = Block::parse(&bytes, &header, BlockLimits::default()).unwrap();
            let utc = effect_utc(&states, &format!("{network}-{after}"));
            assert_eq!(utc, f.initial_utc.checked_add(1).unwrap());
            let sample = f.sample(utc);
            f.wallet
                .sync_scan_block(&f.chain, &parsed, &sample)
                .unwrap();
            f.expect(&states, &format!("{network}-{after}"));
            select_conditional_body(&mut f.chain, &bodies, &format!("{network}-{competing}"));
            f.wallet.reconcile_chain(&f.chain).unwrap();
            f.expect(&states, &format!("{network}-{undone}"));
            // The same selected view cannot append or consume the prior twice.
            let retained = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
            f.wallet.reconcile_chain(&f.chain).unwrap();
            assert_exact_bytes(
                &fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(),
                &retained,
                "repeated later-prior reconciliation",
            );
        }
    }
}

#[test]
fn reconciliation_wallet_refuses_prior_accounting_atomically_at_the_reopening_sequence_boundary() {
    let states = metadata("tests/fixtures/reconciliation-states-v1.json");
    let bodies = metadata("tests/fixtures/reconciliation-bodies-v1.json");
    let key = Key::derive(pc::PASS, &std::array::from_fn(|i| i as u8)).unwrap();
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        for (before, body_id, after) in [
            (
                "one-input-later-selected",
                "one-input-later-spend",
                "one-input-later-conflict-prior",
            ),
            (
                "zero-later-later-selected",
                "zero-later-later-spend",
                "zero-later-later-conflict-prior",
            ),
            (
                "confirmed-later-selected",
                "confirmed-later-spend",
                "confirmed-later-prior",
            ),
        ] {
            let network = pc::name(profile);
            let before = format!("{network}-{before}");
            let body_id = format!("{network}-{body_id}");
            // Independent boundary recipe: the current Resolution retains
            // exactly one mandatory reopening publication at MAX-1. An
            // optional block plus populated prior cannot consume that slot.
            let mut f = Fixture::open_at_sequence(
                &states,
                &bodies,
                profile,
                &before,
                Some(&body_id),
                &key,
                u64::MAX - 1,
            );
            let protected = fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap();
            let info = f.wallet.info().unwrap();
            let scan = f.wallet.scan_view().unwrap();
            let utxos = f.wallet.scanned_utxos().unwrap();
            let history = f.wallet.scanned_transactions().unwrap();
            let (bytes, header) = body(&bodies, &body_id);
            let parsed = Block::parse(&bytes, &header, BlockLimits::default()).unwrap();
            let utc = effect_utc(&states, &format!("{network}-{after}"));
            assert_eq!(utc, f.initial_utc.checked_add(1).unwrap());
            let sample = f.sample(utc);
            let error = f
                .wallet
                .sync_scan_block(&f.chain, &parsed, &sample)
                .unwrap_err();
            assert!(
                matches!(&error, crate::wallet::Error::ResourceUnavailable),
                "{before}: {error}"
            );
            assert_exact_bytes(
                &fs::read(f.scratch.0.join("w/wallet.oliv")).unwrap(),
                &protected,
                "refused accounting cannot publish partial Undo or prior",
            );
            f.expect_at_sequence(&states, &before, u64::MAX - 1);
            assert_eq!(f.wallet.info().unwrap(), info);
            assert_eq!(f.wallet.scan_view().unwrap(), scan);
            assert_eq!(f.wallet.scanned_utxos().unwrap(), utxos);
            assert_eq!(f.wallet.scanned_transactions().unwrap(), history);
            f.reopen_without_publication();
            f.expect_at_sequence(&states, &before, u64::MAX - 1);
        }
    }
}

#[test]
fn reconciliation_wallet_keeps_the_accepted_held_base_when_resettlement_cannot_reopen() {
    let states = metadata("tests/fixtures/reconciliation-states-v1.json");
    let bodies = metadata("tests/fixtures/reconciliation-bodies-v1.json");
    let key = Key::derive(pc::PASS, &std::array::from_fn(|i| i as u8)).unwrap();
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let prefix = format!("{}-one-input", pc::name(profile));
        let evidence_id = format!("{prefix}-evidence");
        // The immutable original resolved plaintext starts four publications
        // from exhaustion. Only its authenticated Header counter is projected.
        let mut f = Fixture::open_at_sequence(
            &states,
            &bodies,
            profile,
            &format!("{prefix}-conflicted"),
            Some(&evidence_id),
            &key,
            u64::MAX - 4,
        );
        let original_selected = f.chain.selected;
        select_conditional_body(&mut f.chain, &bodies, &format!("{prefix}-competing-empty"));
        let competing_hash = f.chain.selected_tip().hash;
        f.wallet.reconcile_chain(&f.chain).unwrap();
        f.expect_clockless_support_loss_at_sequence(
            &states,
            &format!("{prefix}-support-lost"),
            u64::MAX - 3,
        );

        // The private post-validation premise selects the original node while
        // retaining both known headers, including the wallet's previous tip.
        // This does not claim actual work superiority or a winning fork.
        f.chain.selected = original_selected;
        assert!(f.chain.header(&competing_hash).is_some());
        let replayed_id = format!("{prefix}-replayed-held");
        let replayed = snapshot(&states, &replayed_id);
        let accepted_utc = number(field(&replayed, "wallet"), "last_effect_utc");
        let prior_observed_utc = number(
            field(field(&replayed, "chain_view"), "last_peer_observation"),
            "observed_utc",
        );
        assert_eq!(accepted_utc, f.initial_utc.checked_add(1).unwrap());
        assert!(prior_observed_utc < accepted_utc);
        // The logical replayed-held literal retains its earlier stored peer
        // observation. This owning flow instead supplies a fresh accepted-time
        // terminal after reselection; no old receipt crosses that boundary.
        // The declared projection changes only that named field, preserving
        // every other canonical byte and the original literal on disk.
        let mut expected = fixture(text(case(&states, &replayed_id), "snapshot_path"));
        let prior_peer = format!("\"observed_utc\":\"{prior_observed_utc}\"");
        let fresh_peer = format!("\"observed_utc\":\"{accepted_utc}\"");
        assert_eq!(prior_peer.len(), fresh_peer.len());
        let offsets: Vec<_> = expected
            .windows(prior_peer.len())
            .enumerate()
            .filter_map(|(offset, bytes)| (bytes == prior_peer.as_bytes()).then_some(offset))
            .collect();
        assert_eq!(offsets.len(), 1, "{replayed_id}");
        expected[offsets[0]..offsets[0] + prior_peer.len()].copy_from_slice(fresh_peer.as_bytes());
        let reselected = f.sample(accepted_utc);
        f.wallet.sync_reconcile(&f.chain, &reselected).unwrap();
        assert_eq!(pc::disk(&f.scratch, profile).0.sequence, u64::MAX - 2);
        let observed = f.sample(accepted_utc);
        let (bytes, header) = body(&bodies, &evidence_id);
        let parsed = Block::parse(&bytes, &header, BlockLimits::default()).unwrap();
        f.wallet
            .sync_scan_block(&f.chain, &parsed, &observed)
            .unwrap();
        let (base_header, base_bytes) = pc::disk(&f.scratch, profile);
        assert_eq!(base_header.sequence, u64::MAX - 1);
        let base = json::parse(&base_bytes, Limits::SNAPSHOT).unwrap();
        assert_eq!(
            text(field(&base, "chain_view"), "availability"),
            "catchingUp"
        );
        // Before optional settlement, the actual accepted base already owns
        // the held liability, original signed bytes and single invalidation.
        for name in [
            "schema_version",
            "wallet",
            "owner_reference",
            "integrations",
            "grants",
            "request_bindings",
            "address_allocations",
            "utxos",
            "operations",
            "block_undo",
            "transaction_history",
        ] {
            assert_eq!(
                field(&base, name),
                field(&replayed, name),
                "{prefix}: {name}"
            );
        }
        let now = f.sample(accepted_utc);
        // Appending a valid R at MAX would lose its mandatory reopening slot.
        // The ended held base requires no such slot, so coherent Current is
        // still published successfully, without appending or resurrecting R.
        f.wallet
            .complete_sync_evidence(&f.chain, &parsed, &observed, &now)
            .unwrap();
        let (header, actual) = pc::disk(&f.scratch, profile);
        assert_eq!(header.sequence, u64::MAX);
        assert_exact_bytes(&actual, &expected, &replayed_id);
        f.reopen_without_publication();
        let (header, actual) = pc::disk(&f.scratch, profile);
        assert_eq!(header.sequence, u64::MAX);
        assert_exact_bytes(&actual, &expected, &replayed_id);
    }
}

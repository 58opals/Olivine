//! Receive transitions over an explicitly complete synthetic scope. These
//! kernel checks do not claim mined ownership or real historical backfill.
use super::*;

fn covered(end: u32) -> Fixture {
    let mut f = Fixture::new(Profile::Mainnet, true);
    let mut state = f.wallet.authority().unwrap().state.clone();
    assert_eq!(state.receive_next, 3);
    state.receive_watch_next = Some(end);
    f.wallet
        .commit_payment_candidate(state, None, &mut Entropy::new(), ordinary_publish)
        .unwrap();
    f.warm();
    let now = f.at(0);
    f.wallet.complete_sync(f.store.chain(), &now, &now).unwrap();
    f
}

fn allocate(f: &mut Fixture, request: u8, seconds: u64) -> Receive {
    let account = f.wallet.info().unwrap().account_id;
    f.wallet
        .receive(
            account,
            f.profile,
            [request; 32],
            Clock::Healthy(f.utc + seconds),
        )
        .unwrap()
}

#[test]
fn receive_inside_coverage_preserves_payment_accounting_replay_and_original_proof_age() {
    let mut f = covered(4);
    let mut entropy = Entropy::new();
    let _session = prepared(&mut f, &mut entropy);
    let state = f.wallet.authority().unwrap().state.clone();
    let payment = state
        .authority
        .operations
        .iter()
        .find(|o| o.operation_id == old::OP)
        .unwrap()
        .clone();
    let allocation = allocate(&mut f, 0x89, 3);
    let after = &f.wallet.authority().unwrap().state;
    assert_eq!(
        after
            .allocations
            .iter()
            .find(|row| row.id == allocation.allocation_id)
            .unwrap()
            .index,
        3
    );
    assert_eq!(after.receive_next, 4);
    assert_eq!(after.receive_watch_next, Some(4));
    assert_eq!(after.scan, state.scan);
    assert_eq!(after.observation, state.observation);
    assert_eq!(after.restriction_revision, state.restriction_revision);
    assert_eq!(
        after
            .authority
            .operations
            .iter()
            .find(|o| o.operation_id == old::OP),
        Some(&payment)
    );
    let bytes = f.raw();
    let account = after.account;
    let replay = f
        .wallet
        .receive(account, f.profile, [0x89; 32], Clock::Unavailable)
        .unwrap();
    assert_eq!(replay, allocation);
    assert_eq!(f.raw(), bytes);
    let at60 = f.at(60_000_000_000);
    assert_eq!(
        f.wallet
            .sync_view_sampled(&f.store, &at60)
            .unwrap()
            .availability,
        Availability::Current
    );
    let expired = f.at(60_000_000_001);
    assert_eq!(
        f.wallet
            .sync_view_sampled(&f.store, &expired)
            .unwrap()
            .availability,
        Availability::Unavailable
    );
}

#[test]
fn exhausted_receive_scope_requires_inclusive_backfill_and_closes_unsubmitted_work() {
    let mut f = covered(3);
    let mut entropy = Entropy::new();
    let _session = prepared(&mut f, &mut entropy);
    let old_bindings = f
        .wallet
        .authority()
        .unwrap()
        .state
        .authority
        .request_bindings
        .clone();
    allocate(&mut f, 0x8a, 3);
    let state = &f.wallet.authority().unwrap().state;
    assert_eq!((state.receive_next, state.receive_watch_next), (4, Some(4)));
    assert!(state.scan.scan_tip.is_none());
    assert!(
        state.scan.utxos.is_empty()
            && state.scan.undo.is_empty()
            && state.scan.transaction_history.is_empty()
    );
    assert!(state.authority.request_bindings.starts_with(&old_bindings));
    assert_eq!(
        operation(&f, old::OP).closure_reason,
        Some(crate::authority::ClosureReason::FailedUnsubmitted)
    );
    assert!(f.wallet.authority().unwrap().proof.is_none());
    let now = f.at(4_000_000_000);
    f.wallet.begin_sync(f.store.chain(), &now).unwrap();
    let state = &f.wallet.authority().unwrap().state;
    assert_eq!(state.receive_watch_next, Some(68));
    assert!(!state.scan.complete());
}

#[test]
fn receive_cannot_expand_beyond_backfillable_watch_capacity() {
    let mut f = covered(3);
    let mut state = f.wallet.authority().unwrap().state.clone();
    state.change_watch_next = Some(wallet_scan::MAX_WATCHES as u32 - 3);
    state.scan.reset();
    state.availability = Availability::CatchingUp;
    f.wallet
        .commit_payment_candidate(state, None, &mut OsEntropy, ordinary_publish)
        .unwrap();
    let before = f.raw();
    let account = f.wallet.info().unwrap().account_id;
    assert!(matches!(
        f.wallet
            .receive(account, f.profile, [0x8c; 32], Clock::Healthy(f.utc + 1)),
        Err(Error::ResourceUnavailable)
    ));
    assert_eq!(f.raw(), before);
    assert_eq!(f.wallet.info().unwrap().receive_next, 3);
}

#[test]
fn receive_scope_reopens_locked_and_recovery_retains_range_without_coverage() {
    let mut f = covered(8);
    allocate(&mut f, 0x8b, 1);
    let scan = f.wallet.authority().unwrap().state.scan.clone();
    f.wallet
        .export_recovery("receive.recovery", old::PASS, Clock::Healthy(f.utc + 2))
        .unwrap();
    let package = fs::read(f.scratch.0.join("w/receive.recovery")).unwrap();
    assert_eq!(
        Header::parse(&package, f.profile, Kind::Recovery)
            .unwrap()
            .plaintext_schema,
        4
    );
    let Fixture {
        wallet,
        scratch,
        profile,
        utc,
        ..
    } = f;
    drop(wallet);
    let mut reopened = Wallet::open(&scratch.0.join("w"), profile).unwrap();
    assert!(reopened.is_locked());
    reopened.unlock(old::PASS).unwrap();
    let state = &reopened.authority().unwrap().state;
    assert_eq!((state.receive_next, state.receive_watch_next), (4, Some(8)));
    assert_eq!(state.scan, scan);
    assert!(reopened.authority().unwrap().proof.is_none());
    let mut restored = Wallet::recover_with(
        &scratch.0.join("receive-restored"),
        profile,
        &package,
        old::PASS,
        old::PASS,
        &mut OsEntropy,
        Clock::Healthy(utc + 3),
    )
    .unwrap();
    restored.unlock(old::PASS).unwrap();
    let state = &restored.authority().unwrap().state;
    assert_eq!((state.receive_next, state.receive_watch_next), (4, Some(8)));
    assert!(state.restricted && !state.authority_complete);
    assert!(!state.scan.complete() && state.scan.undo.is_empty() && state.scan.utxos.is_empty());
    assert!(state.observation.is_none() && restored.authority().unwrap().proof.is_none());
}

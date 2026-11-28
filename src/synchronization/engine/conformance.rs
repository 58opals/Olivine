//! Real receipt/effect kernels at fixed private clock observations; no public
//! Completion/time/ready constructor and no synthetic header admission.
use super::*;
use crate::{
    custody::{Header, Key, Kind},
    wallet_disk::Directory,
};
use std::{
    fs,
    sync::atomic::{AtomicU64, Ordering},
};
static NEXT: AtomicU64 = AtomicU64::new(0);
const PASS: &[u8] = b"olivine synthetic passphrase";
mod directory;
mod https;
pub(crate) mod m4e;
mod reconciliation;
pub(crate) mod retry;
struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        use std::os::unix::fs::PermissionsExt;
        let p = std::env::temp_dir().join(format!(
            "olivine-receipt-engine-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&p).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
        Self(p)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn bytes(h: &str) -> Vec<u8> {
    h.trim()
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}
fn fixture(root: &Path) -> (Wallet, ChainStore, u64) {
    fixture_with(root, false)
}
fn fixture_with(root: &Path, unscanned: bool) -> (Wallet, ChainStore, u64) {
    let c = include_str!("../../../tests/fixtures/custody-envelope-v1.tsv")
        .lines()
        .find(|l| l.starts_with("mainnet-snapshot\t"))
        .unwrap()
        .split('\t')
        .collect::<Vec<_>>();
    let mut header = Header::parse(&bytes(c[11]), Profile::Mainnet, Kind::Snapshot).unwrap();
    header.sequence = 42;
    header.plaintext_schema = 2;
    header.nonce = [0xc3; 24];
    let data: &[u8] = if unscanned {
        include_bytes!("../../../tests/fixtures/authority-mainnet-plaintext-v1.json")
    } else {
        include_bytes!("../../../tests/fixtures/reads-mainnet-complete-plaintext-v1.json")
    };
    let p = data.strip_suffix(b"\n").unwrap();
    let state = crate::wallet_state::State::decode(p, &header).unwrap();
    let utc = state.last_effect;
    drop(state);
    let key = Key::derive(PASS, &header.salt).unwrap();
    let dir = Directory::create(&root.join("wallet")).unwrap();
    dir.write_new_checked(
        "owner.bootstrap",
        &std::array::from_fn::<_, 32, _>(|i| 0x60 + i as u8),
    )
    .map_err(|e| e.error)
    .unwrap();
    dir.publish(&key.seal(&header, p).unwrap(), true)
        .map_err(|e| e.error)
        .unwrap();
    drop(dir);
    let mut wallet = Wallet::open(&root.join("wallet"), Profile::Mainnet).unwrap();
    wallet.unlock(PASS).unwrap();
    let c: Vec<[u8; 80]> =
        include_str!("../../../tests/fixtures/mainnet-970882-970892.headers.hex")
            .lines()
            .map(|l| bytes(l).try_into().unwrap())
            .collect();
    let d: Vec<[u8; 80]> = include_str!("../../../tests/fixtures/mainnet-970893-970900.hex")
        .lines()
        .map(|l| bytes(l).try_into().unwrap())
        .collect();
    let mut store = ChainStore::create(&root.join("headers"), Profile::Mainnet, &c).unwrap();
    store.replay_batch(&d).unwrap();
    (wallet, store, utc)
}
#[test]
fn original_receipt_time_anchor_and_effect_floor_are_independent() {
    let mut count = 0;
    for line in include_str!("../../../tests/fixtures/sync-receipt-observations-v1.tsv")
        .lines()
        .skip(1)
    {
        let c: Vec<_> = line.split('\t').collect();
        let scratch = Scratch::new();
        let (mut wallet, mut store, utc) = fixture(&scratch.0);
        let start = Instant::now();
        let duration = |s: &str| Duration::from_nanos(s.parse().unwrap());
        let mut receipt_clock =
            ClockMonitor::start_at(utc, Some(Duration::from_secs(utc)), start).unwrap();
        let actor_start = if c[6] == "foreign" {
            start + Duration::from_nanos(1)
        } else {
            start
        };
        let mut actor_clock =
            ClockMonitor::start_at(utc, Some(Duration::from_secs(utc)), actor_start).unwrap();
        let receipt = receipt_clock
            .sample_at(
                utc,
                Some(Duration::from_secs(utc) + duration(c[1])),
                start + duration(c[2]),
            )
            .unwrap();
        let floor_ns = duration(c[5]);
        let floor = utc + floor_ns.as_secs();
        if !floor_ns.is_zero() {
            let floor_sample = actor_clock
                .sample_at(
                    floor,
                    Some(Duration::from_secs(utc) + floor_ns),
                    actor_start + floor_ns,
                )
                .unwrap();
            wallet.sync_reconcile(store.chain(), &floor_sample).unwrap();
        }
        let now = actor_clock
            .sample_at(
                floor,
                Some(Duration::from_secs(utc) + duration(c[3])),
                actor_start + duration(c[4]),
            )
            .unwrap();
        let before_wallet = fs::read(scratch.0.join("wallet/wallet.oliv")).unwrap();
        let before_headers = fs::read(scratch.0.join("headers")).unwrap();
        let mut run = SyncRun::new(
            "127.0.0.1:0".parse().unwrap(),
            scratch.0.join("spool"),
            SyncLimits::default(),
        )
        .unwrap();
        let expected = Expected::Headers {
            cursor: store.download_tip().hash,
        };
        let outcome = run.apply_sampled(
            expected,
            Parsed::Headers(&[]),
            receipt,
            &now,
            &mut store,
            &mut wallet,
        );
        if c[7] == "refuse" {
            assert!(
                matches!(outcome, Err(Error::Clock(runtime_clock::Error::Backwards))),
                "{}",
                c[0]
            );
            assert_eq!(
                fs::read(scratch.0.join("wallet/wallet.oliv")).unwrap(),
                before_wallet
            );
            assert_eq!(fs::read(scratch.0.join("headers")).unwrap(), before_headers);
        } else {
            outcome.unwrap();
            let progress = run.finish_sampled(&store, &mut wallet, &now).unwrap();
            let observed = wallet.scan_view().unwrap().observed_at_utc.unwrap();
            assert_eq!(
                observed,
                utc + c[8].parse::<u64>().unwrap() / 1_000_000_000,
                "{}",
                c[0]
            );
            assert!(wallet.effect_floor().unwrap() >= floor);
            match c[7] {
                "current" | "accept-original" => assert_eq!(
                    progress.view.availability,
                    Availability::Current,
                    "{}",
                    c[0]
                ),
                "staleState" => {
                    assert_eq!(progress.view.availability, Availability::Unavailable);
                    assert_eq!(
                        progress.view.blocker,
                        Some(crate::wallet_freshness::Blocker::StaleState)
                    );
                }
                _ => panic!("unknown receipt policy"),
            }
        }
        count += 1;
    }
    assert_eq!(count, 6);
}
#[test]
fn stale_cursor_and_scan_position_refuse_before_engine_store_mutation() {
    let scratch = Scratch::new();
    let (mut wallet, mut store, utc) = fixture(&scratch.0);
    // Use the real private acceptance sample rather than an OS refresh against
    // this old historical anchor.
    let start = Instant::now();
    let mut clock = ClockMonitor::start_at(utc, Some(Duration::from_secs(utc)), start).unwrap();
    let sample = clock
        .sample_at(utc, Some(Duration::from_secs(utc)), start)
        .unwrap();
    let before = fs::read(scratch.0.join("wallet/wallet.oliv")).unwrap();
    let headers = fs::read(scratch.0.join("headers")).unwrap();
    let mut run = SyncRun::new(
        "127.0.0.1:0".parse().unwrap(),
        scratch.0.join("spool"),
        SyncLimits::default(),
    )
    .unwrap();
    assert!(matches!(
        run.apply_sampled(
            Expected::Headers {
                cursor: store.chain().profile().checkpoint_hash()
            },
            Parsed::Headers(&[]),
            sample.clone(),
            &sample,
            &mut store,
            &mut wallet
        ),
        Err(Error::StaleWork)
    ));
    let old_header: [u8; 80] = bytes(
        include_str!("../../../tests/fixtures/mainnet-970882-970892.headers.hex")
            .lines()
            .last()
            .unwrap(),
    )
    .try_into()
    .unwrap();
    assert!(matches!(
        run.apply_sampled(
            Expected::Block { header: old_header },
            Parsed::Headers(&[]),
            sample.clone(),
            &sample,
            &mut store,
            &mut wallet
        ),
        Err(Error::StaleWork)
    ));
    assert_eq!(
        fs::read(scratch.0.join("wallet/wallet.oliv")).unwrap(),
        before
    );
    assert_eq!(fs::read(scratch.0.join("headers")).unwrap(), headers);
}

fn completion(work: &Work) -> Completion {
    // Private scripted acquisition envelope: these tests own identity and apply
    // boundaries. Actual Work.execute and wire evidence are covered by the
    // separate held-loopback owner test, not asserted by this constructor.
    Completion {
        marker: work.marker.clone(),
        number: work.number,
        outcome: Ok(Acquired::Headers(Vec::new())),
        receipt: work.dispatch.refresh(work.floor),
        connection: None,
    }
}

#[test]
fn pending_start_resumes_headers_without_requesting_a_historical_body() {
    let scratch = Scratch::new();
    let root = &scratch.0;
    let wallet_path = root.join("wallet");
    let headers_path = root.join("headers");
    let profile = Profile::Chipnet;
    let context: Vec<[u8; 80]> =
        include_str!("../../../tests/fixtures/chipnet-325617-325627.headers.hex")
            .lines()
            .map(|line| bytes(line).try_into().unwrap())
            .collect();
    let descendant: [u8; 80] = bytes(
        include_str!("../../../tests/fixtures/chipnet-325628-325635.headers.hex")
            .lines()
            .next()
            .unwrap(),
    )
    .try_into()
    .unwrap();
    let descendant_hash = crate::hash::sha256d(&descendant);
    Wallet::create_dedicated(&wallet_path, profile, PASS, true).unwrap();
    let mut wallet = Wallet::open(&wallet_path, profile).unwrap();
    wallet.unlock(PASS).unwrap();
    let mut store = ChainStore::create(&headers_path, profile, &context).unwrap();
    let mut clock = ClockMonitor::new(wallet.effect_floor().unwrap()).unwrap();
    let peer = "127.0.0.1:1".parse().unwrap();

    let mut first = SyncRun::new(
        peer,
        root.clone(),
        SyncLimits {
            max_header_batches: 1,
            ..Default::default()
        },
    )
    .unwrap();
    let Step::Acquire(work) = first.next(&mut store, &mut wallet, &mut clock).unwrap() else {
        panic!("expected header acquisition");
    };
    assert!(matches!(work.request, Request::Headers(_)));
    let mut done = completion(&work);
    done.outcome = Ok(Acquired::Headers(vec![descendant]));
    first
        .accept(done, &mut store, &mut wallet, &mut clock)
        .unwrap();
    let Step::Complete(progress) = first.next(&mut store, &mut wallet, &mut clock).unwrap() else {
        panic!("exhausted pending header budget must not dispatch a body");
    };
    assert_eq!(progress.admitted_headers, 1);
    assert_eq!(progress.scanned_blocks, 0);
    assert!(!progress.header_complete);
    assert_eq!(progress.view.scan_tip, None);
    drop(first);
    drop((store, wallet));

    let mut store = ChainStore::open(&headers_path, profile, &context).unwrap();
    let mut wallet = Wallet::open(&wallet_path, profile).unwrap();
    wallet.unlock(PASS).unwrap();
    let mut clock = ClockMonitor::new(wallet.effect_floor().unwrap()).unwrap();
    assert!(wallet.scan_start_pending().unwrap());
    assert_eq!(wallet.scan_first_point().unwrap(), None);
    assert_eq!(store.download_tip().hash, descendant_hash);
    let mut directory = SyncRun::for_source(
        Source::Directory(root.clone()),
        root.clone(),
        SyncLimits::default(),
        RunPurpose::Receive,
        None,
        None,
    )
    .unwrap();
    assert!(matches!(
        directory.next(&mut store, &mut wallet, &mut clock),
        Err(Error::InvalidView)
    ));
    drop(directory);

    let mut resumed = SyncRun::new(peer, root.clone(), SyncLimits::default()).unwrap();
    let Step::Acquire(work) = resumed.next(&mut store, &mut wallet, &mut clock).unwrap() else {
        panic!("expected resumed header acquisition");
    };
    let Request::Headers(request) = &work.request else {
        panic!("resumed fast start must verify the terminal header before a body");
    };
    assert_eq!(request.locators().first(), Some(&descendant_hash));
    resumed
        .accept(completion(&work), &mut store, &mut wallet, &mut clock)
        .unwrap();
    assert!(matches!(
        resumed.next(&mut store, &mut wallet, &mut clock),
        Err(Error::Wallet(wallet::Error::Freshness(
            wallet::Blocker::StaleState
        )))
    ));
    assert!(wallet.scan_start_pending().unwrap());
    assert_eq!(wallet.scan_view().unwrap().scan_tip, None);
}

#[test]
fn work_identity_lease_deadline_and_lifecycle_are_enforced_at_actual_engine_boundaries() {
    let scratch = Scratch::new();
    let (mut wallet, mut store, _) = fixture(&scratch.0);
    let mut clock = ClockMonitor::new(wallet.effect_floor().unwrap()).unwrap();
    let mut run = SyncRun::new(
        "127.0.0.1:1".parse().unwrap(),
        scratch.0.join("spool"),
        SyncLimits::default(),
    )
    .unwrap();
    let Step::Acquire(work) = run.next(&mut store, &mut wallet, &mut clock).unwrap() else {
        panic!("owned work")
    };
    assert!(matches!(
        run.next(&mut store, &mut wallet, &mut clock).unwrap(),
        Step::Waiting
    ));
    let before = fs::read(scratch.0.join("wallet/wallet.oliv")).unwrap();
    let headers = fs::read(scratch.0.join("headers")).unwrap();
    let mut foreign = completion(&work);
    foreign.marker = Arc::new(());
    assert!(matches!(
        run.accept(foreign, &mut store, &mut wallet, &mut clock),
        Err(Error::InvalidWork)
    ));
    assert_eq!(
        fs::read(scratch.0.join("wallet/wallet.oliv")).unwrap(),
        before
    );
    assert_eq!(fs::read(scratch.0.join("headers")).unwrap(), headers);
    let mut wrong_step = completion(&work);
    wrong_step.number += 1;
    assert!(matches!(
        run.accept(wrong_step, &mut store, &mut wallet, &mut clock),
        Err(Error::InvalidWork)
    ));
    assert!(run.is_expected_completion(&completion(&work)));
    // A consumed result cannot be applied a second time, even in the owning
    // child that can construct a second private envelope for this assertion.
    let again = completion(&work);
    run.accept(completion(&work), &mut store, &mut wallet, &mut clock)
        .unwrap();
    let after = fs::read(scratch.0.join("wallet/wallet.oliv")).unwrap();
    assert!(matches!(
        run.accept(again, &mut store, &mut wallet, &mut clock),
        Err(Error::InvalidWork)
    ));
    assert_eq!(
        fs::read(scratch.0.join("wallet/wallet.oliv")).unwrap(),
        after
    );
    drop(work);
    drop(run);
    let mut run = SyncRun::new(
        "127.0.0.1:1".parse().unwrap(),
        scratch.0.join("spool"),
        SyncLimits::default(),
    )
    .unwrap();
    let Step::Acquire(work) = run.next(&mut store, &mut wallet, &mut clock).unwrap() else {
        panic!("owned work")
    };
    let result = completion(&work);
    drop(run);
    drop(work);
    // The observable Busy refusal proves the Completion retains the lease.
    let mut second = SyncRun::new(
        "127.0.0.1:1".parse().unwrap(),
        scratch.0.join("spool"),
        SyncLimits::default(),
    )
    .unwrap();
    assert!(matches!(
        second.next(&mut store, &mut wallet, &mut clock),
        Err(Error::Wallet(crate::wallet::Error::Busy))
    ));
    drop(result);
    drop(second);
    let mut run = SyncRun::new(
        "127.0.0.1:1".parse().unwrap(),
        scratch.0.join("spool"),
        SyncLimits::default(),
    )
    .unwrap();
    let Step::Acquire(mut work) = run.next(&mut store, &mut wallet, &mut clock).unwrap() else {
        panic!("owned work")
    };
    work.deadline = Instant::now() - Duration::from_millis(1);
    let result = work.execute();
    assert!(
        matches!(result.outcome, Err(Error::Timeout)),
        "expired queued work refuses before connecting"
    );
    drop(result);
    drop(run);
    let mut run = SyncRun::new(
        "127.0.0.1:1".parse().unwrap(),
        scratch.0.join("spool"),
        SyncLimits::default(),
    )
    .unwrap();
    let Step::Acquire(work) = run.next(&mut store, &mut wallet, &mut clock).unwrap() else {
        panic!("owned work")
    };
    let result = completion(&work);
    drop(work);
    wallet.lock();
    wallet.unlock(PASS).unwrap();
    let locked_reopened = fs::read(scratch.0.join("wallet/wallet.oliv")).unwrap();
    assert!(matches!(
        run.accept(result, &mut store, &mut wallet, &mut clock),
        Err(Error::Wallet(crate::wallet::Error::AuthorityUnavailable))
    ));
    assert_eq!(
        fs::read(scratch.0.join("wallet/wallet.oliv")).unwrap(),
        locked_reopened
    );
}

#[test]
fn changed_sources_and_old_terminal_never_apply_or_mint_new_evidence() {
    for source in ["wallet", "headers", "old-terminal"] {
        let scratch = Scratch::new();
        let (mut wallet, mut store, utc) = fixture(&scratch.0);
        let start = Instant::now();
        let mut clock = ClockMonitor::start_at(utc, Some(Duration::from_secs(utc)), start).unwrap();
        let at = clock
            .sample_at(utc, Some(Duration::from_secs(utc)), start)
            .unwrap();
        let mut run = SyncRun::new(
            "127.0.0.1:1".parse().unwrap(),
            scratch.0.join("spool"),
            SyncLimits::default(),
        )
        .unwrap();
        let path = if source == "wallet" {
            scratch.0.join("wallet/wallet.oliv")
        } else {
            scratch.0.join("headers")
        };
        let original = fs::read(&path).unwrap();
        if source == "old-terminal" {
            run.terminal = Some((
                ChainPoint {
                    height: Profile::Mainnet.checkpoint_height(),
                    hash: Profile::Mainnet.checkpoint_hash(),
                },
                at.clone(),
            ));
            let progress = run.finish_sampled(&store, &mut wallet, &at).unwrap();
            assert!(!progress.header_complete);
            assert!(wallet.scan_view().unwrap().observed_at_utc.is_none());
            assert_ne!(progress.view.availability, Availability::Current);
        } else {
            let mut bad = original.clone();
            *bad.last_mut().unwrap() ^= 1;
            fs::write(&path, &bad).unwrap();
            let expected = Expected::Headers {
                cursor: store.download_tip().hash,
            };
            let outcome = run.apply_sampled(
                expected,
                Parsed::Headers(&[]),
                at.clone(),
                &at,
                &mut store,
                &mut wallet,
            );
            if source == "wallet" {
                assert!(matches!(
                    outcome,
                    Err(Error::Wallet(crate::wallet::Error::ExternalChange))
                ));
            } else {
                assert!(matches!(outcome, Err(Error::Store(_))));
            }
            assert_eq!(fs::read(&path).unwrap(), bad);
            assert_eq!(store.chain().header_count(), 8);
        }
    }
}
#[test]
fn matching_complete_body_uses_new_receive_frontier_and_then_rejects_duplicate_position() {
    let scratch = Scratch::new();
    let (mut wallet, mut store, utc) = fixture_with(&scratch.0, true);
    let start = Instant::now();
    let mut clock = ClockMonitor::start_at(utc, Some(Duration::from_secs(utc)), start).unwrap();
    let at = clock
        .sample_at(utc, Some(Duration::from_secs(utc)), start)
        .unwrap();
    wallet.sync_reconcile(store.chain(), &at).unwrap();
    let header: [u8; 80] = bytes(
        include_str!("../../../tests/fixtures/mainnet-970882-970892.headers.hex")
            .lines()
            .last()
            .unwrap(),
    )
    .try_into()
    .unwrap();
    let expected = Expected::Block { header };
    let raw = bytes(include_str!(
        "../../../tests/fixtures/mainnet-970892.block.hex"
    ));
    assert_eq!(
        crate::hash::sha256(&raw).as_slice(),
        bytes("7dcffde1f6a679cf405a24cdd97ecdc457919b399260da3afcf2c18ae87da46f")
    );
    let body = block::Block::parse(&raw, &header, block::Limits::default()).unwrap();
    let before = wallet.info().unwrap().receive_next;
    let account = wallet.info().unwrap().account_id;
    // Only public receipt identities/nonce use OS entropy here. All address
    // keys derive from the permanently exposed 00..1f seed, never OS keys.
    let address = wallet
        .receive(account, Profile::Mainnet, [0xee; 32], Clock::Healthy(utc))
        .unwrap();
    assert_eq!(wallet.info().unwrap().receive_next, before + 1);
    assert_eq!(address.script.len(), 25);
    let mut run = SyncRun::new(
        "127.0.0.1:1".parse().unwrap(),
        scratch.0.join("spool"),
        SyncLimits::default(),
    )
    .unwrap();
    run.apply_sampled(
        expected,
        Parsed::Block(body),
        at.clone(),
        &at,
        &mut store,
        &mut wallet,
    )
    .unwrap();
    let view = wallet.scan_view().unwrap();
    assert_eq!(
        view.scan_tip,
        Some(ChainPoint {
            height: 970892,
            hash: Profile::Mainnet.checkpoint_hash()
        })
    );
    assert!(!view.scan_complete);
    assert_eq!(view.utxo_count, 0);
    assert_eq!(view.transaction_count, 0);
    assert_eq!(wallet.info().unwrap().receive_next, 4);
    let before = fs::read(scratch.0.join("wallet/wallet.oliv")).unwrap();
    let body = block::Block::parse(&raw, &header, block::Limits::default()).unwrap();
    assert!(matches!(
        run.apply_sampled(
            expected,
            Parsed::Block(body),
            at.clone(),
            &at,
            &mut store,
            &mut wallet
        ),
        Err(Error::StaleWork)
    ));
    assert_eq!(
        fs::read(scratch.0.join("wallet/wallet.oliv")).unwrap(),
        before
    );
}

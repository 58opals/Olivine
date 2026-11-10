//! Opt-in larger public-fixture workloads. All effects stay in owned scratch.

use super::{
    Counts, PROFILE, Peer, Result, World, black_box, bytes, context, descendants, fs, owner, row,
    sample,
};
use olivine::{
    block::{Block, Limits},
    chacha20poly1305,
    chain_store::ChainStore,
    contextual::Profile,
    hkdf::{hkdf_sha256_expand, hkdf_sha256_extract},
    runtime_clock::ClockMonitor,
    synchronization::{SyncLimits, synchronize},
    wallet::{
        ChainAvailability, OperationSelector, OwnerSession, ReadRequest, ReadResponse, ReadSession,
        SynchronizeRequest, Wallet,
    },
};
use std::time::{Duration, Instant};

fn fixture(profile: Profile) -> Vec<&'static str> {
    row(
        include_str!("../../tests/fixtures/custody-envelope-v1.tsv"),
        match profile {
            Profile::Mainnet => "mainnet-snapshot",
            Profile::Chipnet => "chipnet-snapshot",
        },
    )
}

fn sealed_world(
    profile: Profile,
    plain: &[u8],
    sequence: u64,
    schema: u32,
    nonce: u8,
) -> Result<World> {
    // Use the documented snapshot envelope over permanently exposed fixture data.
    let fixture = fixture(profile);
    let mut envelope = bytes(fixture[11]);
    envelope.truncate(128);
    envelope[80..104].fill(nonce);
    envelope[104..112].copy_from_slice(&sequence.to_le_bytes());
    let plain = plain.strip_suffix(b"\n").unwrap_or(plain);
    envelope[112..120].copy_from_slice(&(plain.len() as u64).to_le_bytes());
    envelope[120..124].copy_from_slice(&schema.to_le_bytes());
    let prk = hkdf_sha256_extract(&envelope[16..32], &bytes(fixture[4]));
    let mut label = b"olivine/custody/v1/snapshot\0".to_vec();
    label.extend_from_slice(&envelope[12..16]);
    label.extend_from_slice(&envelope[32..48]);
    let mut key = [0; 32];
    hkdf_sha256_expand(&prk, &label, &mut key)?;
    let ciphertext = chacha20poly1305::seal(&key, &[nonce; 24], &envelope, plain)?;
    envelope.extend(ciphertext);
    World::from_envelope(bytes(fixture[3]), envelope)
}

fn watch_world(profile: Profile, watches: u32, nonce: u8) -> Result<World> {
    // Vary only the requested scope of the pristine checkpoint snapshot.
    // Allocation, authority, scan history and live proof remain empty.
    let plain = String::from_utf8(bytes(fixture(profile)[10]))?;
    let (before, after) = plain
        .strip_prefix("{\"schema_version\":1,")
        .and_then(|plain| plain.trim_end().strip_suffix('}'))
        .and_then(|plain| plain.split_once("\"receive_next\":\"0\",\"change_next\":\"0\","))
        .ok_or("unexpected pristine snapshot layout")?;
    let receive = watches - 64;
    let plain = format!(
        "{{\"schema_version\":4,{before}\"receive_next\":\"0\",\"receive_watch_next\":\"{receive}\",\"change_next\":\"0\",\"change_watch_next\":\"64\",{after},\"transaction_history\":[]}}"
    );
    sealed_world(profile, plain.as_bytes(), 1, 4, nonce)
}

fn header_samples(
    profile: Profile,
    context: &[[u8; 80]],
    descendants: &[[u8; 80]],
    label: &str,
    samples: usize,
) -> Result<()> {
    let fixture = fixture(profile);
    let world = World::from_envelope(bytes(fixture[3]), bytes(fixture[11]))?;
    let path = world.chain_path();
    let mut store = ChainStore::create(&path, profile, context)?;
    store.replay_batch(descendants)?;
    let tip = store.chain().selected_tip();
    assert_eq!(store.chain().header_count(), descendants.len());
    let verify = format!("verify_headers_{label}");
    let open = format!("open_headers_{label}");
    for iteration in 0..samples {
        let started = Instant::now();
        store.verify_current()?;
        sample(
            &world,
            &verify,
            iteration,
            started.elapsed(),
            Counts::default(),
            0,
            false,
        )?;
    }
    drop(store);
    for iteration in 0..samples {
        let started = Instant::now();
        let reopened = ChainStore::open(&path, profile, context)?;
        let elapsed = started.elapsed();
        assert_eq!(reopened.chain().selected_tip(), tip);
        sample(
            &world,
            &open,
            iteration,
            elapsed,
            Counts::default(),
            0,
            false,
        )?;
    }
    Ok(())
}

fn chipnet(samples: usize) -> Result<()> {
    let context = bytes(include_str!(
        "../../tests/fixtures/chipnet-325617-325627.headers.hex"
    ));
    let context = context.as_chunks::<80>().0;
    let authentic = bytes(include_str!(
        "../../tests/fixtures/chipnet-325628-325635.headers.hex"
    ));
    let authentic = authentic.as_chunks::<80>().0;
    let mut bodies = [
        include_str!("../../tests/fixtures/chipnet-325627.block.hex"),
        include_str!("../../tests/fixtures/chipnet-325628.block.hex"),
        include_str!("../../tests/fixtures/chipnet-325629-b.block.hex"),
        include_str!("../../tests/fixtures/chipnet-325630-b2.block.hex"),
    ]
    .map(bytes)
    .to_vec();
    bodies.extend(
        include_str!("../../tests/fixtures/chipnet-m4e-maturity-prefix-v1.block.hex")
            .lines()
            .map(bytes),
    );
    assert_eq!(bodies.len(), 102);
    assert_eq!(bodies[0][..80], context[10]);
    assert_eq!(bodies[1][..80], authentic[0]);
    let mixed: Vec<[u8; 80]> = bodies[1..]
        .iter()
        .map(|body| body[..80].try_into().unwrap())
        .collect();
    let profile = Profile::Chipnet;
    header_samples(profile, context, authentic, "chipnet_authentic_8", samples)?;
    header_samples(profile, context, &mixed, "chipnet_mixed_101", samples)?;
    for (label, count, owned) in [("authentic_2", 2, 0), ("mixed_102", 102, 2)] {
        let workload = format!("offline_chipnet_parse_scan_{label}");
        for iteration in 0..samples.min(3) {
            let world = watch_world(profile, 128, 0xa0)?;
            let mut store = ChainStore::create(&world.chain_path(), profile, context)?;
            store.replay_batch(&mixed[..count - 1])?;
            let chain = store.chain();
            let path = chain.selected_path();
            let mut wallet = Wallet::open(&world.wallet_path(), profile)?;
            wallet.unlock(&world.phrase)?;
            let started = Instant::now();
            for (hash, body) in path.iter().zip(&bodies[..count]) {
                let block = Block::parse(body, chain.header(hash).unwrap(), Limits::default())?;
                black_box(wallet.scan_block(chain, &block)?);
            }
            let elapsed = started.elapsed();
            let view = wallet.sync_view(&store)?;
            assert_eq!(path.len(), count);
            assert_eq!(view.scan_tip.unwrap().height, 325626 + count as u32);
            assert!(view.scan_complete && !view.spend_ready);
            assert_eq!(wallet.scanned_transactions()?.len(), owned);
            sample(
                &world,
                &workload,
                iteration,
                elapsed,
                Counts::default(),
                count as u32,
                true,
            )?;
        }
    }
    Ok(())
}

fn watches(samples: usize) -> Result<()> {
    for (count, nonce) in [(128, 0xb0), (512, 0xb1), (2048, 0xb2)] {
        let cold = format!("watch_cold_three_bodies_{count}");
        let warm = format!("watch_warm_no_bodies_{count}");
        for iteration in 0..samples.min(3) {
            let world = watch_world(PROFILE, count, nonce)?;
            let mut wallet = world.open()?;
            wallet.unlock(&world.phrase)?;
            assert!(!wallet.info()?.scan_complete && wallet.info()?.receive_next == 0);
            let mut store = ChainStore::create(&world.chain_path(), PROFILE, &context())?;
            let mut peer = Peer::start()?;
            let mut clock = ClockMonitor::new(0)?;
            let mut sync = |workload: &str, iteration, blocks| -> Result<()> {
                let before = peer.meter.counts();
                let started = Instant::now();
                let progress = synchronize(
                    peer.address,
                    &mut store,
                    &mut wallet,
                    &world.scratch.0.join("spool"),
                    &mut clock,
                    SyncLimits {
                        max_header_batches: 2,
                        max_blocks: 3,
                        timeout: Duration::from_secs(120),
                    },
                )?;
                let elapsed = started.elapsed();
                assert!(progress.header_complete && progress.view.scan_complete);
                assert_eq!(progress.scanned_blocks, blocks);
                assert_eq!(progress.view.scan_tip.unwrap().height, 970894);
                assert_eq!(progress.view.confirmed_sat, Some(0));
                assert_ne!(progress.view.availability, ChainAvailability::Current);
                assert!(!progress.view.spend_ready);
                sample(
                    &world,
                    workload,
                    iteration,
                    elapsed,
                    peer.meter.counts().since(before),
                    blocks,
                    true,
                )
            };
            sync(&cold, iteration, 3)?;
            if iteration == 0 {
                for iteration in 0..samples {
                    sync(&warm, iteration, 0)?;
                }
            }
            peer.close()?;
        }
    }
    Ok(())
}

fn read_json(
    wallet: &mut Wallet,
    store: &ChainStore,
    owner: &OwnerSession,
    request: &ReadRequest,
) -> Result<Vec<u8>> {
    Ok(wallet
        .read(ReadSession::Owner(owner), Some(store), None, request)?
        .to_json()?)
}

fn operations(samples: usize) -> Result<()> {
    let world = World::new()?;
    let mut wallet = world.open()?;
    wallet.unlock(&world.phrase)?;
    let store = ChainStore::create(&world.chain_path(), PROFILE, &context())?;
    let owner = owner(&mut wallet)?;
    let info = wallet.info()?;
    let mut clock = ClockMonitor::new(0)?;
    let mut entries = Vec::new();
    for count in [1_u32, 64, 256] {
        for index in entries.len() as u32..count {
            let mut key = [0x90; 32];
            key[..4].copy_from_slice(&index.to_le_bytes());
            let request = SynchronizeRequest {
                wallet_id: info.wallet_id,
                account_id: info.account_id,
                profile: PROFILE,
                request_key: key,
            };
            let view = wallet.synchronize_owner(&owner, request, &store, &mut clock)?;
            assert_eq!(view.request_key, key);
            assert!(entries.iter().all(|(_, id)| *id != view.operation_id));
            entries.push((request, view.operation_id));
        }
        let path = world.wallet_path().join("wallet.oliv");
        let before = fs::read(&path)?;
        for (position, (command, id)) in [("first", entries[0]), ("last", *entries.last().unwrap())]
        {
            let replay = format!("sync_request_replay_{position}_{count}");
            let get = format!("get_sync_operation_{position}_{count}");
            let request = ReadRequest::GetOperation {
                wallet_id: info.wallet_id,
                selector: OperationSelector::ById(id),
            };
            for iteration in 0..samples {
                let started = Instant::now();
                let view = wallet.synchronize_owner(&owner, command, &store, &mut clock)?;
                let elapsed = started.elapsed();
                assert_eq!(view.operation_id, id);
                sample(
                    &world,
                    &replay,
                    iteration,
                    elapsed,
                    Counts::default(),
                    0,
                    false,
                )?;
                let expected = ReadResponse::from_sync_operation(info.wallet_id, view).to_json()?;
                let started = Instant::now();
                let projected = read_json(&mut wallet, &store, &owner, &request)?;
                let elapsed = started.elapsed();
                assert_eq!(projected, expected);
                sample(
                    &world,
                    &get,
                    iteration,
                    elapsed,
                    Counts::default(),
                    0,
                    false,
                )?;
            }
        }
        assert_eq!(fs::read(path)?, before);
    }
    Ok(())
}

fn transactions(samples: usize) -> Result<()> {
    let empty = include_bytes!("../../tests/fixtures/reads-mainnet-zero-plaintext-v1.json");
    let full = include_bytes!("../../tests/fixtures/reads-mainnet-complete-plaintext-v1.json");
    for (count, plain, nonce) in [(0, &empty[..], 0xc0), (83, &full[..], 0xc1)] {
        let world = sealed_world(PROFILE, plain, 42, 2, nonce)?;
        let mut wallet = world.open()?;
        wallet.unlock(&world.phrase)?;
        assert_eq!(wallet.scanned_transactions()?.len(), count);
        assert_eq!(wallet.scanned_utxos()?.len(), count);
        let mut store = ChainStore::create(&world.chain_path(), PROFILE, &context())?;
        store.replay_batch(&descendants())?;
        let owner = owner(&mut wallet)?;
        let info = wallet.info()?;
        let mut cursor = None;
        let pages: &[usize] = if count == 0 { &[0] } else { &[40, 40, 3] };
        let path = world.wallet_path().join("wallet.oliv");
        let before = fs::read(&path)?;
        for (page, &rows) in pages.iter().enumerate() {
            let workload = format!("list_transactions_{count}_page_{}", page + 1);
            let request = ReadRequest::ListTransactions {
                wallet_id: info.wallet_id,
                account_id: info.account_id,
                cursor: cursor.take(),
            };
            let expected = read_json(&mut wallet, &store, &owner, &request)?;
            let text = std::str::from_utf8(&expected)?;
            assert_eq!(text.matches("\"txid\":").count(), rows);
            let (_, field) = text
                .split_once("\"next_cursor\":")
                .ok_or("missing page cursor")?;
            if page + 1 == pages.len() {
                assert!(field.starts_with("null"));
            } else {
                let (value, _) = field
                    .strip_prefix('"')
                    .and_then(|field| field.split_once('"'))
                    .ok_or("missing next page")?;
                assert_eq!(value.len(), 90);
                cursor = Some(value.to_owned());
            }
            for iteration in 0..samples {
                let started = Instant::now();
                let projected = read_json(&mut wallet, &store, &owner, &request)?;
                let elapsed = started.elapsed();
                assert_eq!(projected, expected);
                sample(
                    &world,
                    &workload,
                    iteration,
                    elapsed,
                    Counts::default(),
                    0,
                    true,
                )?;
            }
        }
        assert_eq!(fs::read(path)?, before);
    }
    Ok(())
}

pub(super) fn run(arguments: &[String]) -> Result<()> {
    if arguments.len() > 1 {
        return Err("usage: foundation_bench --large-state [samples=20]".into());
    }
    let samples = arguments
        .first()
        .map(|value| value.parse())
        .transpose()?
        .unwrap_or(20);
    if !(1..=100).contains(&samples) {
        return Err("large-state samples must be 1..100".into());
    }
    eprintln!(
        "larger public fixtures; offline or loopback; samples={samples}; cold scans at most three samples per shape; sizes are source files"
    );
    println!(
        "workload,iteration,elapsed_ns,source_wallet_snapshot_bytes,source_chain_snapshot_bytes,connections,peer_read_bytes,peer_written_bytes,requests,scanned_blocks,scan_complete"
    );
    let context = context();
    header_samples(PROFILE, &context, &[], "mainnet_authentic_0", samples)?;
    header_samples(
        PROFILE,
        &context,
        &descendants(),
        "mainnet_authentic_8",
        samples,
    )?;
    chipnet(samples)?;
    watches(samples)?;
    operations(samples)?;
    transactions(samples)
}

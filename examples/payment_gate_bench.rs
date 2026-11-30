//! Warm SDK refusal cost for a retained public-fixture payment liability.
#![forbid(unsafe_code)]

use olivine::{
    chain_store::ChainStore,
    contextual::Profile,
    local_protocol::{ExpectedServer, Hello, WireChallenge, answer_challenge},
    runtime_clock::ClockMonitor,
    wallet::{
        ChainAvailability, Enrollment, Error as WalletError, IntegrationHello, OperationSelector,
        OwnerSession, PrepareRequest, ReadRequest, ReadSession, Wallet,
    },
};
use std::{
    error::Error,
    fs::{self, DirBuilder, OpenOptions},
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::PathBuf,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const PROFILE: Profile = Profile::Mainnet;
const OPERATION: [u8; 16] = [
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
];

fn bytes(text: &str) -> Vec<u8> {
    let text: String = text.split_ascii_whitespace().collect();
    assert_eq!(text.len() % 2, 0);
    text.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> io::Result<Self> {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "olivine-payment-gate-bench-{}-{nonce}",
            std::process::id()
        ));
        DirBuilder::new().mode(0o700).create(&root)?;
        Ok(Self(root))
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.0) {
            eprintln!("benchmark scratch cleanup failed: {error}");
        }
    }
}

fn write_new(path: PathBuf, contents: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(contents)?;
    file.sync_all()
}

fn owner(wallet: &mut Wallet) -> Result<OwnerSession> {
    let info = wallet.info()?;
    let hello = Hello {
        principal_id: [0; 16],
        credential_generation: 1,
        client_nonce: [0x55; 32],
    };
    let attempt = wallet.owner_auth_attempt()?;
    let pending = wallet.owner_challenge(attempt, hello.client_nonce)?;
    let expected =
        ExpectedServer::unlocked_owner(PROFILE, info.wallet_id, info.recovery_generation)?;
    let key = std::array::from_fn(|index| 0x60 + index as u8);
    let proof = answer_challenge(
        &key,
        &hello,
        &expected,
        &WireChallenge::from(pending.challenge()),
    )?;
    Ok(wallet.authenticate_owner(pending, proof)?)
}

fn operation(
    wallet: &mut Wallet,
    owner: &OwnerSession,
    store: &ChainStore,
    clock: &mut ClockMonitor,
) -> Result<Vec<u8>> {
    let wallet_id = wallet.info()?.wallet_id;
    Ok(wallet
        .read(
            ReadSession::Owner(owner),
            Some(store),
            Some(clock),
            &ReadRequest::GetOperation {
                wallet_id,
                selector: OperationSelector::ById(OPERATION),
            },
        )?
        .to_json()?)
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() > 1 {
        return Err("usage: payment_gate_bench [samples=100]".into());
    }
    let samples = args
        .first()
        .map(|value| value.parse())
        .transpose()?
        .unwrap_or(100_usize);
    if !(1..=10_000).contains(&samples) {
        return Err("samples must be 1..10000".into());
    }
    // The independently published plaintext describes hypothetical owned coins
    // and one admitted liability. It does not establish mined funding. Envelope
    // packing uses only the documented format and permanently exposed root.
    let row: Vec<_> = include_str!("../tests/fixtures/custody-envelope-v1.tsv")
        .lines()
        .find(|line| line.starts_with("mainnet-snapshot\t"))
        .unwrap()
        .split('\t')
        .collect();
    let plain = include_bytes!(
        "../tests/fixtures/relay-admission-mainnet-ended-local-write-plaintext-v1.json"
    );
    let plain = plain.strip_suffix(b"\n").unwrap_or(plain);
    let mut header = bytes(row[11])[..128].to_vec();
    header[80..104].fill(0x8c);
    header[104..112].copy_from_slice(&51u64.to_le_bytes());
    header[112..120].copy_from_slice(&(plain.len() as u64).to_le_bytes());
    header[120..124].copy_from_slice(&3u32.to_le_bytes());
    let root = bytes(row[4]);
    let prk = olivine::hkdf::hkdf_sha256_extract(&header[16..32], &root);
    let mut label = b"olivine/custody/v1/snapshot\0".to_vec();
    label.extend_from_slice(&1u32.to_le_bytes());
    label.extend_from_slice(&header[32..48]);
    let mut key = [0; 32];
    olivine::hkdf::hkdf_sha256_expand(&prk, &label, &mut key)?;
    let mut envelope = header.clone();
    envelope.extend(olivine::chacha20poly1305::seal(
        &key,
        &[0x8c; 24],
        &header,
        plain,
    )?);

    let scratch = Scratch::new()?;
    let path = scratch.0.join("wallet");
    DirBuilder::new().mode(0o700).create(&path)?;
    write_new(path.join("wallet.oliv"), &envelope)?;
    write_new(
        path.join("owner.bootstrap"),
        &(0x60..0x80).collect::<Vec<_>>(),
    )?;
    write_new(path.join("wallet.lock"), &[])?;
    let mut wallet = Wallet::open(&path, PROFILE)?;
    wallet.unlock(&bytes(row[3]))?;
    let context: Vec<[u8; 80]> = bytes(include_str!(
        "../tests/fixtures/mainnet-970882-970892.headers.hex"
    ))
    .as_chunks::<80>()
    .0
    .to_vec();
    let descendants: Vec<[u8; 80]> =
        bytes(include_str!("../tests/fixtures/mainnet-970893-970900.hex"))
            .as_chunks::<80>()
            .0
            .to_vec();
    let chain_path = scratch.0.join("chain");
    let mut store = ChainStore::create(&chain_path, PROFILE, &context)?;
    store.replay_batch(&descendants)?;
    let owner = owner(&mut wallet)?;
    let info = wallet.info()?;
    let mut clock = ClockMonitor::new(0)?;
    let issue = wallet.enroll_integration(
        &owner,
        Enrollment {
            wallet_id: info.wallet_id,
            account_id: info.account_id,
            profile: PROFILE,
            request_key: [0x8d; 32],
            capabilities: 1 | 8,
            expires_at: None,
        },
        &mut clock,
    )?;
    let hello = Hello {
        principal_id: issue.integration_id,
        credential_generation: issue.credential_generation,
        client_nonce: [0x8e; 32],
    };
    let attempt = wallet.integration_auth_attempt()?;
    let pending = wallet.integration_challenge(
        attempt,
        &store,
        IntegrationHello {
            principal_id: hello.principal_id,
            credential_generation: hello.credential_generation,
            client_nonce: hello.client_nonce,
        },
        &mut clock,
    )?;
    let expected = ExpectedServer::integration(PROFILE, info.wallet_id, info.recovery_generation)?;
    let proof = answer_challenge(
        issue.credential_key.as_ref().unwrap().as_bytes(),
        &hello,
        &expected,
        &WireChallenge::from(pending.challenge()),
    )?;
    let integration = wallet.authenticate_integration(pending, proof, &store, &mut clock)?;
    let retained = operation(&mut wallet, &owner, &store, &mut clock)?;
    assert!(
        retained
            .windows(b"\"liability_held\":true".len())
            .any(|part| part == b"\"liability_held\":true")
    );
    assert!(
        retained
            .windows(b"\"ordinary_admissions\":\"1\"".len())
            .any(|part| part == b"\"ordinary_admissions\":\"1\"")
    );
    let historical = wallet.scan_view()?;
    let eligible = historical.eligible_plain_sat.unwrap();
    assert!(eligible > 0 && historical.scan_complete);
    let current = wallet.sync_view(&store)?;
    assert!(!current.spend_ready && current.availability != ChainAvailability::Current);
    let snapshot = fs::read(path.join("wallet.oliv"))?;
    let chain = fs::read(&chain_path)?;
    let before = wallet.info()?;
    eprintln!(
        "public synthetic liability; actual OS clock; no network or relay; historical eligible_plain_sat={eligible}; new prepare remains blocked by any unresolved account liability; latency is refusal cost, not confirmed payments/sec"
    );
    println!(
        "workload,iteration,elapsed_ns,wallet_snapshot_bytes,chain_snapshot_bytes,successful_new_preparations,unresolved_liabilities,historical_eligible_plain_sat"
    );
    let recipient_script = olivine::cashaddr::p2pkh_script(&[0x21; 20]);
    for iteration in 0..samples {
        let mut request_key = [0x8f; 32];
        request_key[..8].copy_from_slice(&(iteration as u64 + 1).to_le_bytes());
        let request = PrepareRequest {
            wallet_id: before.wallet_id,
            account_id: before.account_id,
            profile: PROFILE,
            request_key,
            recipient_script,
            amount_sat: 1000,
            limits: Default::default(),
        };
        let started = Instant::now();
        let result =
            wallet.prepare_payment_authenticated(&integration, request, &store, &mut clock);
        let elapsed = started.elapsed();
        assert!(matches!(result, Err(WalletError::Busy)));
        // Full durable-byte equality covers request/allocation rows, signed
        // bytes, attempt counts, grants and reservations, outside timed work.
        assert_eq!(fs::read(path.join("wallet.oliv"))?, snapshot);
        assert_eq!(fs::read(&chain_path)?, chain);
        assert_eq!(wallet.info()?, before);
        println!(
            "account_gate_refusal,{iteration},{},{},{},0,1,{eligible}",
            elapsed.as_nanos(),
            snapshot.len(),
            chain.len()
        );
    }
    assert_eq!(
        operation(&mut wallet, &owner, &store, &mut clock)?,
        retained
    );
    assert_eq!(fs::read(path.join("wallet.oliv"))?, snapshot);
    Ok(())
}

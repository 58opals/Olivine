//! Held-wallet evidence over authentic selected blocks and a public recovery package.
use super::super::{Clock, OWNER_FILE, OsEntropy, ScanError};
use super::*;
use crate::{
    json::{self, Value},
    wallet::payments::conformance::{PASS, Scratch, bytes},
    wallet_state::fixture_support::{assert_exact_bytes, field, reference_blob},
};
use std::{fs, os::unix::fs::DirBuilderExt};

fn string<'a>(object: &'a Value, key: &str) -> &'a str {
    let Value::String(value) = field(object, key).unwrap() else {
        panic!("expected string {key}");
    };
    value
}

fn number(object: &Value, key: &str) -> u32 {
    integer(field(object, key).unwrap())
}

fn integer(value: &Value) -> u32 {
    let Value::Number(value) = value else {
        panic!("expected height or numeric operand");
    };
    value.parse().unwrap()
}

fn array<'a>(object: &'a Value, key: &str) -> &'a [Value] {
    let Value::Array(value) = field(object, key).unwrap() else {
        panic!("expected array {key}");
    };
    value
}

fn chain(profile: Profile, context: &str) -> Chain {
    let headers: Vec<[u8; 80]> = context
        .lines()
        .map(|line| bytes(line).try_into().unwrap())
        .collect();
    Chain::new(profile, &headers).unwrap()
}

fn authenticate(wallet: &mut Wallet, bootstrap: &[u8; 32]) -> OwnerSession {
    let attempt = wallet.owner_auth_attempt().unwrap();
    let pending = wallet.owner_challenge(attempt, [0x65; 32]).unwrap();
    let proof = pending
        .challenge()
        .client_proof_after_server_check(bootstrap)
        .unwrap();
    wallet.authenticate_owner(pending, proof).unwrap()
}

fn check_authentic_windows(
    wallet: &Wallet,
    owner: &OwnerSession,
    mainnet: &Chain,
    checkpoint: &Block<'_>,
) {
    let reference = json::parse(
        include_bytes!("../../../tests/fixtures/recovery-discovery-window-v1.json"),
        json::Limits::WIRE,
    )
    .unwrap();
    let scope = field(&reference, "scope").unwrap();
    assert_eq!(string(scope, "profile"), "mainnet");
    assert_eq!(string(scope, "branch"), "receive");
    let branch = DerivationChain::Receive;
    let children = number(scope, "start")..number(scope, "end");
    let descendants = [
        include_str!("../../../tests/fixtures/mainnet-970893.block.hex"),
        include_str!("../../../tests/fixtures/mainnet-970894.block.hex"),
    ]
    .map(|body| bytes(body.trim()));
    let bodies: [&[u8]; 3] = [checkpoint.raw_bytes(), &descendants[0], &descendants[1]];
    let points = array(&reference, "authentic_blocks")
        .iter()
        .map(|row| {
            assert!(array(row, "matches").is_empty());
            ChainPoint {
                height: number(row, "height"),
                hash: bytes(string(row, "block_hash_raw_hex")).try_into().unwrap(),
            }
        })
        .collect::<Vec<_>>();
    assert_eq!(points.len(), bodies.len());
    let position = |height| {
        points
            .iter()
            .position(|point| point.height == height)
            .unwrap()
    };
    let cases = array(&reference, "authentic_windows");
    assert_eq!(cases.len(), 6);
    for case in cases {
        let id = string(case, "id");
        let blocks = array(case, "supplied_heights")
            .iter()
            .map(|height| {
                let i = position(integer(height));
                let header = mainnet.header(&points[i].hash).unwrap();
                Block::parse(bodies[i], header, Default::default()).unwrap()
            })
            .collect::<Vec<_>>();
        let actual = wallet.inspect_recovery_discovery_window(
            owner,
            mainnet,
            &blocks,
            branch,
            children.clone(),
        );
        match (
            field(case, "observation_heights").unwrap(),
            field(case, "error").unwrap(),
        ) {
            (Value::Array(heights), Value::Null) => {
                let expected = heights
                    .iter()
                    .map(|height| DiscoveryBlockObservation {
                        profile: Profile::Mainnet,
                        point: points[position(integer(height))],
                        branch,
                        children: children.clone(),
                        outputs: Vec::new(),
                    })
                    .collect::<Vec<_>>();
                let actual = actual.unwrap();
                assert_eq!(actual, expected, "{id}");
                if let [descendant] = blocks.as_slice() {
                    let single = wallet
                        .inspect_recovery_discovery_block(
                            owner,
                            mainnet,
                            descendant,
                            branch,
                            children.clone(),
                        )
                        .unwrap();
                    assert_eq!(actual, [single], "{id}");
                }
            }
            (Value::Null, Value::String(error)) => {
                assert_eq!(error, "Scan(OutOfOrder)", "{id}");
                assert!(
                    matches!(actual, Err(Error::Scan(ScanError::OutOfOrder))),
                    "{id}"
                );
            }
            _ => panic!("inconsistent window expectation {id}"),
        }
    }
    assert!(matches!(
        wallet.inspect_recovery_discovery_window(owner, mainnet, &[], branch, children),
        Err(Error::InvalidArguments)
    ));
}

#[test]
fn held_recovery_discovery_checks_owner_sources_and_preserves_the_restricted_wallet() {
    let reference = json::parse(
        include_bytes!("../../../tests/fixtures/recovery-discovery-block-v1.json"),
        json::Limits::WIRE,
    )
    .unwrap();
    let authentic = field(&reference, "authentic_no_match").unwrap();
    let operand = field(authentic, "wallet_operand").unwrap();
    let packages = json::parse(
        include_bytes!("../../../tests/fixtures/policy-recovery3-v1.json"),
        json::Limits::SNAPSHOT,
    )
    .unwrap();
    let Value::Array(packages) = field(&packages, "cases").unwrap() else {
        panic!("expected recovery packages");
    };
    let package = packages
        .iter()
        .find(|row| string(row, "id") == string(operand, "case_id"))
        .unwrap();
    let recovery_phrase = bytes(string(
        field(package, "source_context").unwrap(),
        "recovery_passphrase_hex",
    ));
    let package = reference_blob(field(package, "recovery_file").unwrap()).unwrap();

    let root =
        std::env::temp_dir().join(format!("olivine-discovery-custody-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let scratch = Scratch(root);
    let path = scratch.0.join("recovered");
    let mut wallet = Wallet::recover_with(
        &path,
        Profile::Mainnet,
        &package,
        &recovery_phrase,
        PASS,
        &mut OsEntropy,
        Clock::Healthy(1),
    )
    .unwrap();
    assert!(wallet.is_locked());
    wallet.unlock(PASS).unwrap();
    let info = wallet.info().unwrap();
    assert_eq!(
        field(operand, "restricted").unwrap(),
        &Value::Bool(info.restricted)
    );
    assert_eq!(
        field(operand, "discovery_complete").unwrap(),
        &Value::Bool(info.discovery_complete)
    );
    assert_eq!((info.receive_next, info.change_next), (0, 0));
    let scan = wallet.scan_view().unwrap();
    let floor = wallet.effect_floor().unwrap();
    let snapshot_path = path.join("wallet.oliv");
    let bootstrap_path = path.join(OWNER_FILE);
    let snapshot = fs::read(&snapshot_path).unwrap();
    let bootstrap: [u8; 32] = fs::read(&bootstrap_path).unwrap().try_into().unwrap();
    let owner = authenticate(&mut wallet, &bootstrap);

    let mut mainnet = chain(
        Profile::Mainnet,
        include_str!("../../../tests/fixtures/mainnet-970882-970892.headers.hex"),
    );
    let descendants: Vec<[u8; 80]> =
        include_str!("../../../tests/fixtures/mainnet-970893-970900.hex")
            .lines()
            .take(2)
            .map(|line| bytes(line).try_into().unwrap())
            .collect();
    mainnet.replay_batch(&descendants).unwrap();
    let header = bytes(string(authentic, "header_hex")).try_into().unwrap();
    let body = bytes(include_str!("../../../tests/fixtures/mainnet-970892.block.hex").trim());
    let block = Block::parse(&body, &header, Default::default()).unwrap();
    assert_eq!(string(authentic, "profile"), "mainnet");
    assert_eq!(string(authentic, "branch"), "receive");
    assert_eq!(
        field(authentic, "matches").unwrap(),
        &Value::Array(Vec::new())
    );
    let branch = DerivationChain::Receive;
    let children = number(authentic, "start")..number(authentic, "end");
    let inspect = |wallet: &Wallet, owner: &OwnerSession| {
        wallet.inspect_recovery_discovery_block(owner, &mainnet, &block, branch, children.clone())
    };
    let result = inspect(&wallet, &owner).unwrap();
    assert_eq!(result.profile, Profile::Mainnet);
    assert_eq!(
        result.point,
        ChainPoint {
            height: number(authentic, "height"),
            hash: bytes(string(authentic, "block_hash_raw_hex"))
                .try_into()
                .unwrap(),
        }
    );
    assert_eq!(result.branch, branch);
    assert_eq!(result.children, children);
    assert!(result.outputs.is_empty());
    check_authentic_windows(&wallet, &owner, &mainnet, &block);
    assert_eq!(wallet.info().unwrap(), info);
    assert_eq!(wallet.scan_view().unwrap(), scan);
    assert_eq!(wallet.effect_floor().unwrap(), floor);
    let unlocked = wallet.authority().unwrap();
    assert!(unlocked.proof.is_none() && unlocked.watch_cache.is_none());

    let chipnet = chain(
        Profile::Chipnet,
        include_str!("../../../tests/fixtures/chipnet-325617-325627.headers.hex"),
    );
    assert!(matches!(
        wallet.inspect_recovery_discovery_block(&owner, &chipnet, &block, branch, children.clone()),
        Err(Error::ProfileMismatch)
    ));
    let synthetic = field(&reference, "synthetic_block").unwrap();
    let synthetic_header = bytes(string(synthetic, "header_hex")).try_into().unwrap();
    let synthetic_body = bytes(string(synthetic, "body_hex"));
    let synthetic = Block::parse(&synthetic_body, &synthetic_header, Default::default()).unwrap();
    assert!(matches!(
        wallet.inspect_recovery_discovery_block(
            &owner,
            &mainnet,
            &synthetic,
            branch,
            children.clone(),
        ),
        Err(Error::Scan(ScanError::MissingHeader))
    ));
    assert_exact_bytes(
        &fs::read(&snapshot_path).unwrap(),
        &snapshot,
        "held Snapshot",
    );
    assert_exact_bytes(
        &fs::read(&bootstrap_path).unwrap(),
        &bootstrap,
        "held bootstrap",
    );

    wallet.lock();
    assert!(matches!(
        inspect(&wallet, &owner),
        Err(Error::AuthorityUnavailable)
    ));
    wallet.unlock(PASS).unwrap();
    assert!(matches!(
        inspect(&wallet, &owner),
        Err(Error::AuthorityUnavailable)
    ));
    assert!(matches!(
        wallet.inspect_recovery_discovery_window(
            &owner,
            &mainnet,
            std::slice::from_ref(&block),
            branch,
            children.clone(),
        ),
        Err(Error::AuthorityUnavailable)
    ));
    let owner = authenticate(&mut wallet, &bootstrap);

    let mut changed_snapshot = snapshot.clone();
    *changed_snapshot.last_mut().unwrap() ^= 1;
    fs::write(&snapshot_path, &changed_snapshot).unwrap();
    assert!(matches!(
        inspect(&wallet, &owner),
        Err(Error::AuthorityUnavailable)
    ));
    fs::write(&snapshot_path, &snapshot).unwrap();
    let mut changed_bootstrap = bootstrap;
    changed_bootstrap[0] ^= 1;
    fs::write(&bootstrap_path, changed_bootstrap).unwrap();
    assert!(matches!(
        inspect(&wallet, &owner),
        Err(Error::AuthorityUnavailable)
    ));
    fs::write(&bootstrap_path, bootstrap).unwrap();
    assert_eq!(inspect(&wallet, &owner).unwrap(), result);
}

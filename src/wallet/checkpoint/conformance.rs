use super::*;
use crate::wallet::read_sync_conformance::{bytes, scratch_directory};
use std::{fs, os::unix::fs::DirBuilderExt};

const PROFILE: Profile = Profile::Mainnet;
const VAULT_PHRASE: &[u8] = b"public checkpoint cut vault phrase";
const RECOVERY_PHRASE: &[u8] = b"public checkpoint cut recovery phrase";

#[test]
fn restore_preflight_pairs_the_saved_chipnet_marker_before_retiring_authority() {
    let profile = Profile::Chipnet;
    let context = include_str!("../../../tests/fixtures/chipnet-325617-325627.headers.hex")
        .lines()
        .map(|line| bytes(line).try_into().unwrap())
        .collect::<Vec<_>>();
    let mut chain = Chain::new(profile, &context).unwrap();
    // Exercise restore after graph admission. The test nodes lack proof of
    // work, and neither the graph nor the payload goes through an archive.
    let activation = chain.insert_chipnet_test_node(chain.selected_tip().hash, [1; 32], 5, true);
    let selected = chain.insert_chipnet_test_node(activation.hash, [2; 32], 5, false);

    let envelope = include_str!("../../../tests/fixtures/custody-envelope-v1.tsv")
        .lines()
        .find(|line| line.starts_with("chipnet-snapshot\t"))
        .and_then(|line| line.split('\t').nth(11))
        .unwrap();
    let mut source = Header::parse(&bytes(envelope), profile, Kind::Snapshot).unwrap();
    source.sequence = 9;
    source.plaintext_schema = 2;
    let plaintext = include_bytes!("../../../tests/fixtures/authority-chipnet-plaintext-v1.json")
        .strip_suffix(b"\n")
        .unwrap();
    let mut original = State::decode(plaintext, &source).unwrap();
    original.scan.reconcile(&chain).unwrap();
    assert_eq!(original.scan.selected_tip.hash, selected.hash);
    assert_eq!(original.scan.chipnet_activation_height, Some(325_628));

    let prepare = |state: &State| {
        let snapshot = state.encode().unwrap();
        // A well-formed snapshot alone cannot establish the branch marker.
        assert!(State::decode(&snapshot, &source).is_ok());
        let headers = b"opaque header payload for restore preflight";
        let source_digest = [0x11; 32];
        let point = artifact::point(&source, source_digest, &snapshot, headers).unwrap();
        let payload = artifact::Payload {
            source: &source,
            source_digest,
            point,
            snapshot: &snapshot,
            headers,
        };
        prepare_restore(payload, &chain, &[0x22; 32], [0x33; 16])
    };
    let restored = prepare(&original).unwrap();
    assert_eq!(restored.scan, original.scan);
    assert!(restored.restricted);
    assert!(restored.authority.grants.iter().all(|grant| grant.revoked));
    assert!(!original.authority.operations.is_empty());
    assert_eq!(restored.authority.operations, original.authority.operations);
    assert!(
        restored
            .authority
            .request_bindings
            .starts_with(&original.authority.request_bindings)
    );

    let mut mismatched = original;
    for marker in [Some(selected.height), None] {
        mismatched.scan.chipnet_activation_height = marker;
        assert!(matches!(
            prepare(&mismatched),
            Err(Error::Scan(ScanError::ChainMismatch))
        ));
    }
    // The one legacy exception is a source last selected at the activation
    // block itself. Even in that case the new branch context is reconciled.
    mismatched.scan.selected_tip = ChainPoint {
        height: activation.height,
        hash: activation.hash,
    };
    let migrated = prepare(&mismatched).unwrap();
    assert_eq!(migrated.scan, restored.scan);
}

#[test]
fn interrupted_terminal_replacement_releases_only_from_the_bound_canonical_slot() {
    let scratch = scratch_directory();
    let root = scratch.path("source");
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let wallet = root.join("wallet");
    drop(Wallet::create(&wallet, PROFILE, VAULT_PHRASE).unwrap());
    let header_context: Vec<[u8; 80]> =
        include_str!("../../../tests/fixtures/mainnet-970882-970892.headers.hex")
            .lines()
            .map(|line| bytes(line).try_into().unwrap())
            .collect();
    let headers = ChainStore::create(&root.join("headers.dat"), PROFILE, &header_context).unwrap();
    let headers_bytes = headers.capture_checkpoint().unwrap();
    let output_path = scratch.path("checkpoint.oliv");
    let output = CheckpointOutput::new(&root, &output_path).unwrap();
    let directory = Directory::open_existing(&wallet).unwrap();
    let binding = directory.seal_binding().unwrap();
    let (original, source_digest) = directory.snapshot_with_digest().unwrap();
    let source = Header::parse(&original, PROFILE, Kind::Snapshot).unwrap();
    let vault_key = Key::derive(VAULT_PHRASE, &source.salt).unwrap();
    let snapshot = Plaintext(vault_key.open(&source, &original).unwrap());
    let point = artifact::point(&source, source_digest, &snapshot.0, &headers_bytes).unwrap();
    let stage = artifact::seal(
        RECOVERY_PHRASE,
        [0x5a; 16],
        [0xa5; 24],
        artifact::Payload {
            source: &source,
            source_digest,
            point,
            snapshot: &snapshot.0,
            headers: &headers_bytes,
        },
        Some(binding),
    )
    .unwrap();
    assert!(directory.write_new_checked("staged.oliv", &stage).is_ok());
    assert!(matches!(
        release(&directory, &output, &stage, PROFILE, RECOVERY_PHRASE),
        Err(Error::DurabilityUncertain(_))
    ));
    assert!(!output_path.exists());
    assert_eq!(directory.snapshot().unwrap(), original);
    drop(directory);
    drop(Wallet::open(&wallet, PROFILE).unwrap());
    assert!(matches!(
        Wallet::resume_checkpoint(&root, &wallet, &output_path, PROFILE, RECOVERY_PHRASE),
        Err(Error::InvalidFormat)
    ));

    let other_root = scratch.path("other");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&other_root)
        .unwrap();
    let other_wallet = other_root.join("wallet");
    let other = Directory::create(&other_wallet).unwrap();
    assert!(other.publish(&stage, true).is_ok());
    drop(other);
    assert!(matches!(
        Wallet::resume_checkpoint(
            &other_root,
            &other_wallet,
            &output_path,
            PROFILE,
            RECOVERY_PHRASE
        ),
        Err(Error::InvalidFormat)
    ));
    assert!(!output_path.exists());

    let directory = Directory::open_existing(&wallet).unwrap();
    let cut = directory
        .replace_before_directory_sync(&stage)
        .err()
        .unwrap();
    assert!(cut.uncertain);
    assert!(!output_path.exists());
    drop(directory);
    assert!(matches!(
        Wallet::open(&wallet, PROFILE),
        Err(Error::InvalidFormat)
    ));
    assert_eq!(
        Wallet::resume_checkpoint(&root, &wallet, &output_path, PROFILE, RECOVERY_PHRASE).unwrap(),
        point
    );
    let released = fs::read(&output_path).unwrap();
    assert_eq!(
        artifact::open(&released, PROFILE, RECOVERY_PHRASE, None)
            .unwrap()
            .payload()
            .point,
        point
    );
    assert_eq!(fs::read(wallet.join("wallet.oliv")).unwrap(), stage);
    assert!(Wallet::open(&wallet, PROFILE).is_err());
}

#[test]
fn restore_reopens_receipt_history_with_same_positions_and_account() {
    let context = include_str!("../../../tests/fixtures/chipnet-325617-325627.headers.hex")
        .lines()
        .map(|line| bytes(line).try_into().unwrap())
        .collect::<Vec<_>>();
    let profile = Profile::Chipnet;
    let chain = Chain::new(profile, &context).unwrap();
    let envelope = include_str!("../../../tests/fixtures/custody-envelope-v1.tsv")
        .lines()
        .find(|line| line.starts_with("chipnet-snapshot\t"))
        .and_then(|line| line.split('\t').nth(11))
        .unwrap();
    let mut source = Header::parse(&bytes(envelope), profile, Kind::Snapshot).unwrap();
    source.sequence = 9;
    source.plaintext_schema = 2;
    let plaintext = include_bytes!("../../../tests/fixtures/authority-chipnet-plaintext-v1.json")
        .strip_suffix(b"\n")
        .unwrap();
    let mut original = State::decode(plaintext, &source).unwrap();
    assert!(original.scan.enable_receipts());
    let allocation = original
        .allocations
        .iter()
        .find(|row| row.index == 0)
        .unwrap();
    let watch = Watch {
        chain: allocation.chain,
        child_index: allocation.index,
        script: allocation.script,
    };

    let mut wire = vec![2, 0, 0, 0, 1];
    wire.extend_from_slice(&[0x44; 32]);
    wire.extend_from_slice(&[0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 1]);
    wire.extend_from_slice(&546_u64.to_le_bytes());
    wire.push(25);
    wire.extend_from_slice(&watch.script);
    wire.extend_from_slice(&[0; 4]);
    let transaction = crate::block::ParsedTransaction::parse(&wire, 64).unwrap();
    assert!(
        original
            .scan
            .observe_receipts(&transaction, &[watch])
            .unwrap()
    );
    original.scan.receipts.as_mut().unwrap().note_gap().unwrap();

    source.plaintext_schema = 7;
    let snapshot = original.encode().unwrap();
    let reopened = State::decode(&snapshot, &source).unwrap();
    assert_eq!(reopened.scan.receipts, original.scan.receipts);

    let headers = b"validated header context";
    let source_digest = [0x11; 32];
    let point = artifact::point(&source, source_digest, &snapshot, headers).unwrap();
    let restored = prepare_restore(
        artifact::Payload {
            source: &source,
            source_digest,
            point,
            snapshot: &snapshot,
            headers,
        },
        &chain,
        &[0x22; 32],
        [0x33; 16],
    )
    .unwrap();
    assert!(restored.restricted);
    assert_eq!(restored.account, original.account);
    assert_eq!(restored.scan.receipts, original.scan.receipts);
    assert!(restored.authority.grants.iter().all(|grant| grant.revoked));
}

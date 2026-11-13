use super::*;
use crate::wallet::read_sync_conformance::{Scratch, bytes};
use std::{fs, os::unix::fs::DirBuilderExt};

const PROFILE: Profile = Profile::Mainnet;
const VAULT_PHRASE: &[u8] = b"public checkpoint cut vault phrase";
const RECOVERY_PHRASE: &[u8] = b"public checkpoint cut recovery phrase";

#[test]
fn interrupted_terminal_replacement_releases_only_from_the_bound_canonical_slot() {
    let scratch = Scratch::new();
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

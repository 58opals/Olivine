use std::{
    fs,
    os::unix::fs::symlink,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

use olivine::{
    chain_store::{ChainStore, Error},
    contextual::Profile,
    hash::sha256d,
};

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Directory(PathBuf);

impl Directory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "olivine-chain-store-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn path(&self) -> PathBuf {
        self.0.join("headers.dat")
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn bytes(text: &str) -> Vec<u8> {
    let text: String = text.split_whitespace().collect();
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
        .collect()
}

fn headers(text: &str) -> Vec<[u8; 80]> {
    bytes(text).as_chunks::<80>().0.to_vec()
}

fn fixtures(profile: Profile) -> (Vec<[u8; 80]>, Vec<[u8; 80]>, Vec<u8>) {
    match profile {
        Profile::Mainnet => (
            headers(include_str!("fixtures/mainnet-970882-970892.headers.hex")),
            headers(include_str!("fixtures/mainnet-970893-970900.hex")),
            bytes(include_str!(
                "fixtures/sync-contextual-mainnet-eight-v2.hex"
            )),
        ),
        Profile::Chipnet => (
            headers(include_str!("fixtures/chipnet-325617-325627.headers.hex")),
            headers(include_str!("fixtures/chipnet-325628-325635.headers.hex")),
            bytes(include_str!(
                "fixtures/sync-contextual-chipnet-eight-v2.hex"
            )),
        ),
    }
}

fn checksum(data: &mut [u8]) {
    let end = data.len() - 32;
    let hash = sha256d(&data[..end]);
    data[end..].copy_from_slice(&hash);
}

#[test]
fn snapshots_match_independent_bytes_and_reopen_deterministically() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let dir = Directory::new();
        let path = dir.path();
        let (context, descendants, expected) = fixtures(profile);
        let mut store = ChainStore::create(&path, profile, &context).unwrap();
        assert_eq!(store.sequence(), 1);
        let initial = match profile {
            Profile::Mainnet => include_str!("fixtures/sync-contextual-mainnet-create-v2.hex"),
            Profile::Chipnet => include_str!("fixtures/sync-contextual-chipnet-create-v2.hex"),
        };
        assert_eq!(fs::read(&path).unwrap(), bytes(initial));
        store.replay_batch(&descendants).unwrap();
        assert_eq!(store.sequence(), 2);
        assert_eq!(fs::read(&path).unwrap(), expected);
        let graph = store.chain().clone();
        assert_eq!(store.replay_batch(&descendants).unwrap().added, 0);
        assert_eq!(store.sequence(), 2);
        assert_eq!(fs::read(&path).unwrap(), expected);
        drop(store);
        let reopened = ChainStore::open(&path, profile, &context).unwrap();
        assert_eq!(reopened.chain(), &graph);
        assert_eq!(reopened.sequence(), 2);
        assert!(!reopened.durability_uncertain());
    }
}

#[test]
fn explicit_creation_locking_and_invalid_batches_preserve_existing_state() {
    let dir = Directory::new();
    let path = dir.path();
    let (context, descendants, _) = fixtures(Profile::Mainnet);
    let mut store = ChainStore::create(&path, Profile::Mainnet, &context).unwrap();
    assert!(matches!(
        ChainStore::create(&path, Profile::Mainnet, &context),
        Err(Error::AlreadyExists)
    ));
    assert!(
        matches!(ChainStore::open(&path, Profile::Mainnet, &context), Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::WouldBlock)
    );
    let original = fs::read(&path).unwrap();
    let mut invalid = descendants;
    invalid[1][76] ^= 1;
    assert!(store.replay_batch(&invalid).is_err());
    assert_eq!(fs::read(&path).unwrap(), original);
    assert_eq!(store.chain().header_count(), 0);
    assert_eq!(store.sequence(), 1);
}

#[test]
fn corrupt_profile_context_selection_and_records_are_rejected_without_replacement() {
    let dir = Directory::new();
    let path = dir.path();
    let (context, descendants, _) = fixtures(Profile::Mainnet);
    let mut store = ChainStore::create(&path, Profile::Mainnet, &context).unwrap();
    store.replay_batch(&descendants).unwrap();
    drop(store);
    let original = fs::read(&path).unwrap();
    for offset in [0, 8, 12, 16, 20, 40, 72, 104 + 4, 104 + 880 + 76] {
        let mut bad = original.clone();
        bad[offset] ^= 1;
        checksum(&mut bad);
        fs::write(&path, &bad).unwrap();
        assert!(
            ChainStore::open(&path, Profile::Mainnet, &context).is_err(),
            "offset {offset}"
        );
        assert_eq!(fs::read(&path).unwrap(), bad);
    }
    let mut bad = original.clone();
    bad[24..32].copy_from_slice(&u64::MAX.to_le_bytes());
    checksum(&mut bad);
    fs::write(&path, &bad).unwrap();
    assert!(matches!(
        ChainStore::open(&path, Profile::Mainnet, &context),
        Err(Error::ResourceLimit)
    ));
    assert_eq!(fs::read(&path).unwrap(), bad);
    let mut bad = original.clone();
    *bad.last_mut().unwrap() ^= 1;
    fs::write(&path, &bad).unwrap();
    assert!(ChainStore::open(&path, Profile::Mainnet, &context).is_err());
    assert_eq!(fs::read(&path).unwrap(), bad);
    fs::write(&path, &original).unwrap();
    assert!(ChainStore::open(&path, Profile::Mainnet, &context).is_ok());
}

#[test]
fn legacy_file_and_replaced_lock_inode_are_not_overwritten() {
    let dir = Directory::new();
    let path = dir.path();
    let (context, descendants, _) = fixtures(Profile::Mainnet);
    let legacy = bytes(include_str!("fixtures/olivhdr1-970893-970894.hex"));
    fs::write(&path, &legacy).unwrap();
    assert!(matches!(
        ChainStore::create(&path, Profile::Mainnet, &context),
        Err(Error::AlreadyExists)
    ));
    assert_eq!(fs::read(&path).unwrap(), legacy);
    fs::remove_file(&path).unwrap();
    let mut store = ChainStore::create(&path, Profile::Mainnet, &context).unwrap();
    let original = fs::read(&path).unwrap();
    fs::rename(dir.0.join("headers.dat.lock"), dir.0.join("old.lock")).unwrap();
    fs::write(dir.0.join("headers.dat.lock"), []).unwrap();
    assert!(matches!(
        store.replay_batch(&descendants),
        Err(Error::Invalid(_))
    ));
    assert_eq!(fs::read(&path).unwrap(), original);
}

#[test]
fn legacy_contextual_v1_open_and_public_duplicates_do_not_rewrite_or_upgrade() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let dir = Directory::new();
        let path = dir.path();
        let (context, descendants, _) = fixtures(profile);
        drop(ChainStore::create(&path, profile, &context).unwrap());
        let original = bytes(match profile {
            Profile::Mainnet => include_str!("fixtures/contextual-mainnet-eight-v1.hex"),
            Profile::Chipnet => include_str!("fixtures/contextual-chipnet-eight-v1.hex"),
        });
        fs::write(&path, &original).unwrap();
        let mut store = ChainStore::open(&path, profile, &context).unwrap();
        store.verify_current().unwrap();
        assert_eq!(store.chain().header_count(), 8);
        assert_eq!(store.sequence(), 2);
        assert_eq!(fs::read(&path).unwrap(), original);
        assert_eq!(store.replay_batch(&descendants).unwrap().added, 0);
        assert_eq!(
            store
                .admit_batch(&descendants, 2_000_000_000)
                .unwrap()
                .added,
            0
        );
        assert_eq!(store.sequence(), 2);
        assert_eq!(fs::read(&path).unwrap(), original);
    }
}

#[test]
fn independent_format2_refusals_never_rewrite_the_source() {
    let mut count = 0;
    for line in include_str!("fixtures/sync-contextual-v2-refusals.tsv")
        .lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty())
    {
        let row: Vec<_> = line.split('\t').collect();
        assert_eq!(row.len(), 5);
        let profile = match row[1] {
            "mainnet" => Profile::Mainnet,
            "chipnet" => Profile::Chipnet,
            _ => panic!("unknown fixture profile"),
        };
        let dir = Directory::new();
        let path = dir.path();
        let (context, _, _) = fixtures(profile);
        drop(ChainStore::create(&path, profile, &context).unwrap());
        let original = bytes(row[3]);
        fs::write(&path, &original).unwrap();
        assert!(
            ChainStore::open(&path, profile, &context).is_err(),
            "{}",
            row[0]
        );
        assert_eq!(fs::read(&path).unwrap(), original, "{}", row[0]);
        count += 1;
    }
    assert_eq!(count, 8);
}

#[test]
fn active_source_reads_all_bytes_and_rejects_same_inode_changes() {
    let dir = Directory::new();
    let path = dir.path();
    let (context, descendants, _) = fixtures(Profile::Mainnet);
    let mut store = ChainStore::create(&path, Profile::Mainnet, &context).unwrap();
    store.replay_batch(&descendants).unwrap();
    let original = fs::read(&path).unwrap();
    let graph = store.chain().clone();
    for case in [
        "valid-sequence",
        "header",
        "checksum",
        "truncated",
        "trailing",
    ] {
        let mut changed = original.clone();
        match case {
            "valid-sequence" => {
                changed[32..40].copy_from_slice(&3_u64.to_le_bytes());
                checksum(&mut changed);
            }
            "header" => {
                changed[104 + 880 + 76] ^= 1;
                checksum(&mut changed);
            }
            "checksum" => *changed.last_mut().unwrap() ^= 1,
            "truncated" => {
                changed.pop();
            }
            "trailing" => changed.push(0),
            _ => unreachable!(),
        }
        // Overwrite the same inode, retaining its path and file identity.
        fs::write(&path, &changed).unwrap();
        assert!(store.verify_current().is_err(), "{case}");
        assert_eq!(fs::read(&path).unwrap(), changed);
        assert_eq!(store.sequence(), 2);
        assert_eq!(store.chain(), &graph);
        fs::write(&path, &original).unwrap();
        store.verify_current().unwrap();
    }
}

#[test]
fn identical_replacement_requires_explicit_reopen_and_symlinks_are_refused() {
    for replacement in ["identical", "symlink", "directory"] {
        let dir = Directory::new();
        let path = dir.path();
        let (context, descendants, _) = fixtures(Profile::Mainnet);
        let mut store = ChainStore::create(&path, Profile::Mainnet, &context).unwrap();
        store.replay_batch(&descendants).unwrap();
        let original = fs::read(&path).unwrap();
        let graph = store.chain().clone();
        let old = dir.0.join("old-source");
        fs::rename(&path, &old).unwrap();
        match replacement {
            "identical" => fs::write(&path, &original).unwrap(),
            "symlink" => symlink(&old, &path).unwrap(),
            "directory" => fs::create_dir(&path).unwrap(),
            _ => unreachable!(),
        }
        assert!(store.verify_current().is_err(), "{replacement}");
        assert_eq!(fs::read(&old).unwrap(), original);
        assert_eq!(store.chain(), &graph);
        drop(store);
        let reopened = ChainStore::open(&path, Profile::Mainnet, &context);
        if replacement == "identical" {
            let reopened = reopened.unwrap();
            reopened.verify_current().unwrap();
            assert_eq!(reopened.chain(), &graph);
            assert_eq!(reopened.sequence(), 2);
        } else {
            assert!(reopened.is_err(), "{replacement}");
        }
    }
}

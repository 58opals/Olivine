//! Optional public block bodies for a restricted wallet's widening HD scan.
//! The selected-chain check and all wallet effects stay with the authority.

use super::receive_directory::read_file;
use crate::{
    block_download::{AcquireLimits, BlockPayload},
    hash::sha256d,
    peer::check_deadline,
    wallet_disk::{open_private_root, publish_private_new, verify_directory},
    wallet_state::hex,
};
use std::{
    fs::{self, DirBuilder, Metadata},
    io::ErrorKind,
    os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
    path::Path,
    time::Instant,
};

const NAME: &str = "recovery-blocks";
const MAX_BYTES: u64 = 64 * 1024 * 1024;
const MAX_ENTRIES: usize = 512;

pub(super) fn load(spool: &Path, header: &[u8; 80], deadline: Instant) -> Option<BlockPayload> {
    check_deadline(deadline).ok()?;
    let directory = spool.join(NAME);
    let (held, owner) = open_private_root(&directory).ok()?;
    let path = directory.join(hex(&sha256d(header)));
    if !private_block(&fs::symlink_metadata(&path).ok()?, owner) {
        return None;
    }
    let bytes = read_file(&path, AcquireLimits::default().max_block_bytes, deadline).ok()?;
    if !private_block(&fs::symlink_metadata(&path).ok()?, owner) {
        return None;
    }
    verify_directory(&directory, owner, &held).ok()?;
    let payload = BlockPayload::from_bytes(bytes, header).ok()?;
    payload.parse(Default::default()).ok()?;
    check_deadline(deadline).ok()?;
    Some(payload)
}

pub(super) fn remember(spool: &Path, payload: &BlockPayload, deadline: Instant) {
    let _ = remember_checked(spool, payload, deadline);
}

fn remember_checked(spool: &Path, payload: &BlockPayload, deadline: Instant) -> Option<()> {
    check_deadline(deadline).ok()?;
    let bytes = payload.bytes();
    if bytes.len() > AcquireLimits::default().max_block_bytes {
        return None;
    }
    let (parent, owner) = open_private_root(spool).ok()?;
    let directory = spool.join(NAME);
    match DirBuilder::new().mode(0o700).create(&directory) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
        Err(_) => return None,
    }
    let (held, directory_owner) = open_private_root(&directory).ok()?;
    if directory_owner != owner {
        return None;
    }
    let name = hex(&payload.block_hash());
    if !matches!(fs::symlink_metadata(directory.join(&name)), Err(error) if error.kind() == ErrorKind::NotFound)
    {
        return None;
    }
    let mut available = MAX_BYTES.checked_sub(bytes.len() as u64)?;
    for (index, entry) in fs::read_dir(&directory).ok()?.enumerate() {
        // Reserve entries for both names during no-replace publication. A
        // temporary file left by interruption also counts toward the limits.
        if index + 2 >= MAX_ENTRIES {
            return None;
        }
        check_deadline(deadline).ok()?;
        let metadata = entry.ok()?.metadata().ok()?;
        if !private_block(&metadata, owner) {
            return None;
        }
        available = available.checked_sub(metadata.len())?;
    }
    payload.parse(Default::default()).ok()?;
    verify_directory(spool, owner, &parent).ok()?;
    verify_directory(&directory, owner, &held).ok()?;
    check_deadline(deadline).ok()?;
    publish_private_new(&directory, &name, bytes).ok()
}

fn private_block(metadata: &Metadata, owner: u32) -> bool {
    metadata.is_file() && metadata.uid() == owner && metadata.permissions().mode() & 0o7777 == 0o600
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet_state::unhex;
    use std::{
        fs::OpenOptions,
        os::unix::fs::{OpenOptionsExt, symlink},
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
        time::Duration,
    };

    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let dir = std::env::temp_dir().join(format!(
                "olivine-recovery-blocks-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            DirBuilder::new().mode(0o700).create(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn body(text: &str) -> ([u8; 80], BlockPayload) {
        let bytes = unhex::<182>(text.trim()).unwrap();
        let header = bytes[..80].try_into().unwrap();
        let payload = BlockPayload::from_bytes(bytes.to_vec(), &header).unwrap();
        (header, payload)
    }

    const BRANCH_A: &str = include_str!("../../tests/fixtures/chipnet-325629-a.block.hex");
    const BRANCH_B: &str = include_str!("../../tests/fixtures/chipnet-325629-b.block.hex");

    #[test]
    fn only_complete_body_for_the_exact_branch_is_a_hit() {
        let spool = Scratch::new();
        let (header, payload) = body(BRANCH_A);
        let (other_header, _) = body(BRANCH_B);
        let deadline = Instant::now() + Duration::from_secs(30);
        assert!(load(&spool.0, &header, deadline).is_none());
        remember(&spool.0, &payload, deadline);
        assert_eq!(
            load(&spool.0, &header, deadline).unwrap().bytes(),
            payload.bytes()
        );
        assert!(load(&spool.0, &other_header, deadline).is_none());

        let entry = spool.0.join(NAME).join(hex(&sha256d(&header)));
        let mut corrupt = payload.bytes().to_vec();
        *corrupt.last_mut().unwrap() ^= 1;
        fs::write(&entry, &corrupt).unwrap();
        assert!(load(&spool.0, &header, deadline).is_none());
        fs::remove_file(&entry).unwrap();
        let bad = BlockPayload::from_bytes(corrupt, &header).unwrap();
        remember(&spool.0, &bad, deadline);
        assert!(!entry.exists());

        let outside = spool.0.join("outside");
        fs::write(&outside, payload.bytes()).unwrap();
        symlink(&outside, &entry).unwrap();
        assert!(load(&spool.0, &header, deadline).is_none());
        remember(&spool.0, &payload, deadline);
        assert!(fs::symlink_metadata(&entry).unwrap().is_symlink());
    }

    #[test]
    fn occupied_byte_and_entry_budgets_refuse_new_cache_data() {
        let spool = Scratch::new();
        let (header, payload) = body(BRANCH_A);
        let directory = spool.0.join(NAME);
        DirBuilder::new().mode(0o700).create(&directory).unwrap();
        let create = |name: &str| {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(directory.join(name))
                .unwrap()
        };
        let deadline = Instant::now() + Duration::from_secs(30);
        let partial = ".wallet-tmp-interrupted";
        create(partial).set_len(MAX_BYTES).unwrap();
        remember(&spool.0, &payload, deadline);
        assert!(load(&spool.0, &header, deadline).is_none());
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);

        fs::remove_file(directory.join(partial)).unwrap();
        for index in 0..MAX_ENTRIES - 1 {
            create(&format!("{index:064x}"));
        }
        remember(&spool.0, &payload, deadline);
        assert!(load(&spool.0, &header, deadline).is_none());
        assert_eq!(fs::read_dir(&directory).unwrap().count(), MAX_ENTRIES - 1);
    }
}

use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use crate::{
    common::{CHECKPOINT, CHECKPOINT_HEIGHT, sha256d},
    peer::MAGIC,
};

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

pub struct TestDirectory(PathBuf);

impl TestDirectory {
    pub fn new(suite: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "olivine-{suite}-test-{}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    pub fn file(&self) -> PathBuf {
        self.0.join("headers.dat")
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// Inspect snapshot bytes independently of the implementation that saved them.
pub fn assert_snapshot(path: &Path, headers: &[[u8; 80]]) {
    let bytes = fs::read(path).unwrap();
    assert_eq!(bytes.len(), 56 + 80 * headers.len() + 32);
    assert_eq!(&bytes[..8], b"OLIVHDR1");
    assert_eq!(bytes[8..12], MAGIC);
    assert_eq!(bytes[12..16], CHECKPOINT_HEIGHT.to_le_bytes());
    assert_eq!(bytes[16..48], CHECKPOINT);
    assert_eq!(bytes[48..56], (headers.len() as u64).to_le_bytes());
    assert_eq!(bytes[56..bytes.len() - 32].as_chunks::<80>().0, headers);
    assert_eq!(
        bytes[bytes.len() - 32..],
        sha256d(&bytes[..bytes.len() - 32])
    );
}

//! Private, unlinked public-block scratch storage for one acquisition attempt.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use super::AcquireError;

static NEXT_NAME: AtomicU64 = AtomicU64::new(0);

pub(super) struct Spool {
    file: File,
}

fn invalid(message: &'static str) -> AcquireError {
    AcquireError::Storage(io::Error::new(io::ErrorKind::PermissionDenied, message))
}

// Only an empty file created by this attempt is eligible for name cleanup.
// Payload writes are possible only after this guard has observed unlinking.
struct EmptyName {
    path: PathBuf,
    device: u64,
    inode: u64,
}

impl Drop for EmptyName {
    fn drop(&mut self) {
        if let Ok(metadata) = fs::symlink_metadata(&self.path)
            && metadata.is_file()
            && metadata.dev() == self.device
            && metadata.ino() == self.inode
            && metadata.len() == 0
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

impl Spool {
    pub(super) fn create(directory: &Path) -> Result<Self, AcquireError> {
        let before = fs::symlink_metadata(directory).map_err(AcquireError::Storage)?;
        if !before.is_dir() || before.mode() & 0o7777 != 0o700 {
            return Err(invalid("block spool requires a private 0700 directory"));
        }
        for _ in 0..64 {
            let number = NEXT_NAME
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
                .map_err(|_| AcquireError::ResourceLimit)?;
            let path = directory.join(format!(
                ".olivine-block-{}-{number}.tmp",
                std::process::id()
            ));
            let file = match OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
            {
                Ok(file) => file,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(AcquireError::Storage(error)),
            };
            let metadata = file.metadata().map_err(AcquireError::Storage)?;
            let cleanup = EmptyName {
                path: path.clone(),
                device: metadata.dev(),
                inode: metadata.ino(),
            };
            let named = fs::symlink_metadata(&path).map_err(AcquireError::Storage)?;
            let after = fs::symlink_metadata(directory).map_err(AcquireError::Storage)?;
            if !metadata.is_file()
                || metadata.mode() & 0o7777 != 0o600
                || metadata.uid() != before.uid()
                || metadata.nlink() != 1
                || metadata.len() != 0
                || !named.is_file()
                || named.dev() != metadata.dev()
                || named.ino() != metadata.ino()
                || !after.is_dir()
                || after.dev() != before.dev()
                || after.ino() != before.ino()
                || after.uid() != before.uid()
                || after.mode() & 0o7777 != 0o700
            {
                return Err(invalid("block spool directory or file identity changed"));
            }
            fs::remove_file(&path).map_err(AcquireError::Storage)?;
            drop(cleanup);
            return Ok(Self { file });
        }
        Err(AcquireError::ResourceLimit)
    }

    pub(super) fn write_all(&mut self, bytes: &[u8]) -> Result<(), AcquireError> {
        self.file.write_all(bytes).map_err(AcquireError::Storage)
    }

    pub(super) fn into_bytes(mut self, expected_len: usize) -> Result<Vec<u8>, AcquireError> {
        if self.file.metadata().map_err(AcquireError::Storage)?.len() != expected_len as u64 {
            return Err(AcquireError::Storage(io::Error::new(
                io::ErrorKind::InvalidData,
                "block spool length differs from received payload",
            )));
        }
        self.file
            .seek(SeekFrom::Start(0))
            .map_err(AcquireError::Storage)?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(expected_len)
            .map_err(|_| AcquireError::ResourceLimit)?;
        bytes.resize(expected_len, 0);
        self.file
            .read_exact(&mut bytes)
            .map_err(AcquireError::Storage)?;
        let mut extra = [0];
        loop {
            match self.file.read(&mut extra) {
                Ok(0) => return Ok(bytes),
                Ok(_) => {
                    return Err(AcquireError::Storage(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "trailing block spool bytes",
                    )));
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(AcquireError::Storage(error)),
            }
        }
    }
}

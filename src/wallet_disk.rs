//! Private-directory, exclusive-writer and snapshot publication boundary.
use crate::custody::MAX_PLAINTEXT;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};
static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);
pub(crate) mod credential_output;
pub(crate) struct Directory {
    pub path: PathBuf,
    owner: u32,
    _lock: File,
    directory: File,
}
/// Keeps only the existing directory identity and writer lock alive. It cannot
/// read/publish wallet state, unlock the lock, or expose either descriptor.
pub(crate) struct WriterLease {
    path: PathBuf,
    owner: u32,
    directory: File,
    lock: File,
}
pub(crate) struct PublishError {
    pub error: io::Error,
    pub uncertain: bool,
}
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid private wallet directory or file",
    )
}
fn private_file(meta: &fs::Metadata, owner: u32) -> io::Result<()> {
    if !meta.is_file() || meta.uid() != owner || meta.permissions().mode() & 0o7777 != 0o600 {
        return Err(invalid());
    }
    Ok(())
}
fn same_node(left: &fs::Metadata, right: &fs::Metadata) -> bool {
    (left.dev(), left.ino(), left.uid(), left.mode())
        == (right.dev(), right.ino(), right.uid(), right.mode())
}
pub(crate) fn verify_directory(path: &Path, owner: u32, directory: &File) -> io::Result<()> {
    let held = directory.metadata()?;
    let actual = fs::symlink_metadata(path)?;
    if !actual.is_dir()
        || actual.uid() != owner
        || actual.permissions().mode() & 0o7777 != 0o700
        || !same_node(&held, &actual)
    {
        return Err(invalid());
    }
    Ok(())
}
fn verify_writer(path: &Path, owner: u32, directory: &File, lock: &File) -> io::Result<()> {
    verify_directory(path, owner, directory)?;
    let held = lock.metadata()?;
    let actual = fs::symlink_metadata(path.join("wallet.lock"))?;
    private_file(&actual, owner)?;
    if !same_node(&held, &actual) {
        return Err(invalid());
    }
    Ok(())
}
pub(crate) fn open_private_root(path: &Path) -> io::Result<(File, u32)> {
    let before = fs::symlink_metadata(path)?;
    if !before.is_dir() || before.permissions().mode() & 0o7777 != 0o700 {
        return Err(invalid());
    }
    // This empty, create-only probe establishes the effective process UID
    // without trusting the target's UID or opening the writer/snapshot.
    let mut probe = Temporary::probe(path)?;
    let owner = probe.identity.uid();
    let directory = File::open(path)?;
    verify_directory(path, owner, &directory)?;
    if !same_node(&before, &directory.metadata()?) {
        return Err(invalid());
    }
    probe.remove()?;
    verify_directory(path, owner, &directory)?;
    Ok((directory, owner))
}
impl WriterLease {
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
    pub(crate) fn owner(&self) -> u32 {
        self.owner
    }
    pub(crate) fn verify_current(&self) -> io::Result<()> {
        verify_writer(&self.path, self.owner, &self.directory, &self.lock)
    }
}
impl Directory {
    pub fn create(path: &Path) -> io::Result<Self> {
        DirBuilder::new().mode(0o700).create(path)?;
        let directory = Self::open(path)?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        File::open(parent)?.sync_all()?;
        Ok(directory)
    }
    pub fn open(path: &Path) -> io::Result<Self> {
        let (directory, owner) = open_private_root(path)?;
        let lock_path = path.join("wallet.lock");
        if !lock_path.try_exists()? && path.join("wallet.oliv").try_exists()? {
            return Err(invalid());
        }
        let lock = match OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&lock_path)
        {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                private_file(&fs::symlink_metadata(&lock_path)?, owner)?;
                OpenOptions::new().read(true).write(true).open(&lock_path)?
            }
            Err(e) => return Err(e),
        };
        private_file(&lock.metadata()?, owner)?;
        lock.try_lock().map_err(io::Error::other)?;
        let result = Self {
            path: path.to_owned(),
            owner,
            _lock: lock,
            directory,
        };
        result.ensure_current()?;
        Ok(result)
    }
    fn ensure_current(&self) -> io::Result<()> {
        verify_writer(&self.path, self.owner, &self.directory, &self._lock)
    }
    pub(crate) fn writer_lease(&self) -> io::Result<WriterLease> {
        self.ensure_current()?;
        let lease = WriterLease {
            path: self.path.clone(),
            owner: self.owner,
            directory: self.directory.try_clone()?,
            lock: self._lock.try_clone()?,
        };
        lease.verify_current()?;
        Ok(lease)
    }
    pub fn read(&self, name: &str, limit: usize) -> io::Result<Vec<u8>> {
        self.ensure_current()?;
        let path = self.path.join(name);
        private_file(&fs::symlink_metadata(&path)?, self.owner)?;
        let file = File::open(path)?;
        let meta = file.metadata()?;
        private_file(&meta, self.owner)?;
        if meta.len() > limit as u64 {
            return Err(invalid());
        }
        let mut out = Vec::new();
        file.take(limit as u64 + 1).read_to_end(&mut out)?;
        if out.len() > limit {
            return Err(invalid());
        }
        Ok(out)
    }
    pub fn snapshot(&self) -> io::Result<Vec<u8>> {
        self.read("wallet.oliv", MAX_PLAINTEXT + 144)
    }
    pub fn write_new_checked(&self, name: &str, bytes: &[u8]) -> Result<(), PublishError> {
        let prepare = || -> io::Result<Temporary> {
            self.ensure_current()?;
            let mut temp = Temporary::create(&self.path)?;
            temp.write(bytes)?;
            self.ensure_current()?;
            Ok(temp)
        };
        let temp = prepare().map_err(|error| PublishError {
            error,
            uncertain: false,
        })?;
        fs::hard_link(&temp.path, self.path.join(name)).map_err(|error| PublishError {
            error,
            uncertain: false,
        })?;
        drop(temp);
        self.directory
            .sync_all()
            .and_then(|()| self.ensure_current())
            .map_err(|error| PublishError {
                error,
                uncertain: true,
            })
    }
    pub fn publish(&self, bytes: &[u8], create_only: bool) -> Result<(), PublishError> {
        self.publish_with(bytes, create_only, || self.directory.sync_all())
    }
    fn publish_with(
        &self,
        bytes: &[u8],
        create_only: bool,
        sync_directory: impl FnOnce() -> io::Result<()>,
    ) -> Result<(), PublishError> {
        let prepare = || -> io::Result<Temporary> {
            self.ensure_current()?;
            let mut temp = Temporary::create(&self.path)?;
            temp.write(bytes)?;
            self.ensure_current()?;
            Ok(temp)
        };
        let mut temp = prepare().map_err(|error| PublishError {
            error,
            uncertain: false,
        })?;
        let path = self.path.join("wallet.oliv");
        let publication = if create_only {
            fs::hard_link(&temp.path, &path)
        } else {
            fs::symlink_metadata(&path)
                .and_then(|meta| private_file(&meta, self.owner))
                .and_then(|()| fs::rename(&temp.path, &path))
        };
        publication.map_err(|error| PublishError {
            error,
            uncertain: false,
        })?;
        if !create_only {
            temp.path = PathBuf::new();
        }
        drop(temp);
        sync_directory()
            .and_then(|()| self.ensure_current())
            .map_err(|error| PublishError {
                error,
                uncertain: true,
            })
    }
}

/// Fixed client credential read. Only the owned empty UID probe is created;
/// this path never opens the snapshot or stable writer lock.
pub(crate) fn read_owner_bootstrap(path: &Path) -> io::Result<[u8; 32]> {
    read_owner_bootstrap_with(path, read_bootstrap_bytes)
}
fn read_bootstrap_bytes(file: &mut File, bytes: &mut [u8; 32]) -> io::Result<()> {
    file.read_exact(bytes)?;
    let mut extra = [0; 1];
    loop {
        match file.read(&mut extra) {
            Ok(0) => return Ok(()),
            Ok(_) => {
                extra.fill(0);
                return Err(invalid());
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
}
fn read_owner_bootstrap_with(
    path: &Path,
    read: impl FnOnce(&mut File, &mut [u8; 32]) -> io::Result<()>,
) -> io::Result<[u8; 32]> {
    let (directory, owner) = open_private_root(path)?;
    let key_path = path.join("owner.bootstrap");
    let named = fs::symlink_metadata(&key_path)?;
    private_file(&named, owner)?;
    if named.len() != 32 {
        return Err(invalid());
    }
    let mut file = File::open(&key_path)?;
    let held = file.metadata()?;
    private_file(&held, owner)?;
    if held.len() != 32 || !same_node(&named, &held) {
        return Err(invalid());
    }
    let mut bytes = [0; 32];
    let outcome = (|| {
        read(&mut file, &mut bytes)?;
        verify_directory(path, owner, &directory)?;
        let after = fs::symlink_metadata(&key_path)?;
        let held_after = file.metadata()?;
        private_file(&after, owner)?;
        private_file(&held_after, owner)?;
        if after.len() != 32
            || held_after.len() != 32
            || !same_node(&named, &after)
            || !same_node(&named, &held_after)
        {
            return Err(invalid());
        }
        Ok(())
    })();
    if let Err(error) = outcome {
        bytes.fill(0);
        return Err(error);
    }
    Ok(bytes)
}

struct Temporary {
    path: PathBuf,
    parent: PathBuf,
    parent_identity: fs::Metadata,
    identity: fs::Metadata,
    empty_only: bool,
    file: Option<File>,
}
impl Temporary {
    fn create(parent: &Path) -> io::Result<Self> {
        Self::create_with_policy(parent, false)
    }
    fn probe(parent: &Path) -> io::Result<Self> {
        Self::create_with_policy(parent, true)
    }
    fn create_with_policy(parent: &Path, empty_only: bool) -> io::Result<Self> {
        let parent_identity = fs::symlink_metadata(parent)?;
        if !parent_identity.is_dir() || parent_identity.permissions().mode() & 0o7777 != 0o700 {
            return Err(invalid());
        }
        for _ in 0..64 {
            let serial = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
            let path = parent.join(format!(".wallet-tmp-{}-{serial}", std::process::id()));
            match OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
            {
                Ok(file) => {
                    let identity = file.metadata()?;
                    let temporary = Self {
                        path,
                        parent: parent.to_owned(),
                        parent_identity,
                        identity,
                        empty_only,
                        file: Some(file),
                    };
                    private_file(&temporary.identity, temporary.identity.uid())?;
                    if temporary.identity.uid() != temporary.parent_identity.uid()
                        || !same_node(&temporary.parent_identity, &fs::symlink_metadata(parent)?)
                    {
                        return Err(invalid());
                    }
                    return Ok(temporary);
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "temporary wallet file capacity unavailable",
        ))
    }
    fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        let file = self.file.as_mut().unwrap();
        file.write_all(bytes)?;
        file.flush()?;
        file.sync_all()
    }
    fn remove(&mut self) -> io::Result<()> {
        drop(self.file.take());
        if self.path.as_os_str().is_empty() {
            return Ok(());
        }
        let parent = fs::symlink_metadata(&self.parent)?;
        let actual = fs::symlink_metadata(&self.path)?;
        if !same_node(&self.parent_identity, &parent)
            || !same_node(&self.identity, &actual)
            || (self.empty_only && actual.len() != 0)
        {
            return Err(invalid());
        }
        fs::remove_file(&self.path)?;
        self.path = PathBuf::new();
        Ok(())
    }
}
impl Drop for Temporary {
    fn drop(&mut self) {
        let _ = self.remove();
    }
}

#[cfg(test)]
mod conformance;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn publication_is_create_only_and_durability_errors_distinguish_commit() {
        let path = std::env::temp_dir().join(format!(
            "olivine-wallet-disk-{}-{}",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        ));
        let dir = Directory::create(&path).unwrap();
        assert!(Directory::open(&path).is_err());
        dir.publish(b"old", true)
            .unwrap_or_else(|e| panic!("{}", e.error));
        let e = dir.publish(b"replacement", true).err().unwrap();
        assert!(!e.uncertain);
        assert_eq!(dir.snapshot().unwrap(), b"old");
        {
            let mut temp = Temporary::create(&path).unwrap();
            temp.write(b"unpublished").unwrap();
        }
        assert_eq!(dir.snapshot().unwrap(), b"old");
        let e = dir
            .publish_with(b"committed", false, || {
                Err(io::Error::other("directory sync fixture"))
            })
            .err()
            .unwrap();
        assert!(e.uncertain);
        assert_eq!(dir.snapshot().unwrap(), b"committed");
        drop(dir);
        let reopened = Directory::open(&path).unwrap();
        assert_eq!(reopened.snapshot().unwrap(), b"committed");
        drop(reopened);
        fs::remove_dir_all(path).unwrap();
    }
    #[test]
    fn replaced_or_missing_stable_lock_stops_the_old_writer() {
        let path = std::env::temp_dir().join(format!(
            "olivine-wallet-lock-{}-{}",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        ));
        let dir = Directory::create(&path).unwrap();
        dir.publish(b"original", true)
            .unwrap_or_else(|e| panic!("{}", e.error));
        fs::remove_file(path.join("wallet.lock")).unwrap();
        assert!(Directory::open(&path).is_err());
        assert!(dir.snapshot().is_err());
        assert!(dir.publish(b"wrong", false).is_err());
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path.join("wallet.lock"))
            .unwrap();
        assert!(dir.snapshot().is_err());
        assert!(dir.publish(b"wrong", false).is_err());
        assert_eq!(fs::read(path.join("wallet.oliv")).unwrap(), b"original");
        drop(dir);
        fs::remove_dir_all(path).unwrap();
    }
}

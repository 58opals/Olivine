//! Private-directory, exclusive-writer and snapshot publication boundary.
use crate::{
    custody::MAX_PLAINTEXT,
    file_metadata::{same_node, same_read},
    hash::sha256,
};
use std::os::unix::fs::{DirBuilderExt, FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::{
    fs::{self, DirBuilder, File, OpenOptions, TryLockError},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};
static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);
pub(crate) mod credential_output;
pub(crate) use credential_output::{CheckpointOutput, read_checkpoint_input};
pub(crate) const ENDPOINT_RECORD_LEN: usize = 168;
pub(crate) struct Directory {
    pub path: PathBuf,
    owner: u32,
    lock: Arc<WriterLock>,
    directory: File,
    sources: Mutex<SourcePins>,
}

pub(crate) struct WriterLock(File);

impl WriterLock {
    pub(crate) fn try_acquire(file: File) -> Result<Self, TryLockError> {
        file.try_lock()?;
        Ok(Self(file))
    }

    pub(crate) fn file(&self) -> &File {
        &self.0
    }
}

impl Drop for WriterLock {
    fn drop(&mut self) {
        // Release promptly even if a child still holds a copy of the open file
        // description before exec.
        let _ = self.0.unlock();
    }
}

#[derive(Default)]
struct SourcePins {
    snapshot: Option<File>,
    bootstrap: Option<File>,
}
impl SourcePins {
    fn get(&self, name: &str) -> Option<&Option<File>> {
        match name {
            "wallet.oliv" => Some(&self.snapshot),
            "owner.bootstrap" => Some(&self.bootstrap),
            _ => None,
        }
    }

    fn verify(&self, name: &str, metadata: &fs::Metadata) -> io::Result<()> {
        if let Some(pin) = self.get(name) {
            let held = pin.as_ref().ok_or_else(invalid)?.metadata()?;
            if !same_node(&held, metadata) {
                return Err(invalid());
            }
        }
        Ok(())
    }

    fn adopt(&mut self, name: &str, file: File) {
        match name {
            "wallet.oliv" => self.snapshot = Some(file),
            "owner.bootstrap" => self.bootstrap = Some(file),
            _ => {}
        }
    }
}
/// Keeps only the existing directory identity and writer lock alive. It cannot
/// read/publish wallet state, unlock the lock, or expose either descriptor.
pub(crate) struct WriterLease {
    path: PathBuf,
    owner: u32,
    directory: File,
    lock: Arc<WriterLock>,
}
pub(crate) struct PublishError {
    pub error: io::Error,
    pub uncertain: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct SealBinding(pub(crate) [u8; crate::custody::SEAL_BINDING_LEN]);
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid private wallet directory or file",
    )
}
fn private_file(meta: &fs::Metadata, owner: u32) -> io::Result<()> {
    private_file_mode(meta, owner, 0o600)
}
fn private_file_mode(meta: &fs::Metadata, owner: u32, mode: u32) -> io::Result<()> {
    if !meta.is_file() || meta.uid() != owner || meta.permissions().mode() & 0o7777 != mode {
        return Err(invalid());
    }
    Ok(())
}
fn check_named_leaf(path: &Path, owner: u32, held: &File) -> io::Result<fs::Metadata> {
    let metadata = held.metadata()?;
    let named = fs::symlink_metadata(path)?;
    private_file(&metadata, owner)?;
    private_file(&named, owner)?;
    if !same_read(&metadata, &named) {
        return Err(invalid());
    }
    Ok(metadata)
}
fn pin_existing(path: &Path, owner: u32) -> io::Result<Option<File>> {
    let before = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    private_file(&before, owner)?;
    let file = File::open(path)?;
    if !same_read(&before, &check_named_leaf(path, owner, &file)?) {
        return Err(invalid());
    }
    Ok(Some(file))
}
fn read_at_zero(file: &File, out: &mut [u8]) -> io::Result<()> {
    file.read_exact_at(out, 0)?;
    require_eof(|extra| file.read_at(extra, out.len() as u64))
}
fn require_eof(mut read: impl FnMut(&mut [u8]) -> io::Result<usize>) -> io::Result<()> {
    let mut extra = [0; 1];
    loop {
        match read(&mut extra) {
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
        verify_writer(&self.path, self.owner, &self.directory, &self.lock.0)
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn verify_endpoint_directory(&self, path: &Path) -> io::Result<()> {
        verify_directory(path, self.owner, &self.directory)
    }

    pub(crate) fn endpoint_context(&self) -> io::Result<(fs::Metadata, fs::Metadata)> {
        self.verify_current()?;
        let context = (self.directory.metadata()?, self.lock.0.metadata()?);
        self.verify_current()?;
        Ok(context)
    }

    pub(crate) fn endpoint_record(&self) -> io::Result<[u8; ENDPOINT_RECORD_LEN]> {
        self.verify_current()?;
        let file = &self.lock.0;
        let before = file.metadata()?;
        if before.len() != ENDPOINT_RECORD_LEN as u64 {
            return Err(invalid());
        }
        let mut record = [0; ENDPOINT_RECORD_LEN];
        file.read_exact_at(&mut record, 0)?;
        let mut extra = [0];
        if file.read_at(&mut extra, ENDPOINT_RECORD_LEN as u64)? != 0
            || !same_read(&before, &file.metadata()?)
        {
            return Err(invalid());
        }
        self.verify_current()?;
        Ok(record)
    }

    pub(crate) fn write_endpoint_record(
        &self,
        record: &[u8; ENDPOINT_RECORD_LEN],
    ) -> io::Result<()> {
        self.verify_current()?;
        self.lock.0.write_all_at(record, 0)?;
        self.lock.0.set_len(ENDPOINT_RECORD_LEN as u64)?;
        self.lock.0.sync_all()?;
        self.directory.sync_all()?;
        if &self.endpoint_record()? != record {
            return Err(invalid());
        }
        Ok(())
    }

    pub(crate) fn sync_endpoint_directory(&self) -> io::Result<()> {
        self.verify_current()?;
        self.directory.sync_all()?;
        self.verify_current()
    }

    pub(crate) fn clear_endpoint_record(
        &self,
        expected: &[u8; ENDPOINT_RECORD_LEN],
    ) -> io::Result<()> {
        if &self.endpoint_record()? != expected {
            return Err(invalid());
        }
        self.lock.0.set_len(0)?;
        self.lock.0.sync_all()?;
        self.verify_current()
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
        Self::open_with_lock(path, true)
    }
    pub(crate) fn open_existing(path: &Path) -> io::Result<Self> {
        Self::open_with_lock(path, false)
    }
    fn open_with_lock(path: &Path, allow_create: bool) -> io::Result<Self> {
        let (directory, owner) = open_private_root(path)?;
        let lock_path = path.join("wallet.lock");
        let open_existing = || {
            private_file(&fs::symlink_metadata(&lock_path)?, owner)?;
            OpenOptions::new().read(true).write(true).open(&lock_path)
        };
        let lock = if allow_create {
            if !lock_path.try_exists()? && path.join("wallet.oliv").try_exists()? {
                return Err(invalid());
            }
            match OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&lock_path)
            {
                Ok(file) => file,
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => open_existing()?,
                Err(e) => return Err(e),
            }
        } else {
            open_existing()?
        };
        private_file(&lock.metadata()?, owner)?;
        let lock = WriterLock::try_acquire(lock).map_err(|error| match error {
            TryLockError::WouldBlock => {
                io::Error::new(io::ErrorKind::WouldBlock, "wallet writer is already in use")
            }
            TryLockError::Error(error) => error,
        })?;
        let result = Self {
            path: path.to_owned(),
            owner,
            lock: Arc::new(lock),
            directory,
            sources: Mutex::new(SourcePins::default()),
        };
        result.ensure_current()?;
        {
            let mut sources = result.sources.lock().map_err(|_| invalid())?;
            sources.snapshot = pin_existing(&path.join("wallet.oliv"), owner)?;
            sources.bootstrap = pin_existing(&path.join("owner.bootstrap"), owner)?;
        }
        result.ensure_current()?;
        Ok(result)
    }
    fn ensure_current(&self) -> io::Result<()> {
        verify_writer(&self.path, self.owner, &self.directory, &self.lock.0)
    }
    fn verify_destination(
        &self,
        sources: &SourcePins,
        name: &str,
        allow_absent: bool,
    ) -> io::Result<()> {
        let Some(pin) = sources.get(name) else {
            return Ok(());
        };
        if pin.is_some() {
            let named = fs::symlink_metadata(self.path.join(name))?;
            private_file(&named, self.owner)?;
            sources.verify(name, &named)
        } else if allow_absent {
            match fs::symlink_metadata(self.path.join(name)) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(error),
                Ok(_) => Err(invalid()),
            }
        } else {
            Err(invalid())
        }
    }
    fn adopt_owned_source(
        &self,
        sources: &mut SourcePins,
        name: &str,
        held: File,
    ) -> io::Result<()> {
        self.ensure_current()?;
        check_named_leaf(&self.path.join(name), self.owner, &held)?;
        self.ensure_current()?;
        sources.adopt(name, held);
        Ok(())
    }
    pub(crate) fn writer_lease(&self) -> io::Result<WriterLease> {
        self.ensure_current()?;
        let lease = WriterLease {
            path: self.path.clone(),
            owner: self.owner,
            directory: self.directory.try_clone()?,
            lock: Arc::clone(&self.lock),
        };
        lease.verify_current()?;
        Ok(lease)
    }
    pub fn read(&self, name: &str, limit: usize) -> io::Result<Vec<u8>> {
        self.read_with(name, limit, |file, out| read_at_zero(file, out))
    }
    fn read_with(
        &self,
        name: &str,
        limit: usize,
        read: impl FnOnce(&File, &mut Vec<u8>) -> io::Result<()>,
    ) -> io::Result<Vec<u8>> {
        let sources = self.sources.lock().map_err(|_| invalid())?;
        self.ensure_current()?;
        let path = self.path.join(name);
        let before = fs::symlink_metadata(&path)?;
        private_file(&before, self.owner)?;
        let opened;
        let file = match sources.get(name) {
            Some(pin) => pin.as_ref().ok_or_else(invalid)?,
            None => {
                opened = File::open(&path)?;
                &opened
            }
        };
        let held = file.metadata()?;
        private_file(&held, self.owner)?;
        if !same_read(&before, &held) || held.len() > limit as u64 {
            return Err(invalid());
        }
        let mut out = Vec::new();
        out.try_reserve_exact(held.len() as usize)
            .map_err(|_| io::Error::other("wallet read allocation unavailable"))?;
        out.resize(held.len() as usize, 0);
        let outcome = (|| {
            read(file, &mut out)?;
            let after = file.metadata()?;
            let named_after = fs::symlink_metadata(&path)?;
            private_file(&after, self.owner)?;
            private_file(&named_after, self.owner)?;
            if !same_read(&before, &after)
                || !same_read(&before, &named_after)
                || out.len() as u64 != held.len()
            {
                return Err(invalid());
            }
            self.ensure_current()
        })();
        if let Err(error) = outcome {
            out.fill(0);
            return Err(error);
        }
        Ok(out)
    }
    pub fn snapshot(&self) -> io::Result<Vec<u8>> {
        self.read("wallet.oliv", MAX_PLAINTEXT + 144)
    }
    pub(crate) fn snapshot_with_digest(&self) -> io::Result<(Vec<u8>, [u8; 32])> {
        let mut digest = [0; 32];
        let bytes = self.read_with("wallet.oliv", MAX_PLAINTEXT + 144, |file, out| {
            read_at_zero(file, out)?;
            // Hash the actual bytes before the closing source checks. Holding
            // the pin mutex preserves this descriptor without sharing a cursor.
            digest = sha256(out);
            Ok(())
        })?;
        Ok((bytes, digest))
    }

    pub(crate) fn seal_binding(&self) -> io::Result<SealBinding> {
        self.ensure_current()?;
        let root = self.directory.metadata()?;
        let lock = self.lock.0.metadata()?;
        if lock.len() != 0 {
            return Err(invalid());
        }
        for name in ["owner.sock", "agent.sock"] {
            match fs::symlink_metadata(self.path.join(name)) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
                Ok(_) => return Err(invalid()),
            }
        }
        self.ensure_current()?;
        let mut binding = [0; crate::custody::SEAL_BINDING_LEN];
        for (row, metadata) in binding.as_chunks_mut::<20>().0.iter_mut().zip([root, lock]) {
            row[..8].copy_from_slice(&metadata.dev().to_le_bytes());
            row[8..16].copy_from_slice(&metadata.ino().to_le_bytes());
            row[16..20].copy_from_slice(&metadata.uid().to_le_bytes());
        }
        Ok(SealBinding(binding))
    }

    /// Reconfirm the installed terminal bytes while syncing the held file and root.
    pub(crate) fn rebarrier_checkpoint(&self, expected: &[u8]) -> io::Result<()> {
        if expected.len() > crate::custody::MAX_CHECKPOINT_BYTES {
            return Err(invalid());
        }
        let sources = self.sources.lock().map_err(|_| invalid())?;
        self.ensure_current()?;
        let file = sources.snapshot.as_ref().ok_or_else(invalid)?;
        let path = self.path.join("wallet.oliv");
        let before = check_named_leaf(&path, self.owner, file)?;
        if before.len() != expected.len() as u64 {
            return Err(invalid());
        }
        let mut buffer = [0; 32 * 1024];
        let mut offset = 0;
        for chunk in expected.chunks(buffer.len()) {
            let out = &mut buffer[..chunk.len()];
            file.read_exact_at(out, offset)?;
            if out != chunk {
                return Err(invalid());
            }
            offset += chunk.len() as u64;
        }
        let mut extra = [0];
        if file.read_at(&mut extra, offset)? != 0 {
            return Err(invalid());
        }
        file.sync_all()?;
        self.directory.sync_all()?;
        if !same_read(&before, &check_named_leaf(&path, self.owner, file)?) {
            return Err(invalid());
        }
        self.ensure_current()
    }
    pub fn write_new_checked(&self, name: &str, bytes: &[u8]) -> Result<(), PublishError> {
        let mut sources = self.sources.lock().map_err(|_| PublishError {
            error: invalid(),
            uncertain: false,
        })?;
        let prepare = || -> io::Result<(Temporary, File)> {
            self.ensure_current()?;
            self.verify_destination(&sources, name, true)?;
            let mut temp = Temporary::create(&self.path)?;
            temp.write(bytes)?;
            let installed = temp.file.as_ref().unwrap().try_clone()?;
            self.ensure_current()?;
            self.verify_destination(&sources, name, true)?;
            Ok((temp, installed))
        };
        let (temp, installed) = prepare().map_err(|error| PublishError {
            error,
            uncertain: false,
        })?;
        fs::hard_link(&temp.path, self.path.join(name)).map_err(|error| PublishError {
            error,
            uncertain: false,
        })?;
        drop(temp);
        self.adopt_owned_source(&mut sources, name, installed)
            .map_err(|error| PublishError {
                error,
                uncertain: true,
            })?;
        self.directory
            .sync_all()
            .and_then(|()| self.ensure_current())
            .and_then(|()| self.verify_destination(&sources, name, false))
            .map_err(|error| PublishError {
                error,
                uncertain: true,
            })
    }
    /// Complete the two reserved files of a local writer before publication of
    /// its setup. A killed creator can leave an exact prefix at either leaf.
    pub(crate) fn resume_local_creation(
        &self,
        owner: &[u8; 32],
        snapshot: &[u8],
    ) -> io::Result<()> {
        if self.lock.0.metadata()?.len() != 0 {
            return Err(invalid());
        }
        let mut sources = self.sources.lock().map_err(|_| invalid())?;
        for (name, bytes) in [
            ("owner.bootstrap", owner.as_slice()),
            ("wallet.oliv", snapshot),
        ] {
            self.ensure_current()?;
            self.verify_destination(&sources, name, true)?;
            let held = resume_reserved_file(&self.path, self.owner, name, bytes, || {
                self.ensure_current()
            })?;
            self.adopt_owned_source(&mut sources, name, held)?;
        }
        self.directory.sync_all()?;
        self.ensure_current()
    }
    pub fn publish(&self, bytes: &[u8], create_only: bool) -> Result<(), PublishError> {
        self.publish_with(bytes, create_only, || self.directory.sync_all())
    }
    #[cfg(test)]
    pub(crate) fn replace_before_directory_sync(&self, bytes: &[u8]) -> Result<(), PublishError> {
        self.publish_with(bytes, false, || {
            Err(io::Error::other("interrupted directory sync"))
        })
    }
    fn publish_with(
        &self,
        bytes: &[u8],
        create_only: bool,
        sync_directory: impl FnOnce() -> io::Result<()>,
    ) -> Result<(), PublishError> {
        let mut sources = self.sources.lock().map_err(|_| PublishError {
            error: invalid(),
            uncertain: false,
        })?;
        let prepare = || -> io::Result<(Temporary, File)> {
            self.ensure_current()?;
            self.verify_destination(&sources, "wallet.oliv", create_only)?;
            let mut temp = Temporary::create(&self.path)?;
            temp.write(bytes)?;
            let installed = temp.file.as_ref().unwrap().try_clone()?;
            self.ensure_current()?;
            self.verify_destination(&sources, "wallet.oliv", create_only)?;
            Ok((temp, installed))
        };
        let (mut temp, installed) = prepare().map_err(|error| PublishError {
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
        self.adopt_owned_source(&mut sources, "wallet.oliv", installed)
            .map_err(|error| PublishError {
                error,
                uncertain: true,
            })?;
        sync_directory()
            .and_then(|()| self.ensure_current())
            .and_then(|()| self.verify_destination(&sources, "wallet.oliv", false))
            .map_err(|error| PublishError {
                error,
                uncertain: true,
            })
    }
}

/// Complete one immutable, exclusively reserved leaf. Consumers must remain
/// gated until the caller commits its enclosing state. No second leaf carries
/// these bytes, and an existing nonmatching prefix remains untouched.
pub(crate) fn resume_reserved_file(
    directory: &Path,
    owner: u32,
    name: &str,
    expected: &[u8],
    verify_scope: impl Fn() -> io::Result<()>,
) -> io::Result<File> {
    credential_output::CredentialName::new(name.to_owned())?;
    verify_scope()?;
    let path = directory.join(name);
    let mut file = match fs::symlink_metadata(&path) {
        Ok(metadata) => {
            private_file(&metadata, owner)?;
            let file = OpenOptions::new().read(true).write(true).open(&path)?;
            if !same_read(&metadata, &check_named_leaf(&path, owner, &file)?) {
                return Err(invalid());
            }
            file
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?,
        Err(error) => return Err(error),
    };
    let before = check_named_leaf(&path, owner, &file)?;
    if before.len() > expected.len() as u64 || before.nlink() != 1 {
        return Err(invalid());
    }
    let mut prefix = vec![0; before.len() as usize];
    let matching = file.read_exact(&mut prefix).is_ok() && expected.starts_with(&prefix);
    prefix.fill(0);
    std::hint::black_box(&mut prefix);
    if !matching || !same_read(&before, &check_named_leaf(&path, owner, &file)?) {
        return Err(invalid());
    }
    verify_scope()?;
    // Newly created leaves may now be visible. The verified descriptor still
    // has the original name and the caller retains the enclosing lease.
    file.write_all(&expected[before.len() as usize..])?;
    file.sync_all()?;
    check_named_leaf(&path, owner, &file)?;
    verify_scope()?;
    Ok(file)
}

/// One bounded state file in an exclusively held, owner-private directory.
/// The directory lock stays on the same inode when the state file is replaced.
pub(crate) struct PrivateStateFile {
    path: PathBuf,
    directory: StateFileDirectory,
    owner: u32,
    installed: Option<(File, fs::Metadata)>,
}

enum StateFileDirectory {
    Owned(WriterLock),
    Borrowed(File),
}

impl StateFileDirectory {
    fn file(&self) -> &File {
        match self {
            Self::Owned(lock) => &lock.0,
            Self::Borrowed(file) => file,
        }
    }
}

impl PrivateStateFile {
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        let parent = Self::parent(path)?;
        let (directory, owner) = open_private_root(parent)?;
        let lock = WriterLock::try_acquire(directory).map_err(io::Error::other)?;
        Self::with_directory(path, StateFileDirectory::Owned(lock), owner)
    }

    pub(crate) fn under_directory_lock(
        path: &Path,
        directory: &File,
        owner: u32,
    ) -> io::Result<Self> {
        Self::with_directory(
            path,
            StateFileDirectory::Borrowed(directory.try_clone()?),
            owner,
        )
    }

    fn parent(path: &Path) -> io::Result<&Path> {
        use std::path::Component;
        if !path.is_absolute() || path.components().any(|part| part == Component::ParentDir) {
            return Err(invalid());
        }
        path.parent().ok_or_else(invalid)
    }

    fn with_directory(path: &Path, directory: StateFileDirectory, owner: u32) -> io::Result<Self> {
        let parent = Self::parent(path)?;
        let name = path.file_name().ok_or_else(invalid)?;
        let path = parent.join(name);
        verify_directory(parent, owner, directory.file())?;
        let installed = pin_existing(&path, owner)?
            .map(|file| {
                let metadata = check_named_leaf(&path, owner, &file)?;
                Ok::<_, io::Error>((file, metadata))
            })
            .transpose()?;
        Ok(Self {
            path,
            directory,
            owner,
            installed,
        })
    }

    fn verify(&self) -> io::Result<()> {
        verify_directory(
            self.path.parent().unwrap(),
            self.owner,
            self.directory.file(),
        )?;
        match &self.installed {
            Some((file, metadata)) => {
                if same_read(metadata, &check_named_leaf(&self.path, self.owner, file)?) {
                    Ok(())
                } else {
                    Err(invalid())
                }
            }
            None => match fs::symlink_metadata(&self.path) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(error),
                Ok(_) => Err(invalid()),
            },
        }
    }

    pub(crate) fn read_bounded(&self, max_bytes: usize) -> io::Result<Option<Vec<u8>>> {
        self.verify()?;
        let Some((file, metadata)) = &self.installed else {
            return Ok(None);
        };
        let count = usize::try_from(metadata.len()).map_err(|_| invalid())?;
        if count > max_bytes {
            return Err(invalid());
        }
        let mut bytes = vec![0; count];
        read_at_zero(file, &mut bytes)?;
        self.verify()?;
        Ok(Some(bytes))
    }

    pub(crate) fn publish(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.verify()?;
        let parent = self.path.parent().unwrap();
        let mut stage = Temporary::create(parent)?;
        stage.write(bytes)?;
        let installed = stage.file.as_ref().ok_or_else(invalid)?.try_clone()?;
        let metadata = check_named_leaf(&stage.path, self.owner, &installed)?;
        if !same_node(&stage.identity, &metadata) || metadata.len() != bytes.len() as u64 {
            return Err(invalid());
        }
        self.verify()?;
        if self.installed.is_some() {
            fs::rename(&stage.path, &self.path)?;
            stage.path = PathBuf::new();
        } else {
            fs::hard_link(&stage.path, &self.path)?;
            stage.remove()?;
        }
        self.directory.file().sync_all()?;
        verify_directory(parent, self.owner, self.directory.file())?;
        let metadata = check_named_leaf(&self.path, self.owner, &installed)?;
        self.installed = Some((installed, metadata));
        Ok(())
    }
}

#[cfg(test)]
mod private_state_file_tests {
    use super::*;
    use crate::test_fixture::ScratchDirectory;

    #[test]
    fn state_file_releases_its_lock_but_preserves_a_callers_lock() {
        let scratch = ScratchDirectory::new("state-file-lock");
        let path = scratch.path("record");
        let independent = File::open(&scratch.0).unwrap();
        let owned = PrivateStateFile::open(&path).unwrap();
        let inherited = owned.directory.file().try_clone().unwrap();
        assert!(independent.try_lock().is_err());
        drop(owned);
        independent.try_lock().unwrap();

        let mut borrowed = PrivateStateFile::under_directory_lock(
            &path,
            &independent,
            independent.metadata().unwrap().uid(),
        )
        .unwrap();
        borrowed.publish(b"state").unwrap();
        drop(borrowed);
        let contender = File::open(&scratch.0).unwrap();
        assert!(contender.try_lock().is_err());
        independent.unlock().unwrap();
        contender.try_lock().unwrap();
        drop(inherited);
    }
}

/// Fixed client credential read. Only the owned empty UID probe is created;
/// this path never opens the snapshot or stable writer lock.
pub(crate) fn read_owner_bootstrap(path: &Path) -> io::Result<[u8; 32]> {
    read_owner_bootstrap_with(path, read_bootstrap_bytes)
}
fn read_bootstrap_bytes<const N: usize>(file: &mut File, bytes: &mut [u8; N]) -> io::Result<()> {
    file.read_exact(bytes)?;
    require_eof(|extra| file.read(extra))
}
fn read_owner_bootstrap_with(
    path: &Path,
    read: impl FnOnce(&mut File, &mut [u8; 32]) -> io::Result<()>,
) -> io::Result<[u8; 32]> {
    read_private_key_with(path, "owner.bootstrap", || Ok(()), read)
}

/// Read an exact-size file from the checked private directory.
pub(crate) fn read_private_fixed<const N: usize>(path: &Path, name: &str) -> io::Result<[u8; N]> {
    credential_output::CredentialName::new(name.to_owned())?;
    read_private_key_with(path, name, || Ok(()), read_bootstrap_bytes)
}

pub(crate) use credential_output::{publish_private_new, verify_private_published};

/// Read one bounded owner-only metadata file from the checked directory.
pub(crate) fn read_private_bounded(path: &Path, name: &str, limit: usize) -> io::Result<Vec<u8>> {
    credential_output::CredentialName::new(name.to_owned())?;
    let (directory, owner) = open_private_root(path)?;
    let destination = path.join(name);
    let file = pin_existing(&destination, owner)?.ok_or(io::ErrorKind::NotFound)?;
    let before = check_named_leaf(&destination, owner, &file)?;
    if before.len() > limit as u64 {
        return Err(invalid());
    }
    let mut bytes = Vec::new();
    (&file).take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit || !same_read(&before, &check_named_leaf(&destination, owner, &file)?) {
        return Err(invalid());
    }
    verify_directory(path, owner, &directory)?;
    Ok(bytes)
}

fn read_private_key_with<const N: usize>(
    path: &Path,
    name: &str,
    verify_scope: impl Fn() -> io::Result<()>,
    read: impl FnOnce(&mut File, &mut [u8; N]) -> io::Result<()>,
) -> io::Result<[u8; N]> {
    verify_scope()?;
    let (directory, owner) = open_private_root(path)?;
    let key_path = path.join(name);
    let named = fs::symlink_metadata(&key_path)?;
    private_file(&named, owner)?;
    if named.len() != N as u64 {
        return Err(invalid());
    }
    let mut file = File::open(&key_path)?;
    let held = file.metadata()?;
    private_file(&held, owner)?;
    if !same_read(&named, &held) {
        return Err(invalid());
    }
    let mut bytes = [0; N];
    let outcome = (|| {
        read(&mut file, &mut bytes)?;
        verify_directory(path, owner, &directory)?;
        verify_scope()?;
        let after = fs::symlink_metadata(&key_path)?;
        let held_after = file.metadata()?;
        private_file(&after, owner)?;
        private_file(&held_after, owner)?;
        if !same_read(&named, &after) || !same_read(&named, &held_after) {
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
        Self::create_with_mode(parent, false, 0o600)
    }
    fn probe(parent: &Path) -> io::Result<Self> {
        Self::create_with_mode(parent, true, 0o600)
    }
    fn create_with_mode(parent: &Path, empty_only: bool, mode: u32) -> io::Result<Self> {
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
                .mode(mode)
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
                    private_file_mode(&temporary.identity, temporary.identity.uid(), mode)?;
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
    fn last_wallet_writer_releases_lock_even_with_a_duplicate_descriptor() {
        let scratch = crate::test_fixture::ScratchDirectory::new("wallet-writer");
        let path = scratch.path("wallet");
        let directory = Directory::create(&path).unwrap();
        let lease = directory.writer_lease().unwrap();
        // Model a child retaining the open file description before exec.
        let inherited = directory.lock.0.try_clone().unwrap();
        drop(directory);
        assert!(matches!(
            Directory::open(&path),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock
        ));
        drop(lease);
        Directory::open(&path).unwrap();
        drop(inherited);
    }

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

    #[test]
    fn terminal_rebarrier_checks_exact_bytes_and_clean_existing_writer() {
        let path = std::env::temp_dir().join(format!(
            "olivine-wallet-terminal-{}-{}",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        ));
        DirBuilder::new().mode(0o700).create(&path).unwrap();
        assert!(Directory::open_existing(&path).is_err());
        assert!(!path.join("wallet.lock").exists());
        let dir = Directory::open(&path).unwrap();
        let binding = dir.seal_binding().unwrap();
        dir.publish(b"terminal", true)
            .unwrap_or_else(|e| panic!("{}", e.error));
        assert!(dir.rebarrier_checkpoint(b"replaced").is_err());
        File::create(path.join("owner.sock")).unwrap();
        assert!(dir.seal_binding().is_err());
        fs::remove_file(path.join("owner.sock")).unwrap();
        dir.lock.0.set_len(1).unwrap();
        assert!(dir.seal_binding().is_err());
        dir.lock.0.set_len(0).unwrap();
        drop(dir);
        let dir = Directory::open_existing(&path).unwrap();
        assert!(dir.seal_binding().unwrap() == binding);
        dir.rebarrier_checkpoint(b"terminal").unwrap();
        drop(dir);
        fs::remove_dir_all(path).unwrap();
    }
}

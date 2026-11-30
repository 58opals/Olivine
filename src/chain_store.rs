//! Versioned contextual-header snapshots, separate from legacy OLIVHDR1.
//! Checksums detect corruption; this is not hostile rollback protection.

use std::{
    ffi::OsString,
    fmt,
    fs::{self, File, OpenOptions, TryLockError},
    io::{self, BufReader, BufWriter, Read, Write},
    os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

use crate::{
    chain::{self, Chain, MAX_BATCH, MAX_HEADERS, Update},
    contextual::{Clock, Profile},
    hash::{Sha256, sha256, sha256d},
};

const MAGIC: &[u8; 8] = b"OLIVCHN1";
const LEGACY_PREFIX_LEN: usize = 72;
const PREFIX_LEN: usize = 104;
const CONTEXT_BYTES: usize = 11 * 80;
const CHECKSUM_BYTES: usize = 32;
pub(crate) const MAX_CHECKPOINT_BYTES: usize =
    PREFIX_LEN + CONTEXT_BYTES + MAX_HEADERS * 80 + CHECKSUM_BYTES;

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Chain(chain::Error),
    Invalid(&'static str),
    ResourceLimit,
    AlreadyExists,
    DurabilityUncertain(io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => error.fmt(formatter),
            Self::Chain(error) => error.fmt(formatter),
            Self::Invalid(message) => formatter.write_str(message),
            Self::ResourceLimit => {
                formatter.write_str("contextual snapshot node capacity exceeded")
            }
            Self::AlreadyExists => formatter
                .write_str("contextual store already exists; explicit reopening is required"),
            Self::DurabilityUncertain(error) => write!(
                formatter,
                "contextual snapshot published but directory sync failed; durability uncertain; reopen before continuing: {error}"
            ),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) | Self::DurabilityUncertain(error) => Some(error),
            Self::Chain(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<chain::Error> for Error {
    fn from(error: chain::Error) -> Self {
        Self::Chain(error)
    }
}

pub struct ChainStore {
    path: PathBuf,
    lock_path: PathBuf,
    chain: Chain,
    download_cursor: chain::Hash,
    sequence: u64,
    digest: [u8; 32],
    source: Source,
    durability_uncertain: bool,
    lock: WriterLock,
}

impl ChainStore {
    /// Establish a new file only. Existing data is never overwritten, including
    /// legacy, malformed or interrupted files. The parent must already exist.
    pub fn create(path: &Path, profile: Profile, context: &[[u8; 80]]) -> Result<Self, Error> {
        let chain = Chain::new(profile, context)?;
        validate_path(path)?;
        if exists_regular(path)? {
            return Err(Error::AlreadyExists);
        }
        let lock_path = suffixed(path, ".lock");
        let lock = acquire_lock(&lock_path, true)?;
        check_lock(&lock_path, &lock)?;
        if exists_regular(path)? {
            return Err(Error::AlreadyExists);
        }
        let (temporary, digest) = write_snapshot(path, &chain, 1)?;
        // Same-directory create-only publication avoids rename's overwrite
        // semantics. Both names refer to the already synced complete inode.
        match fs::hard_link(&temporary.path, path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                return Err(Error::AlreadyExists);
            }
            Err(error) => return Err(error.into()),
        }
        let source = Source::installed(path, temporary.file.as_ref().unwrap().try_clone()?)?;
        drop(temporary); // Removes only the temporary link owned by this call.
        sync_directory(parent(path)).map_err(Error::DurabilityUncertain)?;
        source.verify_node(path)?;
        check_lock(&lock_path, &lock)?;
        Ok(Self {
            path: path.to_owned(),
            lock_path,
            download_cursor: chain.latest_inserted_tip().hash,
            chain,
            sequence: 1,
            digest,
            source,
            durability_uncertain: false,
            lock,
        })
    }

    /// Reopen exactly the existing contextual store and stable lock. Missing
    /// state never selects fresh initialization or an alternate checkpoint.
    pub fn open(path: &Path, profile: Profile, context: &[[u8; 80]]) -> Result<Self, Error> {
        Chain::new(profile, context)?;
        validate_path(path)?;
        if !exists_regular(path)? {
            return Err(
                io::Error::new(io::ErrorKind::NotFound, "contextual store is missing").into(),
            );
        }
        let lock_path = suffixed(path, ".lock");
        let lock = acquire_lock(&lock_path, false)?;
        check_lock(&lock_path, &lock)?;
        let snapshot = load(path, profile, context)?;
        check_lock(&lock_path, &lock)?;
        Ok(Self {
            path: path.to_owned(),
            lock_path,
            chain: snapshot.chain,
            download_cursor: snapshot.download_cursor,
            sequence: snapshot.sequence,
            digest: snapshot.digest,
            source: snapshot.source,
            durability_uncertain: false,
            lock,
        })
    }

    /// Hold the existing writer lease without opening or changing the header
    /// snapshot.
    pub(crate) fn hold_idle_writer(path: &Path) -> Result<WriterLock, Error> {
        let lock_path = suffixed(path, ".lock");
        let lock = acquire_lock(&lock_path, false)?;
        check_lock(&lock_path, &lock)?;
        Ok(lock)
    }

    pub const fn chain(&self) -> &Chain {
        &self.chain
    }

    /// A durable request frontier, independent of work selection. Callers still
    /// verify the current source before using the cached graph or cursor.
    pub(crate) fn download_tip(&self) -> chain::Tip {
        self.chain
            .tip(&self.download_cursor)
            .expect("loaded or published cursor belongs to the graph")
    }

    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    pub const fn durability_uncertain(&self) -> bool {
        self.durability_uncertain
    }

    /// Verify all actual source bytes and the retained inode before dependent
    /// accounting or readiness. Unchanged validated bytes need no chain replay.
    pub fn verify_current(&self) -> Result<(), Error> {
        self.verify_current_read(|| {})
    }

    /// Capture the exact verified contextual store through the held source and lock.
    pub(crate) fn capture_checkpoint(&self) -> Result<Vec<u8>, Error> {
        self.ensure_writable()?;
        let before = self.source.verify_node(&self.path)?;
        let len = usize::try_from(self.source.length).map_err(|_| Error::ResourceLimit)?;
        if !(CHECKSUM_BYTES..=MAX_CHECKPOINT_BYTES).contains(&len) {
            return Err(Error::ResourceLimit);
        }
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(len)
            .map_err(|_| Error::ResourceLimit)?;
        bytes.resize(len, 0);
        self.source.file.read_exact_at(&mut bytes, 0)?;
        let (body, digest) = bytes.split_at(len - CHECKSUM_BYTES);
        let mut extra = [0];
        if digest != self.digest
            || sha256d(body) != self.digest
            || self.source.file.read_at(&mut extra, self.source.length)? != 0
        {
            return Err(changed_source());
        }
        check_read(&self.path, &self.source.file, &before)?;
        self.ensure_writable()?;
        Ok(bytes)
    }

    fn verify_current_read(&self, after_read: impl FnOnce()) -> Result<(), Error> {
        self.ensure_writable()?;
        let before = self.source.verify_node(&self.path)?;
        let mut remaining = self.source.length - CHECKSUM_BYTES as u64;
        let mut offset = 0;
        let mut engine = Sha256::new();
        let mut buffer = [0; 32 * 1024];
        while remaining != 0 {
            let count = remaining.min(buffer.len() as u64) as usize;
            self.source
                .file
                .read_exact_at(&mut buffer[..count], offset)?;
            engine.update(&buffer[..count]);
            remaining -= count as u64;
            offset += count as u64;
        }
        let mut digest = [0; CHECKSUM_BYTES];
        self.source.file.read_exact_at(&mut digest, offset)?;
        let mut extra = [0];
        if digest != self.digest
            || sha256(&engine.finalize()) != self.digest
            || self.source.file.read_at(&mut extra, self.source.length)? != 0
        {
            return Err(changed_source());
        }
        after_read();
        check_read(&self.path, &self.source.file, &before)?;
        self.ensure_writable()?;
        Ok(())
    }

    pub fn replay_batch(&mut self, headers: &[[u8; 80]]) -> Result<Update, Error> {
        self.ensure_writable()?;
        let mut candidate = self.chain.clone();
        let update = candidate.replay_batch(headers)?;
        if update.added != 0 {
            self.publish(candidate, sync_directory)?;
        }
        Ok(update)
    }

    pub fn admit_batch(
        &mut self,
        headers: &[[u8; 80]],
        clock: impl Into<Clock>,
    ) -> Result<Update, Error> {
        self.ensure_writable()?;
        let mut candidate = self.chain.clone();
        let update = candidate.admit_batch(headers, clock)?;
        if update.added != 0 {
            self.publish(candidate, sync_directory)?;
        }
        Ok(update)
    }

    /// Publish an acquired graph and its actual validated response tail together.
    /// Known-only advancement must survive a bounded run or process restart.
    pub(crate) fn admit_download_batch(
        &mut self,
        headers: &[[u8; 80]],
        clock: impl Into<Clock>,
    ) -> Result<Update, Error> {
        self.admit_download_batch_with_history(&[], headers, clock)
    }

    /// Replay corroborated history and admit the live continuation in one
    /// publication. Neither a failing replay nor a failing live batch advances
    /// the stored graph or its cursor.
    pub(crate) fn admit_download_batch_with_history(
        &mut self,
        history: &[[u8; 80]],
        headers: &[[u8; 80]],
        clock: impl Into<Clock>,
    ) -> Result<Update, Error> {
        self.ensure_writable()?;
        if !history.is_empty() && (self.chain.header_count() != 0 || headers.is_empty()) {
            return Err(Error::Invalid(
                "historic bootstrap needs a fresh store and live headers",
            ));
        }
        let mut candidate = self.chain.clone();
        for batch in history.chunks(MAX_BATCH) {
            if candidate.replay_batch(batch)?.added != batch.len() {
                return Err(Error::Invalid("duplicate historic bootstrap header"));
            }
        }
        let update = candidate.admit_batch(headers, clock)?;
        let cursor = headers
            .last()
            .map_or(self.download_cursor, |header| sha256d(header));
        if update.added != 0 || cursor != self.download_cursor {
            self.publish_at(candidate, cursor, sync_directory)?;
        }
        Ok(update)
    }

    fn ensure_writable(&self) -> Result<(), Error> {
        if self.durability_uncertain {
            return Err(Error::DurabilityUncertain(io::Error::other(
                "prior publication remains uncertain",
            )));
        }
        check_lock(&self.lock_path, &self.lock)
    }

    fn publish(
        &mut self,
        candidate: Chain,
        sync_parent: fn(&Path) -> io::Result<()>,
    ) -> Result<(), Error> {
        let cursor = candidate.latest_inserted_tip().hash;
        self.publish_at(candidate, cursor, sync_parent)
    }

    fn publish_at(
        &mut self,
        candidate: Chain,
        download_cursor: chain::Hash,
        sync_parent: fn(&Path) -> io::Result<()>,
    ) -> Result<(), Error> {
        self.ensure_writable()?;
        let sequence = self
            .sequence
            .checked_add(1)
            .ok_or(Error::Invalid("contextual store sequence exhausted"))?;
        let (mut temporary, digest) =
            write_snapshot_at(&self.path, &candidate, sequence, download_cursor)?;
        let source = Source {
            file: temporary.file.as_ref().unwrap().try_clone()?,
            length: temporary.file.as_ref().unwrap().metadata()?.len(),
        };
        self.verify_current()?;
        fs::rename(&temporary.path, &self.path)?;
        temporary.renamed = true;
        // Keep the installed inode alive even when directory synchronization
        // is uncertain. Only this writer's temporary inode may be adopted.
        self.source = source;
        self.chain = candidate;
        self.download_cursor = download_cursor;
        self.sequence = sequence;
        self.digest = digest;
        if let Err(error) = sync_parent(parent(&self.path)) {
            self.durability_uncertain = true;
            return Err(Error::DurabilityUncertain(error));
        }
        self.source.verify_node(&self.path)?;
        self.ensure_writable()?;
        Ok(())
    }
}

struct Snapshot {
    chain: Chain,
    download_cursor: chain::Hash,
    sequence: u64,
    digest: [u8; 32],
    source: Source,
}

/// An exact contextual source that passed the normal profile and graph replay.
pub(crate) struct CheckpointHeaders<'a> {
    bytes: &'a [u8],
    chain: Chain,
}

impl<'a> CheckpointHeaders<'a> {
    pub(crate) fn validate(
        bytes: &'a [u8],
        profile: Profile,
        context: &[[u8; 80]],
    ) -> Result<Self, Error> {
        if bytes.len() > MAX_CHECKPOINT_BYTES {
            return Err(Error::ResourceLimit);
        }
        let (chain, _, _, _) = read_snapshot(bytes, bytes.len() as u64, profile, context)?;
        Ok(Self { bytes, chain })
    }

    pub(crate) fn chain(&self) -> &Chain {
        &self.chain
    }

    /// Install into a new private setup, with a fresh stable lock.
    pub(crate) fn install(&self, path: &Path) -> Result<(), Error> {
        validate_path(path)?;
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or(Error::Invalid("invalid checkpoint header filename"))?;
        crate::wallet_disk::credential_output::CredentialName::new(name.to_owned())?;
        let parent = parent(path);
        let (directory, owner) = crate::wallet_disk::open_private_root(parent)?;
        if exists_regular(path)? {
            return Err(Error::AlreadyExists);
        }
        let lock_path = suffixed(path, ".lock");
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&lock_path)?;
        let lock = WriterLock::try_acquire(lock).map_err(io::Error::other)?;
        lock.0.sync_all()?;
        check_lock(&lock_path, &lock)?;
        crate::wallet_disk::verify_directory(parent, owner, &directory)?;
        crate::wallet_disk::publish_private_new(parent, name, self.bytes)?;
        check_lock(&lock_path, &lock)?;
        Ok(crate::wallet_disk::verify_directory(
            parent, owner, &directory,
        )?)
    }
}

struct Source {
    file: File,
    length: u64,
}

impl Source {
    fn installed(path: &Path, file: File) -> Result<Self, Error> {
        let source = Self {
            length: file.metadata()?.len(),
            file,
        };
        source.verify_node(path)?;
        Ok(source)
    }

    fn verify_node(&self, path: &Path) -> Result<fs::Metadata, Error> {
        let named = fs::symlink_metadata(path)?;
        let held = self.file.metadata()?;
        if !named.is_file()
            || !held.is_file()
            || !same_read(&named, &held)
            || named.len() != self.length
            || held.len() != self.length
        {
            return Err(changed_source());
        }
        Ok(held)
    }
}

fn changed_source() -> Error {
    Error::Invalid("contextual store changed since it was opened")
}

fn same_node(left: &fs::Metadata, right: &fs::Metadata) -> bool {
    (left.dev(), left.ino(), left.uid(), left.mode())
        == (right.dev(), right.ino(), right.uid(), right.mode())
}

fn same_read(left: &fs::Metadata, right: &fs::Metadata) -> bool {
    same_node(left, right)
        && (
            left.len(),
            left.mtime(),
            left.mtime_nsec(),
            left.ctime(),
            left.ctime_nsec(),
        ) == (
            right.len(),
            right.mtime(),
            right.mtime_nsec(),
            right.ctime(),
            right.ctime_nsec(),
        )
}

fn open_source(path: &Path) -> Result<(File, fs::Metadata), Error> {
    let named = fs::symlink_metadata(path)?;
    if !named.is_file() {
        return Err(changed_source());
    }
    let file = File::open(path)?;
    let held = file.metadata()?;
    if !held.is_file() || !same_read(&named, &held) {
        return Err(changed_source());
    }
    Ok((file, held))
}

fn check_read(path: &Path, file: &File, before: &fs::Metadata) -> Result<(), Error> {
    let held = file.metadata()?;
    let named = fs::symlink_metadata(path)?;
    if !held.is_file()
        || !named.is_file()
        || !same_read(before, &held)
        || !same_read(before, &named)
    {
        return Err(changed_source());
    }
    Ok(())
}

fn load(path: &Path, profile: Profile, context: &[[u8; 80]]) -> Result<Snapshot, Error> {
    if !exists_regular(path)? {
        return Err(io::Error::new(io::ErrorKind::NotFound, "contextual store is missing").into());
    }
    let (file, before) = open_source(path)?;
    let length = before.len();
    let mut reader = BufReader::new(file);
    let (chain, download_cursor, sequence, digest) =
        read_snapshot(&mut reader, length, profile, context)?;
    let file = reader.into_inner();
    check_read(path, &file, &before)?;
    Ok(Snapshot {
        chain,
        download_cursor,
        sequence,
        digest,
        source: Source { file, length },
    })
}

type DecodedSnapshot = (Chain, chain::Hash, u64, [u8; CHECKSUM_BYTES]);

fn read_snapshot(
    mut reader: impl Read,
    length: u64,
    profile: Profile,
    context: &[[u8; 80]],
) -> Result<DecodedSnapshot, Error> {
    let mut prefix = [0; LEGACY_PREFIX_LEN];
    reader.read_exact(&mut prefix)?;
    let version = read_u32(&prefix[8..12]);
    if &prefix[..8] != MAGIC || !matches!(version, 1 | 2) {
        return Err(Error::Invalid(
            "unsupported contextual store magic/version; legacy files are not converted",
        ));
    }
    if read_u32(&prefix[12..16]) != profile_tag(profile)
        || read_u32(&prefix[16..20]) != profile.checkpoint_height()
        || read_u32(&prefix[20..24]) != 11
    {
        return Err(Error::Invalid(
            "contextual store profile/checkpoint/context mismatch",
        ));
    }
    let count = u64::from_le_bytes(prefix[24..32].try_into().unwrap());
    let sequence = u64::from_le_bytes(prefix[32..40].try_into().unwrap());
    let selected: [u8; 32] = prefix[40..72].try_into().unwrap();
    let prefix_length = if version == 1 {
        LEGACY_PREFIX_LEN
    } else {
        PREFIX_LEN
    };
    let expected = count.checked_mul(80).and_then(|bytes| {
        bytes.checked_add((prefix_length + CONTEXT_BYTES + CHECKSUM_BYTES) as u64)
    });
    if count > MAX_HEADERS as u64 {
        return Err(Error::ResourceLimit);
    }
    if sequence == 0 || expected != Some(length) {
        return Err(Error::Invalid(
            "invalid contextual store length/count/sequence",
        ));
    }
    let mut engine = Sha256::new();
    engine.update(&prefix);
    let cursor = if version == 2 {
        let mut cursor = [0; 32];
        reader.read_exact(&mut cursor)?;
        engine.update(&cursor);
        Some(cursor)
    } else {
        None
    };
    let mut stored_context = [[0; 80]; 11];
    for header in &mut stored_context {
        reader.read_exact(header)?;
        engine.update(header);
    }
    if context != stored_context {
        return Err(Error::Invalid(
            "stored authenticated context differs from the requested context",
        ));
    }
    let mut chain = Chain::new(profile, &stored_context)?;
    let mut batch = Vec::with_capacity(MAX_BATCH);
    for _ in 0..count {
        let mut header = [0; 80];
        reader.read_exact(&mut header)?;
        engine.update(&header);
        batch.push(header);
        if batch.len() == MAX_BATCH {
            let update = chain.replay_batch(&batch)?;
            if update.added != batch.len() {
                return Err(Error::Invalid(
                    "duplicate contextual store insertion record",
                ));
            }
            batch.clear();
        }
    }
    let update = chain.replay_batch(&batch)?;
    if update.added != batch.len() {
        return Err(Error::Invalid(
            "duplicate contextual store insertion record",
        ));
    }
    let mut digest = [0; 32];
    reader.read_exact(&mut digest)?;
    if digest != sha256(&engine.finalize()) {
        return Err(Error::Invalid("contextual store checksum mismatch"));
    }
    let mut extra = [0];
    if reader.read(&mut extra)? != 0 {
        return Err(Error::Invalid("trailing contextual store data"));
    }
    if selected != chain.selected_tip().hash {
        return Err(Error::Invalid(
            "selected tip differs from deterministic insertion-order replay",
        ));
    }
    let download_cursor = cursor.unwrap_or_else(|| chain.latest_inserted_tip().hash);
    if chain.tip(&download_cursor).is_none() {
        return Err(Error::Invalid(
            "download cursor is absent from the accepted graph",
        ));
    }
    Ok((chain, download_cursor, sequence, digest))
}

fn write_snapshot(
    target: &Path,
    chain: &Chain,
    sequence: u64,
) -> Result<(TemporaryFile, [u8; 32]), Error> {
    write_snapshot_at(target, chain, sequence, chain.latest_inserted_tip().hash)
}

fn write_snapshot_at(
    target: &Path,
    chain: &Chain,
    sequence: u64,
    download_cursor: chain::Hash,
) -> Result<(TemporaryFile, [u8; 32]), Error> {
    if chain.tip(&download_cursor).is_none() {
        return Err(Error::Invalid(
            "download cursor is absent from the accepted graph",
        ));
    }
    let mut temporary = TemporaryFile::create(target)?;
    let mut prefix = [0; PREFIX_LEN];
    prefix[..8].copy_from_slice(MAGIC);
    prefix[8..12].copy_from_slice(&2_u32.to_le_bytes());
    prefix[12..16].copy_from_slice(&profile_tag(chain.profile()).to_le_bytes());
    prefix[16..20].copy_from_slice(&chain.profile().checkpoint_height().to_le_bytes());
    prefix[20..24].copy_from_slice(&11_u32.to_le_bytes());
    prefix[24..32].copy_from_slice(&(chain.header_count() as u64).to_le_bytes());
    prefix[32..40].copy_from_slice(&sequence.to_le_bytes());
    prefix[40..72].copy_from_slice(&chain.selected_tip().hash);
    prefix[72..104].copy_from_slice(&download_cursor);
    let mut engine = Sha256::new();
    let digest;
    {
        let mut writer = BufWriter::new(temporary.file.as_mut().unwrap());
        writer.write_all(&prefix)?;
        engine.update(&prefix);
        for header in chain.context().iter().chain(chain.insertion_headers()) {
            writer.write_all(header)?;
            engine.update(header);
        }
        digest = sha256(&engine.finalize());
        writer.write_all(&digest)?;
        writer.flush()?;
        writer.get_ref().sync_all()?;
    }
    Ok((temporary, digest))
}

fn profile_tag(profile: Profile) -> u32 {
    match profile {
        Profile::Mainnet => 1,
        Profile::Chipnet => 2,
    }
}

fn read_u32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes.try_into().unwrap())
}

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn suffixed(path: &Path, suffix: &str) -> PathBuf {
    let mut name: OsString = path.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

fn validate_path(path: &Path) -> Result<(), Error> {
    if path.file_name().is_none() || !parent(path).metadata()?.is_dir() {
        return Err(Error::Invalid(
            "contextual store requires a filename and existing parent directory",
        ));
    }
    Ok(())
}

fn exists_regular(path: &Path) -> Result<bool, Error> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => Ok(true),
        Ok(_) => Err(Error::Invalid(
            "contextual data and lock paths must be regular files, not symlinks/special files",
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

pub(crate) struct WriterLock(File);

impl WriterLock {
    fn try_acquire(file: File) -> Result<Self, TryLockError> {
        file.try_lock()?;
        Ok(Self(file))
    }
}

impl Drop for WriterLock {
    fn drop(&mut self) {
        // A child can briefly inherit the open file description before exec.
        // Unlock now so closing this descriptor releases the writer immediately.
        let _ = self.0.unlock();
    }
}

fn acquire_lock(path: &Path, create: bool) -> Result<WriterLock, Error> {
    if !exists_regular(path)? && !create {
        return Err(Error::Invalid(
            "existing contextual store requires its existing stable lock file",
        ));
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(create)
        .truncate(false)
        .mode(0o600)
        .open(path)?;
    match WriterLock::try_acquire(file) {
        Ok(lock) => Ok(lock),
        Err(TryLockError::WouldBlock) => Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "contextual store is already in use",
        )
        .into()),
        Err(TryLockError::Error(error)) => Err(error.into()),
    }
}

fn check_lock(path: &Path, lock: &WriterLock) -> Result<(), Error> {
    let current = fs::symlink_metadata(path)?;
    let held = lock.0.metadata()?;
    if !current.is_file()
        || !held.is_file()
        || current.dev() != held.dev()
        || current.ino() != held.ino()
    {
        return Err(Error::Invalid("contextual store lock path was replaced"));
    }
    Ok(())
}

fn sync_directory(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}

struct TemporaryFile {
    path: PathBuf,
    file: Option<File>,
    renamed: bool,
}

impl TemporaryFile {
    fn create(target: &Path) -> Result<Self, Error> {
        let mut nonce = [0; 12];
        File::open("/dev/urandom")?.read_exact(&mut nonce)?;
        let nonce: String = nonce.iter().map(|byte| format!("{byte:02x}")).collect();
        let path = suffixed(target, &format!(".tmp-{nonce}"));
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        Ok(Self {
            path,
            file: Some(file),
            renamed: false,
        })
    }
}

impl Drop for TemporaryFile {
    fn drop(&mut self) {
        self.file.take();
        if !self.renamed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        process::Command,
        sync::atomic::{AtomicU64, Ordering},
    };

    static NEXT: AtomicU64 = AtomicU64::new(0);
    struct Directory(PathBuf);
    impl Directory {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "olivine-context-publication-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
        fn path(&self) -> PathBuf {
            self.0.join("state")
        }
    }
    impl Drop for Directory {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    fn headers(text: &str) -> Vec<[u8; 80]> {
        text.lines()
            .map(|line| {
                std::array::from_fn(|index| {
                    u8::from_str_radix(&line[index * 2..index * 2 + 2], 16).unwrap()
                })
            })
            .collect()
    }
    fn context() -> Vec<[u8; 80]> {
        headers(include_str!(
            "../tests/fixtures/mainnet-970882-970892.headers.hex"
        ))
    }
    fn descendants() -> Vec<[u8; 80]> {
        headers(include_str!("../tests/fixtures/mainnet-970893-970900.hex"))
    }

    #[test]
    fn checkpoint_preserves_exact_progressed_headers_and_uses_fresh_lock() {
        use std::os::unix::fs::DirBuilderExt;

        let dir = Directory::new();
        let path = dir.path();
        let context = context();
        let mut store = ChainStore::create(&path, Profile::Mainnet, &context).unwrap();
        store.replay_batch(&descendants()[..2]).unwrap();
        let exact = store.capture_checkpoint().unwrap();
        assert_eq!(exact, fs::read(&path).unwrap());
        assert!(
            CheckpointHeaders::validate(&exact[..exact.len() - 1], Profile::Mainnet, &context)
                .is_err()
        );

        let restored_root = dir.0.join("restore");
        let destination = restored_root.join("headers.dat");
        let validated = CheckpointHeaders::validate(&exact, Profile::Mainnet, &context).unwrap();
        assert_eq!(validated.chain(), store.chain());
        assert!(!restored_root.exists());
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&restored_root)
            .unwrap();
        validated.install(&destination).unwrap();
        assert_eq!(fs::read(&destination).unwrap(), exact);
        let reopened = ChainStore::open(&destination, Profile::Mainnet, &context).unwrap();
        assert_eq!(reopened.chain(), store.chain());
        assert_eq!(reopened.sequence(), store.sequence());
        assert!(!same_node(
            &store.lock.0.metadata().unwrap(),
            &reopened.lock.0.metadata().unwrap()
        ));
        assert!(matches!(
            validated.install(&destination),
            Err(Error::AlreadyExists)
        ));
    }

    #[test]
    fn post_rename_directory_sync_failure_stops_further_publication_until_reopen() {
        let dir = Directory::new();
        let path = dir.path();
        let context = context();
        let batch = descendants();
        let mut store = ChainStore::create(&path, Profile::Mainnet, &context).unwrap();
        let old = fs::read(&path).unwrap();
        let mut next = store.chain.clone();
        next.replay_batch(&batch[..2]).unwrap();
        assert!(matches!(
            store.publish(next.clone(), |_| Err(io::Error::other(
                "injected directory sync failure"
            ))),
            Err(Error::DurabilityUncertain(_))
        ));
        assert!(store.durability_uncertain());
        assert_eq!(store.chain(), &next);
        assert!(matches!(
            store.verify_current(),
            Err(Error::DurabilityUncertain(_))
        ));
        let published = fs::read(&path).unwrap();
        assert_ne!(published, old);
        assert!(matches!(
            store.replay_batch(&batch[2..4]),
            Err(Error::DurabilityUncertain(_))
        ));
        assert_eq!(fs::read(&path).unwrap(), published);
        drop(store);
        let reopened = ChainStore::open(&path, Profile::Mainnet, &context).unwrap();
        reopened.verify_current().unwrap();
        assert_eq!(reopened.chain(), &next);
        assert_eq!(reopened.sequence(), 2);
    }

    #[test]
    fn dependent_source_verification_refuses_replaced_snapshot_and_lock() {
        let dir = Directory::new();
        let path = dir.path();
        let mut store = ChainStore::create(&path, Profile::Mainnet, &context()).unwrap();
        let original = fs::read(&path).unwrap();
        store.replay_batch(&descendants()[..2]).unwrap();
        let committed = fs::read(&path).unwrap();
        store.verify_current().unwrap();
        // Both files are individually valid; the older file is not this source.
        fs::write(&path, &original).unwrap();
        assert!(matches!(
            store.verify_current(),
            Err(Error::Invalid(
                "contextual store changed since it was opened"
            ))
        ));
        assert_eq!(store.chain().header_count(), 2);
        assert_eq!(fs::read(&path).unwrap(), original);
        fs::write(&path, &committed).unwrap();
        store.verify_current().unwrap();
        let lock_path = suffixed(&path, ".lock");
        fs::rename(&lock_path, dir.0.join("old.lock")).unwrap();
        fs::write(&lock_path, []).unwrap();
        assert!(store.verify_current().is_err());
        assert_eq!(fs::read(&path).unwrap(), committed);
    }

    #[test]
    fn source_checks_after_content_read_refuse_intervening_changes() {
        for change in ["append", "replace", "lock"] {
            let dir = Directory::new();
            let path = dir.path();
            let store = ChainStore::create(&path, Profile::Mainnet, &context()).unwrap();
            let original = fs::read(&path).unwrap();
            let result = store.verify_current_read(|| match change {
                "append" => OpenOptions::new()
                    .append(true)
                    .open(&path)
                    .unwrap()
                    .write_all(&[0])
                    .unwrap(),
                "replace" => {
                    fs::rename(&path, dir.0.join("old-source")).unwrap();
                    fs::write(&path, &original).unwrap();
                }
                "lock" => {
                    let lock = suffixed(&path, ".lock");
                    fs::rename(&lock, dir.0.join("old-lock")).unwrap();
                    fs::write(lock, []).unwrap();
                }
                _ => unreachable!(),
            });
            assert!(result.is_err(), "{change} after verified bytes");
            assert_eq!(store.sequence(), 1);
            assert_eq!(store.chain().header_count(), 0);
            let expected = if change == "append" {
                [&original[..], &[0]].concat()
            } else {
                original
            };
            assert_eq!(fs::read(&path).unwrap(), expected);
        }
    }

    #[test]
    fn closing_store_unlocks_while_another_descriptor_is_open() {
        let dir = Directory::new();
        let path = dir.path();
        let context = context();
        let mut store = ChainStore::create(&path, Profile::Mainnet, &context).unwrap();
        store.replay_batch(&descendants()[..2]).unwrap();
        let cursor = store.download_tip();
        let shared_descriptor = store.lock.0.try_clone().unwrap();
        assert!(matches!(
            ChainStore::open(&path, Profile::Mainnet, &context),
            Err(Error::Io(error)) if error.kind() == io::ErrorKind::WouldBlock
        ));

        drop(store);
        let reopened = ChainStore::open(&path, Profile::Mainnet, &context).unwrap();
        reopened.verify_current().unwrap();
        assert_eq!(reopened.download_tip(), cursor);
        drop(shared_descriptor);
    }

    #[test]
    fn synced_unpublished_process_exit_keeps_old_snapshot() {
        const CHILD_DIRECTORY: &str = "OLIVINE_TEST_INTERRUPTED_CHAIN_DIR";
        if let Some(directory) = std::env::var_os(CHILD_DIRECTORY) {
            let path = PathBuf::from(directory).join("state");
            let context = context();
            let batch = descendants();
            let store = ChainStore::open(&path, Profile::Mainnet, &context).unwrap();
            let mut candidate = store.chain.clone();
            candidate.replay_batch(&batch[2..4]).unwrap();
            let (_temporary, _) = write_snapshot(&path, &candidate, store.sequence + 1).unwrap();
            // Deliberately skip destructors after the real data-file sync,
            // before publication. OS exit releases the actual writer lock.
            std::process::exit(73);
        }
        let dir = Directory::new();
        let path = dir.path();
        let context = context();
        let batch = descendants();
        let mut store = ChainStore::create(&path, Profile::Mainnet, &context).unwrap();
        store.replay_batch(&batch[..2]).unwrap();
        let old = fs::read(&path).unwrap();
        drop(store);
        let child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "chain_store::tests::synced_unpublished_process_exit_keeps_old_snapshot",
                "--test-threads=1",
            ])
            .env(CHILD_DIRECTORY, &dir.0)
            .output()
            .unwrap();
        assert_eq!(
            child.status.code(),
            Some(73),
            "{}",
            String::from_utf8_lossy(&child.stderr)
        );
        assert_eq!(fs::read(&path).unwrap(), old);
        let orphan = fs::read_dir(&dir.0)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| {
                path.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with("state.tmp-")
            })
            .unwrap();
        let orphan_bytes = fs::read(&orphan).unwrap();
        let mut reopened = ChainStore::open(&path, Profile::Mainnet, &context).unwrap();
        assert_eq!(reopened.chain().header_count(), 2);
        reopened.replay_batch(&batch[2..4]).unwrap();
        assert_eq!(reopened.chain().header_count(), 4);
        assert_eq!(fs::read(&orphan).unwrap(), orphan_bytes);
    }

    fn snapshot_bytes(text: &str) -> Vec<u8> {
        let text: String = text.split_whitespace().collect();
        text.as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    #[test]
    fn known_only_download_cursor_is_atomic_durable_and_upgrades_legacy_only_on_publication() {
        for (profile, context, batch, legacy, expected) in [
            (
                Profile::Mainnet,
                context(),
                descendants(),
                include_str!("../tests/fixtures/contextual-mainnet-eight-v1.hex"),
                include_str!("../tests/fixtures/sync-contextual-mainnet-known-cursor2-v2.hex"),
            ),
            (
                Profile::Chipnet,
                headers(include_str!(
                    "../tests/fixtures/chipnet-325617-325627.headers.hex"
                )),
                headers(include_str!(
                    "../tests/fixtures/chipnet-325628-325635.headers.hex"
                )),
                include_str!("../tests/fixtures/contextual-chipnet-eight-v1.hex"),
                include_str!("../tests/fixtures/sync-contextual-chipnet-known-cursor2-v2.hex"),
            ),
        ] {
            let dir = Directory::new();
            let path = dir.path();
            drop(ChainStore::create(&path, profile, &context).unwrap());
            let legacy = snapshot_bytes(legacy);
            fs::write(&path, &legacy).unwrap();
            let mut store = ChainStore::open(&path, profile, &context).unwrap();
            let graph = store.chain().clone();
            assert_eq!(store.download_tip(), graph.latest_inserted_tip());
            assert_eq!(fs::read(&path).unwrap(), legacy);
            assert_eq!(
                store
                    .admit_download_batch(&batch[..2], 2_000_000_000)
                    .unwrap()
                    .added,
                0
            );
            let expected = snapshot_bytes(expected);
            let cursor: [u8; 32] = expected[72..104].try_into().unwrap();
            assert_eq!(fs::read(&path).unwrap(), expected);
            assert_eq!(store.sequence(), 3);
            assert_eq!(store.download_tip().hash, cursor);
            assert_eq!(store.chain(), &graph);
            for known in [&batch[..2], &[]] {
                assert_eq!(
                    store
                        .admit_download_batch(known, 2_000_000_000)
                        .unwrap()
                        .added,
                    0
                );
                assert_eq!(store.sequence(), 3);
                assert_eq!(fs::read(&path).unwrap(), expected);
            }
            assert!(
                store
                    .admit_download_batch(&batch[2..4], Clock::Unavailable)
                    .is_err()
            );
            let mut invalid = batch[2..4].to_vec();
            invalid[1][76] ^= 1;
            assert!(store.admit_download_batch(&invalid, 2_000_000_000).is_err());
            assert_eq!(store.download_tip().hash, cursor);
            assert_eq!(store.sequence(), 3);
            assert_eq!(fs::read(&path).unwrap(), expected);
            drop(store);
            let mut reopened = ChainStore::open(&path, profile, &context).unwrap();
            reopened.verify_current().unwrap();
            assert_eq!(reopened.chain(), &graph);
            assert_eq!(reopened.download_tip().hash, cursor);
            assert_eq!(
                reopened
                    .admit_download_batch(&batch[2..4], 2_000_000_000)
                    .unwrap()
                    .added,
                0
            );
            assert_eq!(reopened.sequence(), 4);
            // The next packaged header's literal parent identifies the fourth
            // header without deriving an expected hash through our hash code.
            let fourth: [u8; 32] = batch[4][4..36].try_into().unwrap();
            assert_eq!(reopened.download_tip().hash, fourth);
            assert_eq!(reopened.chain(), &graph);
            drop(reopened);
            let reopened = ChainStore::open(&path, profile, &context).unwrap();
            assert_eq!(reopened.sequence(), 4);
            assert_eq!(reopened.download_tip().hash, fourth);
            assert_eq!(reopened.chain(), &graph);
        }
    }

    #[test]
    fn cursor_only_publication_keeps_source_and_uncertainty_gates() {
        let dir = Directory::new();
        let path = dir.path();
        let context = context();
        let batch = descendants();
        let mut store = ChainStore::create(&path, Profile::Mainnet, &context).unwrap();
        store.replay_batch(&batch).unwrap();
        let original = fs::read(&path).unwrap();
        let graph = store.chain().clone();
        let expected = snapshot_bytes(include_str!(
            "../tests/fixtures/sync-contextual-mainnet-known-cursor2-v2.hex"
        ));
        let cursor = expected[72..104].try_into().unwrap();
        assert!(matches!(
            store.publish_at(graph.clone(), [0; 32], sync_directory),
            Err(Error::Invalid(
                "download cursor is absent from the accepted graph"
            ))
        ));
        assert_eq!(fs::read(&path).unwrap(), original);
        // A replaced but valid source cannot be overwritten by cursor-only work.
        let legacy = snapshot_bytes(include_str!(
            "../tests/fixtures/contextual-mainnet-eight-v1.hex"
        ));
        fs::write(&path, &legacy).unwrap();
        assert!(matches!(
            store.admit_download_batch(&batch[..2], 2_000_000_000),
            Err(Error::Invalid(_))
        ));
        assert_eq!(store.sequence(), 2);
        assert_eq!(store.chain(), &graph);
        assert_eq!(store.download_tip(), graph.latest_inserted_tip());
        assert_eq!(fs::read(&path).unwrap(), legacy);
        fs::write(&path, &original).unwrap();
        assert!(matches!(
            store.publish_at(graph.clone(), cursor, |_| Err(io::Error::other(
                "injected cursor directory sync failure"
            ))),
            Err(Error::DurabilityUncertain(_))
        ));
        assert!(store.durability_uncertain());
        assert_eq!(store.download_tip().hash, cursor);
        assert_eq!(store.chain(), &graph);
        assert_eq!(fs::read(&path).unwrap(), expected);
        assert!(matches!(
            store.verify_current(),
            Err(Error::DurabilityUncertain(_))
        ));
        assert!(matches!(
            store.admit_download_batch(&batch[2..4], 2_000_000_000),
            Err(Error::DurabilityUncertain(_))
        ));
        assert_eq!(fs::read(&path).unwrap(), expected);
        drop(store);
        let reopened = ChainStore::open(&path, Profile::Mainnet, &context).unwrap();
        reopened.verify_current().unwrap();
        assert_eq!(reopened.sequence(), 3);
        assert_eq!(reopened.download_tip().hash, cursor);
        assert_eq!(reopened.chain(), &graph);
    }
}

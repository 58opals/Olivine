//! Bounded append-only watch records and one atomically published authority head.

use std::{
    cell::Cell,
    fs::{self, File, Metadata, OpenOptions, TryLockError},
    io::{self, Write},
    os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt},
    path::{Component, Path, PathBuf},
};

use crate::{
    hash::{Sha256, sha256},
    wallet_disk::{open_private_root, verify_directory},
};

const LOCK: &str = "watch.lock";
const DATA: &str = "watch.log";
const HEAD: &str = "watch.head";
const NEXT: &str = "watch.head.next";
const MAGIC: &[u8; 8] = b"OLIVWCH1";
const HEAD_BYTES: usize = 176;
const HEAD_FIELDS: usize = HEAD_BYTES - 32;
const RECORD_OVERHEAD: u64 = 4 + 32;

#[derive(Clone, Copy)]
struct Limits {
    data: u64,
    payload: usize,
    records: u64,
}

const FIXED_WATCH_LIMITS: Limits = Limits {
    data: 128 << 20,
    payload: 17 << 20,
    records: 16_384,
};
const MONITOR_LIMITS: Limits = Limits {
    data: 4 << 30,
    payload: 32 << 20,
    records: 2 * crate::chain::MAX_HEADERS as u64 + 1,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Error {
    Missing,
    Incompatible,
    Corrupt,
    Busy,
    Uncertain,
    Limit,
    AlreadyExists,
}

type Result<T> = std::result::Result<T, Error>;

fn uncertain(_: io::Error) -> Error {
    Error::Uncertain
}

fn missing(error: io::Error) -> Error {
    if error.kind() == io::ErrorKind::NotFound {
        Error::Missing
    } else {
        Error::Uncertain
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Node {
    device: u64,
    inode: u64,
    owner: u32,
    mode: u32,
}

impl Node {
    fn of(meta: &Metadata) -> Self {
        Self {
            device: meta.dev(),
            inode: meta.ino(),
            owner: meta.uid(),
            mode: meta.mode(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Stamp {
    node: Node,
    links: u64,
    length: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

impl Stamp {
    fn private(meta: &Metadata, owner: u32, max_links: u64) -> Result<Self> {
        if !meta.is_file()
            || meta.uid() != owner
            || meta.mode() & 0o7777 != 0o600
            || !(1..=max_links).contains(&meta.nlink())
        {
            return Err(Error::Corrupt);
        }
        Ok(Self {
            node: Node::of(meta),
            links: meta.nlink(),
            length: meta.len(),
            modified: (meta.mtime(), meta.mtime_nsec()),
            changed: (meta.ctime(), meta.ctime_nsec()),
        })
    }
}

struct Root {
    path: PathBuf,
    parent: File,
    parent_node: Node,
    directory: File,
    owner: u32,
}

impl Root {
    fn open(path: PathBuf, create: bool) -> Result<Self> {
        if !path.is_absolute()
            || path
                .components()
                .any(|part| matches!(part, Component::ParentDir))
        {
            return Err(Error::Corrupt);
        }
        // Remove trailing separators before lstat so a symlink final component
        // cannot be resolved as a directory by a trailing slash.
        let path: PathBuf = path.components().collect();
        let listed = fs::symlink_metadata(&path).map_err(missing)?;
        if !listed.is_dir() || listed.mode() & 0o7777 != 0o700 {
            return Err(Error::Corrupt);
        }
        let parent_path = path.parent().ok_or(Error::Corrupt)?;
        let named_parent = fs::symlink_metadata(parent_path).map_err(missing)?;
        if !named_parent.is_dir() {
            return Err(Error::Corrupt);
        }
        let parent_node = Node::of(&named_parent);
        let parent = File::open(parent_path).map_err(uncertain)?;
        if Node::of(&parent.metadata().map_err(uncertain)?) != parent_node {
            return Err(Error::Uncertain);
        }
        let (directory, owner) = if create {
            inventory(&path, true)?;
            open_private_root(&path).map_err(uncertain)?
        } else {
            (File::open(&path).map_err(uncertain)?, listed.uid())
        };
        if Node::of(&directory.metadata().map_err(uncertain)?) != Node::of(&listed) {
            return Err(Error::Uncertain);
        }
        let root = Self {
            path,
            parent,
            parent_node,
            directory,
            owner,
        };
        root.verify()?;
        Ok(root)
    }

    fn verify(&self) -> Result<()> {
        let parent = self.path.parent().ok_or(Error::Uncertain)?;
        if Node::of(&fs::symlink_metadata(parent).map_err(uncertain)?) != self.parent_node
            || Node::of(&self.parent.metadata().map_err(uncertain)?) != self.parent_node
        {
            return Err(Error::Uncertain);
        }
        verify_directory(&self.path, self.owner, &self.directory).map_err(uncertain)
    }

    fn named(&self, name: &str, max_links: u64) -> Result<Stamp> {
        Stamp::private(
            &fs::symlink_metadata(self.path.join(name)).map_err(missing)?,
            self.owner,
            max_links,
        )
    }

    fn stamp(&self, name: &str, file: &File, max_links: u64) -> Result<Stamp> {
        let held = Stamp::private(&file.metadata().map_err(uncertain)?, self.owner, max_links)?;
        if held != self.named(name, max_links)? {
            return Err(Error::Uncertain);
        }
        Ok(held)
    }

    fn existing(&self, name: &str, writable: bool, max_links: u64) -> Result<(File, Stamp)> {
        let before = self.named(name, max_links)?;
        let file = OpenOptions::new()
            .read(true)
            .write(writable)
            .open(self.path.join(name))
            .map_err(uncertain)?;
        if self.stamp(name, &file, max_links)? != before {
            return Err(Error::Uncertain);
        }
        self.verify()?;
        Ok((file, before))
    }

    fn create_leaf(&self, name: &str) -> Result<File> {
        self.verify()?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(self.path.join(name))
            .map_err(|error| {
                if error.kind() == io::ErrorKind::AlreadyExists {
                    Error::AlreadyExists
                } else {
                    Error::Uncertain
                }
            })?;
        self.stamp(name, &file, 1)?;
        self.verify()?;
        Ok(file)
    }

    fn sync(&self) -> io::Result<()> {
        self.directory.sync_all()
    }

    fn prove_owner(&self) -> Result<()> {
        let (directory, owner) = open_private_root(&self.path).map_err(uncertain)?;
        if owner != self.owner
            || Node::of(&directory.metadata().map_err(uncertain)?)
                != Node::of(&self.directory.metadata().map_err(uncertain)?)
        {
            return Err(Error::Uncertain);
        }
        self.verify()
    }

    fn next_absent(&self) -> Result<()> {
        match fs::symlink_metadata(self.path.join(NEXT)) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            _ => Err(Error::Uncertain),
        }
    }
}

/// Only fixed watch-owned names may be present. Stop on the first unknown
/// entry rather than scanning an unbounded or unrelated directory.
fn inventory(path: &Path, create: bool) -> Result<bool> {
    let mut entries = fs::read_dir(path).map_err(uncertain)?;
    if create {
        return if entries.next().transpose().map_err(uncertain)?.is_none() {
            Ok(false)
        } else {
            Err(Error::AlreadyExists)
        };
    }
    let mut staging = false;
    for entry in entries.take(5) {
        let entry = entry.map_err(uncertain)?;
        match entry.file_name().to_str() {
            Some(LOCK | DATA | HEAD) => {}
            Some(NEXT) => staging = true,
            _ => return Err(Error::Corrupt),
        }
    }
    Ok(staging)
}

struct Lease {
    root: Root,
    lock: File,
    stamp: Stamp,
}

impl Lease {
    fn open(root: Root, create: bool) -> Result<Self> {
        let (lock, stamp) = if create {
            inventory(&root.path, true)?;
            let lock = root.create_leaf(LOCK)?;
            let stamp = root.stamp(LOCK, &lock, 1)?;
            (lock, stamp)
        } else {
            root.existing(LOCK, true, 1)?
        };
        if stamp.length != 0 {
            return Err(Error::Corrupt);
        }
        match lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(Error::Busy),
            Err(TryLockError::Error(_)) => return Err(Error::Uncertain),
        }
        if create {
            lock.sync_all().map_err(uncertain)?;
        }
        let lease = Self { root, lock, stamp };
        lease.verify()?;
        Ok(lease)
    }

    fn verify(&self) -> Result<()> {
        self.root.verify()?;
        if self
            .root
            .stamp(LOCK, &self.lock, 1)
            .map_err(|_| Error::Uncertain)?
            != self.stamp
        {
            return Err(Error::Uncertain);
        }
        Ok(())
    }

    fn head_nodes(&self, data: Stamp) -> Result<[u64; 6]> {
        let root = Node::of(&self.root.directory.metadata().map_err(uncertain)?);
        Ok([
            root.device,
            root.inode,
            self.stamp.node.device,
            self.stamp.node.inode,
            data.node.device,
            data.node.inode,
        ])
    }
}

#[derive(Clone, Copy)]
struct Head {
    identity: [u8; 32],
    length: u64,
    records: u64,
    digest: [u8; 32],
    nodes: [u64; 6],
    limits: Limits,
}

impl Head {
    fn empty(identity: [u8; 32], nodes: [u64; 6], limits: Limits) -> Self {
        Self {
            identity,
            length: 0,
            records: 0,
            digest: [0; 32],
            nodes,
            limits,
        }
    }

    fn encode(self) -> [u8; HEAD_BYTES] {
        let mut bytes = [0; HEAD_BYTES];
        bytes[..8].copy_from_slice(MAGIC);
        bytes[8..12].copy_from_slice(&1u32.to_le_bytes());
        bytes[16..48].copy_from_slice(&self.identity);
        bytes[48..56].copy_from_slice(&self.length.to_le_bytes());
        bytes[56..64].copy_from_slice(&self.records.to_le_bytes());
        bytes[64..96].copy_from_slice(&self.digest);
        for (word, node) in bytes[96..HEAD_FIELDS]
            .as_chunks_mut::<8>()
            .0
            .iter_mut()
            .zip(self.nodes)
        {
            word.copy_from_slice(&node.to_le_bytes());
        }
        let checksum = sha256(&bytes[..HEAD_FIELDS]);
        bytes[HEAD_FIELDS..].copy_from_slice(&checksum);
        bytes
    }

    fn decode(
        bytes: &[u8; HEAD_BYTES],
        identity: [u8; 32],
        nodes: [u64; 6],
        limits: Limits,
    ) -> Result<Self> {
        if &bytes[..8] != MAGIC || sha256(&bytes[..HEAD_FIELDS]) != bytes[HEAD_FIELDS..] {
            return Err(Error::Corrupt);
        }
        // The v1 store belongs to its original physical root, lock and log.
        // A copied cache or replacement lock cannot start a second writer.
        if bytes[8..12] != 1u32.to_le_bytes()
            || bytes[16..48] != identity
            || bytes[96..HEAD_FIELDS]
                .as_chunks::<8>()
                .0
                .iter()
                .zip(nodes)
                .any(|(word, node)| *word != node.to_le_bytes())
        {
            return Err(Error::Incompatible);
        }
        if bytes[12..16] != [0; 4] {
            return Err(Error::Corrupt);
        }
        let head = Self {
            identity,
            length: u64::from_le_bytes(bytes[48..56].try_into().unwrap()),
            records: u64::from_le_bytes(bytes[56..64].try_into().unwrap()),
            digest: bytes[64..96].try_into().unwrap(),
            nodes,
            limits,
        };
        if head.length > limits.data || head.records > limits.records {
            return Err(Error::Limit);
        }
        if head.length < head.records * (RECORD_OVERHEAD + 1)
            || (head.records == 0 && (head.length != 0 || head.digest != [0; 32]))
        {
            return Err(Error::Corrupt);
        }
        Ok(head)
    }

    fn extend(self, payload: &[u8]) -> Result<Self> {
        if payload.is_empty()
            || payload.len() > self.limits.payload
            || self.records >= self.limits.records
            || self.length + payload.len() as u64 + RECORD_OVERHEAD > self.limits.data
        {
            return Err(Error::Limit);
        }
        let length = (payload.len() as u32).to_le_bytes();
        Ok(Self {
            length: self.length + payload.len() as u64 + RECORD_OVERHEAD,
            records: self.records + 1,
            digest: record_digest(self.digest, length, payload),
            ..self
        })
    }
}

fn record_digest(previous: [u8; 32], length: [u8; 4], payload: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(&previous);
    hash.update(&length);
    hash.update(payload);
    hash.finalize()
}

fn read_at(file: &File, out: &mut [u8], offset: u64) -> Result<()> {
    file.read_exact_at(out, offset).map_err(|error| {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            Error::Corrupt
        } else {
            Error::Uncertain
        }
    })
}

fn record_length(file: &File, offset: u64, max_payload: usize) -> Result<([u8; 4], usize)> {
    let mut encoded = [0; 4];
    read_at(file, &mut encoded, offset)?;
    let length = u32::from_le_bytes(encoded) as usize;
    if !(1..=max_payload).contains(&length) {
        return Err(Error::Corrupt);
    }
    Ok((encoded, length))
}

fn record(
    file: &File,
    offset: u64,
    end: u64,
    previous: [u8; 32],
    max_payload: usize,
) -> Result<(Vec<u8>, u64, [u8; 32])> {
    if end - offset < RECORD_OVERHEAD + 1 {
        return Err(Error::Corrupt);
    }
    let (encoded, length) = record_length(file, offset, max_payload)?;
    let next = offset + length as u64 + RECORD_OVERHEAD;
    if next > end {
        return Err(Error::Corrupt);
    }
    let mut payload = Vec::new();
    payload
        .try_reserve_exact(length)
        .map_err(|_| Error::Limit)?;
    payload.resize(length, 0);
    read_at(file, &mut payload, offset + 4)?;
    let mut digest = [0; 32];
    read_at(file, &mut digest, next - 32)?;
    if digest != record_digest(previous, encoded, &payload) {
        return Err(Error::Corrupt);
    }
    Ok((payload, next, digest))
}

fn read_head(file: &File, stamp: Stamp) -> Result<[u8; HEAD_BYTES]> {
    if stamp.length != HEAD_BYTES as u64 {
        return Err(Error::Corrupt);
    }
    let mut bytes = [0; HEAD_BYTES];
    read_at(file, &mut bytes, 0)?;
    Ok(bytes)
}

fn write_next(root: &Root, head: Head) -> Result<(File, Stamp)> {
    let mut file = root.create_leaf(NEXT)?;
    file.write_all(&head.encode()).map_err(uncertain)?;
    file.sync_all().map_err(uncertain)?;
    let stamp = root.stamp(NEXT, &file, 1)?;
    if read_head(&file, stamp)? != head.encode() || root.stamp(NEXT, &file, 1)? != stamp {
        return Err(Error::Uncertain);
    }
    Ok((file, stamp))
}

pub(super) struct Store {
    lease: Lease,
    data: File,
    data_stamp: Stamp,
    installed: File,
    installed_stamp: Stamp,
    head: Head,
    uncertain: Cell<bool>,
}

impl Store {
    /// The callback stages a private replay candidate. Its effects must not
    /// escape until open, full-prefix verification and recovery succeed.
    pub(super) fn open(
        path: PathBuf,
        identity: [u8; 32],
        create: bool,
        replay: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<Self> {
        Self::open_with(path, identity, create, FIXED_WATCH_LIMITS, replay)
    }

    pub(super) fn open_monitor(
        path: PathBuf,
        identity: [u8; 32],
        create: bool,
        replay: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<Self> {
        Self::open_with(path, identity, create, MONITOR_LIMITS, replay)
    }

    fn open_with(
        path: PathBuf,
        identity: [u8; 32],
        create: bool,
        limits: Limits,
        mut replay: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<Self> {
        let root = Root::open(path, create)?;
        if !create {
            // A creator holds its lease before either authoritative name
            // exists. Reopen must not contend with that incomplete create.
            root.named(DATA, 1)?;
            root.named(HEAD, 2)?;
        }
        let lease = Lease::open(root, create)?;
        if create {
            return Self::create(lease, identity, limits);
        }
        let root = &lease.root;
        let staging = inventory(&root.path, false)?;
        // Competing opens must fail the stable lock before their UID probe
        // can enter the live namespace.
        root.prove_owner()?;
        lease.verify()?;
        let (data, data_stamp) = root.existing(DATA, true, 1)?;
        let (installed, installed_stamp) = root.existing(HEAD, false, 2)?;
        let head = Head::decode(
            &read_head(&installed, installed_stamp)?,
            identity,
            lease.head_nodes(data_stamp)?,
            limits,
        )?;
        if data_stamp.length > limits.data || data_stamp.length < head.length {
            return Err(Error::Corrupt);
        }
        let (mut offset, mut digest) = (0, [0; 32]);
        for _ in 0..head.records {
            let (payload, next, hash) = record(&data, offset, head.length, digest, limits.payload)?;
            replay(&payload)?;
            (offset, digest) = (next, hash);
        }
        if offset != head.length || digest != head.digest {
            return Err(Error::Corrupt);
        }
        let mut store = Self {
            lease,
            data,
            data_stamp,
            installed,
            installed_stamp,
            head,
            uncertain: Cell::new(false),
        };
        store.recover_suffix(staging)?;
        store.verify()?;
        Ok(store)
    }

    fn create(lease: Lease, identity: [u8; 32], limits: Limits) -> Result<Self> {
        let root = &lease.root;
        let data = root.create_leaf(DATA)?;
        data.sync_all().map_err(uncertain)?;
        let data_stamp = root.stamp(DATA, &data, 1)?;
        let head = Head::empty(identity, lease.head_nodes(data_stamp)?, limits);
        let (installed, next_stamp) = write_next(root, head)?;
        lease.verify()?;
        fs::hard_link(root.path.join(NEXT), root.path.join(HEAD)).map_err(uncertain)?;
        let installed_stamp = root.stamp(HEAD, &installed, 2)?;
        if installed_stamp.node != next_stamp.node
            || root.stamp(NEXT, &installed, 2)? != installed_stamp
        {
            return Err(Error::Uncertain);
        }
        let mut store = Self {
            lease,
            data,
            data_stamp,
            installed,
            installed_stamp,
            head,
            uncertain: Cell::new(false),
        };
        store.recover_suffix(true)?;
        store.verify()?;
        Ok(store)
    }

    fn check_sources(&self) -> Result<()> {
        self.lease.verify()?;
        let root = &self.lease.root;
        if root.stamp(DATA, &self.data, 1)? != self.data_stamp
            || root.stamp(HEAD, &self.installed, 2)? != self.installed_stamp
            || read_head(&self.installed, self.installed_stamp)? != self.head.encode()
            || root.stamp(HEAD, &self.installed, 2)? != self.installed_stamp
            || root.stamp(DATA, &self.data, 1)? != self.data_stamp
        {
            return Err(Error::Uncertain);
        }
        self.lease.verify()
    }

    fn recover_suffix(&mut self, staging: bool) -> Result<()> {
        let root = &self.lease.root;
        let excess = self.data_stamp.length - self.head.length;
        let mut full_tail = false;
        if excess != 0 {
            let limits = self.head.limits;
            if self.head.records == limits.records
                || excess > limits.payload as u64 + RECORD_OVERHEAD
            {
                return Err(Error::Corrupt);
            }
            if excess >= 4 {
                let (_, length) = record_length(&self.data, self.head.length, limits.payload)?;
                let full = length as u64 + RECORD_OVERHEAD;
                if excess > full {
                    return Err(Error::Corrupt);
                }
                full_tail = excess == full;
            }
        }
        let next = if staging {
            let (file, stamp) = root.existing(NEXT, false, 2)?;
            let alias = stamp == self.installed_stamp
                && stamp.links == 2
                && self.head.records == 0
                && excess == 0;
            if !alias {
                if !full_tail
                    || stamp.links != 1
                    || self.installed_stamp.links != 1
                    || stamp.length > HEAD_BYTES as u64
                {
                    return Err(Error::Corrupt);
                }
                let (payload, _, _) = record(
                    &self.data,
                    self.head.length,
                    self.data_stamp.length,
                    self.head.digest,
                    self.head.limits.payload,
                )?;
                let expected = self.head.extend(&payload)?.encode();
                let mut bytes = [0; HEAD_BYTES];
                let present = &mut bytes[..stamp.length as usize];
                read_at(&file, present, 0)?;
                if !expected.starts_with(present) {
                    return Err(Error::Corrupt);
                }
            }
            Some((file, stamp))
        } else if self.installed_stamp.links != 1 {
            return Err(Error::Corrupt);
        } else {
            None
        };
        self.check_sources()?;
        if let Some((file, stamp)) = next {
            if root.stamp(NEXT, &file, 2)? != stamp {
                return Err(Error::Uncertain);
            }
            fs::remove_file(root.path.join(NEXT)).map_err(uncertain)?;
            root.sync().map_err(uncertain)?;
            self.lease.verify()?;
            if self.installed_stamp.links == 2 {
                let current = root.stamp(HEAD, &self.installed, 1)?;
                if current.node != self.installed_stamp.node {
                    return Err(Error::Uncertain);
                }
                self.installed_stamp = current;
            }
        }
        if excess != 0 {
            self.check_sources()?;
            root.next_absent()?;
            self.data.set_len(self.head.length).map_err(uncertain)?;
            self.data.sync_all().map_err(uncertain)?;
            let current = root.stamp(DATA, &self.data, 1)?;
            if current.node != self.data_stamp.node || current.length != self.head.length {
                return Err(Error::Uncertain);
            }
            self.data_stamp = current;
        }
        Ok(())
    }

    /// Bounded live-source check. Reopen does the full chain verification;
    /// ordinary reads check held/named metadata and the complete small head.
    pub(super) fn verify(&self) -> Result<()> {
        if self.uncertain.get()
            || self.lease.root.next_absent().is_err()
            || self.check_sources().is_err()
        {
            self.uncertain.set(true);
            return Err(Error::Uncertain);
        }
        Ok(())
    }

    pub(super) fn append(&mut self, payload: &[u8]) -> Result<()> {
        self.append_with(payload, || Ok(()), Root::sync)
    }

    fn append_with(
        &mut self,
        payload: &[u8],
        before_head: impl FnOnce() -> io::Result<()>,
        sync_parent: impl FnOnce(&Root) -> io::Result<()>,
    ) -> Result<()> {
        self.verify()?;
        let next = self.head.extend(payload)?;
        if self
            .publish(payload, next, before_head, sync_parent)
            .is_err()
        {
            self.uncertain.set(true);
            return Err(Error::Uncertain);
        }
        Ok(())
    }

    fn publish(
        &mut self,
        payload: &[u8],
        next: Head,
        before_head: impl FnOnce() -> io::Result<()>,
        sync_parent: impl FnOnce(&Root) -> io::Result<()>,
    ) -> Result<()> {
        let root = &self.lease.root;
        self.data
            .write_all_at(&(payload.len() as u32).to_le_bytes(), self.head.length)
            .map_err(uncertain)?;
        self.data
            .write_all_at(payload, self.head.length + 4)
            .map_err(uncertain)?;
        self.data
            .write_all_at(&next.digest, next.length - 32)
            .map_err(uncertain)?;
        self.data.sync_all().map_err(uncertain)?;
        let data_stamp = root.stamp(DATA, &self.data, 1)?;
        if data_stamp.node != self.data_stamp.node || data_stamp.length != next.length {
            return Err(Error::Uncertain);
        }
        // The only changed bytes are beyond the committed offset. The old
        // head remains authoritative until replacement.
        self.data_stamp = data_stamp;
        let (installed, staged) = write_next(root, next)?;
        before_head().map_err(uncertain)?;
        self.check_sources()?;
        if root.stamp(NEXT, &installed, 1)? != staged {
            return Err(Error::Uncertain);
        }
        fs::rename(root.path.join(NEXT), root.path.join(HEAD)).map_err(uncertain)?;
        sync_parent(root).map_err(uncertain)?;
        let current = root.stamp(HEAD, &installed, 1)?;
        if current.node != staged.node {
            return Err(Error::Uncertain);
        }
        self.installed = installed;
        self.installed_stamp = current;
        self.head = next;
        self.verify()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_fixture::ScratchDirectory;
    use std::os::unix::fs::symlink;

    const ID: [u8; 32] = [0x42; 32];

    struct Scratch {
        root: ScratchDirectory,
    }

    impl Scratch {
        fn new() -> Self {
            let parent = std::env::temp_dir().canonicalize().unwrap();
            Self {
                root: ScratchDirectory::in_parent(&parent, "olivine-watch-store"),
            }
        }

        fn open(&self, create: bool) -> Result<Store> {
            Store::open(self.root.0.clone(), ID, create, |_| Ok(()))
        }

        // Seed a valid committed prefix with one sync instead of a directory
        // sync per test record. Sparse payloads must be all zeroes.
        fn seed_prefix(&self, payloads: impl IntoIterator<Item = impl AsRef<[u8]>>, sparse: bool) {
            let store = self.open(true).unwrap();
            let mut head = store.head;
            for payload in payloads {
                let payload = payload.as_ref();
                let next = head.extend(payload).unwrap();
                store
                    .data
                    .write_all_at(&(payload.len() as u32).to_le_bytes(), head.length)
                    .unwrap();
                if !sparse {
                    store.data.write_all_at(payload, head.length + 4).unwrap();
                }
                store
                    .data
                    .write_all_at(&next.digest, next.length - 32)
                    .unwrap();
                head = next;
            }
            store.data.sync_all().unwrap();
            store.installed.write_all_at(&head.encode(), 0).unwrap();
            store.installed.sync_all().unwrap();
        }

        fn bytes(&self, name: &str) -> Vec<u8> {
            fs::read(self.root.path(name)).unwrap()
        }

        fn replay(&self) -> Result<(Store, Vec<Vec<u8>>)> {
            let mut payloads = Vec::new();
            let store = Store::open(self.root.0.clone(), ID, false, |payload| {
                payloads.push(payload.to_owned());
                Ok(())
            })?;
            Ok((store, payloads))
        }
    }

    #[test]
    fn explicit_creation_and_reopen_are_exclusive_and_identity_bound() {
        let scratch = Scratch::new();
        assert!(matches!(scratch.open(false), Err(Error::Missing)));
        assert!(fs::read_dir(&scratch.root.0).unwrap().next().is_none());
        let partial = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(scratch.root.path(LOCK))
            .unwrap();
        partial.try_lock().unwrap();
        assert!(matches!(scratch.open(false), Err(Error::Missing)));
        assert!(matches!(scratch.open(true), Err(Error::AlreadyExists)));
        drop(partial);
        fs::remove_file(scratch.root.path(LOCK)).unwrap();
        let mut store = scratch.open(true).unwrap();
        assert!(matches!(scratch.open(true), Err(Error::AlreadyExists)));
        assert!(matches!(scratch.open(false), Err(Error::Busy)));
        assert_eq!(store.append(b""), Err(Error::Limit));
        assert_eq!(scratch.bytes(DATA), b"");
        store.append(b"registered scope").unwrap();
        store.append(b"verified update").unwrap();
        store.verify().unwrap();
        drop(store);
        let head = scratch.bytes(HEAD);
        let data = scratch.bytes(DATA);
        let wrong = Store::open(scratch.root.0.clone(), [7; 32], false, |_| {
            panic!("wrong scope replayed")
        });
        assert!(matches!(wrong, Err(Error::Incompatible)));
        let (reopened, replayed) = scratch.replay().unwrap();
        assert_eq!(
            replayed,
            [b"registered scope".to_vec(), b"verified update".to_vec()]
        );
        assert_eq!(scratch.bytes(HEAD), head);
        assert_eq!(scratch.bytes(DATA), data);
        reopened.verify().unwrap();
    }

    #[test]
    fn committed_byte_limit_refuses_overflow_and_reopens_exactly_full() {
        const LIMIT: u64 = 128 * 1024 * 1024;
        const CHUNK: usize = 16 * 1024 * 1024;

        let scratch = Scratch::new();
        let prefix_length = LIMIT - RECORD_OVERHEAD - 2;
        let tail_length = prefix_length as usize
            - 7 * (CHUNK + RECORD_OVERHEAD as usize)
            - RECORD_OVERHEAD as usize;
        let zeroes = vec![0; CHUNK];
        scratch.seed_prefix(
            std::iter::repeat_n(zeroes.as_slice(), 7)
                .chain(std::iter::once(&zeroes[..tail_length])),
            true,
        );
        drop(zeroes);

        let reopen = |last: Option<&[u8]>| {
            let mut seen = 0;
            let store = Store::open(scratch.root.0.clone(), ID, false, |payload| {
                match seen {
                    0..7 => assert_eq!(payload.len(), CHUNK),
                    7 => assert_eq!(payload.len(), tail_length),
                    8 => assert_eq!(payload, last.expect("no appended record expected")),
                    _ => panic!("unexpected replay record"),
                }
                seen += 1;
                Ok(())
            })
            .unwrap();
            assert_eq!(seen, 8 + usize::from(last.is_some()));
            store
        };
        let mut store = reopen(None);
        assert_eq!(store.head.length, prefix_length);
        assert_eq!(store.head.extend(b"x").unwrap().length, LIMIT - 1);
        assert_eq!(store.head.extend(b"xy").unwrap().length, LIMIT);

        let old_head = scratch.bytes(HEAD);
        assert_eq!(store.append(b"xyz"), Err(Error::Limit));
        assert_eq!(scratch.bytes(HEAD), old_head);
        assert_eq!(store.data.metadata().unwrap().len(), prefix_length);
        store.verify().unwrap();

        store.append(b"xy").unwrap();
        assert_eq!(store.data.metadata().unwrap().len(), LIMIT);
        let exact_head = scratch.bytes(HEAD);
        drop(store);

        let mut store = reopen(Some(b"xy"));
        assert_eq!(store.head.length, LIMIT);
        assert_eq!(store.append(b"z"), Err(Error::Limit));
        assert_eq!(scratch.bytes(HEAD), exact_head);
        assert_eq!(store.data.metadata().unwrap().len(), LIMIT);
        store.verify().unwrap();
    }

    #[test]
    fn committed_record_limit_refuses_overflow_and_preserves_replay_order() {
        const LIMIT: u16 = 16_384;

        let scratch = Scratch::new();
        scratch.seed_prefix((0..LIMIT - 2).map(u16::to_le_bytes), false);
        let reopen = |expected_count: u16| {
            let mut seen = 0u16;
            let store = Store::open(scratch.root.0.clone(), ID, false, |payload| {
                assert_eq!(payload, seen.to_le_bytes());
                seen += 1;
                Ok(())
            })
            .unwrap();
            assert_eq!(seen, expected_count);
            store
        };
        let mut store = reopen(LIMIT - 2);
        for count in [LIMIT - 1, LIMIT] {
            store.append(&(count - 1).to_le_bytes()).unwrap();
            assert_eq!(store.head.records, u64::from(count));
        }
        let exact_head = scratch.bytes(HEAD);
        let exact_data = scratch.bytes(DATA);
        assert_eq!(store.append(&LIMIT.to_le_bytes()), Err(Error::Limit));
        assert_eq!(scratch.bytes(HEAD), exact_head);
        assert_eq!(scratch.bytes(DATA), exact_data);
        store.verify().unwrap();
        drop(store);

        let mut store = reopen(LIMIT);
        assert_eq!(store.append(&LIMIT.to_le_bytes()), Err(Error::Limit));
        assert_eq!(scratch.bytes(HEAD), exact_head);
        assert_eq!(scratch.bytes(DATA), exact_data);
        store.verify().unwrap();
    }

    #[test]
    fn staged_append_is_discarded_only_against_verified_old_head() {
        let scratch = Scratch::new();
        let mut store = scratch.open(true).unwrap();
        store.append(b"committed").unwrap();
        let committed_head = scratch.bytes(HEAD);
        let committed_data = scratch.bytes(DATA);
        assert_eq!(
            store.append_with(
                b"not published",
                || Err(io::Error::other("before head")),
                Root::sync
            ),
            Err(Error::Uncertain)
        );
        assert_eq!(store.verify(), Err(Error::Uncertain));
        assert_eq!(store.append(b"must not write"), Err(Error::Uncertain));
        assert_eq!(scratch.bytes(HEAD), committed_head);
        let appended = scratch.bytes(DATA);
        assert!(appended.starts_with(&committed_data) && appended.len() > committed_data.len());
        drop(store);

        let staging = scratch.bytes(NEXT);
        let file = OpenOptions::new()
            .write(true)
            .open(scratch.root.path(NEXT))
            .unwrap();
        file.write_all_at(b"foreign", 0).unwrap();
        assert!(matches!(scratch.open(false), Err(Error::Corrupt)));
        assert_eq!(scratch.bytes(DATA), appended);
        assert_eq!(scratch.bytes(HEAD), committed_head);
        assert!(scratch.bytes(NEXT).starts_with(b"foreign"));
        // A recognized prefix can be the last observable write before exit.
        file.write_all_at(&staging[..11], 0).unwrap();
        file.set_len(11).unwrap();
        file.sync_all().unwrap();
        drop(file);
        let (mut reopened, replayed) = scratch.replay().unwrap();
        assert_eq!(replayed, [b"committed".to_vec()]);
        assert_eq!(scratch.bytes(DATA), committed_data);
        assert_eq!(scratch.bytes(HEAD), committed_head);
        assert!(!scratch.root.path(NEXT).exists());
        reopened.append(b"continued").unwrap();
    }

    #[test]
    fn failed_directory_sync_retires_writer_and_reopens_actual_head() {
        let scratch = Scratch::new();
        let mut store = scratch.open(true).unwrap();
        store.append(b"old").unwrap();
        let old_head = scratch.bytes(HEAD);
        let old_data = scratch.bytes(DATA);
        assert_eq!(
            store.append_with(
                b"new",
                || Ok(()),
                |_| Err(io::Error::other("directory sync"))
            ),
            Err(Error::Uncertain)
        );
        assert_ne!(scratch.bytes(HEAD), old_head);
        assert!(scratch.bytes(DATA).starts_with(&old_data));
        assert_eq!(store.verify(), Err(Error::Uncertain));
        assert_eq!(store.append(b"refused"), Err(Error::Uncertain));
        drop(store);
        let (reopened, replayed) = scratch.replay().unwrap();
        assert_eq!(replayed, [b"old".to_vec(), b"new".to_vec()]);
        reopened.verify().unwrap();
    }

    #[test]
    fn partial_uncommitted_log_bytes_recover_but_committed_damage_refuses() {
        let scratch = Scratch::new();
        let mut store = scratch.open(true).unwrap();
        store.append(b"first").unwrap();
        let committed = scratch.bytes(DATA);
        drop(store);

        let file = OpenOptions::new()
            .write(true)
            .open(scratch.root.path(DATA))
            .unwrap();
        file.write_all_at(&[3, 0], committed.len() as u64).unwrap();
        file.sync_all().unwrap();
        drop(file);
        let (reopened, replayed) = scratch.replay().unwrap();
        assert_eq!(replayed, [b"first".to_vec()]);
        assert_eq!(scratch.bytes(DATA), committed);
        let file = OpenOptions::new()
            .write(true)
            .open(scratch.root.path(DATA))
            .unwrap();
        file.write_all_at(b"x", 4).unwrap();
        file.sync_all().unwrap();
        assert_eq!(reopened.verify(), Err(Error::Uncertain));
        drop(reopened);
        let damaged = scratch.bytes(DATA);
        let failed = Store::open(scratch.root.0.clone(), ID, false, |_| {
            panic!("damaged payload replayed")
        });
        assert!(matches!(failed, Err(Error::Corrupt)));
        assert_eq!(scratch.bytes(DATA), damaged);
    }

    #[test]
    fn leaf_symlink_and_replaced_lock_do_not_authorize_state_changes() {
        let scratch = Scratch::new();
        let target = Scratch::new();
        let mut store = scratch.open(true).unwrap();
        store.append(b"retained").unwrap();
        let data = scratch.bytes(DATA);
        let head = scratch.bytes(HEAD);
        fs::rename(scratch.root.path(LOCK), target.root.path(LOCK)).unwrap();
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(scratch.root.path(LOCK))
            .unwrap();
        assert!(matches!(scratch.open(false), Err(Error::Incompatible)));
        assert_eq!(store.verify(), Err(Error::Uncertain));
        assert_eq!(store.append(b"refused"), Err(Error::Uncertain));
        fs::remove_file(scratch.root.path(LOCK)).unwrap();
        symlink(target.root.path(LOCK), scratch.root.path(LOCK)).unwrap();
        assert!(matches!(scratch.open(false), Err(Error::Corrupt)));
        assert_eq!(scratch.bytes(DATA), data);
        assert_eq!(scratch.bytes(HEAD), head);
        assert_eq!(target.bytes(LOCK), b"");
    }
}

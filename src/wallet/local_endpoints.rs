//! Owned Unix listeners beneath the actual wallet writer's private directory.
//! Accepting a framed stream supplies no authentication or effect authority.

use super::{Error, Wallet};
use crate::{
    contextual::Profile,
    hash::sha256,
    local_protocol::{FramedStream, StreamError},
    wallet_disk::{ENDPOINT_RECORD_LEN, WriterLease},
};
use std::{
    fmt, fs, io,
    os::unix::{
        fs::{FileTypeExt, MetadataExt, PermissionsExt},
        net::UnixListener,
    },
    path::{Path, PathBuf},
    time::Instant,
};

const OWNER: &str = "owner.sock";
const AGENT: &str = "agent.sock";
const RECORD_MAGIC: &[u8; 8] = b"OLIVEP01";
const RECORD_BODY_LEN: usize = ENDPOINT_RECORD_LEN - 32;

/// Retains the original stable writer lock through listener cleanup, without
/// borrowing or duplicating the wallet's mutable state or unlocked material.
pub struct LocalEndpoints {
    owner: BoundEndpoint,
    agent: BoundEndpoint,
    record: Option<[u8; ENDPOINT_RECORD_LEN]>,
    // Keep this last: both listeners and owned names retire before the lease.
    lease: WriterLease,
}

impl fmt::Debug for LocalEndpoints {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LocalEndpoints(<private>)")
    }
}

impl Wallet {
    pub fn bind_local_endpoints(&self) -> super::Result<LocalEndpoints> {
        self.current_bytes()?;
        let lease = self.directory.writer_lease().map_err(Error::Storage)?;
        bind_pair(lease, BoundEndpoint::bind).map_err(Error::Storage)
    }

    /// Keep the same exclusive writer without creating local endpoints.
    pub(crate) fn socket_free_writer(&self) -> super::Result<WriterLease> {
        self.current_bytes()?;
        let lease = self.directory.writer_lease().map_err(Error::Storage)?;
        Self::verify_socket_free_writer(&lease).map_err(Error::Storage)?;
        Ok(lease)
    }

    pub(crate) fn verify_socket_free_writer(lease: &WriterLease) -> io::Result<()> {
        let (_, lock) = lease.endpoint_context()?;
        if lock.len() != 0 {
            return Err(invalid());
        }
        absent(&lease.path().join(OWNER))?;
        absent(&lease.path().join(AGENT))?;
        lease.verify_current()
    }

    /// Remove only previously recorded stale endpoint names. This always
    /// acquires a fresh locked writer; an active wallet or listener lease
    /// prevents recovery. It never decrypts or changes authoritative state.
    pub fn recover_local_endpoints(path: &Path, profile: Profile) -> super::Result<()> {
        // Normal Wallet::open may create a lock for a new directory. Recovery
        // has no creation capability, including for empty/partial input roots.
        for name in ["wallet.oliv", "wallet.lock", "owner.bootstrap"] {
            let metadata = fs::symlink_metadata(path.join(name)).map_err(Error::Storage)?;
            if !metadata.is_file() || metadata.permissions().mode() & 0o7777 != 0o600 {
                return Err(Error::Storage(invalid()));
            }
        }
        let wallet = Self::open(path, profile)?;
        let commitment = wallet.runtime_owner_commitment()?;
        let lease = wallet.directory.writer_lease().map_err(Error::Storage)?;
        let encoded = lease.endpoint_record().map_err(Error::Storage)?;
        let record = EndpointRecord::decode(&encoded).map_err(Error::Storage)?;
        record.verify_context(&lease).map_err(Error::Storage)?;
        let mut present = record.present(&lease).map_err(Error::Storage)?;
        for (index, name) in [OWNER, AGENT].into_iter().enumerate() {
            if wallet.runtime_owner_commitment()? != commitment {
                return Err(Error::ExternalChange);
            }
            record.verify_context(&lease).map_err(Error::Storage)?;
            if lease.endpoint_record().map_err(Error::Storage)? != encoded
                || record.present(&lease).map_err(Error::Storage)? != present
            {
                return Err(Error::Storage(invalid()));
            }
            if present[index] {
                fs::remove_file(path.join(name)).map_err(Error::Storage)?;
                present[index] = false;
            }
        }
        lease.sync_endpoint_directory().map_err(Error::Storage)?;
        if record.present(&lease).map_err(Error::Storage)? != [false; 2]
            || wallet.runtime_owner_commitment()? != commitment
        {
            return Err(Error::Storage(invalid()));
        }
        lease
            .clear_endpoint_record(&encoded)
            .map_err(Error::Storage)?;
        if wallet.runtime_owner_commitment()? != commitment {
            return Err(Error::ExternalChange);
        }
        Ok(())
    }
}

impl LocalEndpoints {
    pub fn verify_current(&self) -> io::Result<()> {
        self.lease.verify_current()?;
        self.owner.verify(&self.lease)?;
        self.agent.verify(&self.lease)
    }

    pub fn poll_owner(&self) -> io::Result<Option<FramedStream>> {
        self.poll(&self.owner)
    }

    pub fn poll_agent(&self) -> io::Result<Option<FramedStream>> {
        self.poll(&self.agent)
    }

    fn poll(&self, endpoint: &BoundEndpoint) -> io::Result<Option<FramedStream>> {
        self.verify_current()?;
        let before_accept = Instant::now();
        match endpoint
            .listener
            .as_ref()
            .expect("live pair retains listeners")
            .accept()
        {
            Ok((stream, _)) => {
                self.verify_current()?;
                FramedStream::accepted_at(stream, before_accept)
                    .map(Some)
                    .map_err(|error| {
                        let kind = match &error {
                            StreamError::Timeout => io::ErrorKind::TimedOut,
                            StreamError::Io(error) => error.kind(),
                            _ => io::ErrorKind::InvalidData,
                        };
                        io::Error::new(kind, error)
                    })
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    /// Closes listeners first, attempts both owned removals and reports the
    /// first failure. Changed or unprovable nodes are left for explicit recovery.
    pub fn close(mut self) -> io::Result<()> {
        self.cleanup()
    }

    fn cleanup(&mut self) -> io::Result<()> {
        self.owner.close_listener();
        self.agent.close_listener();
        let owner = self.owner.remove(&self.lease);
        let agent = self.agent.remove(&self.lease);
        owner.and(agent)?;
        self.lease.sync_endpoint_directory()?;
        if let Some(record) = self.record.as_ref() {
            self.lease.clear_endpoint_record(record)?;
            self.record = None;
        }
        Ok(())
    }
}

impl Drop for LocalEndpoints {
    fn drop(&mut self) {
        let _ = self.cleanup();
    }
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "local endpoint identity changed",
    )
}

fn absent(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "local endpoint path already exists",
        )),
    }
}

// The production function is BoundEndpoint::bind. A private concrete bind
// boundary also permits exact second-bind failures with real filesystem nodes.
fn bind_pair(
    lease: WriterLease,
    mut bind: impl FnMut(&WriterLease, &str) -> io::Result<BoundEndpoint>,
) -> io::Result<LocalEndpoints> {
    lease.verify_current()?;
    absent(&lease.path().join(OWNER))?;
    absent(&lease.path().join(AGENT))?;
    let mut owner = bind(&lease, OWNER)?;
    let agent = match bind(&lease, AGENT) {
        Ok(agent) => agent,
        Err(error) => {
            owner.close_listener();
            let _ = owner.remove(&lease);
            return Err(error);
        }
    };
    let mut endpoints = LocalEndpoints {
        owner,
        agent,
        record: None,
        lease,
    };
    endpoints.verify_current()?;
    let record = EndpointRecord::capture(&endpoints)?.encode();
    endpoints.lease.write_endpoint_record(&record)?;
    endpoints.verify_current()?;
    endpoints.record = Some(record);
    Ok(endpoints)
}

struct BoundEndpoint {
    listener: Option<UnixListener>,
    path: Option<PathBuf>,
    identity: fs::Metadata,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct NodeIdentity {
    device: u64,
    inode: u64,
    owner: u32,
    mode: u32,
}

impl NodeIdentity {
    fn from(metadata: &fs::Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            owner: metadata.uid(),
            mode: metadata.mode(),
        }
    }
    fn encode(self, out: &mut [u8]) {
        out[..8].copy_from_slice(&self.device.to_le_bytes());
        out[8..16].copy_from_slice(&self.inode.to_le_bytes());
        out[16..20].copy_from_slice(&self.owner.to_le_bytes());
        out[20..24].copy_from_slice(&self.mode.to_le_bytes());
    }
    fn decode(input: &[u8]) -> Self {
        Self {
            device: u64::from_le_bytes(input[..8].try_into().unwrap()),
            inode: u64::from_le_bytes(input[8..16].try_into().unwrap()),
            owner: u32::from_le_bytes(input[16..20].try_into().unwrap()),
            mode: u32::from_le_bytes(input[20..24].try_into().unwrap()),
        }
    }
}

#[derive(Clone, Copy)]
struct SocketIdentity {
    node: NodeIdentity,
    changed: i64,
    changed_ns: i64,
}

impl SocketIdentity {
    fn from(metadata: &fs::Metadata) -> Self {
        Self {
            node: NodeIdentity::from(metadata),
            changed: metadata.ctime(),
            changed_ns: metadata.ctime_nsec(),
        }
    }
    fn encode(self, out: &mut [u8]) {
        self.node.encode(&mut out[..24]);
        out[24..32].copy_from_slice(&self.changed.to_le_bytes());
        out[32..40].copy_from_slice(&self.changed_ns.to_le_bytes());
    }
    fn decode(input: &[u8]) -> io::Result<Self> {
        let identity = Self {
            node: NodeIdentity::decode(&input[..24]),
            changed: i64::from_le_bytes(input[24..32].try_into().unwrap()),
            changed_ns: i64::from_le_bytes(input[32..40].try_into().unwrap()),
        };
        if identity.node.mode != 0o140600 || !(0..1_000_000_000).contains(&identity.changed_ns) {
            return Err(invalid());
        }
        Ok(identity)
    }
    fn matches(self, metadata: &fs::Metadata) -> bool {
        metadata.file_type().is_socket()
            && self.node == NodeIdentity::from(metadata)
            && (self.changed, self.changed_ns) == (metadata.ctime(), metadata.ctime_nsec())
    }
}

struct EndpointRecord {
    root: NodeIdentity,
    lock: NodeIdentity,
    sockets: [SocketIdentity; 2],
}

impl EndpointRecord {
    fn capture(endpoints: &LocalEndpoints) -> io::Result<Self> {
        let (root, lock) = endpoints.lease.endpoint_context()?;
        Ok(Self {
            root: NodeIdentity::from(&root),
            lock: NodeIdentity::from(&lock),
            sockets: [
                SocketIdentity::from(&endpoints.owner.identity),
                SocketIdentity::from(&endpoints.agent.identity),
            ],
        })
    }
    fn encode(&self) -> [u8; ENDPOINT_RECORD_LEN] {
        let mut bytes = [0; ENDPOINT_RECORD_LEN];
        bytes[..8].copy_from_slice(RECORD_MAGIC);
        self.root.encode(&mut bytes[8..32]);
        self.lock.encode(&mut bytes[32..56]);
        self.sockets[0].encode(&mut bytes[56..96]);
        self.sockets[1].encode(&mut bytes[96..136]);
        let digest = sha256(&bytes[..RECORD_BODY_LEN]);
        bytes[RECORD_BODY_LEN..].copy_from_slice(&digest);
        bytes
    }
    fn decode(bytes: &[u8; ENDPOINT_RECORD_LEN]) -> io::Result<Self> {
        if &bytes[..8] != RECORD_MAGIC
            || bytes[RECORD_BODY_LEN..] != sha256(&bytes[..RECORD_BODY_LEN])
        {
            return Err(invalid());
        }
        Ok(Self {
            root: NodeIdentity::decode(&bytes[8..32]),
            lock: NodeIdentity::decode(&bytes[32..56]),
            sockets: [
                SocketIdentity::decode(&bytes[56..96])?,
                SocketIdentity::decode(&bytes[96..136])?,
            ],
        })
    }
    fn verify_context(&self, lease: &WriterLease) -> io::Result<()> {
        let (root, lock) = lease.endpoint_context()?;
        if self.root != NodeIdentity::from(&root)
            || self.lock != NodeIdentity::from(&lock)
            || self
                .sockets
                .iter()
                .any(|socket| socket.node.owner != lease.owner())
            || self.sockets[0].node == self.sockets[1].node
        {
            return Err(invalid());
        }
        Ok(())
    }
    fn present(&self, lease: &WriterLease) -> io::Result<[bool; 2]> {
        let mut present = [false; 2];
        for (index, name) in [OWNER, AGENT].into_iter().enumerate() {
            match fs::symlink_metadata(lease.path().join(name)) {
                Ok(metadata) if self.sockets[index].matches(&metadata) => present[index] = true,
                Ok(_) => return Err(invalid()),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        Ok(present)
    }
}

impl BoundEndpoint {
    fn bind(lease: &WriterLease, basename: &str) -> io::Result<Self> {
        lease.verify_current()?;
        let path = lease.path().join(basename);
        absent(&path)?;
        #[cfg(target_os = "macos")]
        let listener = crate::macos_socket::with_address(
            &path,
            |parent| lease.verify_endpoint_directory(parent),
            |address| UnixListener::bind(address),
        )?;
        #[cfg(not(target_os = "macos"))]
        let listener = UnixListener::bind(&path)?;
        // A descriptor's socket inode is not the filesystem socket inode.
        // Record the owned pathname under the already checked private root.
        let identity = fs::symlink_metadata(&path)?;
        if !identity.file_type().is_socket() || identity.uid() != lease.owner() {
            return Err(invalid());
        }
        let mut endpoint = Self {
            listener: Some(listener),
            path: Some(path),
            identity,
        };
        let setup = (|| {
            lease.verify_current()?;
            endpoint.verify(lease)?;
            fs::set_permissions(
                endpoint.path.as_ref().expect("new endpoint has a path"),
                fs::Permissions::from_mode(0o600),
            )?;
            let updated =
                fs::symlink_metadata(endpoint.path.as_ref().expect("new endpoint has a path"))?;
            if !updated.file_type().is_socket()
                || updated.uid() != lease.owner()
                || updated.permissions().mode() & 0o7777 != 0o600
                || (updated.dev(), updated.ino())
                    != (endpoint.identity.dev(), endpoint.identity.ino())
            {
                return Err(invalid());
            }
            endpoint.identity = updated;
            endpoint
                .listener
                .as_ref()
                .expect("new endpoint retains listener")
                .set_nonblocking(true)?;
            lease.verify_current()?;
            endpoint.verify(lease)
        })();
        if let Err(error) = setup {
            endpoint.close_listener();
            let _ = endpoint.remove(lease);
            return Err(error);
        }
        Ok(endpoint)
    }

    fn verify(&self, lease: &WriterLease) -> io::Result<()> {
        let path = self.path.as_ref().ok_or_else(invalid)?;
        let actual = fs::symlink_metadata(path)?;
        if !actual.file_type().is_socket()
            || actual.uid() != lease.owner()
            || !SocketIdentity::from(&self.identity).matches(&actual)
        {
            return Err(invalid());
        }
        Ok(())
    }

    fn close_listener(&mut self) {
        drop(self.listener.take());
    }

    fn remove(&mut self, lease: &WriterLease) -> io::Result<()> {
        if self.path.is_none() {
            return Ok(());
        }
        lease.verify_current()?;
        self.verify(lease)?;
        fs::remove_file(self.path.as_ref().expect("checked endpoint path"))?;
        self.path = None;
        Ok(())
    }
}

#[cfg(test)]
pub(super) mod conformance;

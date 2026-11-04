//! Owned Unix listeners beneath the actual wallet writer's private directory.
//! Accepting a framed stream supplies no authentication or effect authority.

use super::{Error, Wallet};
use crate::{
    local_protocol::{FramedStream, StreamError},
    wallet_disk::WriterLease,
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

/// Retains the original stable writer lock through listener cleanup, without
/// borrowing or duplicating the wallet's mutable state or unlocked material.
pub struct LocalEndpoints {
    owner: BoundEndpoint,
    agent: BoundEndpoint,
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
        owner.and(agent)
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
    let endpoints = LocalEndpoints {
        owner,
        agent,
        lease,
    };
    endpoints.verify_current()?;
    Ok(endpoints)
}

struct BoundEndpoint {
    listener: Option<UnixListener>,
    path: Option<PathBuf>,
    identity: fs::Metadata,
}

fn same_node(left: &fs::Metadata, right: &fs::Metadata) -> bool {
    (left.dev(), left.ino(), left.uid(), left.mode())
        == (right.dev(), right.ino(), right.uid(), right.mode())
}

impl BoundEndpoint {
    fn bind(lease: &WriterLease, basename: &str) -> io::Result<Self> {
        lease.verify_current()?;
        let path = lease.path().join(basename);
        absent(&path)?;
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
            || !same_node(&self.identity, &actual)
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

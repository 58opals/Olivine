//! One foreground authority with bounded, descriptor-owned local connections.
//!
//! Wallet effects and final disclosure belong to `authority`; this module owns
//! only endpoint capacity, fair scheduling and the lifetime of those owners.

use std::{fmt, io, net::SocketAddr, path::PathBuf, thread, time::Duration};

use crate::{
    chain_store::ChainStore,
    contextual::Profile,
    local_protocol::{FramedStream, ProcessState},
    wallet::{AuthRole, LocalEndpoints, Wallet},
    wallet_disk::WriterLease,
};

mod authority;
mod connection;
mod embedded;

pub(crate) use embedded::{EmbeddedClient, EmbeddedRuntime};

use authority::Authority;
use connection::Connection;

const OWNER_CONNECTIONS: usize = 2;
const AGENT_CONNECTIONS: usize = 8;
const CONNECTIONS: usize = OWNER_CONNECTIONS + AGENT_CONNECTIONS;
const IDLE_SLEEP: Duration = Duration::from_millis(5);
pub(crate) const LOCAL_MARKER: &str = "local-authority";

/// Explicit existing storage and selected peer; opening performs no acquisition.
pub struct Config {
    pub profile: Profile,
    pub state_dir: PathBuf,
    pub peer: SocketAddr,
    pub headers: Option<ChainStore>,
}

#[cfg(target_os = "macos")]
#[derive(Clone, Copy)]
pub(crate) struct LocalMainnetTip {
    pub peer: SocketAddr,
    pub point: crate::wallet_scan::ChainPoint,
    pub header: [u8; 80],
    pub utc: u64,
    pub empty_receipt_position: Option<u64>,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Config(<private>)")
    }
}

/// Runtime diagnostics deliberately contain no path, request or OS description.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Error;

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("runtime unavailable")
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, formatter)
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

/// A refused connection never masks a failure of the actual authority source.
pub(super) enum BoundaryError {
    Unavailable,
    Fatal(Error),
}

pub(super) type BoundaryResult<T> = std::result::Result<T, BoundaryError>;

/// Owns the only wallet authority and its accepted descriptors until shutdown.
pub struct Runtime {
    authority: Authority,
    endpoints: Endpoints,
    connections: [Option<Connection>; CONNECTIONS],
    next_ordinary: usize,
    start_background_payments: bool,
}

enum Endpoints {
    Unix(Box<LocalEndpoints>),
    Embedded {
        listener: embedded::Listener,
        writer: WriterLease,
    },
}

impl Endpoints {
    fn verify_current(&self) -> io::Result<()> {
        match self {
            Self::Unix(endpoints) => endpoints.verify_current(),
            Self::Embedded { writer, .. } => Wallet::verify_socket_free_writer(writer),
        }
    }

    fn poll_owner(&self) -> io::Result<Option<FramedStream>> {
        match self {
            Self::Unix(endpoints) => endpoints.poll_owner(),
            Self::Embedded { listener, .. } => Ok(listener.poll(AuthRole::Owner)),
        }
    }

    fn poll_agent(&self) -> io::Result<Option<FramedStream>> {
        match self {
            Self::Unix(endpoints) => endpoints.poll_agent(),
            Self::Embedded { listener, .. } => Ok(listener.poll(AuthRole::Integration)),
        }
    }

    fn aborted(&self) -> bool {
        matches!(self, Self::Embedded { listener, .. } if listener.aborted())
    }

    fn close(self) -> io::Result<()> {
        match self {
            Self::Unix(endpoints) => endpoints.close(),
            Self::Embedded { .. } => self.verify_current(),
        }
    }
}

impl fmt::Debug for Runtime {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Runtime(<private>)")
    }
}

impl Runtime {
    /// Acquires the existing writer and binds absent, checked endpoint names.
    pub fn open(config: Config) -> Result<Self> {
        Self::with_unix(Authority::open_with_directory(config, None)?)
    }

    pub(crate) fn open_local(
        config: Config,
        material: &crate::local_protocol::UnlockMaterial,
        verify: impl FnOnce(&mut Wallet) -> bool,
    ) -> Result<Self> {
        let mut authority = Authority::open_local(config)?;
        authority.start_local(material, verify)?;
        Self::with_unix(authority)
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn with_local_monitor(
        mut self,
        publish: impl FnMut(&Wallet, crate::contextual::Clock) + Send + 'static,
    ) -> Self {
        self.authority.publish_local_monitor(publish);
        self
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn with_local_mainnet_route(
        mut self,
        discover: fn(Option<SocketAddr>) -> Option<SocketAddr>,
        observe: impl FnMut(&Wallet, Option<LocalMainnetTip>) + Send + 'static,
    ) -> Self {
        self.authority.enable_local_mainnet_route(discover, observe);
        self
    }

    pub(crate) fn open_receive_directory(config: Config, directory: PathBuf) -> Result<Self> {
        Self::with_unix(Authority::open_with_directory(config, Some(directory))?)
    }

    pub(crate) fn open_https(
        config: Config,
        source: crate::chain_https::ChainSource,
        broadcast: Option<crate::https::Endpoint>,
    ) -> Result<Self> {
        Self::with_unix(Authority::open_https(config, source, broadcast)?)
    }

    fn with_unix(authority: Authority) -> Result<Self> {
        let endpoints = authority.bind_local_endpoints()?;
        Ok(Self::with_authority(
            authority,
            Endpoints::Unix(Box::new(endpoints)),
        ))
    }

    fn with_authority(authority: Authority, endpoints: Endpoints) -> Self {
        Self {
            authority,
            endpoints,
            connections: std::array::from_fn(|_| None),
            next_ordinary: 0,
            start_background_payments: true,
        }
    }

    /// Runs in the foreground until an authenticated shutdown or fatal failure.
    /// Public acquisition drains before the listeners and writer are released.
    pub fn run(mut self) -> Result<()> {
        let mut retry_input = false;
        loop {
            let progress = match self.step() {
                Ok(progress) => progress,
                Err(error) => {
                    self.authority.fail(error);
                    self.drop_connections_except(None);
                    false
                }
            };
            if self.authority.phase() == ProcessState::Stopping
                && self.authority.drained()
                && self.authority.monitor_delivery_ready_to_exit()
                && self.connections.iter().all(Option::is_none)
            {
                break;
            }
            if !progress {
                // A peer can be sending the next frame after a productive
                // turn. Give input one recheck before falling back to sleep.
                if retry_input
                    && self
                        .connections
                        .iter()
                        .flatten()
                        .any(Connection::awaits_frame)
                {
                    thread::yield_now();
                } else {
                    thread::sleep(IDLE_SLEEP);
                }
            }
            retry_input = progress;
        }

        let failed = self.authority.failed();
        let cleanup = self.endpoints.close().map_err(|_| Error);
        if failed { Err(Error) } else { cleanup }
    }

    /// The foreground loop and owning conformance tests use this same bounded
    /// turn. It neither waits for socket readiness nor joins unfinished work.
    fn step(&mut self) -> Result<bool> {
        if !self.authority.failed() {
            if self.endpoints.aborted() {
                return Err(Error);
            }
            self.endpoints.verify_current().map_err(|_| Error)?;
        }
        if self.authority.failed() {
            self.drop_connections_except(None);
        }

        let mut progress = false;
        let mut safety_dispatched = false;
        if self.authority.phase() != ProcessState::Stopping {
            // Input may queue a command, but never dispatches it. This gathers
            // owner safety work before selecting an ordinary queued command.
            for index in 0..CONNECTIONS {
                if let Some(connection) = &mut self.connections[index] {
                    progress |= connection.poll_input(&mut self.authority)?;
                }
                self.remove_closed(index);
            }

            // Reclaim disconnected slots before each listener accepts one
            // replacement. Owner and integration capacity stay independent.
            progress |= self.accept(AuthRole::Owner)?;
            progress |= self.accept(AuthRole::Integration)?;

            let safety = self.connections[..OWNER_CONNECTIONS]
                .iter()
                .position(|slot| slot.as_ref().is_some_and(Connection::is_safety));
            let selected = safety.or_else(|| self.ordinary());
            if let Some(index) = selected {
                safety_dispatched = safety.is_some();
                let retire_others = self.connections[index]
                    .as_mut()
                    .expect("selected slot contains its queued command")
                    .dispatch(&mut self.authority)?;
                progress = true;
                self.remove_closed(index);
                if retire_others || self.authority.phase() == ProcessState::Stopping {
                    self.drop_connections_except(Some(index));
                }
            }
        }

        // A prefix and ordinary short body can both finish before background
        // publication changes a retained result. Every attempt has its own
        // actual authority guard; this is two bounded passes, not a write loop.
        for _ in 0..2 {
            for index in 0..CONNECTIONS {
                if let Some(connection) = &mut self.connections[index] {
                    progress |= connection.poll_output(&mut self.authority)?;
                }
                self.remove_closed(index);
            }
        }

        // A queued safety command left by this turn still precedes background
        // publication. Public work is polled without applying it while stopping.
        if !safety_dispatched {
            // Signing must not delay a submit response or invalidate its
            // partially written projection. Existing descriptor deadlines and
            // disconnect retirement release this derived deferral naturally.
            let signing_allowed = self.start_background_payments
                && !self
                    .connections
                    .iter()
                    .flatten()
                    .any(Connection::defers_signing);
            progress |= self.authority.background_step(signing_allowed)?;
        }
        Ok(progress)
    }

    fn accept(&mut self, role: AuthRole) -> Result<bool> {
        let accepted = match role {
            AuthRole::Owner => self.endpoints.poll_owner(),
            AuthRole::Integration => self.endpoints.poll_agent(),
        };
        let stream = match accepted {
            Ok(Some(stream)) => stream,
            Ok(None) => return Ok(false),
            Err(_) => {
                // An expired/failed accepted descriptor is connection-local;
                // changed listener/root/writer identity is a runtime failure.
                self.endpoints.verify_current().map_err(|_| Error)?;
                return Ok(false);
            }
        };
        let mut range = match role {
            AuthRole::Owner => 0..OWNER_CONNECTIONS,
            AuthRole::Integration => OWNER_CONNECTIONS..CONNECTIONS,
        };
        let Some(index) = range.find(|&index| self.connections[index].is_none()) else {
            drop(stream);
            return Ok(true);
        };
        self.connections[index] = Some(Connection::new(stream, role, &mut self.authority)?);
        Ok(true)
    }

    fn ordinary(&mut self) -> Option<usize> {
        for distance in 0..CONNECTIONS {
            let index = (self.next_ordinary + distance) % CONNECTIONS;
            if self.connections[index]
                .as_ref()
                .is_some_and(Connection::has_command)
            {
                self.next_ordinary = (index + 1) % CONNECTIONS;
                return Some(index);
            }
        }
        None
    }

    fn remove_closed(&mut self, index: usize) {
        if self.connections[index]
            .as_ref()
            .is_some_and(Connection::is_closed)
        {
            self.connections[index] = None;
        }
    }

    fn drop_connections_except(&mut self, retained: Option<usize>) {
        for (index, slot) in self.connections.iter_mut().enumerate() {
            if retained != Some(index) {
                *slot = None;
            }
        }
    }
}

#[cfg(test)]
mod conformance;

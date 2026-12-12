//! One concrete bounded connection for explicit modern-peer acquisition.
//!
//! Framing, handshake, entropy and absolute socket deadlines have one owner.
//! Callers retain their response parsing, admission and storage boundaries.

use std::{
    fmt,
    fs::File,
    io::{self, Read, Write},
    net::{SocketAddr, TcpStream},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use crate::contextual::Profile;

pub(crate) mod discovery;
pub(crate) mod observe;
pub(crate) mod relay;
pub(crate) mod wire;

#[derive(Debug)]
pub enum AcquireError {
    InvalidLimits,
    Network(io::Error),
    Storage(io::Error),
    Protocol(&'static str),
    UnsupportedPeer,
    SelfConnection,
    ResourceLimit,
    NotFound,
    Entropy(io::Error),
    Clock,
}

impl fmt::Display for AcquireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLimits => f.write_str("invalid peer acquisition timeout"),
            Self::Network(error) => write!(f, "peer acquisition unavailable: {error}"),
            Self::Storage(error) => write!(f, "block spool unavailable: {error}"),
            Self::Protocol(message) => write!(f, "invalid peer response: {message}"),
            Self::UnsupportedPeer => {
                f.write_str("peer lacks the selected version or full-block service")
            }
            Self::SelfConnection => f.write_str("peer echoed the local handshake nonce"),
            Self::ResourceLimit => f.write_str("peer acquisition exceeds local resources"),
            Self::NotFound => f.write_str("peer reported the requested block unavailable"),
            Self::Entropy(error) => write!(f, "handshake entropy unavailable: {error}"),
            Self::Clock => f.write_str("handshake Unix timestamp unavailable"),
        }
    }
}
impl std::error::Error for AcquireError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Network(error) | Self::Storage(error) | Self::Entropy(error) => Some(error),
            _ => None,
        }
    }
}

pub(crate) struct Connection {
    stream: TcpStream,
    peer: SocketAddr,
    profile: Profile,
    deadline: Instant,
    remaining_received: u64,
}

impl Connection {
    pub(crate) fn open(
        peer: SocketAddr,
        profile: Profile,
        timeout: Duration,
        max_received_bytes: u64,
    ) -> Result<Self, AcquireError> {
        Self::open_with(
            peer,
            profile,
            timeout,
            max_received_bytes,
            false,
            |_| Ok(()),
        )
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn open_receipt_probe(
        peer: SocketAddr,
        profile: Profile,
        timeout: Duration,
        max_received_bytes: u64,
    ) -> Result<Self, AcquireError> {
        Self::open_with(peer, profile, timeout, max_received_bytes, true, |_| Ok(()))
    }

    fn open_with(
        peer: SocketAddr,
        profile: Profile,
        timeout: Duration,
        max_received_bytes: u64,
        transaction_relay: bool,
        connected: impl FnOnce(&TcpStream) -> Result<(), AcquireError>,
    ) -> Result<Self, AcquireError> {
        let deadline = operation_deadline(timeout)?;
        check_deadline(deadline)?;
        let nonce = handshake_nonce()?;
        check_deadline(deadline)?;
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|time| i64::try_from(time.as_secs()).ok())
            .ok_or(AcquireError::Clock)?;
        check_deadline(deadline)?;
        let stream =
            TcpStream::connect_timeout(&peer, remaining(deadline).map_err(AcquireError::Network)?)
                .map_err(AcquireError::Network)?;
        connected(&stream)?;
        let mut connection = Self {
            stream,
            peer,
            profile,
            deadline,
            remaining_received: max_received_bytes,
        };
        connection.handshake(nonce, timestamp, transaction_relay)?;
        Ok(connection)
    }

    /// Only the owner of a fully consumed successful exchange can start the
    /// next request. Control traffic and partial reads never renew this bound.
    pub(crate) fn begin_request(
        &mut self,
        peer: SocketAddr,
        profile: Profile,
        deadline: Instant,
        max_received_bytes: u64,
    ) -> Result<(), AcquireError> {
        if self.peer != peer || self.profile != profile {
            return Err(AcquireError::Protocol("reused peer identity differs"));
        }
        check_deadline(deadline)?;
        self.deadline = deadline;
        self.remaining_received = max_received_bytes;
        Ok(())
    }

    pub(crate) fn limit_deadline(&mut self, deadline: Instant) {
        self.deadline = self.deadline.min(deadline);
    }

    pub(crate) fn deadline(&self) -> Instant {
        self.deadline
    }

    pub(crate) fn read_frame(&mut self) -> Result<wire::Header, AcquireError> {
        check_deadline(self.deadline)?;
        let mut remaining = self.remaining_received;
        let profile = self.profile;
        let header = wire::read_header(self, profile, &mut remaining)?;
        self.remaining_received = remaining;
        Ok(header)
    }

    pub(crate) fn read_control(&mut self, frame: &wire::Header) -> Result<Vec<u8>, AcquireError> {
        check_deadline(self.deadline)?;
        let payload = wire::read_control_payload(self, frame)?;
        check_deadline(self.deadline)?;
        Ok(payload)
    }

    pub(crate) fn send(&mut self, command: &str, payload: &[u8]) -> Result<(), AcquireError> {
        check_deadline(self.deadline)?;
        let profile = self.profile;
        wire::write_message(self, profile, command, payload)?;
        check_deadline(self.deadline)
    }

    pub(crate) fn pong(&mut self, payload: &[u8]) -> Result<(), AcquireError> {
        if payload.len() != 8 {
            return Err(AcquireError::Protocol("ping must contain eight bytes"));
        }
        self.send("pong", payload)
    }

    fn handshake(
        &mut self,
        nonce: u64,
        timestamp: i64,
        transaction_relay: bool,
    ) -> Result<(), AcquireError> {
        let mut version = wire::encode_version(nonce, timestamp);
        *version.last_mut().expect("version includes relay flag") = u8::from(transaction_relay);
        self.send("version", &version)?;
        let mut version_received = false;
        loop {
            let frame = self.read_frame()?;
            if matches!(frame.command(), "block" | "headers") {
                return Err(AcquireError::Protocol("data received before request"));
            }
            let payload = self.read_control(&frame)?;
            if !version_received && frame.command() != "version" {
                return Err(AcquireError::Protocol(
                    "peer's first message must be version",
                ));
            }
            match frame.command() {
                "version" => {
                    if version_received {
                        return Err(AcquireError::Protocol("duplicate peer version"));
                    }
                    wire::validate_peer_version(&payload, nonce)?;
                    self.send("verack", &[])?;
                    version_received = true;
                }
                "verack" => {
                    if !payload.is_empty() {
                        return Err(AcquireError::Protocol("verack must be empty"));
                    }
                    return Ok(());
                }
                "sendaddrv2" => {
                    if !payload.is_empty() {
                        return Err(AcquireError::Protocol("sendaddrv2 must be empty"));
                    }
                }
                "ping" => self.pong(&payload)?,
                _ => {}
            }
        }
    }
}

impl Read for Connection {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.stream
            .set_read_timeout(Some(remaining(self.deadline)?))?;
        self.stream.read(bytes).map_err(socket_error)
    }
}
impl Write for Connection {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.stream
            .set_write_timeout(Some(remaining(self.deadline)?))?;
        self.stream.write(bytes).map_err(socket_error)
    }
    fn flush(&mut self) -> io::Result<()> {
        remaining(self.deadline)?;
        self.stream.flush()
    }
}

pub(crate) fn operation_deadline(timeout: Duration) -> Result<Instant, AcquireError> {
    if timeout.is_zero() {
        return Err(AcquireError::InvalidLimits);
    }
    Instant::now()
        .checked_add(timeout)
        .ok_or(AcquireError::InvalidLimits)
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "peer acquisition deadline exceeded",
            )
        })
}

pub(crate) fn check_deadline(deadline: Instant) -> Result<(), AcquireError> {
    remaining(deadline)
        .map(|_| ())
        .map_err(AcquireError::Network)
}

fn socket_error(error: io::Error) -> io::Error {
    match error.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => {
            io::Error::new(io::ErrorKind::TimedOut, error)
        }
        _ => error,
    }
}

fn handshake_nonce() -> Result<u64, AcquireError> {
    let source = if cfg!(target_os = "linux") {
        "/dev/random"
    } else if cfg!(target_os = "macos") {
        "/dev/urandom"
    } else {
        return Err(AcquireError::Entropy(io::Error::new(
            io::ErrorKind::Unsupported,
            "peer acquisition entropy host unsupported",
        )));
    };
    let mut nonce = [0; 8];
    File::open(source)
        .and_then(|mut file| file.read_exact(&mut nonce))
        .map_err(AcquireError::Entropy)?;
    Ok(u64::from_le_bytes(nonce))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socket_timeouts_preserve_the_original_error_and_leave_interruptions_unchanged() {
        for kind in [io::ErrorKind::WouldBlock, io::ErrorKind::TimedOut] {
            let error = socket_error(io::Error::new(kind, "synthetic blocking timeout"));
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            let original = error
                .get_ref()
                .unwrap()
                .downcast_ref::<io::Error>()
                .unwrap();
            assert_eq!(original.kind(), kind);
            assert_eq!(original.to_string(), "synthetic blocking timeout");
        }
        for kind in [io::ErrorKind::Interrupted, io::ErrorKind::ConnectionReset] {
            let error = socket_error(io::Error::new(kind, "synthetic socket error"));
            assert_eq!(error.kind(), kind);
            assert_eq!(error.to_string(), "synthetic socket error");
        }
    }
}

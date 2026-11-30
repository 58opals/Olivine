//! Bounded observation of public announcements over a BCH receipt connection.
//! Scripts, account identity and transaction signing stay with the wallet.

use super::{AcquireError, Connection, check_deadline, discovery, handshake_nonce, wire};
use crate::{
    block,
    chain::Chain,
    contextual::{Profile, checkpoint_context},
    hash::sha256d,
    header_download,
    runtime_clock::ClockMonitor,
};
use std::{
    collections::VecDeque,
    io,
    net::{Shutdown, SocketAddr, TcpStream},
    sync::{
        Arc, Mutex,
        mpsc::{self, Receiver, SyncSender, TrySendError},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const FRAME_TIMEOUT: Duration = Duration::from_secs(5);
const READ_POLL: Duration = Duration::from_millis(250);
const RECONNECT_DELAY: Duration = Duration::from_secs(2);
const FALLBACK_INTERVAL: Duration = Duration::from_secs(60);
const FALLBACK_ROUND: Duration = Duration::from_secs(12);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const IDLE_PING: Duration = Duration::from_secs(30);
const RECEIVE_BYTES: u64 = 32 * 1024 * 1024;
const PENDING_LIMIT: usize = 16;
const QUEUE_LIMIT: usize = 8;
const RECENT_LIMIT: usize = 256;
const MSG_TX: u32 = 1;
const MSG_BLOCK: u32 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConnectionFailure {
    NetworkUnreachable,
    ConnectionRefused,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Status {
    #[default]
    Unconfigured,
    Connecting,
    Online,
    Offline {
        reason: Option<ConnectionFailure>,
    },
}

impl Status {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Unconfigured => "unconfigured",
            Self::Connecting => "connecting",
            Self::Online => "online",
            Self::Offline { .. } => "offline",
        }
    }

    pub(crate) const fn connection_failure(self) -> Option<ConnectionFailure> {
        match self {
            Self::Offline { reason } => reason,
            _ => None,
        }
    }

    fn after_connection_failure(tcp_connected: bool, error: &AcquireError) -> Self {
        let reason = match (tcp_connected, error) {
            (false, AcquireError::Network(error)) => match error.kind() {
                io::ErrorKind::NetworkUnreachable => Some(ConnectionFailure::NetworkUnreachable),
                io::ErrorKind::ConnectionRefused => Some(ConnectionFailure::ConnectionRefused),
                _ => None,
            },
            _ => None,
        };
        Self::Offline { reason }
    }
}

struct Signals {
    status: Status,
    stopped: bool,
    scan: bool,
    gap: bool,
    socket: Option<TcpStream>,
}

pub(crate) struct Monitor {
    signals: Arc<Mutex<Signals>>,
    transactions: Receiver<Vec<u8>>,
    worker: JoinHandle<()>,
}

pub(crate) struct Poll {
    pub(crate) status: Status,
    pub(crate) scan: bool,
    pub(crate) gap: bool,
    pub(crate) transaction: Option<Vec<u8>>,
}

impl Monitor {
    pub(crate) fn start(
        peer: SocketAddr,
        profile: Profile,
        public_receipt_fallback: bool,
    ) -> io::Result<Self> {
        let public_receipt_fallback = public_receipt_fallback
            && profile == Profile::Mainnet
            && discovery::is_public_peer(peer);
        let signals = Arc::new(Mutex::new(Signals {
            status: Status::Connecting,
            stopped: false,
            scan: false,
            gap: false,
            socket: None,
        }));
        let (send, transactions) = mpsc::sync_channel(QUEUE_LIMIT);
        let worker_signals = Arc::clone(&signals);
        let worker = thread::Builder::new().spawn(move || {
            run(
                peer,
                profile,
                public_receipt_fallback,
                &worker_signals,
                &send,
            );
        })?;
        Ok(Self {
            signals,
            transactions,
            worker,
        })
    }

    pub(crate) fn poll(&self) -> Poll {
        let mut signals = self.signals.lock().expect("receive monitor signal lock");
        Poll {
            status: signals.status,
            scan: std::mem::take(&mut signals.scan),
            gap: std::mem::take(&mut signals.gap),
            transaction: self.transactions.try_recv().ok(),
        }
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        let mut signals = self.signals.lock().expect("receive monitor signal lock");
        signals.stopped = true;
        if let Some(socket) = signals.socket.take() {
            let _ = socket.shutdown(Shutdown::Both);
        }
        self.worker.thread().unpark();
    }
}

fn run(
    peer: SocketAddr,
    profile: Profile,
    public_receipt_fallback: bool,
    signals: &Mutex<Signals>,
    transactions: &SyncSender<Vec<u8>>,
) {
    let mut recent = VecDeque::with_capacity(RECENT_LIMIT);
    let mut next_fallback = Instant::now();
    while !stopped(signals) {
        observe_peer(peer, profile, None, signals, transactions, &mut recent);
        let now = Instant::now();
        if public_receipt_fallback && now >= next_fallback && !stopped(signals) {
            next_fallback = now + FALLBACK_INTERVAL;
            let deadline = now + FALLBACK_ROUND;
            let resolved = discovery::resolve_seeds(deadline, || stopped(signals));
            for alternate in discovery::candidates(&resolved, Some(peer)) {
                if stopped(signals) || Instant::now() >= deadline {
                    break;
                }
                let attempt = deadline.min(Instant::now() + discovery::PROBE_TIMEOUT);
                observe_peer(
                    alternate,
                    profile,
                    Some(attempt),
                    signals,
                    transactions,
                    &mut recent,
                );
            }
        }
        thread::park_timeout(RECONNECT_DELAY);
    }
}

fn stopped(signals: &Mutex<Signals>) -> bool {
    signals.lock().expect("receive monitor signal lock").stopped
}

fn observe_peer(
    peer: SocketAddr,
    profile: Profile,
    alternate_deadline: Option<Instant>,
    signals: &Mutex<Signals>,
    transactions: &SyncSender<Vec<u8>>,
    recent: &mut VecDeque<[u8; 32]>,
) {
    let mut tcp_connected = false;
    let connected = open_receipt_connection(peer, profile, alternate_deadline, |socket| {
        tcp_connected = true;
        let mut current = signals.lock().expect("receive monitor signal lock");
        if current.stopped {
            return Err(AcquireError::Network(io::ErrorKind::Interrupted.into()));
        }
        current.socket = Some(socket.try_clone().map_err(AcquireError::Network)?);
        Ok(())
    });
    let offline = match connected {
        Ok(mut connection) => {
            let mut current = signals.lock().expect("receive monitor signal lock");
            if current.stopped {
                return;
            }
            current.scan |= matches!(current.status, Status::Offline { .. });
            current.gap |= alternate_deadline.is_some();
            current.status = Status::Online;
            drop(current);
            let _ = observe(&mut connection, signals, transactions, recent);
            Some(Status::Offline { reason: None })
        }
        Err(error) if alternate_deadline.is_none() => {
            Some(Status::after_connection_failure(tcp_connected, &error))
        }
        Err(_) => None,
    };
    let mut current = signals.lock().expect("receive monitor signal lock");
    current.socket = None;
    if !current.stopped {
        if let Some(offline) = offline {
            current.status = offline;
        }
        current.gap = true;
    }
}

fn open_receipt_connection(
    peer: SocketAddr,
    profile: Profile,
    alternate_deadline: Option<Instant>,
    connected: impl FnOnce(&TcpStream) -> Result<(), AcquireError>,
) -> Result<Connection, AcquireError> {
    let Some(deadline) = alternate_deadline else {
        return Connection::open_with(
            peer,
            profile,
            HANDSHAKE_TIMEOUT,
            RECEIVE_BYTES,
            true,
            connected,
        );
    };
    let mut clock = ClockMonitor::new(0).map_err(|_| AcquireError::Clock)?;
    let timeout = deadline.saturating_duration_since(Instant::now());
    let mut connection = Connection::open_with(
        peer,
        profile,
        timeout,
        discovery::MAX_PROBE_BYTES,
        true,
        connected,
    )?;
    connection.limit_deadline(deadline);
    let context = checkpoint_context(profile).map_err(AcquireError::Protocol)?;
    let chain = Chain::new(profile, &context)
        .map_err(|_| AcquireError::Protocol("invalid built-in checkpoint context"))?;
    let request = header_download::Request::prepare(&chain, &chain.selected_tip().hash)?;
    let headers = header_download::acquire_on(&mut connection, request)?;
    let now = clock.sample(0).map_err(|_| AcquireError::Clock)?;
    if !discovery::admits_checkpoint_descendants(&chain, &headers, now.utc()) {
        return Err(AcquireError::Protocol(
            "alternate peer did not prove Mainnet chain identity",
        ));
    }
    check_deadline(deadline)?;
    // Start normal observation with the existing cumulative receive ceiling.
    // The handshake and proof bytes already consumed still count toward it.
    connection.remaining_received += RECEIVE_BYTES - discovery::MAX_PROBE_BYTES;
    Ok(connection)
}

fn observe(
    connection: &mut Connection,
    signals: &Mutex<Signals>,
    transactions: &SyncSender<Vec<u8>>,
    recent: &mut VecDeque<[u8; 32]>,
) -> Result<(), AcquireError> {
    let mut pending = Vec::with_capacity(PENDING_LIMIT);
    let mut ping = None;
    let mut last_activity = Instant::now();
    loop {
        let now = Instant::now();
        let before = pending.len();
        pending.retain(|(_, deadline)| now < *deadline);
        if pending.len() < before {
            signals.lock().expect("receive monitor signal lock").gap = true;
        }
        if let Some((_, deadline)) = ping {
            if now >= deadline {
                return Err(AcquireError::Network(io::ErrorKind::TimedOut.into()));
            }
        } else if now.duration_since(last_activity) >= IDLE_PING {
            let nonce = handshake_nonce()?.to_le_bytes();
            connection.deadline = now + FRAME_TIMEOUT;
            connection.send("ping", &nonce)?;
            ping = Some((nonce, now + FRAME_TIMEOUT));
        }
        if !readable(&connection.stream)? {
            continue;
        }
        connection.deadline = Instant::now() + FRAME_TIMEOUT;
        let frame = connection.read_frame()?;
        let payload = connection.read_control(&frame)?;
        last_activity = Instant::now();
        match frame.command() {
            "ping" => connection.pong(&payload)?,
            "pong" => {
                if ping.is_some_and(|(nonce, _)| payload == nonce) {
                    ping = None;
                }
            }
            "inv" => {
                let mut request = vec![0];
                let mut scan = false;
                let mut gap = false;
                for (kind, hash) in wire::inventory(&payload)? {
                    if kind == MSG_BLOCK {
                        scan = true;
                    }
                    if kind != MSG_TX {
                        continue;
                    }
                    if pending.iter().any(|(id, _)| *id == hash) || recent.contains(&hash) {
                        continue;
                    }
                    if pending.len() == PENDING_LIMIT {
                        gap = true;
                        continue;
                    }
                    request[0] += 1;
                    request.extend(MSG_TX.to_le_bytes());
                    request.extend(hash);
                    pending.push((hash, last_activity + REQUEST_TIMEOUT));
                }
                if scan || gap {
                    let mut signals = signals.lock().expect("receive monitor signal lock");
                    signals.scan |= scan;
                    signals.gap |= gap;
                }
                if request[0] > 0 {
                    connection.send("getdata", &request)?;
                }
            }
            "headers" => {
                // Announcements only wake the independent verified scanner.
                if wire::Cursor::new(&payload).compact_size()? > 0 {
                    signals.lock().expect("receive monitor signal lock").scan = true;
                }
            }
            "notfound" => {
                let before = pending.len();
                for (kind, hash) in wire::inventory(&payload)? {
                    if kind == MSG_TX {
                        pending.retain(|(id, _)| *id != hash);
                    }
                }
                if pending.len() < before {
                    signals.lock().expect("receive monitor signal lock").gap = true;
                }
            }
            "tx" => {
                if payload.len() > block::MAX_TRANSACTION_BYTES {
                    signals.lock().expect("receive monitor signal lock").gap = true;
                    continue;
                }
                let hash = sha256d(&payload);
                let Some(index) = pending.iter().position(|(id, _)| *id == hash) else {
                    continue;
                };
                pending.swap_remove(index);
                match transactions.try_send(payload) {
                    Ok(()) => {
                        if recent.len() == RECENT_LIMIT {
                            recent.pop_front();
                        }
                        recent.push_back(hash);
                    }
                    Err(TrySendError::Full(_)) => {
                        signals.lock().expect("receive monitor signal lock").gap = true;
                    }
                    Err(TrySendError::Disconnected(_)) => break,
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn readable(stream: &TcpStream) -> Result<bool, AcquireError> {
    stream
        .set_read_timeout(Some(READ_POLL))
        .map_err(AcquireError::Network)?;
    match stream.peek(&mut [0u8; 1]) {
        Ok(0) => Err(AcquireError::Network(io::ErrorKind::UnexpectedEof.into())),
        Ok(_) => Ok(true),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
            ) =>
        {
            Ok(false)
        }
        Err(error) => Err(AcquireError::Network(error)),
    }
}

#[cfg(test)]
mod conformance;

//! Fixed, nonblocking local byte framing. This does not authenticate a peer.

use std::{
    fmt,
    io::{self, Read, Write},
    os::unix::net::UnixStream,
    sync::{
        Mutex,
        mpsc::{Receiver, SyncSender, TryRecvError, TrySendError, sync_channel},
    },
    time::{Duration, Instant},
};

use super::{AUTH_FRAME_BYTES, MAX_FRAME_BYTES};

const AUTH_TIMEOUT: Duration = Duration::from_secs(5);
const FRAME_TIMEOUT: Duration = Duration::from_secs(30);
const TRANSFER_BYTES: usize = 16 * 1024;
const QUEUED_CHUNKS: usize = 2;

/// Owned frame bytes, which may contain credentials or protected input.
/// Buffer clearing is best effort, not a protected-memory guarantee.
pub struct Frame(Vec<u8>);

impl Frame {
    pub fn new(mut bytes: Vec<u8>) -> Result<Self, StreamError> {
        if bytes.is_empty() || bytes.len() > MAX_FRAME_BYTES {
            bytes.fill(0);
            return Err(StreamError::InvalidLength);
        }
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Frame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Frame(<redacted>)")
    }
}

impl Drop for Frame {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

pub enum StreamError {
    InvalidLength,
    Truncated,
    Timeout,
    Io(io::Error),
    ResourceUnavailable,
    Busy,
    InvalidPhase,
    Closed,
    Poisoned,
}

impl fmt::Display for StreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidLength => "invalid local frame length",
            Self::Truncated => "truncated local frame",
            Self::Timeout => "local framing deadline exceeded",
            Self::Io(_) => "local framing IO unavailable",
            Self::ResourceUnavailable => "local frame buffer unavailable",
            Self::Busy => "local frame output already pending",
            Self::InvalidPhase => "local framing phase cannot change",
            Self::Closed => "local framing connection closed",
            Self::Poisoned => "local framing connection unusable",
        })
    }
}

impl fmt::Debug for StreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl std::error::Error for StreamError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

#[derive(Debug)]
pub enum ReadStatus {
    Pending,
    Frame(Frame),
    Closed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteStatus {
    Pending { started: bool },
    Complete,
}

/// One owned transport, one bounded input and at most one pending output.
/// No method creates an authenticated session or authorizes disclosure.
pub struct FramedStream {
    stream: Transport,
    framing: Framing,
}

enum Transport {
    Unix(UnixStream),
    InProcess(InProcess),
}

impl Read for Transport {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Unix(stream) => stream.read(bytes),
            Self::InProcess(stream) => stream.read(bytes),
        }
    }
}

impl Write for Transport {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        match self {
            Self::Unix(stream) => stream.write(bytes),
            Self::InProcess(stream) => stream.write(bytes),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Unix(stream) => stream.flush(),
            Self::InProcess(stream) => stream.flush(),
        }
    }
}

// Each direction can queue the frame prefix and its first body chunk before
// the reader runs. Frame ownership clears chunks when consumed or discarded.
struct InProcess {
    // Keep FramedStream Sync, with no locking required for exclusive reads.
    incoming: Mutex<Receiver<Frame>>,
    outgoing: SyncSender<Frame>,
    pending: Option<(Frame, usize)>,
}

impl InProcess {
    fn pair() -> (Self, Self) {
        let (first_send, first_recv) = sync_channel(QUEUED_CHUNKS);
        let (second_send, second_recv) = sync_channel(QUEUED_CHUNKS);
        (
            Self {
                incoming: Mutex::new(first_recv),
                outgoing: second_send,
                pending: None,
            },
            Self {
                incoming: Mutex::new(second_recv),
                outgoing: first_send,
                pending: None,
            },
        )
    }
}

impl Read for InProcess {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        if self.pending.is_none() {
            let incoming = self.incoming.get_mut().map_err(|_| io::ErrorKind::Other)?;
            let frame = match incoming.try_recv() {
                Ok(frame) => frame,
                Err(TryRecvError::Empty) => return Err(io::ErrorKind::WouldBlock.into()),
                Err(TryRecvError::Disconnected) => return Ok(0),
            };
            self.pending = Some((frame, 0));
        }
        let (frame, used) = self.pending.as_mut().expect("read chunk available");
        let count = bytes.len().min(frame.0.len() - *used);
        let chunk = &mut frame.0[*used..*used + count];
        bytes[..count].copy_from_slice(chunk);
        chunk.fill(0);
        *used += count;
        if *used == frame.0.len() {
            self.pending = None;
        }
        Ok(count)
    }
}

impl Write for InProcess {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let count = bytes.len().min(TRANSFER_BYTES);
        if count == 0 {
            return Ok(0);
        }
        let mut chunk = Vec::new();
        chunk
            .try_reserve_exact(count)
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        chunk.extend_from_slice(&bytes[..count]);
        match self.outgoing.try_send(Frame(chunk)) {
            Ok(()) => Ok(count),
            Err(TrySendError::Full(_)) => Err(io::ErrorKind::WouldBlock.into()),
            Err(TrySendError::Disconnected(_)) => Err(io::ErrorKind::BrokenPipe.into()),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl fmt::Debug for FramedStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FramedStream(<private>)")
    }
}

impl FramedStream {
    pub fn new(stream: UnixStream) -> Result<Self, StreamError> {
        Self::accepted_at(stream, Instant::now())
    }

    pub(crate) fn in_process_pair() -> Result<(Self, Self), StreamError> {
        let started = Instant::now();
        let (first, second) = InProcess::pair();
        Ok((
            Self::with_transport(Transport::InProcess(first), started)?,
            Self::with_transport(Transport::InProcess(second), started)?,
        ))
    }

    /// The listener captures this before actual accept, so setup cannot renew
    /// the original authentication window. This establishes no session.
    pub(crate) fn accepted_at(stream: UnixStream, started: Instant) -> Result<Self, StreamError> {
        stream.set_nonblocking(true).map_err(StreamError::Io)?;
        Self::with_transport(Transport::Unix(stream), started)
    }

    fn with_transport(stream: Transport, started: Instant) -> Result<Self, StreamError> {
        let auth_timeout = match &stream {
            Transport::Unix(_) => AUTH_TIMEOUT,
            // Both ends are owned by the embedded process and share its work budget.
            Transport::InProcess(_) => FRAME_TIMEOUT,
        };
        let mut framing = Framing::new_at(started, auth_timeout)?;
        framing.check_time(Instant::now())?;
        Ok(Self { stream, framing })
    }

    /// The original transport cutoff, shared with authority admission.
    pub(crate) const fn auth_deadline(&self) -> Instant {
        self.framing.auth_deadline
    }

    /// Makes at most one underlying read; never consumes the following frame.
    pub fn poll_read(&mut self) -> Result<ReadStatus, StreamError> {
        self.framing
            .poll_read_with(&mut self.stream, Instant::now(), Instant::now)
    }

    /// Bytes consumed in the current frame, including its length prefix.
    pub(crate) fn read_progress(&self) -> usize {
        match &self.framing.input {
            Input::Prefix { used, .. } => *used,
            Input::Body { used, .. } => 4 + *used,
        }
    }

    /// Pending discovery accepts no further input. Only WouldBlock keeps it alive.
    pub(crate) fn pending_is_quiet(&mut self) -> bool {
        self.stream
            .read(&mut [0])
            .is_err_and(|error| error.kind() == io::ErrorKind::WouldBlock)
    }

    /// Immediately attempts one write. The deadline includes later retries.
    /// A busy refusal drops only the supplied frame, retaining pending output.
    pub fn start_write(&mut self, frame: Frame) -> Result<WriteStatus, StreamError> {
        self.framing
            .start_write_with(&mut self.stream, frame, Instant::now(), Instant::now)
    }

    /// Makes at most one underlying write. `started` is byte progress only;
    /// future dispatch must recheck disclosure before every protected retry.
    pub fn poll_write(&mut self) -> Result<WriteStatus, StreamError> {
        self.framing
            .poll_write_with(&mut self.stream, Instant::now(), Instant::now)
    }

    /// Actual pending prefix/body progress for the concrete runtime's idle
    /// scheduling. This exposes neither a descriptor nor a disclosure permit.
    pub(crate) fn write_progress(&self) -> Option<usize> {
        self.framing.output.as_ref().map(|output| output.used)
    }

    /// Changes byte limits only, after all authentication frames are consumed
    /// and written. Authentication/session admission belongs to the caller.
    pub fn switch_to_application_frames(&mut self) -> Result<(), StreamError> {
        self.framing.switch_to_application_at(Instant::now())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Authentication,
    Application,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Health {
    Open,
    Closed,
    Poisoned,
}

enum Input {
    Prefix {
        bytes: [u8; 4],
        used: usize,
        deadline: Option<Instant>,
    },
    Body {
        frame: Frame,
        used: usize,
        deadline: Instant,
    },
}

impl Input {
    fn empty() -> Self {
        Self::Prefix {
            bytes: [0; 4],
            used: 0,
            deadline: None,
        }
    }

    fn is_empty(&self) -> bool {
        matches!(self, Self::Prefix { used: 0, .. })
    }

    fn deadline(&self) -> Option<Instant> {
        match self {
            Self::Prefix { deadline, .. } => *deadline,
            Self::Body { deadline, .. } => Some(*deadline),
        }
    }
}

struct Output {
    frame: Frame,
    prefix: [u8; 4],
    used: usize,
    deadline: Instant,
}

// These kernels are the actual public implementation. Controlled IO and
// before/after Instants allow exact boundary proofs without a public provider.
struct Framing {
    phase: Phase,
    health: Health,
    auth_deadline: Instant,
    input: Input,
    output: Option<Output>,
}

impl Framing {
    fn new_at(started: Instant, auth_timeout: Duration) -> Result<Self, StreamError> {
        Ok(Self {
            phase: Phase::Authentication,
            health: Health::Open,
            auth_deadline: started
                .checked_add(auth_timeout)
                .ok_or(StreamError::Timeout)?,
            input: Input::empty(),
            output: None,
        })
    }

    fn ensure_open(&self) -> Result<(), StreamError> {
        match self.health {
            Health::Open => Ok(()),
            Health::Closed => Err(StreamError::Closed),
            Health::Poisoned => Err(StreamError::Poisoned),
        }
    }

    fn fail<T>(&mut self, error: StreamError) -> Result<T, StreamError> {
        self.health = Health::Poisoned;
        self.input = Input::empty();
        self.output = None;
        Err(error)
    }

    fn check_time(&mut self, now: Instant) -> Result<(), StreamError> {
        self.ensure_open()?;
        if (self.phase == Phase::Authentication && now >= self.auth_deadline)
            || self
                .input
                .deadline()
                .is_some_and(|deadline| now >= deadline)
            || self
                .output
                .as_ref()
                .is_some_and(|output| now >= output.deadline)
        {
            return self.fail(StreamError::Timeout);
        }
        Ok(())
    }

    fn frame_limit(&self) -> usize {
        match self.phase {
            Phase::Authentication => AUTH_FRAME_BYTES,
            Phase::Application => MAX_FRAME_BYTES,
        }
    }

    fn deadline_from(&self, started: Instant) -> Result<Instant, StreamError> {
        let deadline = started
            .checked_add(FRAME_TIMEOUT)
            .ok_or(StreamError::Timeout)?;
        Ok(match self.phase {
            Phase::Authentication => deadline.min(self.auth_deadline),
            Phase::Application => deadline,
        })
    }

    fn poll_read_with(
        &mut self,
        reader: &mut impl Read,
        before: Instant,
        after: impl FnOnce() -> Instant,
    ) -> Result<ReadStatus, StreamError> {
        if self.health == Health::Closed {
            return Ok(ReadStatus::Closed);
        }
        self.check_time(before)?;
        let idle = self.input.is_empty();
        let result = match &mut self.input {
            Input::Prefix { bytes, used, .. } => reader.read(&mut bytes[*used..]),
            Input::Body { frame, used, .. } => reader.read(&mut frame.0[*used..]),
        };
        let completed = after();
        if idle && result.as_ref().is_ok_and(|count| *count != 0) {
            let deadline = match self.deadline_from(before) {
                Ok(deadline) => deadline,
                Err(error) => return self.fail(error),
            };
            if let Input::Prefix {
                deadline: current, ..
            } = &mut self.input
            {
                *current = Some(deadline);
            }
        }
        self.check_time(completed)?;
        match result {
            Ok(0) if idle => {
                self.health = Health::Closed;
                self.input = Input::empty();
                self.output = None;
                Ok(ReadStatus::Closed)
            }
            Ok(0) => self.fail(StreamError::Truncated),
            Ok(count) => {
                match &mut self.input {
                    Input::Prefix { used, .. } | Input::Body { used, .. } => *used += count,
                }
                match &self.input {
                    Input::Prefix {
                        bytes,
                        used: 4,
                        deadline,
                    } => {
                        let length = u32::from_be_bytes(*bytes) as usize;
                        if length == 0 || length > self.frame_limit() {
                            return self.fail(StreamError::InvalidLength);
                        }
                        let deadline = deadline.expect("successful prefix read fixes deadline");
                        let mut bytes = Vec::new();
                        if bytes.try_reserve_exact(length).is_err() {
                            return self.fail(StreamError::ResourceUnavailable);
                        }
                        bytes.resize(length, 0);
                        self.input = Input::Body {
                            frame: Frame(bytes),
                            used: 0,
                            deadline,
                        };
                    }
                    Input::Body { frame, used, .. } if *used == frame.0.len() => {
                        let Input::Body { frame, .. } =
                            std::mem::replace(&mut self.input, Input::empty())
                        else {
                            unreachable!("completed body remains a body")
                        };
                        return Ok(ReadStatus::Frame(frame));
                    }
                    _ => {}
                }
                Ok(ReadStatus::Pending)
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                Ok(ReadStatus::Pending)
            }
            Err(error) => self.fail(StreamError::Io(error)),
        }
    }

    fn start_write_with(
        &mut self,
        writer: &mut impl Write,
        frame: Frame,
        before: Instant,
        after: impl FnOnce() -> Instant,
    ) -> Result<WriteStatus, StreamError> {
        self.ensure_open()?;
        if frame.0.len() > self.frame_limit() {
            return Err(StreamError::InvalidLength);
        }
        self.check_time(before)?;
        if self.output.is_some() {
            return Err(StreamError::Busy);
        }
        let deadline = match self.deadline_from(before) {
            Ok(deadline) => deadline,
            Err(error) => return self.fail(error),
        };
        self.output = Some(Output {
            prefix: (frame.0.len() as u32).to_be_bytes(),
            frame,
            used: 0,
            deadline,
        });
        self.write_once(writer, after)
    }

    fn poll_write_with(
        &mut self,
        writer: &mut impl Write,
        before: Instant,
        after: impl FnOnce() -> Instant,
    ) -> Result<WriteStatus, StreamError> {
        self.check_time(before)?;
        self.write_once(writer, after)
    }

    fn write_once(
        &mut self,
        writer: &mut impl Write,
        after: impl FnOnce() -> Instant,
    ) -> Result<WriteStatus, StreamError> {
        let Some(output) = &mut self.output else {
            return Ok(WriteStatus::Complete);
        };
        let result = if output.used < 4 {
            writer.write(&output.prefix[output.used..])
        } else {
            writer.write(&output.frame.0[output.used - 4..])
        };
        self.check_time(after())?;
        match result {
            Ok(0) => self.fail(StreamError::Io(io::Error::new(
                io::ErrorKind::WriteZero,
                "local frame write made no progress",
            ))),
            Ok(count) => {
                let output = self.output.as_mut().expect("pending output retains frame");
                output.used += count;
                if output.used == 4 + output.frame.0.len() {
                    self.output = None;
                    Ok(WriteStatus::Complete)
                } else {
                    Ok(WriteStatus::Pending { started: true })
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                Ok(WriteStatus::Pending {
                    started: self.output.as_ref().expect("pending output").used != 0,
                })
            }
            Err(error) => self.fail(StreamError::Io(error)),
        }
    }

    fn switch_to_application_at(&mut self, now: Instant) -> Result<(), StreamError> {
        self.check_time(now)?;
        if self.phase != Phase::Authentication || !self.input.is_empty() || self.output.is_some() {
            return Err(StreamError::InvalidPhase);
        }
        self.phase = Phase::Application;
        Ok(())
    }
}

#[cfg(test)]
mod conformance;

#[cfg(test)]
mod in_process_tests {
    use super::*;

    #[test]
    fn bounded_transport_drains_accepted_bytes_before_eof() {
        let (mut sender, mut receiver) = InProcess::pair();
        let mut bytes = [0; 2];
        assert_eq!(
            receiver.read(&mut bytes).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(sender.write(&[3, 1, 4]).unwrap(), 3);
        assert_eq!(sender.write(&[1, 5]).unwrap(), 2);
        assert_eq!(
            sender.write(&[9]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(receiver.read(&mut bytes).unwrap(), 2);
        assert_eq!(bytes, [3, 1]);
        assert_eq!(sender.write(&[9]).unwrap(), 1);
        drop(sender);
        assert_eq!(receiver.read(&mut bytes).unwrap(), 1);
        assert_eq!(bytes[0], 4);
        assert_eq!(receiver.read(&mut bytes).unwrap(), 2);
        assert_eq!(bytes, [1, 5]);
        assert_eq!(receiver.read(&mut bytes).unwrap(), 1);
        assert_eq!(bytes[0], 9);
        assert_eq!(receiver.read(&mut bytes).unwrap(), 0);
        assert_eq!(
            receiver.write(&[9]).unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
    }

    #[test]
    fn framed_pair_preserves_buffered_frame_and_truncation() {
        let (mut client, mut server) = FramedStream::in_process_pair().unwrap();
        let request = [1, 2, 3];
        assert_eq!(
            client
                .start_write(Frame::new(request.to_vec()).unwrap())
                .unwrap(),
            WriteStatus::Pending { started: true }
        );
        assert_eq!(client.poll_write().unwrap(), WriteStatus::Complete);
        assert!(matches!(server.poll_read().unwrap(), ReadStatus::Pending));
        let ReadStatus::Frame(received) = server.poll_read().unwrap() else {
            panic!("expected request");
        };
        assert_eq!(received.as_bytes(), request);
        assert_eq!(
            server.start_write(Frame::new(vec![4]).unwrap()).unwrap(),
            WriteStatus::Pending { started: true }
        );
        drop(server);
        assert!(matches!(client.poll_read().unwrap(), ReadStatus::Pending));
        assert!(matches!(client.poll_read(), Err(StreamError::Truncated)));
    }
}

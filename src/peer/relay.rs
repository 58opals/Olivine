//! One concrete, nonblocking, descriptor-owned transaction cursor. Framing and
//! identity are fixed before durable admission; the runtime owns every guard.
use super::{AcquireError, Connection, wire};
use crate::{authority::TransportOutcome, contextual::Profile, hash::sha256};
use std::{
    fmt,
    io::{self, Write},
    net::TcpStream,
    time::Instant,
};

const HEADER_BYTES: usize = 24;
const MAX_PAYLOAD_BYTES: usize = 2 * 1024 * 1024;

/// Immutable evidence of the exact body fixed by the concrete peer encoder.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct FrameIdentity {
    profile: Profile,
    signed_digest: [u8; 32],
    signed_len: usize,
}
impl FrameIdentity {
    pub(crate) fn matches(&self, profile: Profile, digest: [u8; 32], len: usize) -> bool {
        self.profile == profile && self.signed_digest == digest && self.signed_len == len
    }
}
impl fmt::Debug for FrameIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FrameIdentity(..)")
    }
}

pub(crate) struct TxFrame {
    bytes: Vec<u8>,
    identity: FrameIdentity,
}
impl TxFrame {
    pub(crate) fn new(profile: Profile, signed: &[u8]) -> Result<Self, AcquireError> {
        if signed.is_empty() || signed.len() > MAX_PAYLOAD_BYTES {
            return Err(AcquireError::Protocol(
                "invalid transaction frame body length",
            ));
        }
        let total = signed
            .len()
            .checked_add(HEADER_BYTES)
            .ok_or(AcquireError::Protocol("transaction frame length overflow"))?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(total)
            .map_err(|_| AcquireError::ResourceLimit)?;
        wire::write_message(&mut bytes, profile, "tx", signed)?;
        Ok(Self {
            bytes,
            identity: FrameIdentity {
                profile,
                signed_digest: sha256(signed),
                signed_len: signed.len(),
            },
        })
    }
    pub(crate) fn identity(&self) -> FrameIdentity {
        self.identity
    }
}
impl Drop for TxFrame {
    fn drop(&mut self) {
        self.bytes.fill(0);
    }
}
impl fmt::Debug for TxFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TxFrame(..)")
    }
}

enum State {
    Writing(TcpStream),
    Ended(TransportOutcome),
}
pub(crate) struct Sender {
    state: State,
    frame: TxFrame,
    offset: usize,
    deadline: Instant,
}
pub(crate) enum Step {
    Waiting,
    Progress,
    Ended(TransportOutcome),
}
impl fmt::Debug for Sender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Sender(..)")
    }
}

impl Connection {
    /// Consumes the sole descriptor before admission. Blocking acquisition's
    /// Write implementation deliberately does not participate in this cursor.
    pub(crate) fn into_relay(self, frame: TxFrame) -> Result<Sender, AcquireError> {
        if frame.identity.profile != self.profile {
            return Err(AcquireError::Protocol("transaction frame profile mismatch"));
        }
        super::check_deadline(self.deadline)?;
        self.stream
            .set_nonblocking(true)
            .map_err(AcquireError::Network)?;
        super::check_deadline(self.deadline)?;
        Ok(Sender {
            state: State::Writing(self.stream),
            frame,
            offset: 0,
            deadline: self.deadline,
        })
    }
}

impl Sender {
    /// A prepared descriptor may wait behind output. Its original deadline
    /// must still be usable before an attempt is durably admitted.
    pub(crate) fn check_prepared(&self) -> Result<(), AcquireError> {
        if self.offset != 0 || !matches!(self.state, State::Writing(_)) {
            return Err(AcquireError::Protocol("transaction cursor is not prepared"));
        }
        super::check_deadline(self.deadline)
    }
    pub(crate) fn identity(&self) -> FrameIdentity {
        self.frame.identity()
    }
    pub(crate) fn has_emitted(&self) -> bool {
        self.offset != 0
    }
    fn stopped_outcome(&self) -> TransportOutcome {
        if self.has_emitted() {
            TransportOutcome::TransportError
        } else {
            TransportOutcome::NoHandoffProven
        }
    }
    fn finish(&mut self, outcome: TransportOutcome) -> Step {
        // Replacing Writing closes the descriptor; no shutdown/drain write.
        self.state = State::Ended(outcome);
        Step::Ended(outcome)
    }
    pub(crate) fn disarm(mut self) -> TransportOutcome {
        let outcome = match self.state {
            State::Ended(outcome) => outcome,
            State::Writing(_) => self.stopped_outcome(),
        };
        self.finish(outcome);
        outcome
    }
    /// Exactly one actual write. The owner must finish its pure authority/time
    /// guard immediately before this call and publish first progress before
    /// another call. No encoding, hashing, reconnect or descriptor clone occurs.
    pub(crate) fn write_once(&mut self) -> Step {
        self.write_at_most(usize::MAX)
    }
    /// Exercise the same owned syscall/result path with a guaranteed remaining
    /// suffix. This does not fabricate a positive write or its byte count.
    #[cfg(test)]
    pub(crate) fn write_prefix_once_for_conformance(&mut self, maximum: usize) -> Step {
        assert!(maximum > 0 && maximum < self.frame.bytes.len() - self.offset);
        self.write_at_most(maximum)
    }
    fn write_at_most(&mut self, maximum: usize) -> Step {
        if let State::Ended(outcome) = self.state {
            return Step::Ended(outcome);
        }
        if Instant::now() >= self.deadline {
            return self.finish(self.stopped_outcome());
        }
        let State::Writing(stream) = &mut self.state else {
            unreachable!()
        };
        let end = self.offset + maximum.min(self.frame.bytes.len() - self.offset);
        let result = stream.write(&self.frame.bytes[self.offset..end]);
        self.record_result(result)
    }
    fn record_result(&mut self, result: io::Result<usize>) -> Step {
        match result {
            Ok(0) => self.finish(self.stopped_outcome()),
            Ok(count) => {
                // Sticky before any post-I/O time observation. Even a one-byte
                // header prefix forbids a later noHandoffProven verdict.
                self.offset += count;
                if self.offset == self.frame.bytes.len() {
                    self.finish(TransportOutcome::LocalWriteComplete)
                } else if Instant::now() >= self.deadline {
                    self.finish(TransportOutcome::TransportError)
                } else {
                    Step::Progress
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                Step::Waiting
            }
            Err(_) => self.finish(self.stopped_outcome()),
        }
    }
}

#[cfg(test)]
mod conformance;

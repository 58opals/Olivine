//! One owned transaction delivery. The wire frame or HTTPS request and its
//! identity are fixed before durable admission; the runtime owns every guard.
use super::{AcquireError, Connection, wire};
use crate::{
    authority::TransportOutcome,
    contextual::Profile,
    hash::{sha256, sha256d},
    https::{self, Endpoint, Post, Response},
    json::{self, Limits, Value},
    wallet_state::hex,
};
use std::{
    fmt,
    io::{self, Write},
    net::Shutdown,
    time::{Duration, Instant},
};

const HEADER_BYTES: usize = 24;
const MAX_PAYLOAD_BYTES: usize = 2 * 1024 * 1024;
const HTTPS_RESPONSE_BYTES: usize = 16 * 1024;
const HTTPS_DEADLINE: Duration = Duration::from_secs(30);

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

    /// Prepare the exact retained body without opening a connection or
    /// handing any bytes to a helper. The opaque frame keeps the common
    /// admission identity for both transports.
    pub(crate) fn into_https_relay(self, endpoint: Endpoint) -> Result<Sender, AcquireError> {
        if self.identity.profile != Profile::Chipnet {
            return Err(AcquireError::Protocol(
                "HTTPS transaction relay requires Chipnet",
            ));
        }
        let signed = &self.bytes[HEADER_BYTES..];
        let mut txid = sha256d(signed);
        txid.reverse();
        let request = HttpsRequest {
            endpoint,
            json: format!(r#"{{"transaction":"{}"}}"#, hex(signed)).into_bytes(),
            expected_txid: hex(&txid),
            post: None,
        };
        Ok(Sender {
            state: State::HttpsReady(request),
            frame: self,
            offset: 0,
            deadline: Instant::now() + HTTPS_DEADLINE,
        })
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
    Writing(Connection),
    HttpsReady(HttpsRequest),
    HttpsPosting { post: Post, expected_txid: String },
    HttpsDiscarding(Post),
    Ended(TransportOutcome),
}

struct HttpsRequest {
    endpoint: Endpoint,
    json: Vec<u8>,
    expected_txid: String,
    post: Option<Box<Post>>,
}

impl Drop for HttpsRequest {
    fn drop(&mut self) {
        self.json.fill(0);
    }
}

fn https_accepted(response: Response, expected_txid: &str) -> bool {
    if response.status != 200 {
        return false;
    }
    let Ok(Value::Object(fields)) = json::parse(&response.body, Limits::WIRE) else {
        return false;
    };
    fields.len() == 2
        && fields
            .iter()
            .any(|(key, value)| key == "success" && *value == Value::Bool(true))
        && fields.iter().any(|(key, value)| {
            key == "txid" && matches!(value, Value::String(txid) if txid == expected_txid)
        })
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
    Ended(TransportOutcome, Option<Connection>),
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
        let deadline = self.deadline;
        Ok(Sender {
            state: State::Writing(self),
            frame,
            offset: 0,
            deadline,
        })
    }

    /// A node can discard queued messages on disconnect. A matching pong on
    /// this same connection lets it process the preceding tx before we close.
    /// It supplies no evidence of mempool acceptance or block inclusion.
    pub(crate) fn finish_transaction_delivery(mut self) -> Result<Self, AcquireError> {
        self.stream
            .set_nonblocking(false)
            .map_err(AcquireError::Network)?;
        let nonce = super::handshake_nonce()?.to_le_bytes();
        self.send("ping", &nonce)?;
        loop {
            let header = self.read_frame()?;
            let payload = self.read_control(&header)?;
            match header.command() {
                "pong" if payload == nonce => {
                    self.stream
                        .shutdown(Shutdown::Write)
                        .map_err(AcquireError::Network)?;
                    return Ok(self);
                }
                "ping" => self.pong(&payload)?,
                _ => {}
            }
        }
    }
}

impl Sender {
    /// A prepared descriptor may wait behind output. Its original deadline
    /// must still be usable before an attempt is durably admitted.
    pub(crate) fn check_prepared(&self) -> Result<(), AcquireError> {
        if self.offset != 0
            || !matches!(
                self.state,
                State::Writing(_) | State::HttpsReady(HttpsRequest { post: None, .. })
            )
        {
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
        let previous = std::mem::replace(&mut self.state, State::Ended(outcome));
        let connection = match previous {
            State::Writing(connection) if outcome == TransportOutcome::LocalWriteComplete => {
                Some(connection)
            }
            _ => None,
        };
        Step::Ended(outcome, connection)
    }
    pub(crate) fn disarm(self) -> TransportOutcome {
        self.disarm_retaining().0
    }

    pub(crate) fn disarm_retaining(self) -> (TransportOutcome, Option<Post>) {
        let outcome = match &self.state {
            State::Ended(outcome) => *outcome,
            _ => self.stopped_outcome(),
        };
        let mut post = match self.state {
            State::HttpsReady(mut request) => request.post.take().map(|post| *post),
            State::HttpsPosting { post, .. } | State::HttpsDiscarding(post) => Some(post),
            _ => None,
        };
        if let Some(post) = &mut post {
            post.stop();
        }
        (outcome, post)
    }

    /// Exactly one wire write or one HTTPS preparation, handoff or poll. The owner
    /// finishes its authority/time guard immediately before this call and
    /// publishes first progress before another call. There is no retry here.
    pub(crate) fn write_once(&mut self) -> Step {
        if let State::HttpsDiscarding(post) = &mut self.state {
            return if post.poll().is_some() {
                self.finish(TransportOutcome::NoHandoffProven)
            } else {
                Step::Waiting
            };
        }
        if let State::HttpsPosting {
            post,
            expected_txid,
        } = &mut self.state
        {
            let Some(response) = post.poll() else {
                return Step::Waiting;
            };
            let outcome = if response.is_ok_and(|response| https_accepted(response, expected_txid))
            {
                TransportOutcome::LocalWriteComplete
            } else {
                TransportOutcome::TransportError
            };
            return self.finish(outcome);
        }
        if let State::HttpsReady(request) = &mut self.state {
            let Some(post) = &mut request.post else {
                let Ok(post) =
                    https::prepare_post(&request.endpoint, HTTPS_RESPONSE_BYTES, self.deadline)
                else {
                    return self.finish(TransportOutcome::NoHandoffProven);
                };
                request.post = Some(Box::new(post));
                return Step::Waiting;
            };
            let Some(ready) = post.poll_ready() else {
                return Step::Waiting;
            };
            if ready.is_err() {
                return self.finish(TransportOutcome::NoHandoffProven);
            }
            let State::HttpsReady(mut request) = std::mem::replace(
                &mut self.state,
                State::Ended(TransportOutcome::NoHandoffProven),
            ) else {
                unreachable!()
            };
            let mut post = *request
                .post
                .take()
                .expect("authenticated HTTPS preparation");
            if post.release(std::mem::take(&mut request.json)).is_err() {
                self.state = State::HttpsDiscarding(post);
                return Step::Waiting;
            }
            // The authenticated worker now owns the complete signed request.
            // Preserve handoff even when the response is lost.
            self.offset = self.frame.bytes.len();
            self.state = State::HttpsPosting {
                post,
                expected_txid: std::mem::take(&mut request.expected_txid),
            };
            return Step::Progress;
        }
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
            return Step::Ended(outcome, None);
        }
        if Instant::now() >= self.deadline {
            return self.finish(self.stopped_outcome());
        }
        let State::Writing(connection) = &mut self.state else {
            unreachable!()
        };
        let end = self.offset + maximum.min(self.frame.bytes.len() - self.offset);
        let result = connection.stream.write(&self.frame.bytes[self.offset..end]);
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

#[cfg(test)]
mod https_tests {
    use super::*;

    const TXID: &str = "f2cd878d53337b2028eedd4e10489e188697a35e95f4a074f2cab4cabd0a4eeb";

    #[test]
    fn https_preparation_preserves_the_raw_body_and_exact_admission_identity() {
        let raw = [0x00, 0x12, 0xff];
        let endpoint = Endpoint::parse("https://relay.example/broadcast").unwrap();
        let frame = TxFrame::new(Profile::Chipnet, &raw).unwrap();
        let identity = frame.identity();
        let mut sender = frame.into_https_relay(endpoint.clone()).unwrap();
        let State::HttpsReady(request) = &sender.state else {
            panic!("prepared HTTPS transaction")
        };
        assert_eq!(request.json, br#"{"transaction":"0012ff"}"#);
        assert_eq!(request.expected_txid, TXID);
        assert!(sender.identity() == identity);
        assert!(!sender.has_emitted());
        sender.deadline = Instant::now() - Duration::from_secs(1);
        assert!(matches!(
            sender.write_once(),
            Step::Ended(TransportOutcome::NoHandoffProven, None)
        ));
        assert!(matches!(
            TxFrame::new(Profile::Mainnet, &raw)
                .unwrap()
                .into_https_relay(endpoint),
            Err(AcquireError::Protocol(_))
        ));
    }

    #[test]
    fn https_receipt_requires_status_success_and_the_exact_lowercase_txid() {
        let accepted = format!(r#"{{"success":true,"txid":"{TXID}"}}"#);
        let verify = |status, body: &str| {
            https_accepted(
                Response {
                    status,
                    body: body.as_bytes().to_vec(),
                },
                TXID,
            )
        };
        assert!(verify(200, &accepted));
        for status in [201, 204, 302, 400, 503] {
            assert!(!verify(status, &accepted));
        }
        for body in [
            "{}".into(),
            format!(r#"{{"success":false,"txid":"{TXID}"}}"#),
            format!(r#"{{"success":"true","txid":"{TXID}"}}"#),
            format!(r#"{{"success":true,"txid":"{}"}}"#, TXID.to_uppercase()),
            format!(r#"{{"success":true,"txid":"{}"}}"#, "0".repeat(64)),
            format!(r#"{{"success":true,"txid":"{TXID}","txid":"{TXID}"}}"#),
            format!(r#"{{"success":true,"txid":"{TXID}","unknown":null}}"#),
            format!("{accepted} trailing"),
        ] {
            assert!(!verify(200, &body));
        }
    }
}

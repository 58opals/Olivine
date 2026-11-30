//! Descriptor-owned authentication and exactly one queued application request.

use std::mem;

use crate::{
    local_protocol::{
        self, AuthDecodeError, AuthMessage, Command, Frame, FramedStream, ReadStatus, RequestError,
        RuntimeRequest, SafeError, WireChallenge, WriteStatus,
    },
    wallet::{AuthAttempt, AuthRole, PendingChallenge},
};

use super::{
    BoundaryError, Result,
    authority::{
        Authority, ReplyRecipe, Session,
        discovery::{DiscoveryOutput, DiscoveryPending, DiscoveryStart, discovery_schema_refusal},
    },
};

pub(super) struct Connection {
    stream: FramedStream,
    role: AuthRole,
    phase: Phase,
}

enum Phase {
    // A failed attempt still consumes/validates the first auth object before
    // the fixed unavailable reply; malformed JSON never receives that reply.
    Hello(Option<AuthAttempt>),
    Proof(PendingChallenge),
    Application(Session),
    Queued {
        session: Session,
        request: RuntimeRequest,
    },
    Discovering {
        session: Session,
        pending: DiscoveryPending,
        checked_input: bool,
    },
    Writing {
        frame: Option<Frame>,
        output: Output,
    },
    Closed,
}

enum Output {
    Challenge(PendingChallenge),
    Ready(Session),
    Unavailable,
    Rejected(Session),
    Reply {
        session: Session,
        recipe: ReplyRecipe,
    },
    Discovery {
        session: Session,
        guard: DiscoveryOutput,
    },
}

impl Connection {
    pub(super) fn new(
        stream: FramedStream,
        role: AuthRole,
        authority: &mut Authority,
    ) -> Result<Self> {
        let attempt = match authority.begin_auth_before(role, stream.auth_deadline()) {
            Ok(attempt) => Some(attempt),
            Err(BoundaryError::Unavailable) => None,
            Err(BoundaryError::Fatal(error)) => return Err(error),
        };
        Ok(Self {
            stream,
            role,
            phase: Phase::Hello(attempt),
        })
    }

    pub(super) fn is_closed(&self) -> bool {
        matches!(self.phase, Phase::Closed)
    }

    pub(super) fn has_command(&self) -> bool {
        matches!(self.phase, Phase::Queued { .. })
    }

    pub(super) fn defers_signing(&self) -> bool {
        matches!(
            &self.phase,
            Phase::Writing {
                output: Output::Reply { recipe, .. },
                ..
            } if recipe.defers_signing()
        )
    }

    pub(super) fn is_safety(&self) -> bool {
        self.role == AuthRole::Owner
            && matches!(
                &self.phase,
                Phase::Queued { request: RuntimeRequest::Ordinary(request), .. }
                    if matches!(request.command,
                        Command::Lock | Command::Shutdown | Command::RevokeIntegration(_)
                            | Command::CancelOperation(_) | Command::SetPaymentPolicy(_)
                            | Command::RejectPayment(_))
            )
    }

    pub(super) fn awaits_frame(&self) -> bool {
        matches!(
            self.phase,
            Phase::Hello(_) | Phase::Proof(_) | Phase::Application(_)
        )
    }

    /// Reading queues intentions only. The runtime chooses their authority order.
    pub(super) fn poll_input(&mut self, authority: &mut Authority) -> Result<bool> {
        if let Phase::Discovering { checked_input, .. } = &mut self.phase {
            if self.stream.pending_is_quiet() {
                *checked_input = true;
                return Ok(false);
            }
            self.phase = Phase::Closed;
            return Ok(true);
        }
        if !self.awaits_frame() {
            return Ok(false);
        }
        let before = self.stream.read_progress();
        let frame = match self.stream.poll_read() {
            Ok(ReadStatus::Pending) => return Ok(self.stream.read_progress() != before),
            Ok(ReadStatus::Frame(frame)) => frame,
            Ok(ReadStatus::Closed) | Err(_) => {
                self.phase = Phase::Closed;
                return Ok(true);
            }
        };
        let previous = mem::replace(&mut self.phase, Phase::Closed);
        match previous {
            Phase::Hello(attempt) => {
                match local_protocol::decode_auth(frame.as_bytes(), self.role) {
                    Ok(AuthMessage::Hello(hello)) => {
                        if let Some(attempt) = attempt {
                            match authority.challenge(attempt, hello) {
                                Ok(pending) => {
                                    let message = AuthMessage::Challenge(WireChallenge::from(
                                        pending.challenge(),
                                    ));
                                    self.auth_output(message, Output::Challenge(pending));
                                }
                                Err(BoundaryError::Unavailable) => self.unavailable(),
                                Err(BoundaryError::Fatal(error)) => return Err(error),
                            }
                        } else {
                            self.unavailable();
                        }
                    }
                    Err(AuthDecodeError::Close) => {}
                    Ok(_) | Err(AuthDecodeError::Unavailable) => self.unavailable(),
                }
            }
            Phase::Proof(pending) => {
                match local_protocol::decode_auth(frame.as_bytes(), self.role) {
                    Ok(AuthMessage::Authenticate(proof)) => {
                        match authority.authenticate(pending, proof) {
                            Ok(session) => {
                                self.auth_output(AuthMessage::Ready, Output::Ready(session))
                            }
                            Err(BoundaryError::Unavailable) => self.unavailable(),
                            Err(BoundaryError::Fatal(error)) => return Err(error),
                        }
                    }
                    Err(AuthDecodeError::Close) => {}
                    Ok(_) | Err(AuthDecodeError::Unavailable) => self.unavailable(),
                }
            }
            Phase::Application(session) => {
                match local_protocol::decode_runtime_request(frame.as_bytes(), authority.profile())
                {
                    Ok(request) => self.phase = Phase::Queued { session, request },
                    Err(RequestError::Close) => {}
                    Err(RequestError::Reply { id, code }) => {
                        if let Ok(frame) = local_protocol::encode_error_reply(
                            &id,
                            SafeError {
                                code,
                                operation_id: None,
                            },
                        ) {
                            self.phase = Phase::Writing {
                                frame: Some(frame),
                                output: Output::Rejected(session),
                            };
                        }
                    }
                }
            }
            _ => unreachable!("input eligibility checked before reading"),
        }
        Ok(true)
    }

    /// Returns only the actual transition's disposition for other descriptors.
    pub(super) fn dispatch(&mut self, authority: &mut Authority) -> Result<bool> {
        let previous = mem::replace(&mut self.phase, Phase::Closed);
        let Phase::Queued { session, request } = previous else {
            self.phase = previous;
            return Ok(false);
        };
        let discovery = match request {
            RuntimeRequest::Ordinary(request) => {
                return match authority.dispatch(&session, request) {
                    Ok((frame, recipe)) => {
                        let retire_others = recipe.retires_others();
                        self.phase = Phase::Writing {
                            frame: Some(frame),
                            output: Output::Reply { session, recipe },
                        };
                        Ok(retire_others)
                    }
                    Err(BoundaryError::Unavailable) => Ok(false),
                    Err(BoundaryError::Fatal(error)) => Err(error),
                };
            }
            RuntimeRequest::Discovery { id, request } => {
                authority.start_discovery(&session, id, request)
            }
            RuntimeRequest::Coverage { id, request } => {
                authority.start_coverage(&session, id, request)
            }
            RuntimeRequest::InvalidDiscovery { id } => discovery_schema_refusal(&id),
        };
        self.phase = match discovery {
            Ok(DiscoveryStart::Pending(pending)) => Phase::Discovering {
                session,
                pending,
                checked_input: false,
            },
            Ok(DiscoveryStart::Reply(frame, guard)) => Phase::Writing {
                frame: Some(frame),
                output: Output::Discovery { session, guard },
            },
            Err(BoundaryError::Unavailable) => Phase::Closed,
            Err(BoundaryError::Fatal(error)) => return Err(error),
        };
        Ok(false)
    }

    /// One actual write attempt, guarded immediately before that attempt.
    pub(super) fn poll_output(&mut self, authority: &mut Authority) -> Result<bool> {
        let previous = mem::replace(&mut self.phase, Phase::Closed);
        let previous = match previous {
            Phase::Discovering {
                session,
                pending,
                checked_input: true,
            } => match authority.poll_discovery(&session, &pending) {
                Ok(Some(frame)) => Phase::Writing {
                    frame: Some(frame),
                    output: Output::Discovery {
                        session,
                        guard: pending.into_output(),
                    },
                },
                Ok(None) => {
                    self.phase = Phase::Discovering {
                        session,
                        pending,
                        checked_input: true,
                    };
                    return Ok(false);
                }
                Err(BoundaryError::Unavailable) => return Ok(true),
                Err(BoundaryError::Fatal(error)) => return Err(error),
            },
            other => other,
        };
        let Phase::Writing {
            mut frame,
            mut output,
        } = previous
        else {
            self.phase = previous;
            return Ok(false);
        };

        let guard = match &mut output {
            Output::Challenge(pending) => authority.check_challenge(pending),
            Output::Ready(session) | Output::Rejected(session) => authority.check_session(session),
            Output::Reply { session, recipe } => authority.check_reply(session, recipe),
            Output::Discovery { session, guard } => {
                authority.check_discovery_output(session, guard)
            }
            Output::Unavailable => Ok(()),
        };
        match guard {
            Ok(()) => {}
            Err(BoundaryError::Unavailable) => return Ok(true),
            Err(BoundaryError::Fatal(error)) => return Err(error),
        }

        let before = self.stream.write_progress();
        let status = match frame.take() {
            Some(frame) => self.stream.start_write(frame),
            None => self.stream.poll_write(),
        };
        match status {
            Ok(WriteStatus::Pending { .. }) => {
                let progress = before != self.stream.write_progress();
                self.phase = Phase::Writing { frame, output };
                Ok(progress)
            }
            Ok(WriteStatus::Complete) => {
                match output {
                    Output::Challenge(pending) => self.phase = Phase::Proof(pending),
                    Output::Ready(session) => {
                        if self.stream.switch_to_application_frames().is_ok() {
                            self.phase = Phase::Application(session);
                        }
                    }
                    Output::Rejected(session) => self.phase = Phase::Application(session),
                    Output::Discovery { session, .. } => self.phase = Phase::Application(session),
                    Output::Reply { session, recipe } => {
                        if !recipe.retires_connection() {
                            self.phase = Phase::Application(session);
                        }
                    }
                    Output::Unavailable => {}
                }
                Ok(true)
            }
            Err(_) => Ok(true),
        }
    }

    fn unavailable(&mut self) {
        self.auth_output(AuthMessage::Unavailable, Output::Unavailable);
    }

    fn auth_output(&mut self, message: AuthMessage, output: Output) {
        if let Ok(frame) = local_protocol::encode_auth(&message) {
            self.phase = Phase::Writing {
                frame: Some(frame),
                output,
            };
        }
    }
}

#[cfg(test)]
mod conformance;

#[cfg(test)]
mod approval_conformance {
    use super::*;
    use crate::{
        contextual::Profile,
        json::{self, Limits},
        runtime::conformance::{Scratch, array, authenticated, field, fixture_runtime, text},
        wallet_state::fixture_support::reference_blob,
    };

    #[test]
    fn actual_parsed_owner_reject_gets_safety_priority_while_approve_uses_reserved_ordinary_order()
    {
        let reference = json::parse(
            include_bytes!("../../tests/fixtures/approval-transcripts-v1.json"),
            Limits::SNAPSHOT,
        )
        .unwrap();
        for (action, safety) in [("A", false), ("J", true)] {
            let scratch = Scratch::new();
            let mut runtime = fixture_runtime(&scratch, Profile::Mainnet, true);
            let mut peer = authenticated(&mut runtime, &scratch, AuthRole::Owner, false);
            let row = array(field(&reference, "actions"))
                .iter()
                .find(|row| text(row, "id") == format!("mainnet/{action}"))
                .unwrap();
            let params = reference_blob(field(row, "canonical_params_bytes")).unwrap();
            peer.request(text(row, "method"), std::str::from_utf8(&params).unwrap());
            let connection = runtime.connections[..2]
                .iter_mut()
                .flatten()
                .next()
                .unwrap();
            for _ in 0..8 {
                connection.poll_input(&mut runtime.authority).unwrap();
                if connection.has_command() {
                    break;
                }
            }
            assert!(
                connection.has_command(),
                "actual application frame was parsed and queued"
            );
            assert_eq!(connection.is_safety(), safety);
            // Endpoint role is part of scheduling authority. Even an owner
            // method parsed on an integration descriptor cannot claim it.
            connection.role = AuthRole::Integration;
            assert!(!connection.is_safety());
        }
    }
}

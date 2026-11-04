//! Real owned-loopback handoff and effect-first policy publication failures.
//! The existing accepted clock/completion premises remain conditional; a short
//! frame completing in one OS write is not a measured mid-frame interleaving.
use super::*;
use crate::authority::{BindingResult, EffectTag, Policy};
use crate::local_protocol::{ApprovalRequest, OwnerRelayRequest, PaymentPolicy, PolicyRequest};

fn reduction(key: [u8; 32]) -> Command {
    Command::SetPaymentPolicy(PolicyRequest {
        wallet_id: WALLET,
        request_key: key,
        expected_policy_revision: 1,
        policy: PaymentPolicy::ApprovalRequired,
    })
}

#[test]
fn completed_handoff_survives_reduction_and_current_revision_guards_owner_intentions() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let mut f = Fixture::new(profile);
        let (mut remote, now) = f.begin(30_000_000_000);
        f.send(&now, &mut remote, 2);
        let handed_off = f.payment();
        let a = &mut f.runtime.authority;
        let owner = owner_session(a, Some(&now));
        let (ack, recipe) = ok(a.dispatch_with(
            &owner,
            rrequest(reduction([0xf6; 32])),
            Some(&now),
            &mut f.entropy,
        ));
        let ack = wire::decode_reply(ack.as_bytes())
            .unwrap()
            .into_owner_acknowledged()
            .unwrap();
        assert_eq!(ack.target_id, None);
        assert_eq!(ack.resulting_revision, 2);
        ok(a.check_reply_time_with(&owner, &recipe, Some(&now), &mut f.entropy));
        assert!(a.relay.is_none());
        let state = saved(a);
        assert_eq!(state.default_policy, Policy::ApprovalRequired);
        assert_eq!(state.policy_revision, 2);
        assert_eq!(payment(&state), &handed_off);
        for policy_revision in [2, 1] {
            let key = if policy_revision == 2 {
                [0xf7; 32]
            } else {
                [0xf8; 32]
            };
            let approval = ApprovalRequest {
                wallet_id: WALLET,
                operation_id: pc::OP,
                request_key: key,
                expected_policy_revision: policy_revision,
                preview_digest: handed_off.preview_digest.unwrap(),
                expected_recovery_generation: RECOVERY,
            };
            for command in [
                Command::ApprovePayment(approval),
                Command::RejectPayment(approval),
                Command::AuthorizePaymentRelay(OwnerRelayRequest {
                    wallet_id: WALLET,
                    operation_id: pc::OP,
                    request_key: key,
                    expected_policy_revision: policy_revision,
                    transaction_digest: handed_off.signed.as_ref().unwrap().digest,
                    expected_recovery_generation: RECOVERY,
                    expected_account_restriction_revision: state.restriction_revision,
                }),
            ] {
                let owner_relay = matches!(command, Command::AuthorizePaymentRelay(_));
                let (frame, _) =
                    ok(a.dispatch_with(&owner, rrequest(command), Some(&now), &mut f.entropy));
                if !owner_relay && policy_revision == 2 {
                    assert!(
                        wire::decode_reply(frame.as_bytes())
                            .unwrap()
                            .error()
                            .is_none()
                    );
                } else {
                    assert_eq!(
                        error(&frame),
                        if policy_revision == 2 {
                            RefusalCode::Busy
                        } else {
                            RefusalCode::StaleState
                        }
                    );
                }
            }
        }
        let decided = saved(a);
        assert_eq!(payment(&decided).attempts, handed_off.attempts);
        assert_eq!(payment(&decided).signed, handed_off.signed);
        assert_eq!(payment(&decided).state, handed_off.state);
        assert_eq!(
            payment(&decided).approval.as_ref().unwrap().status,
            crate::authority::ApprovalStatus::Invalidated
        );
        // A concrete unused listener sees no additional connection after ACK.
        let unused = TcpListener::bind("127.0.0.1:0").unwrap();
        unused.set_nonblocking(true).unwrap();
        a.peer = unused.local_addr().unwrap();
        assert!(!a.relay_step(true).unwrap());
        assert_eq!(
            unused.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(payment(&saved(a)), payment(&decided));
    }
}

struct EndCheckpointFailure {
    nonce_calls: usize,
}
impl Entropy for EndCheckpointFailure {
    fn fill(&mut self, output: &mut [u8]) -> io::Result<()> {
        assert_eq!(output.len(), 24, "policy/end need only snapshot nonces");
        self.nonce_calls += 1;
        if self.nonce_calls == 1 {
            output.fill(0xec);
            Ok(())
        } else {
            Err(io::Error::other(
                "exposed post-policy End checkpoint failure",
            ))
        }
    }
}

#[test]
fn end_checkpoint_failure_keeps_committed_reduction_without_ack_then_reopens_unknown_and_replays() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let mut f = Fixture::new(profile);
        let (mut remote, now) = f.begin(30_000_000_000);
        f.admit(&now, 2);
        no_bytes(&mut remote);
        let admitted = f.payment();
        let a = &mut f.runtime.authority;
        let owner = owner_session(a, Some(&now));
        let mut failure = EndCheckpointFailure { nonce_calls: 0 };
        let key = [0xf9; 32];
        // A concrete publisher commits nonce 1, then the separate durable End
        // checkpoint fails at nonce 2. No success frame or recipe is produced.
        assert!(matches!(
            a.dispatch_with(&owner, rrequest(reduction(key)), Some(&now), &mut failure),
            Err(BoundaryError::Fatal(_))
        ));
        assert_eq!(failure.nonce_calls, 2);
        assert!(a.failed());
        assert!(a.wallet.is_locked());
        assert!(a.relay.is_none());
        eof(&mut remote);
        let committed = saved(a);
        assert_eq!(committed.default_policy, Policy::ApprovalRequired);
        assert_eq!(committed.policy_revision, 2);
        assert!(matches!(
            committed
                .authority
                .find_binding(&[0; 16], EffectTag::SetPaymentPolicy, &key)
                .unwrap()
                .result,
            BindingResult::Acknowledged {
                target_id: None,
                resulting_revision: Some(2)
            }
        ));
        assert_eq!(payment(&committed), &admitted);
        assert_eq!(
            payment(&committed).attempts[1].phase,
            AttemptPhase::Admitted
        );
        assert_eq!(
            payment(&committed).attempts[1].transport_outcome,
            TransportOutcome::Pending
        );

        let headers = a.headers.take();
        let path = a.spool.clone();
        let peer = a.peer;
        drop(f.runtime);
        let mut reopened = unlock_existing(
            Runtime::open(Config {
                profile,
                state_dir: path,
                peer,
                headers,
            })
            .unwrap(),
        );
        let a = &mut reopened.authority;
        let normalized = saved(a);
        let recovered = payment(&normalized);
        assert_eq!(normalized.default_policy, Policy::ApprovalRequired);
        assert_eq!(normalized.policy_revision, 2);
        assert_eq!(recovered.attempts.len(), 2);
        assert_eq!(recovered.attempts[0], admitted.attempts[0]);
        assert_eq!(recovered.attempts[1].phase, AttemptPhase::Ended);
        assert_eq!(
            recovered.attempts[1].transport_outcome,
            TransportOutcome::Unknown
        );
        assert_eq!(recovered.signed, admitted.signed);
        assert!(recovered.liability_held());
        let owner = owner_session(a, None);
        let sequence = normalized.sequence;
        let (reply, recipe) =
            ok(a.dispatch_with(&owner, rrequest(reduction(key)), None, &mut f.entropy));
        let acknowledgment = wire::decode_reply(reply.as_bytes())
            .unwrap()
            .into_owner_acknowledged()
            .unwrap();
        assert_eq!(acknowledgment.target_id, None);
        assert_eq!(acknowledgment.resulting_revision, 2);
        ok(a.check_reply_time_with(&owner, &recipe, None, &mut f.entropy));
        assert_eq!(saved(a).sequence, sequence);
        assert_eq!(payment(&saved(a)), recovered);
        assert!(a.relay.is_none());
    }
}

//! Production actor forwarding over real stores and exposed conditional wallet
//! inputs. No synthetic branch is admitted, and no mined inclusion is claimed.
use super::*;
use crate::authority::{AttemptPhase, PaymentDetail, PaymentState, TransportOutcome};
use std::net::TcpListener;

struct Stored {
    runtime: Runtime,
    peer: TcpListener,
    _scratch: pc::Scratch,
}

fn payment(state: &State) -> &PaymentDetail {
    state
        .authority
        .operations
        .iter()
        .find_map(|operation| match &operation.detail {
            crate::authority::OperationDetail::Payment(payment)
                if operation.operation_id == pc::OP =>
            {
                Some(payment)
            }
            _ => None,
        })
        .unwrap()
}

fn stored(profile: Profile, phase: &str, shorter: bool) -> (Stored, State) {
    let (scratch, full) = pc::directory(profile, false);
    let root = scratch.0.join("w");
    let header = Header {
        profile,
        wallet_id: WALLET,
        recovery_generation: RECOVERY,
        salt: std::array::from_fn(|i| i as u8),
        nonce: [0xf4; 24],
        sequence: 61,
        kind: Kind::Snapshot,
        plaintext_schema: 3,
    };
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
        "tests/fixtures/confirmation-{}-confirmed-pending-{phase}-plaintext-v1.json",
        pc::name(profile),
    ));
    let plain = fs::read(path).unwrap();
    let plain = plain.strip_suffix(b"\n").unwrap_or(&plain);
    let input = State::decode(plain, &header).unwrap();
    let mut envelope = header.encode(plain.len()).unwrap().to_vec();
    envelope.extend(
        crate::chacha20poly1305::seal(&envelope_key(&header), &header.nonce, &envelope, plain)
            .unwrap(),
    );
    fs::write(root.join("wallet.oliv"), envelope).unwrap();

    let headers = if shorter {
        // These are actual validated historical headers. Omitting the old tip
        // is deliberately NOT a competing-branch rollback premise: reconcile
        // must refuse MissingHeader before startup publishes anything.
        let (context, descendants) = if profile == Profile::Mainnet {
            (
                include_str!("../../../../../tests/fixtures/mainnet-970882-970892.headers.hex"),
                include_str!("../../../../../tests/fixtures/mainnet-970893-970900.hex"),
            )
        } else {
            (
                include_str!("../../../../../tests/fixtures/chipnet-325617-325627.headers.hex"),
                include_str!("../../../../../tests/fixtures/chipnet-325628-325635.headers.hex"),
            )
        };
        let context: Vec<[u8; 80]> = context
            .lines()
            .map(|line| pc::bytes(line).try_into().unwrap())
            .collect();
        let descendants: Vec<[u8; 80]> = descendants
            .lines()
            .map(|line| pc::bytes(line).try_into().unwrap())
            .collect();
        let mut selected =
            ChainStore::create(&scratch.0.join("prefix"), profile, &context).unwrap();
        selected
            .replay_batch(&descendants[..descendants.len() - 1])
            .unwrap();
        selected
    } else {
        full
    };
    let peer = TcpListener::bind("127.0.0.1:0").unwrap();
    peer.set_nonblocking(true).unwrap();
    let runtime = Runtime::open(Config {
        profile,
        state_dir: root,
        peer: peer.local_addr().unwrap(),
        headers: Some(headers),
    })
    .unwrap();
    (
        Stored {
            runtime,
            peer,
            _scratch: scratch,
        },
        input,
    )
}

fn unlock_request() -> Request {
    rrequest(Command::Unlock(
        wire::UnlockMaterial::from_raw(PASS.to_vec()).unwrap(),
    ))
}

#[test]
fn supported_confirmation_survives_actual_actor_startup_without_relay_or_spend_authority() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        for phase in ["admitted", "handedoff"] {
            let (mut f, input) = stored(profile, phase, false);
            let initial = payment(&input).clone();
            let a = &mut f.runtime.authority;
            let owner = owner_session(a, None);
            let mut entropy = FixtureEntropy::new();
            let (reply, recipe) = ok(a.dispatch_with(&owner, unlock_request(), None, &mut entropy));
            assert_eq!(text(&data(&reply), "process_state"), "unlocked");
            ok(a.check_reply_time_with(&owner, &recipe, None, &mut entropy));
            let current = saved(a);
            let actual = payment(&current);
            assert_eq!(actual.state, PaymentState::Confirmed);
            assert_eq!(actual.resolution_history, initial.resolution_history);
            assert_eq!(actual.signed, initial.signed);
            assert_eq!(actual.attempts.len(), initial.attempts.len());
            assert_eq!(
                actual.attempts[0].attempt_id,
                initial.attempts[0].attempt_id
            );
            assert_eq!(actual.attempts[0].phase, AttemptPhase::Ended);
            assert_eq!(
                actual.attempts[0].transport_outcome,
                TransportOutcome::Unknown
            );
            assert!(!actual.liability_held());
            assert!(actual.ordinary_eligibility_retired());
            assert_eq!(actual.next_ordinary_relay_at_utc().unwrap(), None);
            assert_eq!(current.restriction_revision, input.restriction_revision);
            assert!(!a.wallet.scan_view().unwrap().spend_ready);

            let owner = owner_session(a, None);
            let (read, _) = ok(a.dispatch_with(
                &owner,
                rrequest(Command::Read(ReadRequest::GetOperation {
                    wallet_id: WALLET,
                    selector: OperationSelector::ById(pc::OP),
                })),
                None,
                &mut entropy,
            ));
            assert_eq!(text(field(&data(&read), "operation"), "state"), "confirmed");
            assert!(!a.relay_step(true).unwrap());
            assert!(a.relay.is_none());
            assert!(a.drained());
            assert_eq!(
                f.peer.accept().unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        }
    }
}

#[test]
fn actor_supplies_known_chain_before_any_pending_startup_publication() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let (mut f, _) = stored(profile, "admitted", true);
        let a = &mut f.runtime.authority;
        let before = fs::read(a.spool.join("wallet.oliv")).unwrap();
        let owner = owner_session(a, None);
        assert!(
            a.dispatch_with(&owner, unlock_request(), None, &mut FixtureEntropy::new())
                .is_err()
        );
        assert_eq!(fs::read(a.spool.join("wallet.oliv")).unwrap(), before);
        assert!(a.wallet.is_locked());
        assert_eq!(a.phase(), ProcessState::Locked);
        assert!(a.relay.is_none());
        assert!(a.drained());
        assert_eq!(
            f.peer.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
}

#[test]
fn changed_actual_header_source_prevents_actor_unlock_and_normalization() {
    let (mut f, _) = stored(Profile::Mainnet, "handedoff", false);
    let a = &mut f.runtime.authority;
    let before = fs::read(a.spool.join("wallet.oliv")).unwrap();
    let owner = owner_session(a, None);
    fs::write(
        f._scratch.0.join("headers"),
        b"changed exposed header source",
    )
    .unwrap();
    assert!(
        a.dispatch_with(&owner, unlock_request(), None, &mut FixtureEntropy::new())
            .is_err()
    );
    assert_eq!(fs::read(a.spool.join("wallet.oliv")).unwrap(), before);
    assert!(a.wallet.is_locked());
    assert!(a.failed());
    assert_eq!(a.phase(), ProcessState::Stopping);
    assert!(a.relay.is_none());
    assert!(a.drained());
}

//! Exact authority kernels over permanently exposed independent fixtures.
//! These accepted clock samples are private production-boundary witnesses,
//! not real-host timing, credential entropy or funded custody qualification.
use super::*;
use crate::test_fixture::archived_wallet::{decrypt_snapshot, seal_snapshot};
mod enable;
mod export_recovery;
mod payments;
mod policy;
mod rotate_passphrase;
use crate::{
    authority::{BindingResult, EffectTag, IntegrationStatus},
    custody::{Header, Kind},
    json::{self, Limits, Value},
    local_protocol::{self as wire, WireChallenge},
    runtime::{
        Connection, Runtime,
        conformance::{
            Peer, Scratch, array, authenticated, bytes, field, fixture_runtime, proof, text, unlock,
        },
    },
    wallet::{Enrollment, ReceiveRequest, Revocation, Rotation, SynchronizeRequest},
    wallet_state::State,
};
use std::{
    fs, io,
    os::unix::fs::MetadataExt,
    time::{Duration, Instant},
};

const PASS: &[u8] = b"olivine synthetic passphrase";
const WALLET: [u8; 16] = [
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
];
const ACCOUNT: [u8; 16] = [
    0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
];
const RECOVERY: [u8; 16] = [
    0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f,
];
const FINAL_TIME: &str = include_str!("../../../tests/fixtures/runtime-final-time-v1.tsv");

struct FixtureEntropy {
    id: u8,
    key: u8,
    nonce: u8,
}
impl FixtureEntropy {
    fn counters(&self) -> (u8, u8, u8) {
        (self.id, self.key, self.nonce)
    }

    fn new() -> Self {
        Self {
            id: 0x33,
            key: 0x44,
            nonce: 0xa0,
        }
    }
}
impl Entropy for FixtureEntropy {
    fn fill(&mut self, out: &mut [u8]) -> io::Result<()> {
        let counter = match out.len() {
            16 => &mut self.id,
            32 => &mut self.key,
            24 => &mut self.nonce,
            _ => panic!("unexpected fixed fixture entropy width"),
        };
        out.fill(*counter);
        *counter = counter.checked_add(1).unwrap();
        Ok(())
    }
}
#[track_caller]
fn ok<T>(value: BoundaryResult<T>) -> T {
    match value {
        Ok(value) => value,
        Err(_) => panic!("authority refused independent positive case"),
    }
}
fn rows(source: &str) -> impl Iterator<Item = Vec<&str>> {
    source
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .skip(1)
        .map(|line| line.split('\t').collect())
}
fn network(profile: Profile) -> &'static str {
    if profile == Profile::Mainnet {
        "1"
    } else {
        "2"
    }
}
fn base(profile: Profile) -> u64 {
    rows(FINAL_TIME)
        .find(|row| row[1] == network(profile))
        .unwrap()[3]
        .parse()
        .unwrap()
}
fn request(command: Command) -> Request {
    Request {
        id: CorrelationId::new("kernel").unwrap(),
        command,
    }
}
impl Authority {
    #[track_caller]
    fn kernel_reply(
        &mut self,
        actor: &Session,
        command: Command,
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
    ) -> (Frame, ReplyRecipe) {
        ok(self.dispatch_with(actor, request(command), sample, entropy))
    }
}

fn data(frame: &Frame) -> Value {
    let value = json::parse(frame.as_bytes(), Limits::WIRE).unwrap();
    field(&value, "result").clone()
}
fn error(frame: &Frame) -> RefusalCode {
    wire::decode_reply(frame.as_bytes())
        .unwrap()
        .error()
        .unwrap()
        .code
}
#[track_caller]
fn dispatch_queued_owner_effect(runtime: &mut Runtime) -> Connection {
    let until = Instant::now() + Duration::from_secs(3);
    let index = loop {
        for connection in runtime.connections.iter_mut().flatten() {
            connection.poll_input(&mut runtime.authority).unwrap();
        }
        if let Some(index) = runtime
            .connections
            .iter()
            .position(|slot| slot.as_ref().is_some_and(|c| c.has_command()))
        {
            break index;
        }
        assert!(Instant::now() < until, "owner request was not queued");
        std::thread::sleep(Duration::from_millis(1));
    };
    let mut connection = runtime.connections[index].take().unwrap();
    assert!(!connection.is_safety());
    assert!(!connection.dispatch(&mut runtime.authority).unwrap());
    connection
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum ReplyCut {
    ClockBeforeReply,
    ClockAfterPrefix,
    SourceChanged,
}

impl ReplyCut {
    const CASES: [Self; 3] = [
        Self::ClockBeforeReply,
        Self::ClockAfterPrefix,
        Self::SourceChanged,
    ];

    #[track_caller]
    fn check(
        self,
        authority: &mut Authority,
        scratch: &Scratch,
        mut connection: Connection,
        mut peer: Peer,
        frozen_replies: &[u8],
    ) {
        use std::io::Read;

        if self != Self::ClockBeforeReply {
            // FramedStream's first actual write is the four-byte prefix alone.
            assert!(connection.poll_output(authority).unwrap());
            assert!(!connection.is_closed());
        }
        if self == Self::SourceChanged {
            fs::write(scratch.path("w/owner.bootstrap"), [0x77; 32]).unwrap();
            assert!(connection.poll_output(authority).is_err());
            assert!(authority.failed());
        } else {
            let floor = authority.wallet.effect_floor().unwrap();
            authority.clock = Some(
                ClockMonitor::start_at(
                    floor,
                    Some(Duration::from_secs(u64::MAX / 4)),
                    Instant::now(),
                )
                .unwrap(),
            );
            assert!(connection.poll_output(authority).unwrap());
            assert!(connection.is_closed());
        }
        drop(connection);
        peer.socket.set_nonblocking(false).unwrap();
        let mut received = Vec::new();
        peer.socket.read_to_end(&mut received).unwrap();
        if self == Self::ClockBeforeReply {
            assert!(received.is_empty());
        } else {
            // Only the prefix comes from the independent command-specific reply.
            let replies = json::parse(frozen_replies, Limits::SNAPSHOT).unwrap();
            let row = &array(field(&replies, "cases"))[0];
            assert_eq!(received, bytes(text(row, "frame_hex"))[..4]);
        }
    }
}

fn protected_effect_sample(a: &Authority, utc: u64) -> Sample {
    let (mut monitor, instant) = clock(a, utc);
    sample(&mut monitor, a, utc, instant, 0)
}

fn below_floor(floor: u64) -> Sample {
    let instant = Instant::now();
    let utc = Some(Duration::from_secs(floor - 1));
    let mut monitor = ClockMonitor::start_at(0, utc, instant).unwrap();
    monitor.sample_at(0, utc, instant).unwrap()
}

fn refused_without_command(recipe: &ReplyRecipe) {
    assert!(matches!(
        recipe.kind,
        ReplyKind::Refused { command: None, .. }
    ));
}

#[track_caller]
fn assert_owner_denial_matrix(
    authority: &mut Authority,
    owner: &Session,
    locked_owner: &Session,
    accepted: &Sample,
    floor: u64,
    entropy: &mut FixtureEntropy,
    command: impl Fn() -> Command,
) {
    struct NoEntropy;

    impl Entropy for NoEntropy {
        fn fill(&mut self, _: &mut [u8]) -> io::Result<()> {
            Err(io::Error::other("test entropy unavailable"))
        }
    }

    let used = entropy.counters();
    for time in [None, Some(below_floor(floor))] {
        let (frame, recipe) = authority.kernel_reply(owner, command(), time.as_ref(), entropy);
        assert_eq!(error(&frame), RefusalCode::ClockUncertain);
        refused_without_command(&recipe);
    }
    assert_eq!(
        entropy.counters(),
        used,
        "bad time is rejected before entropy/KDF"
    );
    let (frame, recipe) =
        ok(authority.dispatch_with(owner, request(command()), Some(accepted), &mut NoEntropy));
    assert_eq!(error(&frame), RefusalCode::EntropyUnavailable);
    refused_without_command(&recipe);
    assert!(
        authority
            .dispatch_with(locked_owner, request(command()), Some(accepted), entropy)
            .is_err()
    );
}

fn deny_integration_effect(
    authority: &mut Authority,
    entropy: &mut FixtureEntropy,
    command: impl FnOnce() -> Command,
) -> Vec<u8> {
    let accepted = protected_effect_sample(authority, base(Profile::Mainnet));
    let integration = agent_session(authority, &accepted);
    let before = fs::read(authority.spool.join("wallet.oliv")).unwrap();
    let (_, recipe) = authority.kernel_reply(&integration, command(), Some(&accepted), entropy);
    refused_without_command(&recipe);
    before
}

fn frontiers_reference() -> Value {
    json::parse(
        include_bytes!("../../../tests/fixtures/runtime-owner-frontiers-v1.json"),
        Limits::WIRE,
    )
    .unwrap()
}
fn frontiers_payload<'a>(reference: &'a Value, cases: &str, id: &str) -> &'a [u8] {
    let row = array(field(reference, cases))
        .iter()
        .find(|row| text(row, "id") == id)
        .unwrap();
    text(row, "payload_utf8").as_bytes()
}
fn session(
    authority: &mut Authority,
    sample: Option<&Sample>,
    principal: [u8; 16],
    generation: u64,
    key: [u8; 32],
) -> Session {
    let role = if principal == [0; 16] {
        AuthRole::Owner
    } else {
        AuthRole::Integration
    };
    let attempt = ok(authority.begin_auth(role));
    let mut entropy = FixtureEntropy {
        id: 0x71,
        key: 0x91,
        nonce: 0xc1,
    };
    let pending = ok(authority.challenge_with(
        attempt,
        Hello {
            principal_id: principal,
            credential_generation: generation,
            client_nonce: [0x65; 32],
        },
        sample,
        &mut entropy,
    ));
    let challenge = WireChallenge::from(pending.challenge());
    assert_eq!(
        challenge.server_proof,
        proof(&challenge, &principal, &key, b"server\0")
    );
    let answer = proof(&challenge, &principal, &key, b"client\0");
    ok(authority.authenticate_with(pending, answer, sample, &mut entropy))
}
fn owner_session(authority: &mut Authority, sample: Option<&Sample>) -> Session {
    session(
        authority,
        sample,
        [0; 16],
        1,
        std::array::from_fn(|i| 0x60 + i as u8),
    )
}
fn agent_session(authority: &mut Authority, sample: &Sample) -> Session {
    session(
        authority,
        Some(sample),
        [0x11; 16],
        2,
        std::array::from_fn(|i| 0xe0 + i as u8),
    )
}
fn unlocked(scratch: &Scratch, profile: Profile) -> Runtime {
    unlock_existing(fixture_runtime(scratch, profile, true))
}
fn unlock_existing(mut runtime: Runtime) -> Runtime {
    let locked_owner = owner_session(&mut runtime.authority, None);
    let (frame, recipe) = runtime.authority.kernel_reply(
        &locked_owner,
        Command::Unlock(wire::UnlockMaterial::from_raw(PASS.to_vec()).unwrap()),
        None,
        &mut FixtureEntropy::new(),
    );
    assert_eq!(text(&data(&frame), "process_state"), "unlocked");
    assert!(recipe.retires_connection() && recipe.retires_others());
    assert_eq!(runtime.authority.phase(), ProcessState::Unlocked);
    runtime
}
fn clock(authority: &Authority, utc: u64) -> (ClockMonitor, Instant) {
    let instant = Instant::now();
    (
        ClockMonitor::start_at(
            authority.wallet.effect_floor().unwrap(),
            Some(Duration::from_secs(utc)),
            instant,
        )
        .unwrap(),
        instant,
    )
}
fn sample(
    clock: &mut ClockMonitor,
    authority: &Authority,
    base: u64,
    instant: Instant,
    ns: u64,
) -> Sample {
    clock
        .sample_at(
            authority.wallet.effect_floor().unwrap(),
            Some(Duration::from_secs(base) + Duration::from_nanos(ns)),
            instant + Duration::from_nanos(ns),
        )
        .unwrap()
}

/// One accepted-time origin for a conformance scenario. Each sample still
/// checks the current durable effect floor at the caller's exact offset.
struct AcceptedClock {
    monitor: ClockMonitor,
    instant: Instant,
    utc: u64,
}

impl AcceptedClock {
    fn new(authority: &Authority, utc: u64) -> Self {
        let (monitor, instant) = clock(authority, utc);
        Self {
            monitor,
            instant,
            utc,
        }
    }

    fn at(&mut self, authority: &Authority, ns: u64) -> Sample {
        sample(&mut self.monitor, authority, self.utc, self.instant, ns)
    }
}

fn saved(authority: &Authority) -> State {
    let envelope = fs::read(authority.spool.join("wallet.oliv")).unwrap();
    decode_saved(authority.profile(), &envelope)
}
fn decode_saved(profile: Profile, envelope: &[u8]) -> State {
    let (header, plaintext) = decrypt_snapshot(profile, envelope);
    State::decode(&plaintext, &header).unwrap()
}
fn enroll(
    authority: &mut Authority,
    owner: &Session,
    sample: &Sample,
    entropy: &mut FixtureEntropy,
    key: u8,
    expiry: Option<u64>,
) -> (CredentialIssue, ReplyRecipe) {
    let (frame, recipe) = ok(authority.dispatch_with(
        owner,
        request(Command::EnrollIntegration(Enrollment {
            wallet_id: WALLET,
            account_id: ACCOUNT,
            profile: authority.profile(),
            request_key: [key; 32],
            capabilities: 63,
            expires_at: expiry,
        })),
        Some(sample),
        entropy,
    ));
    (
        wire::decode_reply(frame.as_bytes())
            .unwrap()
            .into_credential_issue()
            .unwrap(),
        recipe,
    )
}
fn assert_issue_receipt(state: &State, request_byte: u8) {
    let binding = state
        .authority
        .find_binding(&[0; 16], EffectTag::EnrollIntegration, &[request_byte; 32])
        .unwrap();
    assert!(matches!(
        binding.result,
        BindingResult::CredentialIssued {
            delivery_consumed: true,
            ..
        }
    ));
}

fn field_mut<'a>(value: &'a mut Value, name: &str) -> &'a mut Value {
    let Value::Object(fields) = value else {
        panic!("fixture object")
    };
    &mut fields.iter_mut().find(|(key, _)| key == name).unwrap().1
}
fn with_historical_refusals(scratch: &Scratch, profile: Profile) -> Runtime {
    // Rewrap independent literal records before any active wallet exists.
    // Qualified AEAD supplies a storage container, never a logical oracle.
    let mut original = fixture_runtime(scratch, profile, true);
    let headers = original.authority.headers.take();
    drop(original);
    let source = if profile == Profile::Mainnet {
        include_bytes!("../../../tests/fixtures/reads-mainnet-complete-plaintext-v1.json")
            .as_slice()
    } else {
        include_bytes!("../../../tests/fixtures/reads-chipnet-complete-plaintext-v1.json")
            .as_slice()
    };
    let mut plaintext = json::parse(source, Limits::SNAPSHOT).unwrap();
    let Value::Array(bindings) = field_mut(&mut plaintext, "request_bindings") else {
        panic!("bindings")
    };
    for row in rows(include_str!(
        "../../../tests/fixtures/authority-refused-results-v1.tsv"
    ))
    .filter(|row| row[1] == network(profile))
    {
        let binding = json::parse(row[2].as_bytes(), Limits::SNAPSHOT).unwrap();
        if text(&binding, "effect_tag").parse::<u16>().unwrap() >= 32772 {
            bindings.push(binding);
        }
    }
    // This independently fixed old refusal remains a tombstone when the
    // setter becomes implemented; no current policy transition is executed.
    let policy = json::parse(
        include_bytes!("../../../tests/fixtures/policy-transcripts-v1.json"),
        Limits::SNAPSHOT,
    )
    .unwrap();
    let Value::Array(controls) = field(&policy, "retained_and_unsupported_controls") else {
        panic!("policy controls")
    };
    let prefix = if profile == Profile::Mainnet {
        "mainnet"
    } else {
        "chipnet"
    };
    let legacy = controls
        .iter()
        .find(|row| text(row, "id") == format!("{prefix}/old-unsupported-setter"))
        .unwrap();
    bindings.push(field(legacy, "record").clone());
    bindings.sort_by(|left, right| {
        (
            text(left, "principal_id"),
            text(left, "effect_tag").parse::<u16>().unwrap(),
            text(left, "request_key"),
        )
            .cmp(&(
                text(right, "principal_id"),
                text(right, "effect_tag").parse::<u16>().unwrap(),
                text(right, "request_key"),
            ))
    });
    let plaintext = json::encode(&plaintext, Limits::SNAPSHOT).unwrap();
    let path = scratch.path("w").join("wallet.oliv");
    let mut header = Header::parse(&fs::read(&path).unwrap(), profile, Kind::Snapshot).unwrap();
    header.nonce = [0xf0; 24];
    fs::write(path, seal_snapshot(&header, &plaintext)).unwrap();
    unlock_existing(
        Runtime::open(Config {
            profile,
            state_dir: scratch.path("w"),
            peer: scratch.1.local_addr().unwrap(),
            headers,
        })
        .unwrap(),
    )
}

#[test]
fn unsupported_intentions_bind_once_and_historical_receipts_precede_new_checks() {
    use wire::{
        ApprovalRequest, EnableRequest, OperationRequest, OwnerRelayRequest, PaymentPolicy,
        PolicyRequest, PrepareRequest,
    };
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let scratch = Scratch::new();
        let mut runtime = with_historical_refusals(&scratch, profile);
        let a = &mut runtime.authority;
        let (mut monitor, instant) = clock(a, base(profile));
        let accepted = sample(&mut monitor, a, base(profile), instant, 0);
        let owner = owner_session(a, Some(&accepted));
        let agent = agent_session(a, &accepted);
        let mut entropy = FixtureEntropy::new();
        let original = saved(a);
        let script: [u8; 25] = bytes(
            rows(include_str!(
                "../../../tests/fixtures/credential-receive-paths-v1.tsv"
            ))
            .find(|r| r[0] == network(profile) && r[1] == "3")
            .unwrap()[3],
        )
        .try_into()
        .unwrap();
        let prepare = PrepareRequest {
            wallet_id: WALLET,
            account_id: ACCOUNT,
            profile,
            request_key: [0xa1; 32],
            recipient_script: script,
            amount_sat: 1000,
            limits: Default::default(),
        };
        for (command, expected) in [
            (
                Command::PreparePayment(prepare),
                RefusalCode::UnsupportedData,
            ),
            (
                Command::PreparePayment(prepare),
                RefusalCode::UnsupportedData,
            ),
            (
                Command::PreparePayment(PrepareRequest {
                    amount_sat: 1001,
                    ..prepare
                }),
                RefusalCode::RequestConflict,
            ),
            (
                Command::SetPaymentPolicy(PolicyRequest {
                    wallet_id: WALLET,
                    request_key: policy::legacy_key(),
                    expected_policy_revision: 1,
                    policy: PaymentPolicy::ApprovalRequired,
                }),
                RefusalCode::UnsupportedData,
            ),
            (
                Command::EnableWallet(EnableRequest {
                    wallet_id: WALLET,
                    request_key: [0xa3; 32],
                    expected_recovery_generation: RECOVERY,
                    expected_state_commitment: [0xab; 32],
                }),
                RefusalCode::StaleState,
            ),
        ] {
            let (frame, _) = a.kernel_reply(&owner, command, Some(&accepted), &mut entropy);
            assert_eq!(error(&frame), expected);
        }
        let after = saved(a);
        assert_eq!(
            after.authority.request_bindings.len(),
            original.authority.request_bindings.len() + 2
        );
        assert_eq!(
            after.authority.operations.len(),
            original.authority.operations.len()
        );
        assert_eq!(after.allocations.len(), original.allocations.len());
        assert_eq!(after.scan, original.scan);
        for tag in [
            EffectTag::Prepare,
            EffectTag::SetPaymentPolicy,
            EffectTag::EnableWallet,
        ] {
            let key = match tag {
                EffectTag::Prepare => [0xa1; 32],
                EffectTag::SetPaymentPolicy => policy::legacy_key(),
                _ => [0xa3; 32],
            };
            assert!(matches!(
                after
                    .authority
                    .find_binding(&[0; 16], tag, &key)
                    .unwrap()
                    .result,
                BindingResult::Refused {
                    code
                } if code == if tag == EffectTag::EnableWallet {
                    RefusalCode::StaleState
                } else {
                    RefusalCode::UnsupportedData
                }
            ));
        }
        let sequence = after.sequence;
        // Current capability/context checks come before any retained lookup.
        let (denied, _) = a.kernel_reply(
            &agent,
            Command::PreparePayment(prepare),
            Some(&accepted),
            &mut entropy,
        );
        assert_eq!(error(&denied), RefusalCode::Unavailable);
        let (denied, _) = a.kernel_reply(
            &agent,
            Command::EnableWallet(EnableRequest {
                wallet_id: WALLET,
                request_key: [0xa3; 32],
                expected_recovery_generation: RECOVERY,
                expected_state_commitment: [0xab; 32],
            }),
            Some(&accepted),
            &mut entropy,
        );
        assert_eq!(error(&denied), RefusalCode::Unavailable);
        for wrong_scope in [
            PrepareRequest {
                wallet_id: [0xab; 16],
                ..prepare
            },
            PrepareRequest {
                account_id: [0xab; 16],
                ..prepare
            },
            PrepareRequest {
                profile: if profile == Profile::Mainnet {
                    Profile::Chipnet
                } else {
                    Profile::Mainnet
                },
                ..prepare
            },
        ] {
            let (denied, _) = a.kernel_reply(
                &owner,
                Command::PreparePayment(wrong_scope),
                Some(&accepted),
                &mut entropy,
            );
            assert_eq!(
                error(&denied),
                RefusalCode::Unavailable,
                "foreign scope cannot probe a retained intention"
            );
        }
        let (clock_denied, _) = a.kernel_reply(
            &owner,
            Command::PreparePayment(PrepareRequest {
                request_key: [0xb3; 32],
                ..prepare
            }),
            None,
            &mut entropy,
        );
        assert_eq!(error(&clock_denied), RefusalCode::ClockUncertain);
        assert_eq!(a.wallet.info().unwrap().sequence, sequence);
        let (version_denied, _) = a.kernel_reply(
            &owner,
            Command::SetPaymentPolicy(PolicyRequest {
                wallet_id: WALLET,
                request_key: [0xb4; 32],
                expected_policy_revision: 9,
                policy: PaymentPolicy::ApprovalRequired,
            }),
            Some(&accepted),
            &mut entropy,
        );
        assert_eq!(error(&version_denied), RefusalCode::StaleState);
        assert!(matches!(
            saved(a)
                .authority
                .find_binding(&[0; 16], EffectTag::SetPaymentPolicy, &[0xb4; 32],)
                .unwrap()
                .result,
            BindingResult::Refused {
                code: RefusalCode::StaleState
            }
        ));
        let sequence = a.wallet.info().unwrap().sequence;
        assert_eq!(sequence, after.sequence + 1);
        let operation = OperationRequest {
            wallet_id: WALLET,
            request_key: [0xb0; 32],
            operation_id: std::array::from_fn(|i| 0x70 + i as u8),
        };
        let approval = ApprovalRequest {
            wallet_id: WALLET,
            request_key: [0xb1; 32],
            operation_id: operation.operation_id,
            preview_digest: [0xab; 32],
            expected_policy_revision: 1,
            expected_recovery_generation: RECOVERY,
        };
        for command in [
            Command::SubmitPayment(operation),
            Command::CancelOperation(operation),
            Command::ApprovePayment(approval),
            Command::RejectPayment(approval),
            Command::AuthorizePaymentRelay(OwnerRelayRequest {
                wallet_id: WALLET,
                request_key: [0xb2; 32],
                operation_id: operation.operation_id,
                transaction_digest: [0xab; 32],
                expected_policy_revision: 1,
                expected_recovery_generation: RECOVERY,
                expected_account_restriction_revision: 0,
            }),
        ] {
            let (denied, _) = a.kernel_reply(&owner, command, Some(&accepted), &mut entropy);
            assert_eq!(
                error(&denied),
                RefusalCode::Unavailable,
                "a known receive operation is not a payment target"
            );
        }
        assert_eq!(a.wallet.info().unwrap().sequence, sequence);
        for row in rows(include_str!(
            "../../../tests/fixtures/authority-refused-results-v1.tsv"
        ))
        .filter(|r| r[1] == network(profile))
        {
            let binding = json::parse(row[2].as_bytes(), Limits::SNAPSHOT).unwrap();
            let tag: u16 = text(&binding, "effect_tag").parse().unwrap();
            if tag < 32772 {
                continue;
            }
            let request_key = bytes(text(&binding, "request_key")).try_into().unwrap();
            // Independently fixed old version9 and unknown40..4f operation
            // deliberately fail NEW validation, but cannot replace a receipt.
            let operation_id = std::array::from_fn(|i| 0x40 + i as u8);
            let command = match tag {
                32772 => Command::SetPaymentPolicy(PolicyRequest {
                    wallet_id: WALLET,
                    request_key,
                    expected_policy_revision: 9,
                    policy: PaymentPolicy::ApprovalRequired,
                }),
                32773 | 32774 => {
                    let payload = ApprovalRequest {
                        wallet_id: WALLET,
                        request_key,
                        operation_id,
                        preview_digest: std::array::from_fn(|i| 0xd0 + i as u8),
                        expected_policy_revision: 9,
                        expected_recovery_generation: RECOVERY,
                    };
                    if tag == 32773 {
                        Command::ApprovePayment(payload)
                    } else {
                        Command::RejectPayment(payload)
                    }
                }
                32775 => Command::EnableWallet(EnableRequest {
                    wallet_id: WALLET,
                    request_key,
                    expected_recovery_generation: RECOVERY,
                    expected_state_commitment: std::array::from_fn(|i| 0xe0 + i as u8),
                }),
                32776 => Command::AuthorizePaymentRelay(OwnerRelayRequest {
                    wallet_id: WALLET,
                    request_key,
                    operation_id,
                    transaction_digest: std::array::from_fn(|i| 0xc0 + i as u8),
                    expected_policy_revision: 9,
                    expected_recovery_generation: RECOVERY,
                    expected_account_restriction_revision: 11,
                }),
                _ => unreachable!(),
            };
            let normalized = command.normalized().unwrap().unwrap();
            assert_eq!(
                normalized.payload(),
                bytes(text(&binding, "canonical_payload_hex"))
            );
            let (retained, _) = a.kernel_reply(&owner, command, Some(&accepted), &mut entropy);
            assert_eq!(
                error(&retained),
                RefusalCode::AuthorizationInvalidated,
                "{}",
                row[0]
            );
            if tag == 32772 {
                let (changed, _) = a.kernel_reply(
                    &owner,
                    Command::SetPaymentPolicy(PolicyRequest {
                        wallet_id: WALLET,
                        request_key,
                        expected_policy_revision: 10,
                        policy: PaymentPolicy::ApprovalRequired,
                    }),
                    Some(&accepted),
                    &mut entropy,
                );
                assert_eq!(
                    error(&changed),
                    RefusalCode::RequestConflict,
                    "changed historical payload conflicts before new-version validation"
                );
            }
        }
        assert_eq!(
            a.wallet.info().unwrap().sequence,
            sequence,
            "historical receipt replay publishes nothing"
        );
    }
}

#[test]
fn quiet_background_checks_same_inode_changes_when_due() {
    for unlocked_phase in [false, true] {
        let scratch = Scratch::new();
        let mut runtime = crate::runtime::conformance::fixture_runtime_for_peer(
            &scratch,
            Profile::Mainnet,
            true,
            "127.0.0.1:0".parse().unwrap(),
        );
        if unlocked_phase {
            runtime = unlock_existing(runtime);
        }
        let authority = &mut runtime.authority;
        let phase = authority.phase();
        let wallet_path = scratch.path("w/wallet.oliv");
        let wallet_before = fs::read(&wallet_path).unwrap();
        let headers_path = scratch.path("headers");
        let inode = fs::metadata(&headers_path).unwrap().ino();
        let mut changed = fs::read(&headers_path).unwrap();
        changed[0] ^= 1;
        fs::write(&headers_path, &changed).unwrap();
        assert_eq!(fs::metadata(&headers_path).unwrap().ino(), inode);

        authority.next_idle_source_check = Instant::now() + Duration::from_secs(60);
        assert_eq!(authority.background_step(true), Ok(false));
        assert_eq!(authority.phase(), phase);
        authority.next_idle_source_check = Instant::now();
        assert_eq!(authority.background_step(true), Err(Error));
        assert!(authority.failed());
        assert!(authority.wallet.is_locked());
        assert!(authority.drained());
        assert_eq!(fs::read(wallet_path).unwrap(), wallet_before);
        assert_eq!(fs::read(headers_path).unwrap(), changed);
    }
}

#[test]
fn invalid_clock_and_queued_sync_check_sources_inside_idle_interval() {
    for queue_sync in [false, true] {
        let scratch = Scratch::new();
        let profile = Profile::Mainnet;
        let mut runtime = unlocked(&scratch, profile);
        let authority = &mut runtime.authority;
        let accepted = authority.sample().unwrap();
        if queue_sync {
            let owner = owner_session(authority, Some(&accepted));
            let (queued, _) = authority.kernel_reply(
                &owner,
                Command::Synchronize(SynchronizeRequest {
                    wallet_id: WALLET,
                    account_id: ACCOUNT,
                    profile,
                    request_key: [0xdd; 32],
                }),
                Some(&accepted),
                &mut FixtureEntropy::new(),
            );
            assert_eq!(text(field(&data(&queued), "operation"), "state"), "queued");
        } else {
            authority.clock = Some(
                ClockMonitor::start_at(
                    authority.wallet.effect_floor().unwrap(),
                    Some(Duration::from_secs(accepted.utc())),
                    Instant::now() + Duration::from_secs(60),
                )
                .unwrap(),
            );
        }

        let wallet_path = scratch.path("w/wallet.oliv");
        let wallet_before = fs::read(&wallet_path).unwrap();
        fs::write(scratch.path("w/owner.bootstrap"), [0x77; 32]).unwrap();
        authority.next_idle_source_check = Instant::now() + Duration::from_secs(60);
        assert_eq!(authority.background_step(true), Err(Error));
        assert!(authority.failed());
        assert!(authority.drained());
        assert_eq!(fs::read(wallet_path).unwrap(), wallet_before);
    }
}

#[test]
fn valid_bootstrap_replacement_while_locked_is_fatal_without_wallet_publication() {
    let scratch = Scratch::new();
    let mut runtime = fixture_runtime(&scratch, Profile::Mainnet, true);
    let snapshot = fs::read(scratch.path("w").join("wallet.oliv")).unwrap();
    fs::write(scratch.path("w").join("owner.bootstrap"), [0x77; 32]).unwrap();
    runtime.authority.next_idle_source_check = Instant::now() + Duration::from_secs(60);
    assert!(matches!(
        runtime.authority.begin_auth(AuthRole::Owner),
        Err(BoundaryError::Fatal(_))
    ));
    assert!(runtime.authority.failed());
    assert_eq!(runtime.authority.phase(), ProcessState::Stopping);
    assert!(runtime.authority.wallet.is_locked());
    assert_eq!(
        fs::read(scratch.path("w").join("wallet.oliv")).unwrap(),
        snapshot
    );
}

#[test]
fn allocation_frontiers_wire_requires_unlocked_owner_and_matching_wallet() {
    let profile = Profile::Mainnet;
    let scratch = Scratch::new();
    let mut runtime = fixture_runtime(&scratch, profile, true);
    let reference = frontiers_reference();
    let valid = frontiers_payload(&reference, "wire_request_cases", "mainnet-owner");
    let unavailable = text(
        field(field(&reference, "wire_errors"), "unavailable"),
        "payload_utf8",
    )
    .as_bytes();

    let mut locked = authenticated(&mut runtime, &scratch, AuthRole::Owner, false);
    locked.send(valid);
    assert_eq!(locked.receive(&mut runtime), unavailable);
    drop(locked);

    unlock(&mut runtime, &scratch, profile);
    let mut integration = authenticated(&mut runtime, &scratch, AuthRole::Integration, true);
    integration.request("list_wallets", "{}");
    let allowed = integration.receive(&mut runtime);
    assert!(wire::decode_reply(&allowed).unwrap().error().is_none());
    integration.send(valid);
    assert_eq!(integration.receive(&mut runtime), unavailable);

    let mut owner = authenticated(&mut runtime, &scratch, AuthRole::Owner, true);
    owner.send(frontiers_payload(
        &reference,
        "wire_request_cases",
        "mainnet-different-wallet",
    ));
    assert_eq!(owner.receive(&mut runtime), unavailable);
}

#[test]
fn payment_policy_read_is_scoped_to_the_unlocked_owner_and_reports_the_committed_revision() {
    let profile = Profile::Mainnet;
    let scratch = Scratch::new();
    let mut runtime = crate::runtime::conformance::fixture_runtime_for_peer(
        &scratch,
        profile,
        true,
        "127.0.0.1:0".parse().unwrap(),
    );
    let wallet_id = crate::wallet_state::hex(&WALLET);
    let params = format!(r#"{{"wallet_id":"{wallet_id}"}}"#);
    let method = "get_payment_policy";

    let mut locked = authenticated(&mut runtime, &scratch, AuthRole::Owner, false);
    locked.request(method, &params);
    let denial = |body: &[u8]| wire::decode_reply(body).unwrap().error().unwrap().code;
    assert_eq!(
        denial(&locked.receive(&mut runtime)),
        RefusalCode::Unavailable
    );
    drop(locked);

    unlock(&mut runtime, &scratch, profile);
    let mut integration = authenticated(&mut runtime, &scratch, AuthRole::Integration, true);
    integration.request(method, &params);
    assert_eq!(
        denial(&integration.receive(&mut runtime)),
        RefusalCode::Unavailable
    );

    let mut owner = authenticated(&mut runtime, &scratch, AuthRole::Owner, true);
    owner.request(method, &format!(r#"{{"wallet_id":"{}"}}"#, "01".repeat(16)));
    assert_eq!(
        denial(&owner.receive(&mut runtime)),
        RefusalCode::Unavailable
    );

    let snapshot = scratch.path("w/wallet.oliv");
    let before = fs::read(&snapshot).unwrap();
    owner.request(method, &params);
    assert_eq!(
        owner.receive(&mut runtime),
        format!(r#"{{"version":1,"id":"r","result":{{"wallet_id":"{wallet_id}","policy":"autonomous","policy_revision":"1"}}}}"#).as_bytes()
    );
    assert_eq!(fs::read(&snapshot).unwrap(), before);
    owner.request(
        "set_payment_policy",
        &format!(r#"{{"wallet_id":"{wallet_id}","request_key":"{}","expected_policy_revision":"1","policy":"approvalRequired"}}"#, "ec".repeat(32)),
    );
    assert_eq!(
        owner.receive(&mut runtime),
        br#"{"version":1,"id":"r","result":{"target_id":null,"resulting_revision":"2"}}"#
    );
    owner.request(method, &params);
    assert_eq!(
        wire::decode_reply(&owner.receive(&mut runtime))
            .unwrap()
            .into_setup_payment_policy(WALLET)
            .unwrap(),
        (crate::authority::Policy::ApprovalRequired, 2)
    );
}

#[test]
fn all_existing_handlers_use_current_sessions_and_retained_namespace_results() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let scratch = Scratch::new();
        let mut runtime = unlocked(&scratch, profile);
        let a = &mut runtime.authority;
        let mut entropy = FixtureEntropy::new();
        let (mut monitor, instant) = clock(a, base(profile));
        let accepted = sample(&mut monitor, a, base(profile), instant, 0);
        let owner = owner_session(a, Some(&accepted));
        let agent = agent_session(a, &accepted);
        // Seven agent read handlers, including actual retained owner/agent
        // operations and both pages, compare independent full public bytes.
        for row in rows(include_str!(
            "../../../tests/fixtures/runtime-post-startup-v1.tsv"
        ))
        .filter(|row| row[1] == network(profile))
        {
            let command = match row[2] {
                "list_wallets" => ReadRequest::ListWallets,
                "list_accounts" => ReadRequest::ListAccounts { wallet_id: WALLET },
                "get_balance" => ReadRequest::GetBalance {
                    wallet_id: WALLET,
                    account_id: ACCOUNT,
                },
                "get_sync_status" => ReadRequest::GetSyncStatus {
                    wallet_id: WALLET,
                    account_id: ACCOUNT,
                },
                "list_transactions" => ReadRequest::ListTransactions {
                    wallet_id: WALLET,
                    account_id: ACCOUNT,
                    cursor: (!row[4].is_empty()).then(|| row[4].into()),
                },
                "list_utxos" => ReadRequest::ListUtxos {
                    wallet_id: WALLET,
                    account_id: ACCOUNT,
                    cursor: (!row[4].is_empty()).then(|| row[4].into()),
                },
                "get_operation" => ReadRequest::GetOperation {
                    wallet_id: WALLET,
                    selector: OperationSelector::ById(bytes(row[3]).try_into().unwrap()),
                },
                _ => panic!("unrecognized frozen handler"),
            };
            let actor = if row[2] == "get_operation" && row[3].starts_with("81") {
                &owner
            } else {
                &agent
            };
            let (frame, _) =
                a.kernel_reply(actor, Command::Read(command), Some(&accepted), &mut entropy);
            let mut public = wire::decode_reply(frame.as_bytes())
                .unwrap()
                .into_public_json()
                .unwrap();
            public.push(b'\n');
            assert_eq!(public, bytes(row[5]), "{}", row[0]);
        }
        for request_kind in [
            ReadRequest::ListIntegrations { wallet_id: WALLET },
            ReadRequest::GetRecoveryStatus { wallet_id: WALLET },
        ] {
            let (frame, _) = a.kernel_reply(
                &owner,
                Command::Read(request_kind),
                Some(&accepted),
                &mut entropy,
            );
            assert!(
                wire::decode_reply(frame.as_bytes())
                    .unwrap()
                    .error()
                    .is_none()
            );
        }
        let (status, _) = a.kernel_reply(&owner, Command::GetOwnerStatus, None, &mut entropy);
        assert_eq!(text(&data(&status), "process_state"), "unlocked");
        let sequence = a.wallet.info().unwrap().sequence;
        let (issued, old_issue) = enroll(a, &owner, &accepted, &mut entropy, 1, None);
        assert_eq!(issued.integration_id, [0x33; 16]);
        assert_eq!(issued.credential_generation, 1);
        assert_eq!(
            issued.credential_key.as_ref().unwrap().as_bytes(),
            &[0x44; 32]
        );
        assert_eq!(a.wallet.info().unwrap().sequence, sequence + 1);
        let (again, _) = enroll(a, &owner, &accepted, &mut entropy, 1, None);
        assert!(again.credential_key.is_none());
        assert_eq!(again.integration_id, issued.integration_id);
        assert_eq!(a.wallet.info().unwrap().sequence, sequence + 1);
        let rotate = Rotation {
            wallet_id: WALLET,
            integration_id: issued.integration_id,
            expected_credential_generation: 1,
            request_key: [2; 32],
        };
        let (frame, _) = a.kernel_reply(
            &owner,
            Command::RotateIntegration(rotate),
            Some(&accepted),
            &mut entropy,
        );
        let rotated = wire::decode_reply(frame.as_bytes())
            .unwrap()
            .into_credential_issue()
            .unwrap();
        assert_eq!(rotated.credential_generation, 2);
        assert_eq!(
            rotated.credential_key.as_ref().unwrap().as_bytes(),
            &[0x45; 32]
        );
        assert!(
            a.check_reply_time_with(&owner, &old_issue, Some(&accepted), &mut entropy)
                .is_err(),
            "old key cannot be disclosed after rotation"
        );
        let (frame, _) = a.kernel_reply(
            &owner,
            Command::RotateIntegration(rotate),
            None,
            &mut entropy,
        );
        assert!(
            wire::decode_reply(frame.as_bytes())
                .unwrap()
                .into_credential_issue()
                .unwrap()
                .credential_key
                .is_none()
        );
        let mut operations = Vec::new();
        for actor in [&owner, &agent] {
            let (frame, _) = a.kernel_reply(
                actor,
                Command::Receive(ReceiveRequest {
                    wallet_id: WALLET,
                    account_id: ACCOUNT,
                    profile,
                    request_key: [0x51; 32],
                }),
                Some(&accepted),
                &mut entropy,
            );
            let result = data(&frame);
            let operation = field(&result, "operation");
            operations.push(text(operation, "operation_id").to_owned());
            let index = 3 + operations.len() - 1;
            let expected = rows(include_str!(
                "../../../tests/fixtures/credential-receive-paths-v1.tsv"
            ))
            .find(|row| row[0] == network(profile) && row[1].parse::<usize>().unwrap() == index)
            .unwrap();
            assert_eq!(text(operation, "script_hex"), expected[3]);
            let count = a.wallet.info().unwrap().receive_next;
            let (replay, _) = a.kernel_reply(
                actor,
                Command::Receive(ReceiveRequest {
                    wallet_id: WALLET,
                    account_id: ACCOUNT,
                    profile,
                    request_key: [0x51; 32],
                }),
                Some(&accepted),
                &mut entropy,
            );
            assert_eq!(data(&replay), result);
            assert_eq!(a.wallet.info().unwrap().receive_next, count);
        }
        assert_ne!(
            operations[0], operations[1],
            "same request bytes retain distinct principal namespaces"
        );
        let (queued, _) = a.kernel_reply(
            &agent,
            Command::Synchronize(SynchronizeRequest {
                wallet_id: WALLET,
                account_id: ACCOUNT,
                profile,
                request_key: [0x52; 32],
            }),
            Some(&accepted),
            &mut entropy,
        );
        assert_eq!(text(field(&data(&queued), "operation"), "state"), "queued");
        let revoke = Revocation {
            wallet_id: WALLET,
            integration_id: issued.integration_id,
            request_key: [3; 32],
        };
        let (ack, _) = a.kernel_reply(
            &owner,
            Command::RevokeIntegration(revoke),
            None,
            &mut entropy,
        );
        assert_eq!(text(&data(&ack), "resulting_revision"), "2");
        let persisted = saved(a);
        assert_issue_receipt(&persisted, 1);
        let retained = persisted
            .authority
            .integrations
            .iter()
            .find(|row| row.integration_id == issued.integration_id)
            .unwrap();
        assert_eq!(retained.status, IntegrationStatus::Retired);
        assert!(retained.mac_key.is_none());
        assert_eq!(persisted.receive_next, 5);
        assert!(
            matches!(scratch.1.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock),
            "dispatch alone performs no acquisition"
        );
        let (locked, recipe) = a.kernel_reply(&owner, Command::Lock, None, &mut entropy);
        assert_eq!(text(&data(&locked), "process_state"), "locked");
        assert!(recipe.retires_others());
        assert!(
            a.check_session_with(&agent, Some(&accepted), &mut entropy)
                .is_err()
        );
        let locked_owner = owner_session(a, None);
        let (stopping, _) = a.kernel_reply(&locked_owner, Command::Shutdown, None, &mut entropy);
        assert_eq!(text(&data(&stopping), "process_state"), "stopping");
        assert!(a.drained());
    }
}

#[test]
fn runtime_version_requires_current_owner_context_through_reply_handoff() {
    const RESULT: &[u8] = br#"{"version":1,"id":"r","result":{"runtime_version":"0.1.0-rc.5"}}"#;
    let scratch = Scratch::new();
    let profile = Profile::Mainnet;
    let mut runtime = fixture_runtime(&scratch, profile, true);
    let mut entropy = FixtureEntropy::new();
    let mut locked = authenticated(&mut runtime, &scratch, AuthRole::Owner, false);
    locked.request("get_runtime_version", r#"{"extra":true}"#);
    let bad_params = wire::decode_reply(&locked.receive(&mut runtime)).unwrap();
    assert_eq!(
        bad_params.error().unwrap().code,
        RefusalCode::InvalidArguments
    );
    drop(locked);

    let mut locked = authenticated(&mut runtime, &scratch, AuthRole::Owner, false);
    locked.request("get_runtime_version", "{}");
    assert_eq!(locked.receive(&mut runtime), RESULT);
    drop(locked);

    let a = &mut runtime.authority;
    let old_session = owner_session(a, None);
    let (_, mut old_reply) =
        a.kernel_reply(&old_session, Command::GetRuntimeVersion, None, &mut entropy);
    unlock(&mut runtime, &scratch, profile);
    assert!(matches!(
        runtime
            .authority
            .check_reply_with(&old_session, &mut old_reply, None, &mut entropy),
        Err(BoundaryError::Unavailable)
    ));

    let mut agent = authenticated(&mut runtime, &scratch, AuthRole::Integration, true);
    agent.request("get_runtime_version", "{}");
    assert_eq!(
        agent.receive(&mut runtime),
        br#"{"version":1,"id":"r","error":{"code":"unavailable","message":"Unavailable.","operation_id":null}}"#
    );
    drop(agent);

    let mut owner = authenticated(&mut runtime, &scratch, AuthRole::Owner, true);
    owner.request("get_runtime_version", "{}");
    assert_eq!(owner.receive(&mut runtime), RESULT);
    drop(owner);

    let a = &mut runtime.authority;
    let wallet_path = scratch.path("w/wallet.oliv");
    let snapshot = fs::read(&wallet_path).unwrap();
    let session = owner_session(a, None);
    let (clockless, mut reply) =
        a.kernel_reply(&session, Command::GetRuntimeVersion, None, &mut entropy);
    assert_eq!(text(&data(&clockless), "runtime_version"), "0.1.0-rc.5");
    ok(a.check_reply_with(&session, &mut reply, None, &mut entropy));
    ok(a.check_reply_time_with(&session, &reply, None, &mut entropy));

    fs::write(scratch.path("w/owner.bootstrap"), [0x77; 32]).unwrap();
    assert!(matches!(
        a.check_reply_with(&session, &mut reply, None, &mut entropy),
        Err(BoundaryError::Fatal(_))
    ));
    assert_eq!(fs::read(wallet_path).unwrap(), snapshot);
}

#[test]
fn owner_clock_diagnostic_only_discloses_current_accepted_time_category() {
    let scratch = Scratch::new();
    let profile = Profile::Mainnet;
    let mut runtime = fixture_runtime(&scratch, profile, true);
    let mut entropy = FixtureEntropy::new();
    let unavailable = |frame: &Frame| {
        assert_eq!(
            frame.as_bytes(),
            br#"{"version":1,"id":"kernel","error":{"code":"unavailable","message":"Unavailable.","operation_id":null}}"#
        );
    };
    let a = &mut runtime.authority;
    let locked_owner = owner_session(a, None);
    let (locked, _) = a.kernel_reply(&locked_owner, Command::GetClockStatus, None, &mut entropy);
    unavailable(&locked);

    let mut runtime = unlock_existing(runtime);
    let a = &mut runtime.authority;
    let wallet_path = scratch.path("w/wallet.oliv");
    let wallet_before = fs::read(&wallet_path).unwrap();
    let headers_before = fs::read(scratch.path("headers")).unwrap();
    let utc = base(profile);
    let (mut monitor, anchor) = clock(a, utc);
    let accepted = sample(&mut monitor, a, utc, anchor, 1_000_000_000);
    let owner = owner_session(a, Some(&accepted));
    let agent = agent_session(a, &accepted);
    let (denied, _) = a.kernel_reply(
        &agent,
        Command::GetClockStatus,
        Some(&accepted),
        &mut entropy,
    );
    unavailable(&denied);

    let (healthy, healthy_reply) = a.kernel_reply(
        &owner,
        Command::GetClockStatus,
        Some(&accepted),
        &mut entropy,
    );
    assert_eq!(
        healthy.as_bytes(),
        br#"{"version":1,"id":"kernel","result":{"clock_status":"accepted"}}"#
    );
    ok(a.check_reply_time_with(&owner, &healthy_reply, Some(&accepted), &mut entropy));

    let rejected = monitor.sample_at(
        a.wallet.effect_floor().unwrap(),
        Some(Duration::from_secs(utc + 8)),
        anchor + Duration::from_secs(2),
    );
    assert!(matches!(rejected, Err(crate::runtime_clock::Error::Drift)));
    let rejected = rejected.ok();
    assert!(
        a.check_reply_time_with(&owner, &healthy_reply, rejected.as_ref(), &mut entropy)
            .is_err()
    );
    let (unhealthy, unhealthy_reply) = a.kernel_reply(
        &owner,
        Command::GetClockStatus,
        rejected.as_ref(),
        &mut entropy,
    );
    assert_eq!(
        unhealthy.as_bytes(),
        br#"{"version":1,"id":"kernel","result":{"clock_status":"notAccepted"}}"#
    );
    ok(a.check_reply_time_with(&owner, &unhealthy_reply, rejected.as_ref(), &mut entropy));

    // The rejected wall reading must not move the retained high-water or
    // replace the original anchor. This correction still shares that anchor.
    let corrected = sample(&mut monitor, a, utc, anchor, 3_000_000_000);
    assert_eq!(
        corrected.elapsed_since(&accepted),
        Some((Duration::from_secs(2), Duration::from_secs(2)))
    );
    assert!(
        a.check_reply_time_with(&owner, &unhealthy_reply, Some(&corrected), &mut entropy)
            .is_err()
    );
    let (restored, _) = a.kernel_reply(
        &owner,
        Command::GetClockStatus,
        Some(&corrected),
        &mut entropy,
    );
    assert_eq!(restored.as_bytes(), healthy.as_bytes());
    assert_eq!(fs::read(wallet_path).unwrap(), wallet_before);
    assert_eq!(fs::read(scratch.path("headers")).unwrap(), headers_before);
}

#[test]
fn post_work_accepted_time_consumes_all_independent_boundary_rows() {
    let mut count = 0;
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        for kind in ["challenge", "ready", "credential", "receive", "read"] {
            let scratch = Scratch::new();
            let mut runtime = unlocked(&scratch, profile);
            let a = &mut runtime.authority;
            let cases: Vec<_> = rows(FINAL_TIME)
                .filter(|row| row[1] == network(profile) && row[2] == kind && row[5] != "none")
                .collect();
            assert_eq!(cases.len(), 2);
            let origin: u64 = cases[0][3].parse().unwrap();
            let (mut monitor, instant) = clock(a, origin);
            let initial = sample(&mut monitor, a, origin, instant, 0);
            let owner = owner_session(a, Some(&initial));
            let mut entropy = FixtureEntropy::new();
            if kind == "read" {
                let headers = a.headers.as_ref().unwrap();
                a.wallet
                    .complete_sync(headers.chain(), &initial, &initial)
                    .unwrap();
            }
            let before_ns: u64 = cases[0][4].parse().unwrap();
            let before = sample(&mut monitor, a, origin, instant, before_ns);
            let (principal, key, mut recipe) = if kind == "read" {
                ([0x11; 16], std::array::from_fn(|i| 0xe0 + i as u8), None)
            } else {
                let (issued, recipe) =
                    enroll(a, &owner, &before, &mut entropy, 0x61, Some(origin + 2));
                assert_eq!(
                    issued.credential_key.as_ref().unwrap().as_bytes(),
                    &[0x44; 32]
                );
                (issued.integration_id, [0x44; 32], Some(recipe))
            };
            let mut pending = None;
            let actor = if kind == "credential" {
                None
            } else if kind == "challenge" {
                let attempt = ok(a.begin_auth(AuthRole::Integration));
                pending = Some(ok(a.challenge_with(
                    attempt,
                    Hello {
                        principal_id: principal,
                        credential_generation: 1,
                        client_nonce: [0x72; 32],
                    },
                    Some(&before),
                    &mut entropy,
                )));
                None
            } else {
                Some(session(
                    a,
                    Some(&before),
                    principal,
                    if kind == "read" { 2 } else { 1 },
                    key,
                ))
            };
            if kind == "read" {
                let (frame, made) = a.kernel_reply(
                    actor.as_ref().unwrap(),
                    Command::Read(ReadRequest::GetBalance {
                        wallet_id: WALLET,
                        account_id: ACCOUNT,
                    }),
                    Some(&before),
                    &mut entropy,
                );
                assert_eq!(
                    field(field(&data(&frame), "view"), "spend_ready"),
                    &Value::Bool(true),
                    "fixture uses a real complete_sync proof, not a supplied readiness flag"
                );
                recipe = Some(made);
            } else if kind == "receive" {
                let (_, made) = a.kernel_reply(
                    actor.as_ref().unwrap(),
                    Command::Receive(ReceiveRequest {
                        wallet_id: WALLET,
                        account_id: ACCOUNT,
                        profile,
                        request_key: [0x62; 32],
                    }),
                    Some(&before),
                    &mut entropy,
                );
                recipe = Some(made);
            }
            let sequence_before = a.wallet.info().unwrap().sequence;
            for row in cases {
                let after = sample(&mut monitor, a, origin, instant, row[5].parse().unwrap());
                let verdict = match kind {
                    "challenge" => a.check_challenge_time_with(
                        pending.as_ref().unwrap(),
                        Some(&after),
                        &mut entropy,
                    ),
                    "ready" => a.check_session_time_with(
                        actor.as_ref().unwrap(),
                        Some(&after),
                        &mut entropy,
                    ),
                    "credential" => a.check_reply_time_with(
                        &owner,
                        recipe.as_ref().unwrap(),
                        Some(&after),
                        &mut entropy,
                    ),
                    _ => a.check_reply_time_with(
                        actor.as_ref().unwrap(),
                        recipe.as_ref().unwrap(),
                        Some(&after),
                        &mut entropy,
                    ),
                };
                assert_eq!(verdict.is_ok(), row[9] == "allow", "{}", row[0]);
                let state = saved(a);
                if row[11] == "true" {
                    let integration = state
                        .authority
                        .integrations
                        .iter()
                        .find(|r| r.integration_id == principal)
                        .unwrap();
                    let grant = state
                        .authority
                        .grants
                        .iter()
                        .find(|r| r.integration_id == principal)
                        .unwrap();
                    assert_eq!(integration.status, IntegrationStatus::Retired, "{}", row[0]);
                    assert!(integration.mac_key.is_none() && grant.expired, "{}", row[0]);
                    assert_eq!(grant.revision, 2, "{}", row[0]);
                    assert_eq!(state.sequence, sequence_before + 1);
                    assert!(state.last_effect >= origin + 2);
                } else {
                    assert_eq!(state.sequence, sequence_before);
                }
                if row[10] == "true" {
                    assert_issue_receipt(&state, 0x61);
                }
                count += 1;
            }
        }
    }
    // Four absent-post-clock answers share one unchanged source and accepted
    // anchor; only the final handoff receives None, never fabricated healthy time.
    let scratch = Scratch::new();
    let mut runtime = unlocked(&scratch, Profile::Mainnet);
    let a = &mut runtime.authority;
    let origin = 1_790_797_000;
    let (mut monitor, instant) = clock(a, origin);
    let before = sample(&mut monitor, a, origin, instant, 1_000_000_000);
    let owner = owner_session(a, Some(&before));
    let agent = agent_session(a, &before);
    let mut entropy = FixtureEntropy::new();
    let (_, credential) = enroll(a, &owner, &before, &mut entropy, 0x63, None);
    let (_, status) = a.kernel_reply(&owner, Command::GetOwnerStatus, Some(&before), &mut entropy);
    let (_, acknowledgment) = a.kernel_reply(
        &owner,
        Command::RevokeIntegration(Revocation {
            wallet_id: WALLET,
            integration_id: [0x22; 16],
            request_key: [0x64; 32],
        }),
        Some(&before),
        &mut entropy,
    );
    for row in rows(FINAL_TIME).filter(|row| row[5] == "none") {
        let verdict = match row[2] {
            "integration" => a.check_session_time_with(&agent, None, &mut entropy),
            "credential" => a.check_reply_time_with(&owner, &credential, None, &mut entropy),
            "owner-status" => a.check_reply_time_with(&owner, &status, None, &mut entropy),
            "owner-revoke-ack" => {
                a.check_reply_time_with(&owner, &acknowledgment, None, &mut entropy)
            }
            _ => panic!("unknown frozen absent-clock row"),
        };
        assert_eq!(verdict.is_ok(), row[9] == "allow", "{}", row[0]);
        if row[10] == "true" {
            assert_issue_receipt(&saved(a), 0x63);
        }
        count += 1;
    }
    assert_eq!(count, 24);
}

#[test]
fn local_cold_wake_with_a_backwards_clock_leaves_wallet_untouched() {
    let profile = Profile::Chipnet;
    let (scratch, store) = crate::wallet::payments::conformance::directory(profile, false);
    let wallet = scratch.0.join("w");
    let path = wallet.join("wallet.oliv");
    let raw = fs::read(&path).unwrap();
    let (mut header, plaintext) = decrypt_snapshot(profile, &raw);
    let mut state = State::decode(&plaintext, &header).unwrap();
    // Place a valid durable time floor beyond the host clock without
    // changing the operating-system clock.
    state.last_effect = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 3_600;
    header.nonce = [0xf9; 24];
    let plaintext = state.encode().unwrap();
    State::decode(&plaintext, &header).unwrap();
    let sealed = seal_snapshot(&header, &plaintext);
    fs::write(&path, &sealed).unwrap();
    fs::write(wallet.join(crate::runtime::LOCAL_MARKER), []).unwrap();
    let material = wire::UnlockMaterial::from_raw(PASS.to_vec()).unwrap();
    let mut locked = Wallet::open(&wallet, profile).unwrap();
    assert!(matches!(
        locked.runtime_unlock_local(PASS, Some(store.chain()), &mut FixtureEntropy::new()),
        Err(wallet::Error::ClockBackwards)
    ));
    assert!(locked.is_locked());
    drop(locked);

    let reached = std::cell::Cell::new(false);
    let rejected = Runtime::open_local(
        Config {
            profile,
            state_dir: wallet.clone(),
            peer: "127.0.0.1:0".parse().unwrap(),
            headers: Some(store),
        },
        &material,
        |_| {
            reached.set(true);
            true
        },
    );
    assert!(rejected.is_err());
    assert!(
        !reached.get(),
        "a stale wake must stop before writer admission"
    );
    assert!(fs::read(path).unwrap() == sealed);
    assert!(!wallet.join("owner.sock").exists());
    assert!(!wallet.join("agent.sock").exists());
}

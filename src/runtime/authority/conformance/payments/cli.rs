//! Actual executable/socket/authentication composition over explicit accepted
//! historical samples. This does not run the scheduler or qualify OS time,
//! a current network, natural partial writes, custody or an independent host.
use super::*;
use crate::local_protocol::{AuthMessage, FramedStream, ReadStatus, WriteStatus};
use std::{
    io::{BufRead, BufReader, Read, Write},
    path::Path,
    process::{Child, ChildStdin, Command as ProcessCommand, Output, Stdio},
    sync::mpsc::{Receiver, sync_channel},
    thread::{self, JoinHandle},
};
mod credentials;
mod owner;

const WALLET_HEX: &str = "101112131415161718191a1b1c1d1e1f";
const ACCOUNT_HEX: &str = "202122232425262728292a2b2c2d2e2f";
const GENERATION_HEX: &str = "303132333435363738393a3b3c3d3e3f";
const OPERATION_HEX: &str = "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf";
const AGENT_KEY: &str = "e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff";
const UNAVAILABLE: &[u8] = b"{\"ok\":false,\"error\":{\"code\":\"unavailable\",\"message\":\"Unavailable.\",\"operation_id\":null}}\n";

struct Client {
    role: AuthRole,
    child: Child,
    stdout: Option<JoinHandle<Vec<u8>>>,
    stderr: Option<JoinHandle<Vec<u8>>>,
    exited: bool,
}

fn collect(reader: impl Read + Send + 'static, limit: usize) -> JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let mut bytes = Vec::new();
        reader
            .take(limit as u64 + 1)
            .read_to_end(&mut bytes)
            .unwrap();
        assert!(bytes.len() <= limit, "bounded executable output");
        bytes
    })
}

fn executable() -> std::path::PathBuf {
    // The normal locked/offline production build is a required prerequisite.
    let test = std::env::current_exe().unwrap();
    let binary = test.parent().unwrap().parent().unwrap().join("olivine");
    assert!(
        binary.is_file(),
        "build the normal executable before this test"
    );
    binary
}

impl Client {
    fn spawn(directory: &Path, profile: Profile, method: &str, params: &str) -> Self {
        Self::spawn_role(AuthRole::Integration, directory, profile, method, params)
    }

    fn spawn_role(
        role: AuthRole,
        directory: &Path,
        profile: Profile,
        method: &str,
        params: &str,
    ) -> Self {
        Self::spawn_role_output(role, directory, profile, method, params, None)
    }

    fn spawn_role_output(
        role: AuthRole,
        directory: &Path,
        profile: Profile,
        method: &str,
        params: &str,
        credential_output: Option<(&Path, &str)>,
    ) -> Self {
        let mut command = ProcessCommand::new(executable());
        command
            .args([
                "runtime",
                match role {
                    AuthRole::Owner => "owner",
                    AuthRole::Integration => "agent",
                },
                "--profile",
                pc::name(profile),
                "--state-dir",
            ])
            .arg(directory)
            .args([
                "--wallet-id",
                WALLET_HEX,
                "--recovery-generation",
                GENERATION_HEX,
                "--method",
                method,
                "--params",
                params,
            ])
            .env_clear();
        if let Some((directory, name)) = credential_output {
            command
                .arg("--credential-dir")
                .arg(directory)
                .args(["--credential-name", name]);
        }
        if role == AuthRole::Integration {
            command
                .env("OLIVINE_INTEGRATION_ID", "11111111111111111111111111111111")
                .env("OLIVINE_CREDENTIAL_GENERATION", "2")
                .env("OLIVINE_CREDENTIAL_KEY", AGENT_KEY);
        }
        let mut child = command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = collect(child.stdout.take().unwrap(), wire::MAX_FRAME_BYTES + 2);
        let stderr = collect(child.stderr.take().unwrap(), 4096);
        Self {
            role,
            child,
            stdout: Some(stdout),
            stderr: Some(stderr),
            exited: false,
        }
    }

    fn finish(mut self) -> Output {
        let deadline = Instant::now() + Duration::from_secs(5);
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            assert!(Instant::now() < deadline, "executable did not finish");
            thread::sleep(Duration::from_millis(1));
        };
        self.exited = true;
        Output {
            status,
            stdout: self.stdout.take().unwrap().join().unwrap(),
            stderr: self.stderr.take().unwrap().join().unwrap(),
        }
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        if !self.exited {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

struct Queued {
    client: Client,
    stream: FramedStream,
    session: Session,
    request: Request,
}
struct Response {
    client: Client,
    stream: FramedStream,
    session: Session,
    frame: Frame,
    recipe: ReplyRecipe,
}

struct Driver {
    // Runtime listeners/writer retire before the disposable directory.
    runtime: Runtime,
    scratch: pc::Scratch,
    time: AcceptedClock,
    ns: u64,
}

impl Driver {
    fn from_runtime(runtime: Runtime, scratch: pc::Scratch, utc: u64) -> Self {
        let time = AcceptedClock::new(&runtime.authority, utc);
        Self {
            runtime,
            scratch,
            time,
            ns: 0,
        }
    }

    fn new(profile: Profile) -> Self {
        let (scratch, mut runtime) = submission_runtime(profile, 63);
        let a = &mut runtime.authority;
        let (time, _) = warm_submission(a);
        Self {
            runtime,
            scratch,
            time,
            ns: 1_000_000_000,
        }
    }

    fn tick(&mut self) -> Sample {
        self.ns += 1;
        self.time.at(&self.runtime.authority, self.ns)
    }

    fn accepted(&mut self) -> Option<Sample> {
        self.runtime
            .authority
            .wallet
            .runtime_time_floor()
            .map(|_| self.tick())
    }

    fn advance(&mut self, seconds: u64) {
        self.ns = self.ns.max(seconds * 1_000_000_000);
    }

    fn spawn(&self, method: &str, params: &str) -> Client {
        Client::spawn(
            &self.scratch.0.join("w"),
            self.runtime.authority.profile(),
            method,
            params,
        )
    }

    fn queue(&mut self, method: &str, params: &str) -> Queued {
        let client = self.spawn(method, params);
        self.queue_client(client)
    }

    fn queue_client(&mut self, client: Client) -> Queued {
        self.queue_client_request(client, None)
    }

    fn queue_client_request(&mut self, client: Client, expected_request: Option<&[u8]>) -> Queued {
        let (stream, session, request) = self.accept_request(client.role, expected_request, "cli");
        Queued {
            client,
            stream,
            session,
            request,
        }
    }

    fn accept_request(
        &mut self,
        role: AuthRole,
        expected_request: Option<&[u8]>,
        correlation: &str,
    ) -> (FramedStream, Session, Request) {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut stream = loop {
            let accepted = match role {
                AuthRole::Owner => self.runtime.endpoints.poll_owner(),
                AuthRole::Integration => self.runtime.endpoints.poll_agent(),
            }
            .unwrap();
            if let Some(stream) = accepted {
                break stream;
            }
            assert!(Instant::now() < deadline, "executable did not connect");
            thread::sleep(Duration::from_millis(1));
        };
        let attempt = ok(self.runtime.authority.begin_auth(role));
        let hello = read(&mut stream);
        let AuthMessage::Hello(hello) = wire::decode_auth(hello.as_bytes(), role).unwrap() else {
            panic!("actual executable hello required");
        };
        if role == AuthRole::Owner {
            assert_eq!(hello.principal_id, [0; 16]);
            assert_eq!(hello.credential_generation, 1);
        }
        let mut entropy = FixtureEntropy {
            id: 0x71,
            key: 0x91,
            nonce: 0xc1,
        };
        let accepted = self.accepted();
        let pending = ok(self.runtime.authority.challenge_with(
            attempt,
            hello,
            accepted.as_ref(),
            &mut entropy,
        ));
        let frame = wire::encode_auth(&AuthMessage::Challenge(WireChallenge::from(
            pending.challenge(),
        )))
        .unwrap();
        self.write(&mut stream, frame, |driver| {
            let accepted = driver.accepted();
            let a = &mut driver.runtime.authority;
            a.sources()?;
            if role == AuthRole::Integration && a.phase != ProcessState::Unlocked {
                return Err(BoundaryError::Unavailable);
            }
            let result = a.wallet.runtime_pending(
                &pending,
                a.headers.as_ref(),
                accepted.as_ref(),
                &mut entropy,
            );
            a.sdk(result)?;
            let latest = driver.accepted();
            driver.runtime.authority.check_challenge_time_with(
                &pending,
                latest.as_ref(),
                &mut entropy,
            )
        });
        let proof = read(&mut stream);
        let AuthMessage::Authenticate(proof) = wire::decode_auth(proof.as_bytes(), role).unwrap()
        else {
            panic!("actual executable proof required");
        };
        let accepted = self.accepted();
        let session = ok(self.runtime.authority.authenticate_with(
            pending,
            proof,
            accepted.as_ref(),
            &mut entropy,
        ));
        assert_eq!(
            matches!(&session, Session::Owner(_)),
            role == AuthRole::Owner
        );
        self.write(
            &mut stream,
            wire::encode_auth(&AuthMessage::Ready).unwrap(),
            |driver| {
                let accepted = driver.accepted();
                driver.runtime.authority.check_session_with(
                    &session,
                    accepted.as_ref(),
                    &mut entropy,
                )?;
                let latest = driver.accepted();
                driver.runtime.authority.check_session_time_with(
                    &session,
                    latest.as_ref(),
                    &mut entropy,
                )
            },
        );
        stream.switch_to_application_frames().unwrap();
        let frame = read(&mut stream);
        if let Some(expected) = expected_request {
            assert_eq!(
                frame.as_bytes(),
                expected,
                "actual executable request bytes"
            );
        }
        let request =
            wire::decode_request(frame.as_bytes(), self.runtime.authority.profile()).unwrap();
        assert_eq!(request.id.as_str(), correlation);
        (stream, session, request)
    }

    fn write(
        &mut self,
        stream: &mut FramedStream,
        frame: Frame,
        mut guard: impl FnMut(&mut Self) -> BoundaryResult<()>,
    ) {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut frame = Some(frame);
        loop {
            // The guard is immediately before every concrete start/suffix write.
            ok(guard(self));
            let status = match frame.take() {
                Some(frame) => stream.start_write(frame),
                None => stream.poll_write(),
            }
            .unwrap();
            if matches!(status, WriteStatus::Complete) {
                return;
            }
            assert!(Instant::now() < deadline, "guarded output did not drain");
            thread::sleep(Duration::from_millis(1));
        }
    }

    fn evaluate(
        &mut self,
        session: &Session,
        request: Request,
        entropy: &mut dyn Entropy,
    ) -> BoundaryResult<(Frame, ReplyRecipe)> {
        // Like Authority::sample, locked state supplies no protected floor and
        // therefore no accepted sample. Do not invent a remembered floor.
        let accepted = self.accepted();
        let Request { id, command } = request;
        if let Command::PreparePayment(command) = command {
            // This kernel is narrower than dispatch: preserve its entry guard.
            self.runtime
                .authority
                .check_session_with(session, accepted.as_ref(), entropy)?;
            let result = self.runtime.authority.start_prepare_with(
                session,
                command,
                accepted.as_ref(),
                entropy,
            );
            self.runtime.authority.sources()?;
            let admission = match result {
                Ok(admission) => admission,
                Err(error) => {
                    return self.runtime.authority.make_reply(
                        session,
                        id,
                        refused(code(&error), Some(Command::PreparePayment(command))),
                        accepted.as_ref(),
                        entropy,
                    );
                }
            };
            // Actual planning/publication happened above. Finish uses another
            // accepted observation rather than the entry observation or OS time.
            self.advance(2);
            let latest = self.tick();
            self.runtime.authority.prepare_reply_with(
                session,
                id,
                command,
                admission,
                Some(&latest),
                entropy,
            )
        } else {
            self.runtime.authority.dispatch_with(
                session,
                Request { id, command },
                accepted.as_ref(),
                entropy,
            )
        }
    }

    fn dispatch(&mut self, queued: Queued, entropy: &mut dyn Entropy) -> Response {
        let Queued {
            client,
            stream,
            session,
            request,
        } = queued;
        let (frame, recipe) = ok(self.evaluate(&session, request, entropy));
        Response {
            client,
            stream,
            session,
            frame,
            recipe,
        }
    }

    fn deliver(&mut self, response: Response, entropy: &mut dyn Entropy) -> Output {
        let Response {
            client,
            mut stream,
            session,
            frame,
            mut recipe,
        } = response;
        self.write(&mut stream, frame, |driver| {
            let accepted = driver.accepted();
            driver.runtime.authority.check_reply_with(
                &session,
                &mut recipe,
                accepted.as_ref(),
                entropy,
            )?;
            let latest = driver.accepted();
            driver.runtime.authority.check_reply_time_with(
                &session,
                &recipe,
                latest.as_ref(),
                entropy,
            )
        });
        drop(stream);
        client.finish()
    }

    fn call(&mut self, method: &str, params: &str, entropy: &mut dyn Entropy) -> Output {
        let queued = self.queue(method, params);
        let response = self.dispatch(queued, entropy);
        self.deliver(response, entropy)
    }

    fn owner_effect(&mut self, command: Command, entropy: &mut dyn Entropy) {
        let accepted = self.tick();
        let a = &mut self.runtime.authority;
        let owner = owner_session(a, Some(&accepted));
        let (frame, _) = ok(a.dispatch_with(&owner, request(command), Some(&accepted), entropy));
        assert!(
            wire::decode_reply(frame.as_bytes())
                .unwrap()
                .error()
                .is_none()
        );
    }
}

fn read(stream: &mut FramedStream) -> Frame {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match stream.poll_read().unwrap() {
            ReadStatus::Frame(frame) => return frame,
            ReadStatus::Pending => {}
            ReadStatus::Closed => panic!("executable closed before its frame"),
        }
        assert!(Instant::now() < deadline, "executable frame did not arrive");
        thread::sleep(Duration::from_millis(1));
    }
}

fn public(output: &Output, exit: i32) -> Value {
    assert_eq!(output.status.code(), Some(exit));
    assert!(output.stderr.is_empty());
    assert_eq!(output.stdout.last(), Some(&b'\n'));
    for forbidden in [
        "seed",
        "child_index",
        "public_key",
        "signed_transaction",
        AGENT_KEY,
    ] {
        assert!(
            !std::str::from_utf8(&output.stdout)
                .unwrap()
                .contains(forbidden)
        );
    }
    json::parse(&output.stdout, Limits::WIRE).unwrap()
}

fn public_operation(output: &Output) -> Value {
    let value = public(output, 0);
    assert_eq!(field(&value, "ok"), &Value::Bool(true));
    field(field(&value, "data"), "operation").clone()
}

fn assert_error(output: &Output, expected: &str) {
    let value = public(output, 1);
    assert_eq!(field(&value, "ok"), &Value::Bool(false));
    assert_eq!(text(field(&value, "error"), "code"), expected);
}

fn prepare_params(profile: Profile) -> String {
    let fixtures = json::parse(
        include_bytes!("../../../../../tests/fixtures/payment-previews-v1.json"),
        Limits::SNAPSHOT,
    )
    .unwrap();
    let request = json::parse(
        text(
            row(&fixtures, &format!("{}-change", pc::name(profile))),
            "input_request_json",
        )
        .as_bytes(),
        Limits::WIRE,
    )
    .unwrap();
    // Serialize only the already frozen input object, never a produced answer.
    String::from_utf8(json::encode(field(&request, "params"), Limits::WIRE).unwrap()).unwrap()
}

fn operation_params(key: u8) -> String {
    format!(
        "{{\"wallet_id\":\"{WALLET_HEX}\",\"operation_id\":\"{OPERATION_HEX}\",\"request_key\":\"{}\"}}",
        crate::wallet_state::hex(&std::array::from_fn::<_, 32, _>(|i| key + i as u8))
    )
}

fn account_params(key: u8) -> String {
    format!(
        "{{\"wallet_id\":\"{WALLET_HEX}\",\"account_id\":\"{ACCOUNT_HEX}\",\"request_key\":\"{}\"}}",
        crate::wallet_state::hex(&[key; 32])
    )
}

fn expected_prepared(profile: Profile) -> Value {
    let fixtures = json::parse(
        include_bytes!("../../../../../tests/fixtures/payment-previews-v1.json"),
        Limits::SNAPSHOT,
    )
    .unwrap();
    let mut operation = field(
        row(&fixtures, &format!("{}-change", pc::name(profile))),
        "public_operation",
    )
    .clone();
    // The immutable preview is identical. This composition has an actual
    // begin/complete-sync proof, unlike the older scanIncomplete projection.
    let Value::Object(fields) = &mut operation else {
        unreachable!()
    };
    fields
        .iter_mut()
        .find(|(key, _)| key == "blocker")
        .unwrap()
        .1 = Value::Null;
    operation
}

#[test]
fn actual_cli_five_effects_preserve_operation_and_public_projections_both_profiles() {
    let submissions = json::parse(
        include_bytes!("../../../../../tests/fixtures/submission-states-v1.json"),
        Limits::SNAPSHOT,
    )
    .unwrap();
    let states = json::parse(
        include_bytes!("../../../../../tests/fixtures/payment-states-v1.json"),
        Limits::SNAPSHOT,
    )
    .unwrap();
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let mut driver = Driver::new(profile);
        let mut entropy = pc::FixedEntropy::new();
        let prepared = driver.call("prepare_payment", &prepare_params(profile), &mut entropy);
        assert_eq!(public_operation(&prepared), expected_prepared(profile));
        assert_eq!(saved(&driver.runtime.authority).change_next, 1);
        driver.advance(3);
        let submitted = driver.call("submit_payment", &operation_params(0xc0), &mut entropy);
        assert_eq!(
            public_operation(&submitted),
            field(
                row(
                    &submissions,
                    &format!("{}-change-ready-unsigned", pc::name(profile))
                ),
                "public_operation"
            )
            .clone()
        );
        assert_eq!(
            pc::disk(&driver.scratch, profile).1,
            submission_literal(profile, "ready-unsigned")
        );
        driver.advance(4);
        let cancelled = driver.call("cancel_operation", &operation_params(0xe0), &mut entropy);
        assert_eq!(
            public_operation(&cancelled),
            field(
                row(&states, &format!("{}-cancelled", pc::name(profile))),
                "public_operation"
            )
            .clone()
        );
        let state = saved(&driver.runtime.authority);
        assert_eq!(state.change_next, 1);
        assert!(crate::wallet::payments::active_id(&state).is_none());
        assert!(crate::wallet::payments::liability_ids(&state).is_empty());
        assert!(
            matches!(state.authority.find_binding(&[0x11; 16], EffectTag::Cancel, &std::array::from_fn(|i| 0xe0 + i as u8)).unwrap().result, BindingResult::Operation { operation_id } if operation_id == pc::OP)
        );

        let mut receive_entropy = FixtureEntropy {
            id: 0x90,
            key: 0x44,
            nonce: 0xd0,
        };
        driver.advance(5);
        let received = driver.call(
            "create_receive_request",
            &account_params(0xc7),
            &mut receive_entropy,
        );
        let operation = public_operation(&received);
        assert_eq!(text(&operation, "kind"), "receive");
        assert_eq!(text(&operation, "operation_id"), "91".repeat(16));
        let prefix = format!("{}\t3\t", network(profile));
        let script = include_str!("../../../../../tests/fixtures/credential-receive-paths-v1.tsv")
            .lines()
            .find(|line| line.starts_with(&prefix))
            .unwrap()
            .split('\t')
            .nth(3)
            .unwrap();
        assert_eq!(text(&operation, "script_hex"), script);
        assert_eq!(saved(&driver.runtime.authority).receive_next, 4);
        let published = fs::read(driver.scratch.0.join("w/wallet.oliv")).unwrap();
        let replay = driver.call(
            "create_receive_request",
            &account_params(0xc7),
            &mut receive_entropy,
        );
        assert_eq!(replay.stdout, received.stdout);
        assert_eq!(
            fs::read(driver.scratch.0.join("w/wallet.oliv")).unwrap(),
            published
        );
        driver.advance(6);
        let synchronized = driver.call(
            "synchronize_account",
            &account_params(0xc8),
            &mut receive_entropy,
        );
        let operation = public_operation(&synchronized);
        assert_eq!(text(&operation, "kind"), "synchronize");
        assert_eq!(text(&operation, "state"), "queued");
        assert_eq!(text(&operation, "operation_id"), "92".repeat(16));
        let state = saved(&driver.runtime.authority);
        assert_eq!((state.receive_next, state.change_next), (4, 1));
        assert!(
            matches!(state.authority.find_binding(&[0x11; 16], EffectTag::Synchronize, &[0xc8; 32]).unwrap().result, BindingResult::Operation { operation_id } if operation_id == [0x92; 16])
        );
        let foreign = account_params(0xc9).replace(WALLET_HEX, "01010101010101010101010101010101");
        let before = fs::read(driver.scratch.0.join("w/wallet.oliv")).unwrap();
        let denied = driver.call("create_receive_request", &foreign, &mut receive_entropy);
        assert_eq!(denied.stdout, UNAVAILABLE);
        assert_error(&denied, "unavailable");
        assert_eq!(
            fs::read(driver.scratch.0.join("w/wallet.oliv")).unwrap(),
            before
        );
    }
}

#[test]
fn actual_concurrent_cli_payments_and_lost_reply_keep_one_retained_operation() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let mut driver = Driver::new(profile);
        let params = prepare_params(profile);
        let competing = params.replace(
            "d0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef",
            &"c9".repeat(32),
        );
        assert_ne!(competing, params);
        let before = fs::read(driver.scratch.0.join("w/wallet.oliv")).unwrap();
        // All real requests are queued before the first effect. These are
        // concurrent adapters, not three sequential process-output calls.
        // Accept each newly spawned client before spawning the next so an OS
        // connection-arrival race cannot pair a Child with another descriptor.
        let first = driver.queue("prepare_payment", &params);
        let second = driver.queue("prepare_payment", &params);
        let third = driver.queue("prepare_payment", &competing);
        assert!(
            matches!(&third.request.command, Command::PreparePayment(command) if command.request_key == [0xc9; 32])
        );
        assert_eq!(
            fs::read(driver.scratch.0.join("w/wallet.oliv")).unwrap(),
            before
        );
        let mut entropy = pc::FixedEntropy::new();
        let response = driver.dispatch(first, &mut entropy);
        let published = fs::read(driver.scratch.0.join("w/wallet.oliv")).unwrap();
        let prepared_detail = saved(&driver.runtime.authority)
            .authority
            .operations
            .iter()
            .find(|operation| operation.operation_id == pc::OP)
            .unwrap()
            .detail
            .clone();
        // The effect really happened, then its accepted descriptor is lost
        // before any result byte. The actual client must observe failure.
        let Response { client, stream, .. } = response;
        drop(stream);
        let lost = client.finish();
        assert_eq!(lost.stdout, UNAVAILABLE);
        assert_error(&lost, "unavailable");
        let response = driver.dispatch(second, &mut entropy);
        let replay = driver.deliver(response, &mut entropy);
        assert_eq!(public_operation(&replay), expected_prepared(profile));
        assert_eq!(
            fs::read(driver.scratch.0.join("w/wallet.oliv")).unwrap(),
            published
        );
        let response = driver.dispatch(third, &mut entropy);
        let busy = driver.deliver(response, &mut entropy);
        assert_error(&busy, "busy");
        let state = saved(&driver.runtime.authority);
        assert_eq!(state.change_next, 1);
        assert_eq!(crate::wallet::payments::active_id(&state), Some(pc::OP));
        assert!(crate::wallet::payments::liability_ids(&state).is_empty());
        assert_eq!(
            state
                .authority
                .operations
                .iter()
                .find(|operation| operation.operation_id == pc::OP)
                .unwrap()
                .detail,
            prepared_detail
        );
        assert_eq!(
            state
                .authority
                .operations
                .iter()
                .filter(|operation| matches!(
                    operation.detail,
                    crate::authority::OperationDetail::Payment(_)
                ))
                .count(),
            1
        );
        let published = fs::read(driver.scratch.0.join("w/wallet.oliv")).unwrap();
        let deliberate = driver.call("prepare_payment", &params, &mut entropy);
        assert_eq!(deliberate.stdout, replay.stdout);
        assert_eq!(
            fs::read(driver.scratch.0.join("w/wallet.oliv")).unwrap(),
            published
        );
        let conflict = params.replace("\"amount_sat\":\"1000\"", "\"amount_sat\":\"1001\"");
        assert_ne!(conflict, params);
        let denied = driver.call("prepare_payment", &conflict, &mut entropy);
        assert_error(&denied, "requestConflict");
        assert_eq!(
            fs::read(driver.scratch.0.join("w/wallet.oliv")).unwrap(),
            published
        );
    }
}

fn modern_mcp(driver: &Driver) -> (Client, ChildStdin, Receiver<Vec<u8>>) {
    let mut child = ProcessCommand::new(executable())
        .env_clear()
        .args([
            "runtime",
            "mcp",
            "--profile",
            pc::name(driver.runtime.authority.profile()),
            "--state-dir",
        ])
        .arg(driver.scratch.0.join("w"))
        .args([
            "--wallet-id",
            WALLET_HEX,
            "--recovery-generation",
            GENERATION_HEX,
        ])
        .env("OLIVINE_INTEGRATION_ID", "11111111111111111111111111111111")
        .env("OLIVINE_CREDENTIAL_GENERATION", "2")
        .env("OLIVINE_CREDENTIAL_KEY", AGENT_KEY)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let input = child.stdin.take().unwrap();
    let mut reader =
        BufReader::new(child.stdout.take().unwrap()).take((wire::MAX_FRAME_BYTES + 2) as u64);
    let stderr = collect(child.stderr.take().unwrap(), 4096);
    let (sender, responses) = sync_channel(1);
    let stdout = thread::spawn(move || {
        let mut bytes = Vec::new();
        reader.read_until(b'\n', &mut bytes).unwrap();
        let _ = sender.send(bytes.clone());
        let size = bytes.len();
        reader.read_to_end(&mut bytes).unwrap();
        assert_eq!(
            size,
            bytes.len(),
            "one request may produce at most one reply"
        );
        bytes
    });
    (
        Client {
            role: AuthRole::Integration,
            child,
            stdout: Some(stdout),
            stderr: Some(stderr),
            exited: false,
        },
        input,
        responses,
    )
}

#[test]
fn modern_mcp_disconnect_after_payment_acceptance_replays_one_durable_submission() {
    let profile = Profile::Chipnet;
    let mut driver = Driver::new(profile);
    let mut entropy = pc::FixedEntropy::new();
    let prepared = driver.call("prepare_payment", &prepare_params(profile), &mut entropy);
    assert_eq!(public_operation(&prepared), expected_prepared(profile));
    driver.advance(3);
    let submit = format!(
        r#"{{"jsonrpc":"2.0","id":"send","method":"tools/call","params":{{"_meta":{{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{{}}}},"name":"submit_payment","arguments":{}}}}}"#,
        operation_params(0xc0)
    );
    let (client, mut input, _responses) = modern_mcp(&driver);
    writeln!(input, "{submit}").unwrap();
    let (mut stream, session, request) = driver.accept_request(AuthRole::Integration, None, "mcp");
    let key = request.command.normalized().unwrap().unwrap().request_key();
    let (withheld, _) = ok(driver.evaluate(&session, request, &mut entropy));
    assert!(
        wire::decode_reply(withheld.as_bytes())
            .unwrap()
            .error()
            .is_none()
    );
    assert_eq!(
        pc::disk(&driver.scratch, profile).1,
        submission_literal(profile, "ready-unsigned")
    );
    drop(input);
    let output = client.finish();
    assert!(output.status.success() && output.stdout.is_empty() && output.stderr.is_empty());
    // The old descriptor cannot deliver the accepted reply to another process.
    assert!(matches!(stream.poll_read().unwrap(), ReadStatus::Closed));
    drop(stream);

    let Driver {
        mut runtime,
        scratch,
        ..
    } = driver;
    let config = Config {
        profile,
        state_dir: runtime.authority.spool.clone(),
        peer: runtime.authority.peer,
        headers: runtime.authority.headers.take(),
    };
    drop(runtime);
    let reopened = unlock_existing(Runtime::open(config).unwrap());
    let utc = reopened.authority.wallet.effect_floor().unwrap();
    let mut driver = Driver::from_runtime(reopened, scratch, utc);
    let path = driver.scratch.0.join("w/wallet.oliv");
    let recovered = fs::read(&path).unwrap();

    let (client, mut input, responses) = modern_mcp(&driver);
    writeln!(input, "{}", submit.replace("\"send\"", "\"replay\"")).unwrap();
    let (mut stream, session, request) = driver.accept_request(AuthRole::Integration, None, "mcp");
    assert_eq!(
        request.command.normalized().unwrap().unwrap().request_key(),
        key
    );
    let (frame, mut recipe) = ok(driver.evaluate(&session, request, &mut entropy));
    driver.write(&mut stream, frame, |driver| {
        let sample = driver.accepted();
        driver.runtime.authority.check_reply_with(
            &session,
            &mut recipe,
            sample.as_ref(),
            &mut entropy,
        )
    });
    let response = responses.recv_timeout(Duration::from_secs(5)).unwrap();
    let response = json::parse(&response, Limits::WIRE).unwrap();
    assert_eq!(text(&response, "id"), "replay");
    let result = field(&response, "result");
    assert_eq!(text(result, "resultType"), "complete");
    assert_eq!(field(result, "isError"), &Value::Bool(false));
    let operation = field(
        field(field(result, "structuredContent"), "data"),
        "operation",
    );
    assert_eq!(text(operation, "operation_id"), OPERATION_HEX);
    drop(input);
    let output = client.finish();
    assert!(output.status.success() && output.stderr.is_empty());
    assert_eq!(fs::read(&path).unwrap(), recovered);
    let state = saved(&driver.runtime.authority);
    assert!(matches!(
        state.authority.find_binding(&[0x11; 16], EffectTag::Submit, &key).unwrap().result,
        BindingResult::Operation { operation_id } if operation_id == pc::OP
    ));
    assert_eq!(
        state
            .authority
            .request_bindings
            .iter()
            .filter(|binding| binding.effect_tag == EffectTag::Submit)
            .count(),
        1
    );
    assert!(
        payment(&state).attempts.is_empty(),
        "reopening and replay did not relay"
    );
}

#[test]
fn simultaneously_queued_platform_payment_intents_only_commit_the_winning_payload() {
    use crate::local_protocol::mcp::IntentOrigin;
    let profile = Profile::Chipnet;
    let mut driver = Driver::new(profile);
    let origin = IntentOrigin::new([1; 32], [2; 32], [3; 32], [4; 32]);
    let other = IntentOrigin::new([1; 32], [5; 32], [3; 32], [4; 32]);
    let other_intent = IntentOrigin::new([1; 32], [2; 32], [3; 32], [5; 32]);
    let original = prepare_params(profile);
    let conflicting = original.replace("\"amount_sat\":\"1000\"", "\"amount_sat\":\"1001\"");
    assert_ne!(original, conflicting);
    let mut first = driver.queue("prepare_payment", &original);
    let mut second = driver.queue("prepare_payment", &conflicting);
    let mut repeated = driver.queue("prepare_payment", &original);
    origin.scope(&mut first.request.command);
    origin.scope(&mut second.request.command);
    origin.scope(&mut repeated.request.command);
    let mut entropy = pc::FixedEntropy::new();
    let response = driver.dispatch(first, &mut entropy);
    let reply = wire::decode_reply(response.frame.as_bytes()).unwrap();
    assert!(origin.owns_payment(&reply, pc::OP));
    assert!(!other.allows_lookup(&reply));
    assert!(!other_intent.allows_lookup(&reply));
    assert!(!other.owns_payment(&reply, pc::OP));
    assert!(!other_intent.owns_payment(&reply, pc::OP));
    assert!(!origin.owns_payment(&reply, [9; 16]));
    let original = driver.deliver(response, &mut entropy);
    assert!(original.status.success());
    let path = driver.scratch.0.join("w/wallet.oliv");
    let committed = fs::read(&path).unwrap();
    let response = driver.dispatch(second, &mut entropy);
    assert_error(&driver.deliver(response, &mut entropy), "requestConflict");
    let response = driver.dispatch(repeated, &mut entropy);
    assert_eq!(
        driver.deliver(response, &mut entropy).stdout,
        original.stdout
    );
    assert_eq!(fs::read(path).unwrap(), committed);

    let Driver {
        mut runtime,
        scratch,
        ..
    } = driver;
    let config = Config {
        profile,
        state_dir: runtime.authority.spool.clone(),
        peer: runtime.authority.peer,
        headers: runtime.authority.headers.take(),
    };
    drop(runtime);
    let reopened = unlock_existing(Runtime::open(config).unwrap());
    let utc = reopened.authority.wallet.effect_floor().unwrap();
    let mut driver = Driver::from_runtime(reopened, scratch, utc);
    let query = driver.queue(
        "get_operation",
        &format!(r#"{{"wallet_id":"{WALLET_HEX}","operation_id":"{OPERATION_HEX}"}}"#),
    );
    let response = driver.dispatch(query, &mut entropy);
    let reply = wire::decode_reply(response.frame.as_bytes()).unwrap();
    assert!(origin.allows_lookup(&reply));
    assert!(origin.owns_payment(&reply, pc::OP));
    assert!(!other.allows_lookup(&reply));
    assert!(!other_intent.owns_payment(&reply, pc::OP));
    assert!(driver.deliver(response, &mut entropy).status.success());
}

#[test]
fn actual_queued_cli_effects_refuse_current_rotation_revocation_and_lock() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        for transition in ["rotation", "revocation", "lock"] {
            let mut driver = Driver::new(profile);
            let queued = driver.queue("create_receive_request", &account_params(0xc7));
            let mut entropy = FixtureEntropy {
                id: 0x90,
                key: 0x44,
                nonce: 0xd0,
            };
            let command = match transition {
                "rotation" => Command::RotateIntegration(Rotation {
                    wallet_id: WALLET,
                    integration_id: [0x11; 16],
                    expected_credential_generation: 2,
                    request_key: [0xe4; 32],
                }),
                "revocation" => Command::RevokeIntegration(Revocation {
                    wallet_id: WALLET,
                    integration_id: [0x11; 16],
                    request_key: [0xe5; 32],
                }),
                "lock" => Command::Lock,
                _ => unreachable!(),
            };
            driver.owner_effect(command, &mut entropy);
            let after_transition = fs::read(driver.scratch.0.join("w/wallet.oliv")).unwrap();
            let Queued {
                client,
                stream,
                session,
                request,
            } = queued;
            assert!(matches!(
                driver.evaluate(&session, request, &mut entropy),
                Err(BoundaryError::Unavailable)
            ));
            drop(stream);
            let denied = client.finish();
            assert_eq!(denied.stdout, UNAVAILABLE);
            assert_error(&denied, "unavailable");
            assert_eq!(
                fs::read(driver.scratch.0.join("w/wallet.oliv")).unwrap(),
                after_transition
            );
            assert_eq!(saved(&driver.runtime.authority).receive_next, 3);
        }
    }
}

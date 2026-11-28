//! Process-lifetime adapter. The runtime alone owns authority and durable state.
use super::{
    Error, Event as Message, Output, RequestId, Resource, Session, object, read_payload, resources,
    result_output,
};
use crate::{
    contextual::Profile,
    hash::sha256,
    local_client::{self, ClientError, IntegrationCredentials},
    local_protocol::{RefusalCode, Request},
    runtime::EmbeddedClient,
    runtime_client::{
        self, BridgeControl, BridgeExchangeError, ConnectionTarget, IntegrationCredentialFile,
        VerifiedIntegrationReply,
    },
};
use std::{
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{
        Arc,
        mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel},
    },
    thread,
    time::{Duration, Instant},
};

mod gate;
use gate::{End, Gate};

const MAILBOX: usize = 8;
const CALLS_PER_WINDOW: u8 = 16;
const WINDOW: Duration = Duration::from_secs(1);
const SUBSCRIPTION_INTERVAL: Duration = Duration::from_millis(500);
const SUBSCRIPTION_DEADLINE: Duration = Duration::from_millis(750);

type Exchange = Result<VerifiedIntegrationReply, BridgeExchangeError>;

enum Event {
    Payload(Vec<u8>),
    ToolReply(Exchange),
    Terminal,
}

struct WriteJob {
    output: Output,
    for_call: bool,
    subscription: SubscriptionChange,
}

enum SubscriptionChange {
    None,
    Set(Subscription),
    Remove(Resource),
}

struct Subscription {
    resource: Resource,
    scope: [u8; 32],
    fingerprint: [u8; 32],
}

enum ReplyKind {
    Tool,
    Resource(Resource),
    Subscribe(Resource),
}

enum Flight {
    Exchange(RequestId, ReplyKind),
    Output(RequestId),
}

impl Flight {
    fn id(&self) -> &RequestId {
        match self {
            Self::Exchange(id, _) | Self::Output(id) => id,
        }
    }
}

type Credential = dyn Fn(&Path) -> Result<IntegrationCredentials, ClientError> + Send + Sync;

struct Bridge {
    directory: PathBuf,
    profile: Profile,
    wallet_id: [u8; 16],
    recovery_generation: [u8; 16],
    credential: Box<Credential>,
    embedded: Option<EmbeddedClient>,
}

impl Bridge {
    fn exchange(&self, request: Request, control: BridgeControl<'_>) -> Exchange {
        runtime_client::bridge_integration_with(
            ConnectionTarget::for_wallet(&self.directory, self.embedded.as_ref()),
            self.profile,
            self.wallet_id,
            self.recovery_generation,
            || (self.credential)(&self.directory),
            request,
            control,
        )
    }
}

#[derive(Default)]
struct Rate {
    first: Option<Instant>,
    accepted: u8,
}

impl Rate {
    fn admit(&mut self, now: Instant) -> bool {
        if self
            .first
            .is_none_or(|first| now.duration_since(first) >= WINDOW)
        {
            self.first = Some(now);
            self.accepted = 0;
        }
        if self.accepted == CALLS_PER_WINDOW {
            return false;
        }
        self.accepted += 1;
        true
    }
}

/// Run one MCP stdio process. Callers must exit the process when this returns:
/// an OS-blocked stdin, stdout or connect helper is not joined on retirement.
pub fn run_stdio(
    directory: PathBuf,
    profile: Profile,
    wallet_id: [u8; 16],
    recovery_generation: [u8; 16],
) -> io::Result<()> {
    run_stdio_with(
        directory,
        profile,
        wallet_id,
        recovery_generation,
        None,
        |_| local_client::integration_credentials(),
    )
}

/// Run a stdio bridge with an explicit protected key file. Only admitted tool
/// calls read the file. The caller must exit the process when this returns.
pub fn run_stdio_with_credential_file(
    directory: PathBuf,
    profile: Profile,
    wallet_id: [u8; 16],
    recovery_generation: [u8; 16],
    credential: IntegrationCredentialFile,
) -> io::Result<()> {
    run_stdio_with_credential_file_via(
        directory,
        profile,
        wallet_id,
        recovery_generation,
        credential,
        None,
    )
}

pub(crate) fn run_stdio_with_credential_file_via(
    directory: PathBuf,
    profile: Profile,
    wallet_id: [u8; 16],
    recovery_generation: [u8; 16],
    credential: IntegrationCredentialFile,
    embedded: Option<EmbeddedClient>,
) -> io::Result<()> {
    run_stdio_with(
        directory,
        profile,
        wallet_id,
        recovery_generation,
        embedded,
        move |state| credential.read(state),
    )
}

fn run_stdio_with(
    directory: PathBuf,
    profile: Profile,
    wallet_id: [u8; 16],
    recovery_generation: [u8; 16],
    embedded: Option<EmbeddedClient>,
    credential: impl Fn(&Path) -> Result<IntegrationCredentials, ClientError> + Send + Sync + 'static,
) -> io::Result<()> {
    let gate = Arc::new(Gate::default());
    let bridge = Arc::new(Bridge {
        directory,
        profile,
        wallet_id,
        recovery_generation,
        credential: Box::new(credential),
        embedded,
    });
    let (events, ingress) = sync_channel(MAILBOX);
    let (outbox, output) = sync_channel(MAILBOX);
    let (jobs, requests) = sync_channel(1);

    drop(thread::Builder::new().spawn({
        let gate = Arc::clone(&gate);
        let bridge = Arc::clone(&bridge);
        let events = events.clone();
        move || write_output(&gate, &bridge, &events, output)
    })?);
    drop(thread::Builder::new().spawn({
        let gate = Arc::clone(&gate);
        let events = events.clone();
        move || {
            while let Ok(request) = requests.recv() {
                let stopped = || gate.exchange_stopped();
                let claim_application = || gate.claim_application();
                let exchange = bridge.exchange(
                    request,
                    BridgeControl {
                        stopped: &stopped,
                        claim_application: &claim_application,
                    },
                );
                // The exchange owns and has dropped its descriptor before this
                // event. The controller still holds the slot through output.
                if events.send(Event::ToolReply(exchange)).is_err() {
                    return;
                }
            }
        }
    })?);
    drop(thread::Builder::new().spawn({
        let gate = Arc::clone(&gate);
        move || read_input(&gate, &events)
    })?);

    Controller {
        session: Session::new(profile),
        gate,
        flight: None,
        rate: Rate::default(),
        outbox,
        jobs,
    }
    .run(ingress)
}

fn terminal(gate: &Gate, events: &SyncSender<Event>, reason: End) {
    gate.retire(reason);
    let _ = events.send(Event::Terminal);
}

fn read_input(gate: &Gate, events: &SyncSender<Event>) {
    let mut stdin = io::stdin().lock();
    while gate.end().is_none() {
        match read_payload(&mut stdin) {
            Ok(Some(payload)) => {
                if events.send(Event::Payload(payload)).is_err() {
                    return;
                }
            }
            Ok(None) => {
                terminal(gate, events, End::Eof);
                return;
            }
            Err(_) => {
                terminal(gate, events, End::Fault);
                return;
            }
        }
    }
}

fn write_output(
    gate: &Gate,
    bridge: &Bridge,
    events: &SyncSender<Event>,
    outbox: Receiver<WriteJob>,
) {
    let mut stdout = io::stdout().lock();
    let mut subscription: Option<Subscription> = None;
    while gate.end().is_none() {
        let job = if subscription.is_some() {
            outbox.recv_timeout(SUBSCRIPTION_INTERVAL)
        } else {
            outbox.recv().map_err(|_| RecvTimeoutError::Disconnected)
        };
        match job {
            Ok(job) => {
                if gate.claim_output(job.for_call) {
                    let result = if job.for_call {
                        emit_call(&mut stdout, &job.output, gate)
                    } else {
                        emit(&mut stdout, &job.output)
                    };
                    if result.is_err() {
                        terminal(gate, events, End::Fault);
                        return;
                    }
                    match job.subscription {
                        SubscriptionChange::None => {}
                        SubscriptionChange::Set(active) => subscription = Some(active),
                        SubscriptionChange::Remove(resource) => {
                            if subscription
                                .as_ref()
                                .is_some_and(|active| active.resource == resource)
                            {
                                subscription = None;
                            }
                        }
                    }
                } else if job.for_call {
                    gate.finish_call();
                }
            }
            Err(RecvTimeoutError::Disconnected) => return,
            Err(RecvTimeoutError::Timeout) if gate.call_finished() => {
                if let Some(active) = &mut subscription {
                    match active.check(gate, bridge) {
                        Err(()) => subscription = None,
                        Ok(Some(update))
                            if gate.claim_output(false) && emit(&mut stdout, &update).is_err() =>
                        {
                            terminal(gate, events, End::Fault);
                            return;
                        }
                        _ => {}
                    }
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
        }
    }
}

fn emit(stdout: &mut impl Write, output: &Output) -> io::Result<()> {
    stdout.write_all(output.as_bytes())?;
    stdout.flush()
}

fn emit_call(stdout: &mut impl Write, output: &Output, gate: &Gate) -> io::Result<()> {
    let body = output
        .as_bytes()
        .strip_suffix(b"\n")
        .expect("MCP output has an LF delimiter");
    stdout.write_all(body)?;
    stdout.flush()?;
    // The reader may send its next request as soon as it sees this LF.
    gate.finish_call();
    stdout.write_all(b"\n")?;
    stdout.flush()
}

impl Subscription {
    // Run on the writer, after queued replies. A notification never waits in
    // the outbox after its authorization or carries any receipt data.
    fn check(&mut self, gate: &Gate, bridge: &Bridge) -> Result<Option<Output>, ()> {
        let deadline = Instant::now() + SUBSCRIPTION_DEADLINE;
        let stopped = || gate.end().is_some() || Instant::now() >= deadline;
        let verified = bridge
            .exchange(
                self.resource.request(),
                BridgeControl {
                    stopped: &stopped,
                    claim_application: &|| !stopped(),
                },
            )
            .map_err(|_| ())?;
        let data = verified.into_reply().into_data().map_err(|_| ())?;
        if resources::subscription_scope(&data) != Ok(self.scope) {
            return Err(());
        }
        let fingerprint = sha256(resources::payload_text(&data).map_err(|_| ())?.as_bytes());
        let changed = self.fingerprint != fingerprint;
        self.fingerprint = fingerprint;
        Ok(changed.then(|| self.resource.update()))
    }
}

struct Controller {
    session: Session,
    gate: Arc<Gate>,
    flight: Option<Flight>,
    rate: Rate,
    outbox: SyncSender<WriteJob>,
    jobs: SyncSender<Request>,
}

impl Controller {
    fn run(mut self, ingress: Receiver<Event>) -> io::Result<()> {
        loop {
            match self.gate.end() {
                Some(End::Eof) => return Ok(()),
                Some(End::Fault) => return Err(io::ErrorKind::BrokenPipe.into()),
                None => {}
            }
            match ingress.recv() {
                Ok(event) if self.gate.end().is_none() => {
                    if self.event(event).is_err() {
                        self.gate.retire(End::Fault);
                    }
                }
                Ok(_) => {}
                Err(_) => self.gate.retire(End::Fault),
            }
        }
    }

    fn event(&mut self, event: Event) -> Result<(), ()> {
        match event {
            Event::Payload(payload) => self.input(&payload),
            Event::ToolReply(reply) => self.complete(reply),
            Event::Terminal => Ok(()),
        }
    }

    fn input(&mut self, payload: &[u8]) -> Result<(), ()> {
        let message = self
            .session
            .receive_with_live_check(payload, |id| {
                refresh_flight(&mut self.flight, &self.gate);
                self.flight.as_ref().is_some_and(|flight| flight.id() == id)
            })
            .ok_or(())?;
        match message {
            Message::Ignore => Ok(()),
            Message::Reply(output) => self.write(output, false),
            Message::Call { id, request } => self.call(id, ReplyKind::Tool, request),
            Message::ReadResource(id, resource) => {
                self.call(id, ReplyKind::Resource(resource), resource.request())
            }
            Message::Subscribe(id, resource) => {
                self.call(id, ReplyKind::Subscribe(resource), resource.request())
            }
            Message::Unsubscribe(id, resource) => self.queue(WriteJob {
                output: result_output(&id, object([])).map_err(|_| ())?,
                for_call: false,
                subscription: SubscriptionChange::Remove(resource),
            }),
            Message::Cancel(id) => {
                refresh_flight(&mut self.flight, &self.gate);
                if self
                    .flight
                    .as_ref()
                    .is_some_and(|flight| flight.id() == &id)
                {
                    self.gate.cancel();
                }
                Ok(())
            }
        }
    }

    fn call(&mut self, id: RequestId, kind: ReplyKind, request: Request) -> Result<(), ()> {
        refresh_flight(&mut self.flight, &self.gate);
        if self.flight.is_some() {
            return self.write(kind.refusal(&id, RefusalCode::Busy), false);
        }
        if !self.rate.admit(Instant::now()) {
            return self.write(kind.refusal(&id, RefusalCode::Busy), false);
        }
        if !self.gate.begin_call() {
            return Err(());
        }
        self.flight = Some(Flight::Exchange(id, kind));
        self.jobs.try_send(request).map_err(|_| ())
    }

    fn complete(&mut self, reply: Exchange) -> Result<(), ()> {
        let Some(Flight::Exchange(id, kind)) = self.flight.take() else {
            return Err(());
        };
        if self.gate.cancelled() {
            self.gate.finish_call();
            return Ok(());
        }
        let (output, subscription) = kind.complete(&id, reply);
        self.flight = Some(Flight::Output(id));
        self.queue(WriteJob {
            output,
            for_call: true,
            subscription,
        })
    }

    fn write(&self, output: Output, for_call: bool) -> Result<(), ()> {
        self.queue(WriteJob {
            output,
            for_call,
            subscription: SubscriptionChange::None,
        })
    }

    fn queue(&self, job: WriteJob) -> Result<(), ()> {
        self.outbox.try_send(job).map_err(|_| ())
    }
}

impl ReplyKind {
    fn refusal(&self, id: &RequestId, code: RefusalCode) -> Output {
        match self {
            Self::Tool => id.tool_refusal(code),
            _ => Error::ResourceUnavailable.output(Some(id)),
        }
    }

    fn complete(self, id: &RequestId, reply: Exchange) -> (Output, SubscriptionChange) {
        let reply = match reply {
            Ok(reply) => reply,
            Err(BridgeExchangeError::Unavailable) => {
                return (
                    self.refusal(id, RefusalCode::Unavailable),
                    SubscriptionChange::None,
                );
            }
            Err(BridgeExchangeError::InvalidReply) => {
                return (id.internal_error(), SubscriptionChange::None);
            }
        };
        let reply = reply.into_reply();
        if matches!(self, Self::Tool) {
            return (id.complete_call(reply), SubscriptionChange::None);
        }
        let Ok(data) = reply.into_data() else {
            return (
                Error::ResourceUnavailable.output(Some(id)),
                SubscriptionChange::None,
            );
        };
        match self {
            Self::Tool => unreachable!("tool replies handled above"),
            Self::Resource(resource) => (
                resource
                    .content(id, data)
                    .unwrap_or_else(|_| id.internal_error()),
                SubscriptionChange::None,
            ),
            Self::Subscribe(resource) => match (
                resources::subscription_scope(&data),
                resources::payload_text(&data),
            ) {
                (Ok(scope), Ok(content)) => (
                    result_output(id, object([])).expect("bounded subscription acknowledgement"),
                    SubscriptionChange::Set(Subscription {
                        resource,
                        scope,
                        fingerprint: sha256(content.as_bytes()),
                    }),
                ),
                _ => (id.internal_error(), SubscriptionChange::None),
            },
        }
    }
}

fn refresh_flight(flight: &mut Option<Flight>, gate: &Gate) {
    if matches!(flight, Some(Flight::Output(_))) && gate.call_finished() {
        *flight = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        json::Value,
        local_protocol::{Command, CorrelationId},
        wallet::ReadRequest,
    };

    #[test]
    fn next_sequential_read_is_admitted_when_the_reply_becomes_visible() {
        struct ObservingWriter<F>(F);
        impl<F: FnMut(&[u8])> Write for ObservingWriter<F> {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                (self.0)(bytes);
                Ok(bytes.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let id = |value| RequestId::decode(Value::String(String::from(value))).unwrap();
        let gate = Arc::new(Gate::default());
        assert!(gate.begin_call());
        assert!(gate.claim_application());
        assert!(gate.claim_output(true));
        let (outbox, replies) = sync_channel(1);
        let (jobs, requests) = sync_channel(1);
        let mut controller = Controller {
            session: Session::new(Profile::Chipnet),
            gate: Arc::clone(&gate),
            flight: Some(Flight::Output(id("previous"))),
            rate: Rate::default(),
            outbox,
            jobs,
        };
        let mut next_read = |next| {
            controller
                .call(
                    id(next),
                    ReplyKind::Tool,
                    Request {
                        id: CorrelationId::new("mcp").unwrap(),
                        command: Command::Read(ReadRequest::ListWallets),
                    },
                )
                .unwrap();
        };

        let output = result_output(&id("previous"), object([])).unwrap();
        let mut sink = ObservingWriter(|bytes: &[u8]| {
            if bytes.ends_with(b"\n") {
                // A reader can schedule the next request as soon as the LF
                // becomes visible, even before this write returns.
                next_read("sequential");
                assert!(
                    requests.try_recv().is_ok(),
                    "the completed reply kept the slot busy"
                );
            } else {
                next_read("overlapping");
                let refusal = replies
                    .try_recv()
                    .expect("the reply body still owns the slot");
                assert!(
                    std::str::from_utf8(refusal.output.as_bytes())
                        .unwrap()
                        .contains("\"code\":\"busy\"")
                );
                assert!(requests.try_recv().is_err());
            }
        });
        emit_call(&mut sink, &output, &gate).unwrap();
        assert!(
            !gate.call_finished(),
            "finishing the previous reply must not clear the new call"
        );
    }

    #[test]
    fn rate_window_is_half_open_and_refusals_do_not_extend_it() {
        let mut rate = Rate::default();
        let first = Instant::now();
        for _ in 0..16 {
            assert!(rate.admit(first));
        }
        assert!(!rate.admit(first));
        assert!(!rate.admit(first + Duration::from_millis(999)));
        let next = first + Duration::from_secs(1);
        for _ in 0..16 {
            assert!(rate.admit(next));
        }
        assert!(!rate.admit(next));
    }
}

//! Process-lifetime adapter. The runtime alone owns authority and durable state.
use super::{
    Error, Event as Message, IntentOrigin, LiveId, Output, RequestId, Resource, Session, object,
    read_payload, resources, result_output,
};
use crate::{
    contextual::Profile,
    hash::sha256,
    local_client::{self, ClientError, IntegrationCredentials},
    local_protocol::{Command, RefusalCode, Reply, Request},
    runtime::EmbeddedClient,
    runtime_client::{
        self, BridgeControl, BridgeExchangeError, ConnectionTarget, IntegrationCredentialFile,
        VerifiedIntegrationReply,
    },
    wallet::{EffectKind, OperationRequest, OperationSelector, ReadRequest},
};
use std::{
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel},
    },
    thread,
    time::{Duration, Instant},
};

mod gate;
use gate::{Call, End, Gate};

const MAILBOX: usize = 8;
const CALLS_IN_FLIGHT: usize = 4;
const CALLS_PER_WINDOW: u8 = 16;
const WINDOW: Duration = Duration::from_secs(1);
const SUBSCRIPTION_INTERVAL: Duration = Duration::from_millis(500);
const SUBSCRIPTION_DEADLINE: Duration = Duration::from_millis(750);

type Exchange = Result<VerifiedIntegrationReply, BridgeExchangeError>;

enum Event {
    Payload(Vec<u8>),
    ToolReply(Arc<Call>, Exchange),
    Terminal,
}

struct WriteJob {
    output: Output,
    call: Option<Arc<Call>>,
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
    Tool(Option<[u8; 32]>),
    Resource(Resource),
    Subscribe(Resource),
}

struct Flight {
    id: RequestId,
    call: Arc<Call>,
    active: bool,
    reply: Option<ReplyKind>,
}

struct CallJob {
    request: Request,
    frame: [u8; 32],
    intent: Option<[u8; 32]>,
    call: Arc<Call>,
}

type Cancellation = (Arc<Call>, [u8; 32]);
type Credential = dyn Fn(&Path) -> Result<IntegrationCredentials, ClientError> + Send + Sync;
pub(crate) type AuthorizeFrame = dyn Fn([u8; 32]) -> Option<IntentOrigin> + Send + Sync;

pub(crate) struct LocalConnection {
    pub(crate) scope: [u8; 32],
    pub(crate) check: Box<dyn Fn() -> bool + Send + Sync>,
    pub(crate) wake: Box<dyn Fn() -> bool + Send + Sync>,
}

#[derive(Default)]
enum Access {
    #[default]
    Ordinary,
    Protected(Box<AuthorizeFrame>),
    Local(LocalConnection),
}

impl Access {
    fn origin(&self, frame: [u8; 32], intent: Option<[u8; 32]>) -> Option<IntentOrigin> {
        match self {
            Self::Ordinary => None,
            Self::Protected(authorize) => authorize(frame),
            Self::Local(settings) => {
                intent.map(|intent| IntentOrigin::local(settings.scope, intent))
            }
        }
    }
}

struct Bridge {
    directory: PathBuf,
    profile: Profile,
    wallet_id: [u8; 16],
    recovery_generation: [u8; 16],
    credential: Box<Credential>,
    embedded: Option<EmbeddedClient>,
    access: Access,
}

impl Bridge {
    fn exchange(
        &self,
        mut request: Request,
        origin: Option<IntentOrigin>,
        control: BridgeControl<'_>,
    ) -> Exchange {
        if matches!(self.access, Access::Ordinary) {
            return self.call(request, control);
        }
        let local = matches!(self.access, Access::Local(_));
        let scoped = match &request.command {
            Command::PreparePayment(_) => true,
            Command::SubmitPayment(_) | Command::CancelOperation(_) => true,
            Command::Read(ReadRequest::GetOperation {
                selector: OperationSelector::ByRequest { effect_kind, .. },
                ..
            }) => !matches!(
                effect_kind,
                EffectKind::CreateReceiveRequest | EffectKind::SynchronizeAccount
            ),
            _ => false,
        };
        if !local || scoped {
            origin
                .ok_or(BridgeExchangeError::Unavailable)?
                .scope(&mut request.command);
        }
        let reply_binding = match &request.command {
            Command::SubmitPayment(operation) | Command::CancelOperation(operation) => {
                self.authorize_operation(&request, operation, origin, control.stopped)?;
                if local {
                    ReplyBinding::Operation(operation.operation_id)
                } else {
                    ReplyBinding::Unchecked
                }
            }
            Command::PreparePayment(payment) if local => {
                ReplyBinding::Prepared(payment.request_key)
            }
            Command::Read(ReadRequest::GetOperation { selector, .. }) if local => {
                ReplyBinding::LocalLookup(match selector {
                    OperationSelector::ById(id) => Some(*id),
                    OperationSelector::ByRequest { .. } => None,
                })
            }
            Command::Read(ReadRequest::GetOperation { .. }) => ReplyBinding::ProtectedLookup,
            _ => ReplyBinding::Unchecked,
        };
        let reply = self.call(request, control)?;
        if !reply_binding.accepts(origin, reply.reply()) {
            return Err(BridgeExchangeError::Unavailable);
        }
        Ok(reply)
    }

    fn authorize_operation(
        &self,
        request: &Request,
        operation: &OperationRequest,
        origin: Option<IntentOrigin>,
        stopped: &dyn Fn() -> bool,
    ) -> Result<(), BridgeExchangeError> {
        let preliminary = self.call(
            Request {
                id: request.id.clone(),
                command: Command::Read(ReadRequest::GetOperation {
                    wallet_id: operation.wallet_id,
                    selector: OperationSelector::ById(operation.operation_id),
                }),
            },
            BridgeControl {
                stopped,
                claim_application: &|| !stopped(),
            },
        )?;
        if !origin
            .is_some_and(|origin| origin.owns_payment(preliminary.reply(), operation.operation_id))
        {
            return Err(BridgeExchangeError::Unavailable);
        }
        Ok(())
    }

    fn call(&self, request: Request, control: BridgeControl<'_>) -> Exchange {
        let send = |request, control| {
            runtime_client::bridge_integration_with(
                ConnectionTarget::for_wallet(&self.directory, self.embedded.as_ref()),
                self.profile,
                self.wallet_id,
                self.recovery_generation,
                || (self.credential)(&self.directory),
                request,
                control,
            )
        };
        let Access::Local(local) = &self.access else {
            return send(request, control);
        };
        if !(local.check)() {
            return Err(BridgeExchangeError::Unavailable);
        }
        runtime_client::bridge_integration_local(
            &self.directory,
            self.profile,
            (self.wallet_id, self.recovery_generation),
            || (self.credential)(&self.directory),
            request,
            BridgeControl {
                stopped: control.stopped,
                claim_application: &|| (local.check)() && (control.claim_application)(),
            },
            || (local.check)() && (local.wake)(),
        )
    }
}

// Keep the association required of a reply after moving the request to the writer.
enum ReplyBinding {
    Unchecked,
    Prepared([u8; 32]),
    Operation([u8; 16]),
    LocalLookup(Option<[u8; 16]>),
    ProtectedLookup,
}

impl ReplyBinding {
    fn accepts(self, origin: Option<IntentOrigin>, reply: &Reply) -> bool {
        match self {
            Self::Unchecked => true,
            Self::Prepared(key) => {
                reply.error().is_some() || IntentOrigin::prepared_key(reply) == Some(key)
            }
            Self::Operation(id) => match reply.error() {
                Some(error) => error.operation_id.is_none_or(|operation| operation == id),
                None => origin.is_some_and(|origin| origin.owns_payment(reply, id)),
            },
            Self::LocalLookup(id) => IntentOrigin::local_lookup(origin, id, reply),
            Self::ProtectedLookup => origin.is_some_and(|origin| origin.allows_lookup(reply)),
        }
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
        Access::Ordinary,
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
        Access::Ordinary,
        move |state| credential.read(state),
    )
}

pub(crate) fn run_stdio_protected(
    directory: PathBuf,
    profile: Profile,
    wallet_id: [u8; 16],
    recovery_generation: [u8; 16],
    credential: IntegrationCredentialFile,
    authorize: Box<AuthorizeFrame>,
) -> io::Result<()> {
    run_stdio_with(
        directory,
        profile,
        wallet_id,
        recovery_generation,
        None,
        Access::Protected(authorize),
        move |state| credential.read(state),
    )
}

pub(crate) fn run_stdio_local(
    directory: PathBuf,
    profile: Profile,
    ids: [[u8; 16]; 3],
    credential: IntegrationCredentialFile,
    connection: LocalConnection,
) -> io::Result<()> {
    run_stdio_with(
        directory,
        profile,
        ids[0],
        ids[1],
        None,
        Access::Local(connection),
        move |state| credential.read(state),
    )
}

fn run_stdio_with(
    directory: PathBuf,
    profile: Profile,
    wallet_id: [u8; 16],
    recovery_generation: [u8; 16],
    embedded: Option<EmbeddedClient>,
    access: Access,
    credential: impl Fn(&Path) -> Result<IntegrationCredentials, ClientError> + Send + Sync + 'static,
) -> io::Result<()> {
    let gate = Arc::new(Gate::default());
    let protected = matches!(access, Access::Protected(_));
    let local = matches!(access, Access::Local(_));
    let bridge = Arc::new(Bridge {
        directory,
        profile,
        wallet_id,
        recovery_generation,
        credential: Box::new(credential),
        embedded,
        access,
    });
    let (events, ingress) = sync_channel(MAILBOX);
    let (outbox, output) = sync_channel(MAILBOX);
    let (jobs, requests) = sync_channel(CALLS_IN_FLIGHT);
    let requests = Arc::new(Mutex::new(requests));
    let (cancellations, cancellation_checks) = sync_channel::<Cancellation>(CALLS_IN_FLIGHT);

    drop(thread::Builder::new().spawn({
        let gate = Arc::clone(&gate);
        let bridge = Arc::clone(&bridge);
        let events = events.clone();
        move || write_output(&gate, &bridge, &events, output)
    })?);
    for _ in 0..CALLS_IN_FLIGHT {
        let bridge = Arc::clone(&bridge);
        let requests = Arc::clone(&requests);
        let events = events.clone();
        drop(thread::Builder::new().spawn(move || run_calls(&bridge, &requests, &events))?);
    }
    if protected {
        drop(thread::Builder::new().spawn(move || {
            while let Ok((call, frame)) = cancellation_checks.recv() {
                if !call.exchange_stopped()
                    && let Some(origin) = bridge.access.origin(frame, None)
                {
                    call.cancel(Some(origin));
                }
            }
        })?);
    }
    drop(thread::Builder::new().spawn({
        let gate = Arc::clone(&gate);
        move || read_input(&gate, &events)
    })?);

    Controller {
        session: Session::with_access(profile, !protected, local),
        gate,
        flights: Vec::new(),
        rate: Rate::default(),
        outbox,
        jobs,
        cancellations: protected.then_some(cancellations),
    }
    .run(ingress)
}

fn run_calls(bridge: &Bridge, requests: &Mutex<Receiver<CallJob>>, events: &SyncSender<Event>) {
    loop {
        let job = requests.lock().expect("MCP work queue").recv();
        let Ok(CallJob {
            request,
            frame,
            intent,
            call,
        }) = job
        else {
            break;
        };
        let exchange = if call.exchange_stopped() {
            Err(BridgeExchangeError::Unavailable)
        } else {
            let origin = bridge.access.origin(frame, intent);
            if let Access::Protected(_) = bridge.access
                && let Some(origin) = origin
            {
                call.bind_origin(origin);
            }
            bridge.exchange(
                request,
                origin,
                BridgeControl {
                    stopped: &|| call.exchange_stopped(),
                    claim_application: &|| call.claim_application(),
                },
            )
        };
        // The descriptor has closed. This call still owns its ID through output.
        if events.send(Event::ToolReply(call, exchange)).is_err() {
            break;
        }
    }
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
                if job
                    .call
                    .as_ref()
                    .map_or_else(|| gate.end().is_none(), |call| call.claim_output())
                {
                    let result = if let Some(call) = &job.call {
                        emit_call(&mut stdout, &job.output, call)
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
                } else if let Some(call) = job.call {
                    call.finish();
                }
            }
            Err(RecvTimeoutError::Disconnected) => return,
            Err(RecvTimeoutError::Timeout) if gate.idle() => {
                if let Some(active) = &mut subscription {
                    match active.check(gate, bridge) {
                        Err(()) => subscription = None,
                        Ok(Some(update))
                            if gate.end().is_none() && emit(&mut stdout, &update).is_err() =>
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

fn emit_call(stdout: &mut impl Write, output: &Output, call: &Call) -> io::Result<()> {
    let body = output
        .as_bytes()
        .strip_suffix(b"\n")
        .expect("MCP output has an LF delimiter");
    stdout.write_all(body)?;
    stdout.flush()?;
    // The reader may send its next request as soon as it sees this LF.
    call.finish();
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
                None,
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
    flights: Vec<Flight>,
    rate: Rate,
    outbox: SyncSender<WriteJob>,
    jobs: SyncSender<CallJob>,
    cancellations: Option<SyncSender<Cancellation>>,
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
            Event::ToolReply(call, reply) => self.complete(call, reply),
            Event::Terminal => Ok(()),
        }
    }

    fn input(&mut self, payload: &[u8]) -> Result<(), ()> {
        self.flights.retain(|flight| !flight.call.finished());
        let scoped = self.cancellations.is_some();
        let message = self
            .session
            .receive_with_live_check(payload, |id| {
                match self
                    .flights
                    .iter()
                    .find(|flight| &flight.id == id && !flight.call.finished())
                {
                    Some(flight) if flight.active && !flight.id.modern() && !scoped => {
                        LiveId::Retire
                    }
                    Some(_) => LiveId::Ignore,
                    None => LiveId::Vacant,
                }
            })
            .ok_or(())?;
        match message {
            Message::Ignore => Ok(()),
            Message::Reply(output) => self.write(output, SubscriptionChange::None),
            Message::Call { id, request } => {
                let intent = self.session.admitted_intent.take();
                self.call(id, ReplyKind::Tool(intent), request, payload, intent)
            }
            Message::ReadResource(id, resource) => self.call(
                id,
                ReplyKind::Resource(resource),
                resource.request(),
                payload,
                None,
            ),
            Message::Subscribe(id, resource) => self.call(
                id,
                ReplyKind::Subscribe(resource),
                resource.request(),
                payload,
                None,
            ),
            Message::Unsubscribe(id, resource) => self.write(
                result_output(&id, object([])).map_err(|_| ())?,
                SubscriptionChange::Remove(resource),
            ),
            Message::Cancel(id) => {
                if let Some(flight) = self
                    .flights
                    .iter()
                    .find(|flight| flight.active && flight.id == id)
                {
                    if let Some(checks) = &self.cancellations {
                        // Cancellation is best effort. A flood cannot replace
                        // the proof or target of an already queued check.
                        let _ = checks.try_send((Arc::clone(&flight.call), sha256(payload)));
                    } else {
                        flight.call.cancel(None);
                    }
                }
                Ok(())
            }
        }
    }

    fn call(
        &mut self,
        id: RequestId,
        kind: ReplyKind,
        request: Request,
        payload: &[u8],
        intent: Option<[u8; 32]>,
    ) -> Result<(), ()> {
        self.flights.retain(|flight| !flight.call.finished());
        let mut active = self.flights.iter().filter(|flight| flight.active);
        let full = active.clone().count() >= CALLS_IN_FLIGHT
            || (!id.modern() && active.any(|flight| !flight.id.modern()));
        if full || !self.rate.admit(Instant::now()) {
            return self.write(
                kind.refusal(&id, RefusalCode::Busy),
                SubscriptionChange::None,
            );
        }
        let call = self.gate.begin(true).ok_or(())?;
        self.flights.push(Flight {
            id,
            call: Arc::clone(&call),
            active: true,
            reply: Some(kind),
        });
        self.jobs
            .try_send(CallJob {
                request,
                frame: sha256(payload),
                intent,
                call,
            })
            .map_err(|_| ())
    }

    fn complete(&mut self, call: Arc<Call>, reply: Exchange) -> Result<(), ()> {
        let flight = self
            .flights
            .iter_mut()
            .find(|flight| Arc::ptr_eq(&flight.call, &call))
            .ok_or(())?;
        let kind = flight.reply.take().ok_or(())?;
        if call.cancelled() {
            call.finish();
            return Ok(());
        }
        let (output, subscription) = kind.complete(&flight.id, reply);
        self.queue(WriteJob {
            output,
            call: Some(call),
            subscription,
        })
    }

    fn write(&mut self, output: Output, subscription: SubscriptionChange) -> Result<(), ()> {
        let call = if let Some(id) = &output.id {
            let call = self.gate.begin(false).ok_or(())?;
            self.flights.push(Flight {
                id: id.clone(),
                call: Arc::clone(&call),
                active: false,
                reply: None,
            });
            Some(call)
        } else {
            None
        };
        self.queue(WriteJob {
            output,
            call,
            subscription,
        })
    }

    fn queue(&self, job: WriteJob) -> Result<(), ()> {
        self.outbox.try_send(job).map_err(|_| ())
    }
}

impl ReplyKind {
    fn refusal(&self, id: &RequestId, code: RefusalCode) -> Output {
        match self {
            Self::Tool(_) => id.tool_refusal(code),
            _ if id.modern() && code == RefusalCode::Busy => Error::ResourceBusy.output(Some(id)),
            _ if id.modern() => Error::InvalidParams.output(Some(id)),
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
        if let Self::Tool(intent) = self {
            let output = match intent {
                Some(_) => id.complete_call_with_intent(reply, intent),
                None => id.complete_call(reply),
            };
            return (output, SubscriptionChange::None);
        }
        let Ok(data) = reply.into_data() else {
            return (
                self.refusal(id, RefusalCode::Unavailable),
                SubscriptionChange::None,
            );
        };
        match self {
            Self::Tool(_) => unreachable!("tool replies handled above"),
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
        let previous = gate.begin(true).unwrap();
        assert!(previous.claim_application());
        assert!(previous.claim_output());
        let (outbox, replies) = sync_channel(1);
        let (jobs, requests) = sync_channel(1);
        let mut controller = Controller {
            session: Session::new(Profile::Chipnet),
            gate: Arc::clone(&gate),
            flights: vec![Flight {
                id: id("previous"),
                call: Arc::clone(&previous),
                active: true,
                reply: None,
            }],
            rate: Rate::default(),
            outbox,
            jobs,
            cancellations: None,
        };
        let mut next_read = |next| {
            controller
                .call(
                    id(next),
                    ReplyKind::Tool(None),
                    Request {
                        id: CorrelationId::new("mcp").unwrap(),
                        command: Command::Read(ReadRequest::ListWallets),
                    },
                    b"",
                    None,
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
        emit_call(&mut sink, &output, &previous).unwrap();
        assert!(
            !gate.idle(),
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

//! Process-lifetime adapter. The runtime alone owns authority and durable state.
use super::{Event as Message, Output, RequestId, Session, read_payload};
use crate::{
    contextual::Profile,
    local_client::{self, ClientError, IntegrationCredentials},
    local_protocol::{RefusalCode, Request},
    runtime_client::{
        self, BridgeControl, BridgeExchangeError, IntegrationCredentialFile,
        VerifiedIntegrationReply,
    },
};
use std::{
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{
        Arc,
        mpsc::{Receiver, SyncSender, sync_channel},
    },
    thread,
    time::{Duration, Instant},
};

mod gate;
use gate::{End, Gate};

const MAILBOX: usize = 8;
const CALLS_PER_WINDOW: u8 = 16;
const WINDOW: Duration = Duration::from_secs(1);

type Exchange = Result<VerifiedIntegrationReply, BridgeExchangeError>;

enum Event {
    Payload(Vec<u8>),
    ToolReply(Exchange),
    Terminal,
}

struct WriteJob {
    output: Output,
    for_call: bool,
}

enum Flight {
    Exchange(RequestId),
    Output(RequestId),
}

impl Flight {
    fn id(&self) -> &RequestId {
        match self {
            Self::Exchange(id) | Self::Output(id) => id,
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
    run_stdio_with(directory, profile, wallet_id, recovery_generation, |_| {
        local_client::integration_credentials()
    })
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
    run_stdio_with(
        directory,
        profile,
        wallet_id,
        recovery_generation,
        move |state| credential.read(state),
    )
}

fn run_stdio_with(
    directory: PathBuf,
    profile: Profile,
    wallet_id: [u8; 16],
    recovery_generation: [u8; 16],
    credential: impl Fn(&Path) -> Result<IntegrationCredentials, ClientError> + Send + 'static,
) -> io::Result<()> {
    let gate = Arc::new(Gate::default());
    let (events, ingress) = sync_channel(MAILBOX);
    let (outbox, output) = sync_channel(MAILBOX);
    let (jobs, requests) = sync_channel(1);

    drop(thread::Builder::new().spawn({
        let gate = Arc::clone(&gate);
        let events = events.clone();
        move || write_output(&gate, &events, output)
    })?);
    drop(thread::Builder::new().spawn({
        let gate = Arc::clone(&gate);
        let events = events.clone();
        move || {
            while let Ok(request) = requests.recv() {
                let stopped = || gate.exchange_stopped();
                let claim_application = || gate.claim_application();
                let exchange = runtime_client::bridge_integration_with(
                    &directory,
                    profile,
                    wallet_id,
                    recovery_generation,
                    || credential(&directory),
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

fn write_output(gate: &Gate, events: &SyncSender<Event>, outbox: Receiver<WriteJob>) {
    let mut stdout = io::stdout().lock();
    while let Ok(job) = outbox.recv() {
        if gate.claim_output(job.for_call)
            && stdout
                .write_all(job.output.as_bytes())
                .and_then(|()| stdout.flush())
                .is_err()
        {
            terminal(gate, events, End::Fault);
            return;
        }
        if gate.end().is_some() {
            return;
        }
        if job.for_call {
            // Publish completion here rather than queue an acknowledgment
            // behind a new request from a host that just read this reply.
            gate.finish_call();
        }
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
            Message::Call { id, request } => self.call(id, request),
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

    fn call(&mut self, id: RequestId, request: Request) -> Result<(), ()> {
        refresh_flight(&mut self.flight, &self.gate);
        if self.flight.is_some() {
            return self.write(id.tool_refusal(RefusalCode::Busy), false);
        }
        if !self.rate.admit(Instant::now()) {
            return self.write(id.tool_refusal(RefusalCode::Busy), false);
        }
        if !self.gate.begin_call() {
            return Err(());
        }
        self.flight = Some(Flight::Exchange(id));
        self.jobs.try_send(request).map_err(|_| ())
    }

    fn complete(&mut self, reply: Exchange) -> Result<(), ()> {
        let Some(Flight::Exchange(id)) = self.flight.take() else {
            return Err(());
        };
        if self.gate.cancelled() {
            self.gate.finish_call();
            return Ok(());
        }
        let output = match reply {
            Ok(reply) => id.complete_call(reply.into_reply()),
            Err(BridgeExchangeError::Unavailable) => id.tool_refusal(RefusalCode::Unavailable),
            Err(BridgeExchangeError::InvalidReply) => id.internal_error(),
        };
        self.flight = Some(Flight::Output(id));
        self.write(output, true)
    }

    fn write(&self, output: Output, for_call: bool) -> Result<(), ()> {
        self.outbox
            .try_send(WriteJob { output, for_call })
            .map_err(|_| ())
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

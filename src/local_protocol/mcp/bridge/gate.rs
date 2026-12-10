//! Connection retirement and per-call handoff. No I/O runs under either lock.
use super::IntentOrigin;
use std::sync::{Arc, Mutex};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum End {
    Eof,
    Fault,
}

#[derive(Default)]
struct Connection {
    end: Option<End>,
    active: usize,
}

#[derive(Default)]
pub(super) struct Gate(Mutex<Connection>);

impl Gate {
    pub(super) fn end(&self) -> Option<End> {
        self.0.lock().expect("MCP bridge gate").end
    }

    pub(super) fn retire(&self, reason: End) {
        self.0
            .lock()
            .expect("MCP bridge gate")
            .end
            .get_or_insert(reason);
    }

    pub(super) fn idle(&self) -> bool {
        self.0.lock().expect("MCP bridge gate").active == 0
    }

    pub(super) fn begin(self: &Arc<Self>, active: bool) -> Option<Arc<Call>> {
        let mut connection = self.0.lock().expect("MCP bridge gate");
        connection.end.is_none().then(|| {
            connection.active += usize::from(active);
            Arc::new(Call {
                gate: Arc::clone(self),
                active,
                state: Mutex::new(State {
                    phase: Phase::Pending,
                    origin: None,
                }),
            })
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Pending,
    ApplicationClaimed,
    OutputClaimed,
    Cancelled,
    Finished,
}

impl Phase {
    fn waiting(self) -> bool {
        matches!(self, Self::Pending | Self::ApplicationClaimed)
    }
}

struct State {
    phase: Phase,
    origin: Option<IntentOrigin>,
}

pub(super) struct Call {
    gate: Arc<Gate>,
    active: bool,
    state: Mutex<State>,
}

impl Call {
    fn while_live(&self, action: impl FnOnce(&mut State) -> bool) -> bool {
        let connection = self.gate.0.lock().expect("MCP bridge gate");
        connection.end.is_none() && action(&mut self.state.lock().expect("MCP call gate"))
    }

    pub(super) fn bind_origin(&self, origin: IntentOrigin) -> bool {
        self.while_live(|state| {
            if state.phase != Phase::Pending {
                return false;
            }
            state.origin = Some(origin);
            true
        })
    }

    pub(super) fn claim_application(&self) -> bool {
        self.while_live(|state| {
            if state.phase != Phase::Pending {
                return false;
            }
            state.phase = Phase::ApplicationClaimed;
            true
        })
    }

    pub(super) fn exchange_stopped(&self) -> bool {
        !self.while_live(|state| state.phase.waiting())
    }

    pub(super) fn cancel(&self, origin: Option<IntentOrigin>) -> bool {
        self.while_live(|state| {
            if !state.phase.waiting() || state.origin != origin {
                return false;
            }
            state.phase = Phase::Cancelled;
            true
        })
    }

    pub(super) fn cancelled(&self) -> bool {
        self.state.lock().expect("MCP call gate").phase == Phase::Cancelled
    }

    pub(super) fn claim_output(&self) -> bool {
        self.while_live(|state| {
            if !state.phase.waiting() {
                return false;
            }
            state.phase = Phase::OutputClaimed;
            true
        })
    }

    pub(super) fn finished(&self) -> bool {
        self.state.lock().expect("MCP call gate").phase == Phase::Finished
    }

    pub(super) fn finish(&self) {
        let mut connection = self.gate.0.lock().expect("MCP bridge gate");
        let mut state = self.state.lock().expect("MCP call gate");
        if state.phase != Phase::Finished {
            state.phase = Phase::Finished;
            connection.active -= usize::from(self.active);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_bound_origin_can_cancel_queued_output() {
        let gate = Arc::new(Gate::default());
        let origin = IntentOrigin::new([1; 32], [2; 32], [3; 32], [4; 32]);
        let other = IntentOrigin::new([1; 32], [5; 32], [3; 32], [4; 32]);
        let call = gate.begin(true).unwrap();
        assert!(call.bind_origin(origin));
        assert!(call.claim_application());
        assert!(!call.cancel(None));
        assert!(!call.cancel(Some(other)));
        assert!(call.cancel(Some(origin)));
        assert!(!call.claim_output());
        assert!(!gate.idle(), "cancelling does not release the slot");
        call.finish();
        assert!(gate.idle());

        let next = gate.begin(true).unwrap();
        assert!(next.claim_application());
        assert!(next.claim_output());
        assert!(
            !next.cancel(None),
            "the selected response already owns the write"
        );
        assert!(!next.claim_output());
        next.finish();
        assert!(gate.idle());
    }

    #[test]
    fn first_terminal_reason_prevents_claims_on_all_calls() {
        for (first, later) in [(End::Eof, End::Fault), (End::Fault, End::Eof)] {
            let gate = Arc::new(Gate::default());
            let one = gate.begin(true).unwrap();
            let two = gate.begin(true).unwrap();
            assert!(one.claim_application());
            gate.retire(first);
            gate.retire(later);
            assert_eq!(gate.end(), Some(first));
            assert!(one.exchange_stopped());
            assert!(!one.claim_output());
            assert!(!two.claim_application());
            assert!(gate.begin(false).is_none());
        }
    }
}

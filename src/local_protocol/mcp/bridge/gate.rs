//! The only ordering point shared by bridge threads. No I/O runs under it.
use std::sync::Mutex;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum End {
    Eof,
    Fault,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Call {
    Pending,
    ApplicationClaimed,
    OutputClaimed,
    Cancelled,
}

#[derive(Default)]
struct State {
    end: Option<End>,
    call: Option<Call>,
}

#[derive(Default)]
pub(super) struct Gate(Mutex<State>);

impl Gate {
    fn with<T>(&self, update: impl FnOnce(&mut State) -> T) -> T {
        update(&mut self.0.lock().expect("MCP bridge gate"))
    }

    pub(super) fn retire(&self, reason: End) {
        self.with(|state| {
            state.end.get_or_insert(reason);
        });
    }

    pub(super) fn end(&self) -> Option<End> {
        self.with(|state| state.end)
    }

    pub(super) fn begin_call(&self) -> bool {
        self.with(|state| {
            if state.end.is_some() || state.call.is_some() {
                return false;
            }
            state.call = Some(Call::Pending);
            true
        })
    }

    pub(super) fn claim_application(&self) -> bool {
        self.with(|state| {
            if state.end.is_some() || state.call != Some(Call::Pending) {
                return false;
            }
            state.call = Some(Call::ApplicationClaimed);
            true
        })
    }

    pub(super) fn exchange_stopped(&self) -> bool {
        self.with(|state| {
            state.end.is_some()
                || !matches!(state.call, Some(Call::Pending | Call::ApplicationClaimed))
        })
    }

    pub(super) fn cancel(&self) -> bool {
        self.with(|state| {
            if !matches!(state.call, Some(Call::Pending | Call::ApplicationClaimed)) {
                return false;
            }
            state.call = Some(Call::Cancelled);
            true
        })
    }

    pub(super) fn cancelled(&self) -> bool {
        self.with(|state| state.call == Some(Call::Cancelled))
    }

    pub(super) fn claim_output(&self, for_call: bool) -> bool {
        self.with(|state| {
            if state.end.is_some() {
                return false;
            }
            if for_call {
                if !matches!(state.call, Some(Call::Pending | Call::ApplicationClaimed)) {
                    return false;
                }
                state.call = Some(Call::OutputClaimed);
            }
            true
        })
    }

    pub(super) fn call_finished(&self) -> bool {
        self.with(|state| state.call.is_none())
    }

    pub(super) fn finish_call(&self) {
        self.with(|state| state.call = None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancelled_queued_output_is_skipped_but_a_claimed_write_cannot_be_recalled() {
        let gate = Gate::default();
        assert!(gate.begin_call());
        assert!(gate.claim_application());
        assert!(gate.cancel());
        assert!(!gate.claim_output(true));
        assert!(gate.claim_output(false), "ping can still be written");
        assert!(!gate.begin_call(), "cancel alone does not free the slot");
        gate.finish_call();

        assert!(gate.begin_call());
        assert!(gate.claim_application());
        assert!(gate.claim_output(true));
        assert!(
            !gate.cancel(),
            "the selected response already owns the write"
        );
        assert!(!gate.claim_output(true));
        assert!(!gate.begin_call(), "the writer still owns the slot");
        gate.finish_call();
        assert!(gate.begin_call());
    }

    #[test]
    fn first_terminal_reason_prevents_application_and_output_claims() {
        for (first, later) in [(End::Eof, End::Fault), (End::Fault, End::Eof)] {
            let gate = Gate::default();
            assert!(gate.begin_call());
            gate.retire(first);
            gate.retire(later);
            assert_eq!(gate.end(), Some(first));
            assert!(gate.exchange_stopped());
            assert!(!gate.claim_application());
            assert!(!gate.claim_output(true));
            assert!(!gate.claim_output(false));
            gate.finish_call();
            assert!(!gate.begin_call());
        }
    }
}

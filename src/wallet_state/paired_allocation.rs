//! Disjoint local issuance within one shared, fully watched HD account.

use crate::{
    bip32::{self, EXHAUSTED, Key},
    wallet_scan::{DerivationChain, MAX_WATCHES},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Role {
    Runner,
    Owner,
}

impl Role {
    const fn offset(self) -> u32 {
        match self {
            Self::Runner => 0,
            Self::Owner => 1,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct BranchPlan {
    cutover: u32,
    watch_end: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum NextError {
    InvalidFrontier,
    Derivation(bip32::Error),
}

impl BranchPlan {
    pub(crate) fn new(cutover: u32, watch_end: u32) -> Option<Self> {
        (watch_end <= EXHAUSTED && watch_end.checked_sub(cutover)? >= 2)
            .then_some(Self { cutover, watch_end })
    }

    pub(crate) fn cutover(self) -> u32 {
        self.cutover
    }

    pub(crate) fn watch_end(self) -> u32 {
        self.watch_end
    }

    /// Seal at the runner's exclusive allocator frontier without dropping its
    /// existing watch range, which can already extend beyond that frontier.
    pub(crate) fn preserves_runner_frontier(self, next: u32, watched_end: u32) -> bool {
        self.cutover == next && next <= watched_end && watched_end <= self.watch_end
    }

    pub(crate) fn start(self, role: Role) -> u32 {
        self.cutover + role.offset()
    }

    pub(crate) fn replay_start(self, role: Role) -> u32 {
        match role {
            Role::Runner => 0,
            Role::Owner => self.start(role),
        }
    }

    pub(crate) fn is_local_candidate(self, role: Role, index: u32) -> bool {
        (self.cutover..self.watch_end).contains(&index)
            && (index - self.cutover) % 2 == role.offset()
    }

    /// Allocate in the role's lane. The shared watch end is also the
    /// exhausted frontier for either lane, even when its parity differs.
    pub(crate) fn next_child(
        self,
        role: Role,
        candidate: u32,
        branch: &Key,
    ) -> Result<Option<(Key, u32, u32)>, NextError> {
        if candidate != self.watch_end && !self.is_local_candidate(role, candidate) {
            return Err(NextError::InvalidFrontier);
        }
        find_child(candidate, self.watch_end, 2, |index| branch.child(index))
    }

    /// Replay retained allocations. The runner's contiguous prefix keeps the
    /// exact original discovery order. The owner's ledger starts in its lane.
    pub(crate) fn replay_child(
        self,
        role: Role,
        candidate: u32,
        branch: &Key,
    ) -> Result<Option<(Key, u32, u32)>, NextError> {
        if role == Role::Runner && candidate < self.cutover {
            return find_child(candidate, self.cutover, 1, |index| branch.child(index));
        }
        self.next_child(role, candidate, branch)
    }
}

fn find_child<T>(
    mut candidate: u32,
    end: u32,
    step: u32,
    mut derive: impl FnMut(u32) -> Result<T, bip32::Error>,
) -> Result<Option<(T, u32, u32)>, NextError> {
    while candidate < end {
        let next = (candidate + step).min(end);
        match derive(candidate) {
            Ok(child) => return Ok(Some((child, candidate, next))),
            Err(bip32::Error::InvalidChild) => candidate = next,
            Err(error) => return Err(NextError::Derivation(error)),
        }
    }
    Ok(None)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct AllocationPlan {
    receive: BranchPlan,
    change: BranchPlan,
}

impl AllocationPlan {
    pub(crate) fn new(receive: BranchPlan, change: BranchPlan) -> Option<Self> {
        (u64::from(receive.watch_end()) + u64::from(change.watch_end()) <= MAX_WATCHES as u64)
            .then_some(Self { receive, change })
    }

    pub(crate) fn branch(self, chain: DerivationChain) -> BranchPlan {
        match chain {
            DerivationChain::Receive => self.receive,
            DerivationChain::Change => self.change,
        }
    }
}

/// The caller authenticates the agreement before creating this binding. The
/// local snapshot retains its digest alongside the agreed plan and role.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PairedAllocation {
    plan: AllocationPlan,
    role: Role,
    transcript_digest: [u8; 32],
}

impl PairedAllocation {
    pub(crate) fn new(
        plan: AllocationPlan,
        role: Role,
        transcript_digest: [u8; 32],
    ) -> Option<Self> {
        (transcript_digest != [0; 32]).then_some(Self {
            plan,
            role,
            transcript_digest,
        })
    }

    pub(crate) fn plan(self) -> AllocationPlan {
        self.plan
    }

    pub(crate) fn role(self) -> Role {
        self.role
    }

    pub(crate) fn transcript_digest(self) -> [u8; 32] {
        self.transcript_digest
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn derive_indices(plan: BranchPlan, role: Role, replay: bool) -> Vec<(u32, u32)> {
        let branch = Key::master(&[5; 32]).unwrap();
        let mut candidate = if replay {
            plan.replay_start(role)
        } else {
            plan.start(role)
        };
        let mut rows = Vec::new();
        loop {
            let derived = if replay {
                plan.replay_child(role, candidate, &branch)
            } else {
                plan.next_child(role, candidate, &branch)
            };
            let Some((child, index, next)) = derived.unwrap() else {
                return rows;
            };
            assert_eq!(
                child.public_key(),
                branch.child(index).unwrap().public_key()
            );
            rows.push((index, next));
            candidate = next;
        }
    }

    #[test]
    fn independent_lanes_preserve_the_runner_prefix_and_cover_the_shared_ranges() {
        let receive = BranchPlan::new(3, 8).unwrap();
        let change = BranchPlan::new(2, 6).unwrap();
        let plan = AllocationPlan::new(receive, change).unwrap();
        let receive = plan.branch(DerivationChain::Receive);
        let change = plan.branch(DerivationChain::Change);

        assert_eq!(
            derive_indices(receive, Role::Runner, false),
            [(3, 5), (5, 7), (7, 8)]
        );
        assert_eq!(
            derive_indices(receive, Role::Owner, false),
            [(4, 6), (6, 8)]
        );
        assert_eq!(
            derive_indices(receive, Role::Runner, true),
            [(0, 1), (1, 2), (2, 3), (3, 5), (5, 7), (7, 8)]
        );
        assert_eq!(derive_indices(receive, Role::Owner, true), [(4, 6), (6, 8)]);
        assert_eq!(
            derive_indices(change, Role::Runner, false),
            [(2, 4), (4, 6)]
        );
        assert_eq!(derive_indices(change, Role::Owner, false), [(3, 5), (5, 6)]);

        let branch = Key::master(&[5; 32]).unwrap();
        for wrong in [0, 3, 5, 7, 9, EXHAUSTED] {
            assert!(matches!(
                receive.replay_child(Role::Owner, wrong, &branch),
                Err(NextError::InvalidFrontier)
            ));
        }
        assert!(matches!(
            receive.next_child(Role::Runner, 2, &branch),
            Err(NextError::InvalidFrontier)
        ));
    }

    #[test]
    fn invalid_children_never_consume_a_peers_index_or_form_a_hardened_child() {
        let mut visited = Vec::new();
        let found = find_child(EXHAUSTED - 5, EXHAUSTED, 2, |index| {
            visited.push(index);
            if index == EXHAUSTED - 1 {
                Ok(index)
            } else {
                Err(bip32::Error::InvalidChild)
            }
        });
        assert_eq!(visited, [EXHAUSTED - 5, EXHAUSTED - 3, EXHAUSTED - 1]);
        assert_eq!(found, Ok(Some((EXHAUSTED - 1, EXHAUSTED - 1, EXHAUSTED))));
        assert_eq!(
            find_child(4, 5, 2, |_| Err::<(), _>(bip32::Error::InvalidChild)),
            Ok(None)
        );
        assert_eq!(
            find_child(4, 7, 2, |index| {
                assert_eq!(index, 4);
                Err::<(), _>(bip32::Error::InvalidMaster)
            }),
            Err(NextError::Derivation(bip32::Error::InvalidMaster))
        );
    }

    #[test]
    fn sealing_a_plan_preserves_prior_watches_and_refuses_unwatchable_ranges() {
        for (cutover, watch_end) in [(5, 3), (5, 5), (5, 6), (EXHAUSTED - 2, EXHAUSTED + 1)] {
            assert!(BranchPlan::new(cutover, watch_end).is_none());
        }
        assert!(BranchPlan::new(EXHAUSTED - 2, EXHAUSTED).is_some());
        let receive = BranchPlan::new(3, 8).unwrap();
        assert_eq!((receive.cutover(), receive.watch_end()), (3, 8));
        assert!(receive.preserves_runner_frontier(3, 3));
        assert!(receive.preserves_runner_frontier(3, 8));
        for (next, watched_end) in [(2, 8), (4, 8), (3, 2), (3, 9)] {
            assert!(!receive.preserves_runner_frontier(next, watched_end));
        }
        let limit = MAX_WATCHES as u32;
        assert!(AllocationPlan::new(receive, BranchPlan::new(0, limit - 8).unwrap()).is_some());
        assert!(AllocationPlan::new(receive, BranchPlan::new(0, limit - 7).unwrap()).is_none());
    }
}

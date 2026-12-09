//! Independent local wallet stores for one authenticated HD account.

use super::*;
use crate::wallet_state::paired_allocation::{AllocationPlan, BranchPlan, PairedAllocation, Role};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PairSource {
    pub(crate) profile: Profile,
    pub(crate) wallet_id: [u8; 16],
    pub(crate) account_id: [u8; 16],
    pub(crate) generation: [u8; 16],
    pub(crate) operation_id: [u8; 16],
    pub(crate) child_index: u32,
    pub(crate) address_hash: [u8; 20],
    pub(crate) plan: AllocationPlan,
}

const CHAINS: [DerivationChain; 2] = [DerivationChain::Receive, DerivationChain::Change];

fn frontiers(state: &State, chain: DerivationChain) -> (u32, u32) {
    match chain {
        DerivationChain::Receive => (state.receive_next, state.receive_watch_end()),
        DerivationChain::Change => (state.change_next, state.change_watch_end()),
    }
}

fn preserves_frontiers(state: &State, plan: AllocationPlan) -> bool {
    CHAINS.into_iter().all(|chain| {
        let (next, watched) = frontiers(state, chain);
        plan.branch(chain).preserves_runner_frontier(next, watched)
    })
}

fn eligible_source(state: &State) -> bool {
    state.seed.is_words()
        && !state.restricted
        && state.discovery_complete
        && state.authority_complete
        && state.restore.is_none()
        && state.recovery_sweeps.is_empty()
        && state.scan.start != wallet_scan::ScanStart::Pending
        && state.scan.utxos.is_empty()
        && state.scan.transaction_history.is_empty()
        && state.allocations.len() == 1
        && state
            .authority
            .operations
            .iter()
            .all(|op| !matches!(op.detail, OperationDetail::Payment(_)))
}

pub(super) fn preserves_pairing(old: &State, candidate: &State) -> bool {
    if old.pairing == candidate.pairing {
        return true;
    }
    old.pairing.is_none()
        && eligible_source(old)
        && candidate.pairing.is_some_and(|pairing| {
            pairing.role() == Role::Runner
                && preserves_frontiers(old, pairing.plan())
                && CHAINS.into_iter().all(|chain| {
                    let (next, end) = frontiers(candidate, chain);
                    let branch = pairing.plan().branch(chain);
                    (next, end) == (branch.cutover(), branch.watch_end())
                })
        })
}

impl Wallet {
    #[cfg(test)]
    pub(crate) fn create_bip39_fixture(
        path: &Path,
        profile: Profile,
        passphrase: &[u8],
        entropy: [u8; 32],
        clock: Clock,
    ) -> Result<Self> {
        struct Fixture(Option<Secret<32>>);
        impl Entropy for Fixture {
            fn fill(&mut self, output: &mut [u8]) -> io::Result<()> {
                if let Some(first) = self.0.take() {
                    output.copy_from_slice(first.as_bytes());
                    Ok(())
                } else {
                    OsEntropy.fill(output)
                }
            }
        }
        Self::initialize_new(
            || Ok(path),
            profile,
            passphrase,
            Initialization::Fresh {
                policy: authority::Policy::ApprovalRequired,
                fast_start: false,
                account: None,
            },
            &mut Fixture(Some(Secret::from_bytes(entropy))),
            clock,
        )
        .map(|result| result.wallet)
    }

    pub(crate) fn pairing_ephemeral(&self, nonce: &[u8; 32]) -> Result<Secret<32>> {
        let state = &self.authority()?.state;
        self.current_bytes()?;
        let key = match &state.seed {
            bip32::Seed::Configured(configured) => &configured.derived[..],
            bip32::Seed::Words(entropy) => entropy,
            bip32::Seed::Raw(_) | bip32::Seed::Delegated(_) => return Err(Error::UnsupportedData),
        };
        let mut hmac = crate::hmac::HmacSha256::new(key);
        hmac.update(b"olivine/paired-wallet/sender-ephemeral/v1\0");
        hmac.update(&state.wallet_id);
        hmac.update(&state.account);
        hmac.update(&state.generation);
        hmac.update(nonce);
        Ok(Secret::from_bytes(hmac.finalize()))
    }

    /// The first retained receive request is the account proof. The caller
    /// selects shared bounds before any signing material leaves the source.
    pub(crate) fn pairing_source(
        &self,
        operation_id: [u8; 16],
        receive_end: u32,
        change_end: u32,
    ) -> Result<PairSource> {
        let state = &self.authority()?.state;
        self.current_bytes()?;
        let (plan, allocation) = match state.pairing {
            Some(pairing) if pairing.role() == Role::Runner => {
                let plan = pairing.plan();
                if (receive_end, change_end)
                    != (
                        plan.branch(DerivationChain::Receive).watch_end(),
                        plan.branch(DerivationChain::Change).watch_end(),
                    )
                {
                    return Err(Error::RequestConflict);
                }
                let first = state
                    .allocations
                    .iter()
                    .filter(|row| row.chain == DerivationChain::Receive)
                    .min_by_key(|row| row.index)
                    .ok_or(Error::AuthorityUnavailable)?;
                (plan, first)
            }
            None if eligible_source(state) => {
                let receive = BranchPlan::new(state.receive_next, receive_end)
                    .ok_or(Error::InvalidArguments)?;
                let change = BranchPlan::new(state.change_next, change_end)
                    .ok_or(Error::InvalidArguments)?;
                let plan = AllocationPlan::new(receive, change).ok_or(Error::InvalidArguments)?;
                if !preserves_frontiers(state, plan) {
                    return Err(Error::InvalidArguments);
                }
                for (chain, change) in [
                    (DerivationChain::Receive, false),
                    (DerivationChain::Change, true),
                ] {
                    let key = state
                        .seed
                        .account(state.profile == Profile::Chipnet, change)
                        .map_err(|_| Error::Derivation)?;
                    let branch = plan.branch(chain);
                    for role in [Role::Runner, Role::Owner] {
                        if branch
                            .next_child(role, branch.start(role), &key)
                            .map_err(paired_allocation_error)?
                            .is_none()
                        {
                            return Err(Error::AddressExhausted);
                        }
                    }
                }
                (plan, &state.allocations[0])
            }
            _ => return Err(Error::AuthorityUnavailable),
        };
        if allocation.chain != DerivationChain::Receive
            || !state.authority.find_operation(&operation_id).is_some_and(|op| {
                matches!(op.detail, OperationDetail::Receive { allocation_id, .. } if allocation_id == allocation.id)
            })
        {
            return Err(Error::AuthorityUnavailable);
        }
        Ok(PairSource {
            profile: state.profile,
            wallet_id: state.wallet_id,
            account_id: state.account,
            generation: state.generation,
            operation_id,
            child_index: allocation.index,
            address_hash: allocation.script[3..23]
                .try_into()
                .map_err(|_| Error::InvalidState)?,
            plan,
        })
    }

    /// Commit the runner lane before any new copy of the seed can be exported.
    pub(crate) fn seal_runner_pair(
        &mut self,
        source: PairSource,
        transcript_digest: [u8; 32],
        clock: Clock,
    ) -> Result<()> {
        let receive_end = source.plan.branch(DerivationChain::Receive).watch_end();
        let change_end = source.plan.branch(DerivationChain::Change).watch_end();
        if self.pairing_source(source.operation_id, receive_end, change_end)? != source {
            return Err(Error::RequestConflict);
        }
        let state = &self.authority()?.state;
        let pairing = PairedAllocation::new(source.plan, Role::Runner, transcript_digest)
            .ok_or(Error::InvalidArguments)?;
        if let Some(existing) = state.pairing {
            return if existing == pairing {
                Ok(())
            } else {
                Err(Error::RequestConflict)
            };
        }
        let now = effect_time(clock, state.last_effect)?;
        let mut candidate = state.clone();
        candidate.pairing = Some(pairing);
        candidate.receive_watch_next = Some(receive_end);
        candidate.change_watch_next = Some(change_end);
        if (receive_end, change_end) != (state.receive_watch_end(), state.change_watch_end()) {
            candidate.scan.reset();
            candidate.availability = Availability::Unavailable;
        }
        candidate.last_effect = now;
        self.commit_payment_candidate(candidate, Some(now), &mut OsEntropy, ordinary_publish)
    }

    /// Caller has authenticated the exact signed offer and encrypted package.
    /// Derive and compare its known child again before creating a destination.
    pub(crate) fn import_paired_owner(
        destination: impl FnOnce() -> io::Result<std::path::PathBuf>,
        source: PairSource,
        transcript_digest: [u8; 32],
        package: &[u8],
        recovery_phrase: &[u8],
        new_vault: &[u8],
    ) -> Result<Self> {
        Self::import_paired_owner_at(
            destination,
            source,
            transcript_digest,
            package,
            recovery_phrase,
            new_vault,
            system_clock(),
        )
    }

    pub(crate) fn import_paired_owner_at(
        destination: impl FnOnce() -> io::Result<std::path::PathBuf>,
        source: PairSource,
        transcript_digest: [u8; 32],
        package: &[u8],
        recovery_phrase: &[u8],
        new_vault: &[u8],
        clock: Clock,
    ) -> Result<Self> {
        let pairing = PairedAllocation::new(source.plan, Role::Owner, transcript_digest)
            .ok_or(Error::InvalidArguments)?;
        let seed = Self::read_pair_package(source, package, recovery_phrase)?;
        Self::initialize_new(
            destination,
            source.profile,
            new_vault,
            Initialization::PairedOwner(seed, pairing),
            &mut OsEntropy,
            clock,
        )
        .map(|result| result.wallet)
    }

    pub(crate) fn verify_pair_package(
        source: PairSource,
        package: &[u8],
        recovery_phrase: &[u8],
    ) -> Result<()> {
        Self::read_pair_package(source, package, recovery_phrase).map(drop)
    }

    fn read_pair_package(
        source: PairSource,
        package: &[u8],
        recovery_phrase: &[u8],
    ) -> Result<bip32::Seed> {
        let (header, recovery) = authenticate_recovery(package, source.profile, recovery_phrase)?;
        let receive = source.plan.branch(DerivationChain::Receive);
        let change = source.plan.branch(DerivationChain::Change);
        let runner_frontier = |branch: BranchPlan, next| {
            next == branch.watch_end() || branch.is_local_candidate(Role::Runner, next)
        };
        if header.wallet_id != source.wallet_id
            || header.recovery_generation != source.generation
            || recovery.account != source.account_id
            || !recovery.seed.is_words()
            || !recovery.frontiers_complete
            || source.child_index >= receive.cutover()
            || !runner_frontier(receive, recovery.receive_next)
            || !runner_frontier(change, recovery.change_next)
            || recovery.receive_watch_next != Some(receive.watch_end())
            || recovery.change_watch_next != Some(change.watch_end())
            || receive_child_hash(&recovery.seed, source.profile, source.child_index)?
                != source.address_hash
        {
            return Err(Error::AccountMismatch);
        }
        Ok(recovery.seed.clone())
    }

    /// Check that an independently reopened store uses the paired owner lane
    /// and the exact known source request before producing an acknowledgment.
    pub(crate) fn verify_paired_owner(
        &self,
        source: PairSource,
        transcript: [u8; 32],
    ) -> Result<()> {
        let state = &self.authority()?.state;
        if state.profile != source.profile
            || state.pairing != PairedAllocation::new(source.plan, Role::Owner, transcript)
            || state.pairing.is_none()
            || receive_child_hash(&state.seed, source.profile, source.child_index)?
                != source.address_hash
        {
            return Err(Error::AccountMismatch);
        }
        self.current_bytes().map(drop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_fixture::ScratchDirectory;
    use crate::wallet::payments::conformance::PASS;

    const PROFILE: Profile = Profile::Chipnet;
    const RECOVERY: &[u8] = b"synthetic paired transfer code";
    const OWNER: &[u8] = b"separate synthetic owner vault";
    const TRANSCRIPT: [u8; 32] = [0x82; 32];

    fn index(wallet: &Wallet, receive: &Receive) -> u32 {
        wallet
            .authority()
            .unwrap()
            .state
            .allocations
            .iter()
            .find(|row| row.id == receive.allocation_id)
            .unwrap()
            .index
    }

    #[test]
    fn paired_stores_reopen_independently_with_disjoint_inclusive_watches() {
        let scratch =
            ScratchDirectory::in_parent(&std::env::temp_dir().canonicalize().unwrap(), "pair");
        let runner_path = scratch.path("runner");
        let owner_path = scratch.path("mac");
        let mut runner =
            Wallet::create_bip39_fixture(&runner_path, PROFILE, PASS, [0; 32], system_clock())
                .unwrap();
        runner.unlock(PASS).unwrap();
        let clock = system_clock();
        let runner_id = runner.info().unwrap().account_id;
        let first = runner.receive(runner_id, PROFILE, [1; 32], clock).unwrap();
        assert_eq!(index(&runner, &first), 0);
        let source = runner.pairing_source(first.operation_id, 8, 8).unwrap();
        assert_eq!(cashaddr::p2pkh_script(&source.address_hash), first.script);
        runner.seal_runner_pair(source, TRANSCRIPT, clock).unwrap();
        runner
            .seal_runner_pair(source, TRANSCRIPT, Clock::Unavailable)
            .unwrap();
        assert!(matches!(
            runner.seal_runner_pair(source, [2; 32], clock),
            Err(Error::RequestConflict)
        ));
        let export = runner
            .export_recovery("pair.oliv", RECOVERY, clock)
            .unwrap();
        let package = std::fs::read(runner_path.join(export.filename)).unwrap();
        let runner_state = &runner.authority().unwrap().state;
        let common_watches = watch_scripts(runner_state).unwrap();
        assert_eq!(common_watches.len(), 16);
        assert_eq!(
            payments::next_watched_change(runner_state)
                .unwrap()
                .unwrap()
                .1,
            0
        );
        drop(runner);

        let wrong = PairSource {
            address_hash: [3; 20],
            ..source
        };
        assert!(matches!(
            Wallet::import_paired_owner(
                || panic!("wrong source must not open a destination"),
                wrong,
                TRANSCRIPT,
                &package,
                RECOVERY,
                OWNER,
            ),
            Err(Error::AccountMismatch)
        ));
        let owner = Wallet::import_paired_owner(
            || Ok(owner_path.clone()),
            source,
            TRANSCRIPT,
            &package,
            RECOVERY,
            OWNER,
        )
        .unwrap();
        drop(owner);
        let mut owner = Wallet::open(&owner_path, PROFILE).unwrap();
        assert!(matches!(owner.unlock(PASS), Err(Error::Authentication)));
        owner.unlock(OWNER).unwrap();
        owner.verify_paired_owner(source, TRANSCRIPT).unwrap();
        assert!(matches!(
            owner.verify_paired_owner(source, [4; 32]),
            Err(Error::AccountMismatch)
        ));
        let owner_id = owner.info().unwrap().account_id;
        assert_ne!(owner_id, runner_id);
        assert!(!owner.info().unwrap().restricted);
        let owner_state = &owner.authority().unwrap().state;
        assert!(owner_state.authority.grants.is_empty());
        assert_eq!(watch_scripts(owner_state).unwrap(), common_watches);
        assert_eq!(
            payments::next_watched_change(owner_state)
                .unwrap()
                .unwrap()
                .1,
            1
        );
        assert!(matches!(
            owner.receive(runner_id, PROFILE, [4; 32], system_clock()),
            Err(Error::AccountMismatch)
        ));
        let first_owner = owner
            .receive(owner_id, PROFILE, [3; 32], system_clock())
            .unwrap();
        let second_owner = owner
            .receive(owner_id, PROFILE, [4; 32], system_clock())
            .unwrap();
        assert_eq!(
            [index(&owner, &first_owner), index(&owner, &second_owner)],
            [2, 4]
        );
        drop(owner);

        let mut runner = Wallet::open(&runner_path, PROFILE).unwrap();
        runner.unlock(PASS).unwrap();
        assert_eq!(
            runner
                .receive(runner_id, PROFILE, [1; 32], Clock::Unavailable)
                .unwrap(),
            first
        );
        let first_runner = runner.receive(runner_id, PROFILE, [3; 32], clock).unwrap();
        let second_runner = runner.receive(runner_id, PROFILE, [4; 32], clock).unwrap();
        assert_eq!(
            [
                index(&runner, &first_runner),
                index(&runner, &second_runner)
            ],
            [1, 3]
        );
        assert_ne!(first_runner.address, first_owner.address);
        assert_ne!(second_runner.address, second_owner.address);
    }
}

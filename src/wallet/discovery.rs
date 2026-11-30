//! Transient recovery observations over selected complete blocks.

use std::{collections::BTreeSet, ops::Range};

use crate::{
    block::{Block, Limits},
    chain::Chain,
    contextual::Profile,
    transaction::{AssetKind, Outpoint},
    wallet_scan::{self, Watch},
};

use super::{
    ChainPoint, DerivationChain, Error, OwnerSession, ReadSession, Result, State, Wallet,
    append_watch_scripts, auth, bip32,
};

// Use the same body count as one default foreground synchronization pass.
const MAX_WINDOW_BLOCKS: usize = 32;

/// A matching output creation. This does not establish that it is unspent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiscoveryOutputObservation {
    pub outpoint: Outpoint,
    pub child_index: u32,
    pub amount_sat: u64,
    pub asset_kind: AssetKind,
    pub coinbase: bool,
}

/// Historical observations limited to one block and one raw child interval.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveryBlockObservation {
    pub profile: Profile,
    pub point: ChainPoint,
    pub branch: DerivationChain,
    pub children: Range<u32>,
    pub outputs: Vec<DiscoveryOutputObservation>,
}

#[derive(Default)]
struct ObservationScope {
    max_matches: Option<usize>,
    include_saved_frontiers: bool,
}

impl Wallet {
    /// Inspect a caller-selected admitted block without publishing wallet state.
    ///
    /// The caller supplies an immutable contextual selection, not network
    /// freshness or durable header-store evidence. The result neither follows
    /// spends nor establishes completeness outside the given block and range.
    pub fn inspect_recovery_discovery_block(
        &self,
        owner: &OwnerSession,
        chain: &Chain,
        block: &Block<'_>,
        branch: DerivationChain,
        children: Range<u32>,
    ) -> Result<DiscoveryBlockObservation> {
        self.inspect_recovery_discovery_window(
            owner,
            chain,
            std::slice::from_ref(block),
            branch,
            children,
        )?
        .pop()
        .ok_or(Error::InvalidState)
    }

    /// Inspect consecutive complete blocks on the caller's admitted selection.
    ///
    /// Return one observation per supplied block in ascending height order,
    /// including blocks with no matches. The slice must contain 1–32 blocks.
    /// The byte, record and matching-output limits apply across the whole
    /// window. Any refusal returns no observations and publishes no state.
    /// Results report creations only; they establish neither current
    /// spendability nor complete discovery.
    pub fn inspect_recovery_discovery_window(
        &self,
        owner: &OwnerSession,
        chain: &Chain,
        blocks: &[Block<'_>],
        branch: DerivationChain,
        children: Range<u32>,
    ) -> Result<Vec<DiscoveryBlockObservation>> {
        self.inspect_recovery_discovery_window_inner(
            owner,
            chain,
            blocks,
            branch,
            children,
            ObservationScope::default(),
        )
    }

    /// Check the held owner binding after the runtime verifies its durable sources.
    pub(crate) fn runtime_discovery_source(
        &self,
        owner: &OwnerSession,
        wallet_id: [u8; 16],
        include_saved_frontiers: bool,
    ) -> Result<[u8; 32]> {
        auth::current_session_time(self, ReadSession::Owner(owner), None)?;
        if self
            .recovery_discovery_state(include_saved_frontiers)?
            .wallet_id
            != wallet_id
        {
            return Err(Error::AuthorityUnavailable);
        }
        Ok(self.disk_hash)
    }

    pub(crate) fn inspect_recovery_discovery_block_with_limit(
        &self,
        owner: &OwnerSession,
        chain: &Chain,
        block: &Block<'_>,
        branch: DerivationChain,
        children: Range<u32>,
        max_matches: usize,
    ) -> Result<DiscoveryBlockObservation> {
        self.inspect_recovery_discovery_window_inner(
            owner,
            chain,
            std::slice::from_ref(block),
            branch,
            children,
            ObservationScope {
                max_matches: Some(max_matches),
                include_saved_frontiers: false,
            },
        )?
        .pop()
        .ok_or(Error::InvalidState)
    }

    /// Observe creations and matched input prevouts on one admitted block.
    /// Include same-block creations even when their spend precedes them in CTOR.
    pub(crate) fn inspect_recovery_coverage_block(
        &self,
        owner: &OwnerSession,
        chain: &Chain,
        block: &Block<'_>,
        watch: (DerivationChain, Range<u32>),
        candidates: &[Outpoint],
        max_matches: usize,
    ) -> Result<(DiscoveryBlockObservation, Vec<Outpoint>)> {
        let observation = self
            .inspect_recovery_discovery_window_inner(
                owner,
                chain,
                std::slice::from_ref(block),
                watch.0,
                watch.1,
                ObservationScope {
                    max_matches: Some(max_matches),
                    include_saved_frontiers: true,
                },
            )?
            .pop()
            .ok_or(Error::InvalidState)?;
        let spends = match_spends(block, candidates, &observation.outputs, max_matches)?;
        auth::validate_owner(self, owner)?;
        Ok((observation, spends))
    }

    fn recovery_discovery_state(&self, include_saved_frontiers: bool) -> Result<&State> {
        let state = &self.authority()?.state;
        let ineligible = if include_saved_frontiers {
            state.authority_complete
        } else {
            state.discovery_complete
        };
        if !state.restricted || ineligible {
            return Err(Error::AuthorityUnavailable);
        }
        Ok(state)
    }

    fn inspect_recovery_discovery_window_inner(
        &self,
        owner: &OwnerSession,
        chain: &Chain,
        blocks: &[Block<'_>],
        branch: DerivationChain,
        children: Range<u32>,
        scope: ObservationScope,
    ) -> Result<Vec<DiscoveryBlockObservation>> {
        auth::validate_owner(self, owner)?;
        let state = self.recovery_discovery_state(scope.include_saved_frontiers)?;
        let count = candidate_count(&children)?;
        if chain.profile() != state.profile {
            return Err(Error::ProfileMismatch);
        }
        check_window_count(blocks.len())?;
        let mut body_budget = (0, 0);
        for block in blocks {
            body_budget = accumulate_body_budget(
                body_budget,
                (
                    block.raw_bytes().len(),
                    wallet_scan::block_record_count(block)?,
                ),
            )?;
        }
        let path = chain.selected_path();
        let mut points: Vec<ChainPoint> = Vec::new();
        points
            .try_reserve_exact(blocks.len())
            .map_err(|_| Error::ResourceUnavailable)?;
        for block in blocks {
            let point = wallet_scan::selected_block_point(chain, block, &path)?;
            if let Some(previous) = points.last()
                && previous.height.checked_add(1) != Some(point.height)
            {
                return Err(wallet_scan::Error::OutOfOrder.into());
            }
            points.push(point);
        }
        let mut watches = Vec::new();
        watches
            .try_reserve_exact(count)
            .map_err(|_| Error::ResourceUnavailable)?;
        append_watch_scripts(
            &state.seed,
            state.profile,
            branch,
            children.clone(),
            &mut watches,
        )?;
        prepare_watches(&mut watches)?;
        let observations = observe_window(
            state.profile,
            branch,
            &children,
            blocks,
            &points,
            &watches,
            scope.max_matches,
        )?;
        auth::validate_owner(self, owner)?;
        Ok(observations)
    }
}

fn match_spends(
    block: &Block<'_>,
    candidates: &[Outpoint],
    creations: &[DiscoveryOutputObservation],
    limit: usize,
) -> Result<Vec<Outpoint>> {
    let wanted: BTreeSet<_> = candidates
        .iter()
        .copied()
        .chain(creations.iter().map(|row| row.outpoint))
        .collect();
    let mut spent = BTreeSet::new();
    for tx in block.transactions().iter().filter(|tx| !tx.is_coinbase()) {
        for input in tx.inputs() {
            if wanted.contains(&input.previous_output)
                && (!spent.insert(input.previous_output) || spent.len() > limit)
            {
                return Err(Error::UnsupportedData);
            }
        }
    }
    Ok(spent.into_iter().collect())
}

fn candidate_count(children: &Range<u32>) -> Result<usize> {
    if children.start >= children.end || children.end > bip32::EXHAUSTED {
        return Err(Error::InvalidArguments);
    }
    let width =
        usize::try_from(children.end - children.start).map_err(|_| Error::ResourceUnavailable)?;
    if width > wallet_scan::MAX_WATCHES {
        return Err(Error::ResourceUnavailable);
    }
    Ok(width)
}

fn check_body_budget(bytes: usize, records: usize) -> Result<()> {
    if bytes > Limits::default().max_block_bytes || records > wallet_scan::MAX_BLOCK_RECORDS {
        return Err(Error::ResourceUnavailable);
    }
    Ok(())
}

fn check_window_count(count: usize) -> Result<()> {
    if count == 0 {
        return Err(Error::InvalidArguments);
    }
    if count > MAX_WINDOW_BLOCKS {
        return Err(Error::ResourceUnavailable);
    }
    Ok(())
}

fn accumulate_body_budget(
    (bytes, records): (usize, usize),
    (body_bytes, body_records): (usize, usize),
) -> Result<(usize, usize)> {
    let bytes = bytes
        .checked_add(body_bytes)
        .ok_or(Error::ResourceUnavailable)?;
    let records = records
        .checked_add(body_records)
        .ok_or(Error::ResourceUnavailable)?;
    check_body_budget(bytes, records)?;
    Ok((bytes, records))
}

fn check_match_budget(count: usize) -> Result<()> {
    if count > wallet_scan::MAX_RETAINED_RECORDS {
        return Err(Error::ResourceUnavailable);
    }
    Ok(())
}

fn prepare_watches(watches: &mut [Watch]) -> Result<()> {
    watches.sort_unstable_by_key(|watch| watch.script);
    if watches
        .windows(2)
        .any(|pair| pair[0].script == pair[1].script)
    {
        return Err(wallet_scan::Error::InvalidState.into());
    }
    Ok(())
}

fn observe_window(
    profile: Profile,
    branch: DerivationChain,
    children: &Range<u32>,
    blocks: &[Block<'_>],
    points: &[ChainPoint],
    watches: &[Watch],
    max_matches: Option<usize>,
) -> Result<Vec<DiscoveryBlockObservation>> {
    let mut observations = Vec::new();
    observations
        .try_reserve_exact(blocks.len())
        .map_err(|_| Error::ResourceUnavailable)?;
    let mut matched = 0;
    for (block, &point) in blocks.iter().zip(points) {
        observations.push(DiscoveryBlockObservation {
            profile,
            point,
            branch,
            children: children.clone(),
            outputs: match_creations(block, watches, &mut matched, max_matches)?,
        });
    }
    Ok(observations)
}

fn match_creations(
    block: &Block<'_>,
    watches: &[Watch],
    matched: &mut usize,
    max_matches: Option<usize>,
) -> Result<Vec<DiscoveryOutputObservation>> {
    let mut outputs = Vec::new();
    for tx in block.transactions() {
        let txid = tx.txid();
        let coinbase = tx.is_coinbase();
        for (index, output) in tx.outputs().iter().enumerate() {
            let Ok(watch) =
                watches.binary_search_by(|row| row.script.as_slice().cmp(output.locking_script))
            else {
                continue;
            };
            if max_matches.is_some_and(|max| *matched >= max) {
                return Err(Error::UnsupportedData);
            }
            check_match_budget(*matched + 1)?;
            outputs
                .try_reserve(1)
                .map_err(|_| Error::ResourceUnavailable)?;
            outputs.push(DiscoveryOutputObservation {
                outpoint: Outpoint {
                    txid,
                    index: u32::try_from(index).map_err(|_| Error::ResourceUnavailable)?,
                },
                child_index: watches[watch].child_index,
                amount_sat: output.amount_sat,
                asset_kind: if output.token.is_some() {
                    AssetKind::TokenBearing
                } else {
                    AssetKind::PlainBch
                },
                coinbase,
            });
            *matched += 1;
        }
    }
    Ok(outputs)
}

#[cfg(test)]
mod conformance;
#[cfg(test)]
mod custody_conformance;
#[cfg(test)]
mod window_conformance;

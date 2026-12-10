//! One canonical persisted observation/status and ephemeral eligibility model.
//!
//! The selected peer and supported OS clock are trusted inputs. A current view
//! is an eligibility projection, never signing, grant or payment authority.

use std::time::Duration;

use crate::{
    chain::Chain,
    contextual::{FUTURE_LIMIT_SECONDS, Profile},
    runtime_clock::{self, Sample},
    wallet_scan::{ChainPoint, ScanState},
};

const MAX_OBSERVATION_AGE: Duration = Duration::from_secs(60);
const MAX_TIP_AGE: u64 = 7_200;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Observation {
    pub tip: ChainPoint,
    pub observed_utc: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Availability {
    Unavailable,
    CatchingUp,
    Current,
    Unsupported,
    ClockUncertain,
}

impl Availability {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unavailable => "unavailable",
            Self::CatchingUp => "catchingUp",
            Self::Current => "current",
            Self::Unsupported => "unsupported",
            Self::ClockUncertain => "clockUncertain",
        }
    }
}

impl TryFrom<&str> for Availability {
    type Error = ();
    fn try_from(value: &str) -> Result<Self, Self::Error> {
        match value {
            "unavailable" => Ok(Self::Unavailable),
            "catchingUp" => Ok(Self::CatchingUp),
            "current" => Ok(Self::Current),
            "unsupported" => Ok(Self::Unsupported),
            "clockUncertain" => Ok(Self::ClockUncertain),
            _ => Err(()),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Blocker {
    Unavailable,
    ClockUncertain,
    UnsupportedData,
    StaleState,
    ScanIncomplete,
    RecoveryRequired,
    AccountRestricted,
    PendingReconciliation,
    InsufficientFunds,
}

impl Blocker {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unavailable => "unavailable",
            Self::ClockUncertain => "clockUncertain",
            Self::UnsupportedData => "unsupportedData",
            Self::StaleState => "staleState",
            Self::ScanIncomplete => "scanIncomplete",
            Self::RecoveryRequired => "recoveryRequired",
            Self::AccountRestricted => "accountRestricted",
            Self::PendingReconciliation => "pendingReconciliation",
            Self::InsufficientFunds => "insufficientFunds",
        }
    }
}

/// Whole-wallet facts supplied by the existing authoritative state owner.
/// None of these fields is a caller-provided readiness result.
pub(crate) struct Context<'a> {
    pub(crate) scan: &'a ScanState,
    pub(crate) discovery_complete: bool,
    pub(crate) recovery_watch_scan: bool,
    pub(crate) authority_complete: bool,
    pub(crate) restricted: bool,
    pub(crate) spending_gate_clear: bool,
    pub(crate) change_covered: bool,
    // Effective watched end. Allocation inside this range does not renew or
    // invalidate the original coverage proof.
    pub(crate) receive_next: u32,
    pub(crate) change_watch_next: u32,
    pub(crate) last_effect: u64,
    pub(crate) observation: Option<&'a Observation>,
    pub(crate) availability: Availability,
    pub(crate) eligible_plain_sat: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Evaluation {
    pub(crate) availability: Availability,
    pub(crate) spend_ready: bool,
    pub(crate) blocker: Option<Blocker>,
}

/// Process-local evidence. It is deliberately absent from serialized state.
#[derive(Clone, Debug)]
pub(crate) struct Proof {
    profile: Profile,
    observation: Observation,
    receive_next: u32,
    change_watch_next: u32,
    sample: Sample,
}

impl Proof {
    pub(crate) fn mint(
        chain: &Chain,
        scan: &ScanState,
        discovery_complete: bool,
        receive_next: u32,
        change_watch_next: u32,
        sample: &Sample,
    ) -> Result<Self, Blocker> {
        let tip = tip_context(chain).ok_or(Blocker::StaleState)?;
        if !scan.complete() || !scan.matches_selected_chain(chain) {
            return Err(Blocker::ScanIncomplete);
        }
        if !discovery_complete {
            return Err(Blocker::RecoveryRequired);
        }
        if !tip.supported {
            return Err(Blocker::UnsupportedData);
        }
        Ok(Self {
            profile: chain.profile(),
            observation: Observation {
                tip: tip.point,
                observed_utc: sample.utc(),
            },
            receive_next,
            change_watch_next,
            sample: sample.clone(),
        })
    }

    /// Match the original accepted receipt, including monitor and subsecond
    /// monotonic identity. Equal persisted tip/UTC labels cannot renew it.
    pub(crate) fn matches_sample(&self, sample: &Sample) -> bool {
        self.sample.elapsed_since(sample) == Some((Duration::ZERO, Duration::ZERO))
    }

    pub(crate) fn observation(&self) -> Observation {
        self.observation
    }
}

/// Validate persisted coherence, without treating a stored label as live proof.
/// Historical observations may refer to a detached or higher former tip.
pub(crate) fn validate_stored(
    profile: Profile,
    scan: &ScanState,
    discovery_complete: bool,
    observation: Option<&Observation>,
    availability: Availability,
    last_effect: u64,
) -> Result<(), ()> {
    if let Some(observation) = observation
        && (observation.observed_utc > last_effect
            || observation.tip.height < profile.checkpoint_height()
            || observation.tip.height > i32::MAX as u32
            || (observation.tip.height == profile.checkpoint_height()
                && observation.tip.hash != profile.checkpoint_hash()))
    {
        return Err(());
    }
    if availability == Availability::Current
        && (!scan.complete()
            || !discovery_complete
            || observation.is_none_or(|observation| observation.tip != scan.selected_tip))
    {
        return Err(());
    }
    Ok(())
}

pub(crate) fn evaluate(chain: &Chain, context: Context<'_>, proof: Option<&Proof>) -> Evaluation {
    let refreshed = proof
        .map(|proof| proof.sample.refresh(context.last_effect))
        .transpose();
    evaluate_context(
        chain,
        context,
        proof,
        refreshed
            .as_ref()
            .map(|sample| sample.as_ref())
            .map_err(|error| *error),
    )
}

/// Owner inspection with no accepted clock still uses the one policy model.
pub(crate) fn evaluate_unavailable(
    chain: &Chain,
    context: Context<'_>,
    proof: Option<&Proof>,
) -> Evaluation {
    evaluate_context(
        chain,
        context,
        proof,
        Err(runtime_clock::Error::Unavailable),
    )
}

/// The real query wrapper and clocked publication use the same evaluation path.
/// `now` remains opaque accepted clock evidence, not a caller readiness value.
pub(crate) fn evaluate_at(
    chain: &Chain,
    context: Context<'_>,
    proof: Option<&Proof>,
    now: &Sample,
) -> Evaluation {
    evaluate_context(chain, context, proof, Ok(Some(now)))
}

fn evaluate_context(
    chain: &Chain,
    context: Context<'_>,
    proof: Option<&Proof>,
    now: Result<Option<&Sample>, runtime_clock::Error>,
) -> Evaluation {
    let Some(tip) = tip_context(chain) else {
        return blocked(Availability::Unavailable, Blocker::StaleState);
    };
    let sample = now.as_ref().ok().and_then(|sample| *sample);
    let clock_healthy =
        now.is_ok() && sample.is_none_or(|sample| sample.utc() >= context.last_effect);
    let now_utc = sample.map_or(0, Sample::utc);
    let live = proof.map(|proof| {
        let elapsed = sample.and_then(|sample| sample.elapsed_since(&proof.sample));
        Live {
            matches: proof.profile == chain.profile()
                && proof.observation.tip == tip.point
                && context.scan.matches_selected_chain(chain)
                && context.scan.scan_tip == Some(tip.point)
                && context.receive_next == proof.receive_next
                && context.change_watch_next == proof.change_watch_next
                && context.observation == Some(&proof.observation),
            utc_age: elapsed.map(|elapsed| elapsed.0),
            monotonic_age: elapsed.map(|elapsed| elapsed.1),
        }
    });
    evaluate_policy(Facts {
        clock_healthy,
        now_utc,
        tip_timestamp: tip.timestamp,
        supported: tip.supported,
        availability: context.availability,
        observation_present: context.observation.is_some(),
        live,
        scan_complete: context.scan.complete(),
        discovery_complete: context.discovery_complete,
        recovery_watch_scan: context.recovery_watch_scan,
        authority_complete: context.authority_complete,
        restricted: context.restricted,
        spending_gate_clear: context.spending_gate_clear,
        change_covered: context.change_covered,
        eligible_plain_sat: context.eligible_plain_sat,
    })
}

struct TipContext {
    point: ChainPoint,
    timestamp: u64,
    supported: bool,
}

pub(crate) fn supports_next(chain: &Chain) -> bool {
    tip_context(chain).is_some_and(|tip| tip.supported)
}

/// Timing evidence for a successfully verified live header observation.
#[derive(Clone)]
pub(crate) struct CurrentHeaderObservation {
    tip_timestamp: u64,
    observed: Sample,
    checked: Sample,
}

impl CurrentHeaderObservation {
    fn is_current_at(&self, now: &Sample) -> bool {
        let elapsed = now.elapsed_since(&self.observed);
        observation_current(
            now.utc(),
            self.tip_timestamp,
            elapsed.map(|(utc, _)| utc),
            elapsed.map(|(_, monotonic)| monotonic),
        )
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn is_current(&self) -> bool {
        self.checked
            .refresh(self.checked.utc())
            .is_ok_and(|now| self.is_current_at(&now))
    }
}

/// Check a live terminal header observation before any wallet bodies are
/// scanned. The synchronizer authenticates the source and terminal response.
pub(crate) fn header_observation_current(
    chain: &Chain,
    point: ChainPoint,
    observed: &Sample,
    now: &Sample,
) -> bool {
    current_header_observation(chain, point, observed, now).is_some()
}

pub(crate) fn current_header_observation(
    chain: &Chain,
    point: ChainPoint,
    observed: &Sample,
    now: &Sample,
) -> Option<CurrentHeaderObservation> {
    let tip = tip_context(chain)?;
    if tip.point != point || !tip.supported {
        return None;
    }
    let evidence = CurrentHeaderObservation {
        tip_timestamp: tip.timestamp,
        observed: observed.clone(),
        checked: now.clone(),
    };
    evidence
        .is_current_at(&evidence.checked)
        .then_some(evidence)
}

fn tip_context(chain: &Chain) -> Option<TipContext> {
    let tip = chain.selected_tip();
    let header = chain.header(&tip.hash)?;
    let mut timestamps = (*chain.context()).map(|header| timestamp(&header));
    for hash in chain.selected_path().iter().skip(1) {
        timestamps.copy_within(1.., 0);
        timestamps[10] = timestamp(chain.header(hash)?);
    }
    timestamps.sort_unstable();
    Some(TipContext {
        point: ChainPoint {
            height: tip.height,
            hash: tip.hash,
        },
        timestamp: u64::from(timestamp(header)),
        supported: timestamps[5] < chain.profile().parent_mtp_cutoff(),
    })
}

fn timestamp(header: &[u8; 80]) -> u32 {
    u32::from_le_bytes(header[68..72].try_into().expect("fixed header time width"))
}

struct Live {
    matches: bool,
    utc_age: Option<Duration>,
    monotonic_age: Option<Duration>,
}

struct Facts {
    clock_healthy: bool,
    now_utc: u64,
    tip_timestamp: u64,
    supported: bool,
    availability: Availability,
    observation_present: bool,
    live: Option<Live>,
    scan_complete: bool,
    discovery_complete: bool,
    recovery_watch_scan: bool,
    authority_complete: bool,
    restricted: bool,
    spending_gate_clear: bool,
    change_covered: bool,
    eligible_plain_sat: u64,
}

fn blocked(availability: Availability, blocker: Blocker) -> Evaluation {
    Evaluation {
        availability,
        spend_ready: false,
        blocker: Some(blocker),
    }
}

fn observation_current(
    now_utc: u64,
    tip_timestamp: u64,
    utc_age: Option<Duration>,
    monotonic_age: Option<Duration>,
) -> bool {
    let tip_age_limit = if tip_timestamp > now_utc {
        FUTURE_LIMIT_SECONDS
    } else {
        MAX_TIP_AGE
    };
    utc_age.is_some_and(|age| age <= MAX_OBSERVATION_AGE)
        && monotonic_age.is_some_and(|age| age <= MAX_OBSERVATION_AGE)
        && now_utc.abs_diff(tip_timestamp) <= tip_age_limit
}

fn evaluate_policy(facts: Facts) -> Evaluation {
    // Recorded noncurrent status and coverage are separate facts. Only a new
    // healthy synchronization can replace a retained clock/support failure.
    if !facts.clock_healthy || facts.availability == Availability::ClockUncertain {
        return blocked(Availability::ClockUncertain, Blocker::ClockUncertain);
    }
    if !facts.supported || facts.availability == Availability::Unsupported {
        return blocked(Availability::Unsupported, Blocker::UnsupportedData);
    }
    if facts.availability == Availability::Unavailable {
        return blocked(
            Availability::Unavailable,
            if facts.observation_present {
                Blocker::StaleState
            } else {
                Blocker::Unavailable
            },
        );
    }
    if facts.availability == Availability::CatchingUp {
        let blocker = if facts.scan_complete && facts.recovery_watch_scan {
            Blocker::RecoveryRequired
        } else {
            Blocker::ScanIncomplete
        };
        return blocked(Availability::CatchingUp, blocker);
    }
    if !facts.scan_complete {
        return blocked(Availability::CatchingUp, Blocker::ScanIncomplete);
    }
    if !facts.discovery_complete {
        return blocked(Availability::Unavailable, Blocker::RecoveryRequired);
    }
    let Some(live) = facts.live else {
        return blocked(Availability::Unavailable, Blocker::StaleState);
    };
    if !live.matches
        || !observation_current(
            facts.now_utc,
            facts.tip_timestamp,
            live.utc_age,
            live.monotonic_age,
        )
    {
        return blocked(Availability::Unavailable, Blocker::StaleState);
    }
    if !facts.authority_complete {
        return blocked(Availability::Current, Blocker::RecoveryRequired);
    }
    if facts.restricted {
        return blocked(Availability::Current, Blocker::AccountRestricted);
    }
    if !facts.spending_gate_clear {
        return blocked(Availability::Current, Blocker::PendingReconciliation);
    }
    if !facts.change_covered {
        return blocked(Availability::Current, Blocker::ScanIncomplete);
    }
    if facts.eligible_plain_sat == 0 {
        return blocked(Availability::Current, Blocker::InsufficientFunds);
    }
    Evaluation {
        availability: Availability::Current,
        spend_ready: true,
        blocker: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn watch_observation_expires_at_read_without_renewing_its_original_sample() {
        let anchor = Instant::now();
        let utc = Duration::from_secs(20_000);
        let mut clock = runtime_clock::ClockMonitor::start_at(0, Some(utc), anchor).unwrap();
        let observed = clock.sample_at(0, Some(utc), anchor).unwrap();
        let elapsed = Duration::from_secs(1);
        let checked = clock
            .sample_at(0, Some(utc + elapsed), anchor + elapsed)
            .unwrap();
        let observation = CurrentHeaderObservation {
            tip_timestamp: 19_900,
            observed,
            checked,
        };
        let boundary = Duration::from_secs(60);
        let last_current = clock
            .sample_at(0, Some(utc + boundary), anchor + boundary)
            .unwrap();
        assert!(observation.is_current_at(&last_current));
        // The last read must not turn into a new observation for the next read.
        let after = boundary + Duration::from_nanos(1);
        let expired = clock
            .sample_at(0, Some(utc + after), anchor + after)
            .unwrap();
        assert!(!observation.is_current_at(&expired));
    }

    #[test]
    fn independent_fixed_policy_boundaries_use_the_actual_eligibility_kernel() {
        // Static exact 5/60/7200 policy answers, prepared without executing or
        // inspecting this source. Binding flags are private scalar inputs only;
        // actual Proof minting/state/store composition has separate owner tests.
        let mut count = 0;
        for line in include_str!("../tests/fixtures/freshness-policy-v1.tsv")
            .lines()
            .filter(|line| !line.starts_with('#') && !line.is_empty())
        {
            let row: Vec<_> = line.split('\t').collect();
            assert_eq!(row.len(), 22);
            let flag = |index: usize| row[index].parse::<bool>().unwrap();
            let age = |index: usize| {
                (row[index] != "-").then(|| Duration::from_nanos(row[index].parse().unwrap()))
            };
            let actual = evaluate_policy(Facts {
                clock_healthy: flag(1),
                now_utc: row[2].parse().unwrap(),
                tip_timestamp: row[3].parse().unwrap(),
                supported: flag(4),
                availability: Availability::try_from(row[5]).unwrap(),
                observation_present: flag(21),
                live: flag(6).then(|| Live {
                    matches: flag(7) && flag(8) && flag(9),
                    utc_age: age(10),
                    monotonic_age: age(11),
                }),
                scan_complete: flag(12),
                discovery_complete: flag(13),
                recovery_watch_scan: false,
                authority_complete: flag(14),
                restricted: flag(15),
                spending_gate_clear: flag(16),
                change_covered: true,
                eligible_plain_sat: row[17].parse().unwrap(),
            });
            assert_eq!(actual.availability.as_str(), row[18], "{}", row[0]);
            assert_eq!(actual.spend_ready, flag(19), "{}", row[0]);
            assert_eq!(
                actual.blocker.map_or("-", Blocker::as_str),
                row[20],
                "{}",
                row[0]
            );
            count += 1;
        }
        assert_eq!(count, 33);
    }
}

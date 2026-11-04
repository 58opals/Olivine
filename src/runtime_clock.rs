//! OS UTC checked against one in-process monotonic anchor.
//!
//! A fresh process trusts the supported OS clock above the retained effect
//! floor. This detects local regressions/drift; it is not an external clock or
//! protection against a hostile OS or whole-store rollback.

use std::{
    fmt,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const MAX_DRIFT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Unavailable,
    Backwards,
    Drift,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unavailable => "OS Unix UTC unavailable",
            Self::Backwards => "clock or retained effect floor regressed",
            Self::Drift => "OS UTC differs from monotonic elapsed time by more than five seconds",
        })
    }
}
impl std::error::Error for Error {}

#[derive(Clone, Copy, Debug)]
struct Reading {
    utc: Duration,
    monotonic: Instant,
}

/// Opaque accepted evidence; callers cannot manufacture healthy UTC samples.
#[derive(Clone, Debug)]
pub struct Sample {
    anchor: Reading,
    accepted: Reading,
    floor: u64,
}

impl Sample {
    pub fn utc(&self) -> u64 {
        self.accepted.utc.as_secs()
    }

    /// Read-only query refresh against the original anchor and accepted highs.
    /// It changes neither the monitor nor the wallet's durable effect barrier.
    pub(crate) fn refresh(&self, floor: u64) -> Result<Self, Error> {
        let (utc, monotonic) = os_reading();
        self.observe(floor, utc, monotonic)
    }

    fn observe(
        &self,
        floor: u64,
        utc: Option<Duration>,
        monotonic: Instant,
    ) -> Result<Self, Error> {
        let candidate = Reading {
            utc: utc.ok_or(Error::Unavailable)?,
            monotonic,
        };
        assess(self.anchor, self.accepted, self.floor, candidate, floor)?;
        Ok(Self {
            anchor: self.anchor,
            accepted: candidate,
            floor,
        })
    }

    pub(crate) fn elapsed_since(&self, earlier: &Self) -> Option<(Duration, Duration)> {
        if self.anchor.utc != earlier.anchor.utc
            || self.anchor.monotonic != earlier.anchor.monotonic
        {
            return None;
        }
        Some((
            self.accepted.utc.checked_sub(earlier.accepted.utc)?,
            self.accepted
                .monotonic
                .checked_duration_since(earlier.accepted.monotonic)?,
        ))
    }
}

/// Authority-owned sampling high-water, retained only within this process.
#[derive(Debug)]
pub struct ClockMonitor {
    accepted: Sample,
}

impl ClockMonitor {
    pub fn new(floor: u64) -> Result<Self, Error> {
        let (utc, monotonic) = os_reading();
        Self::start_at(floor, utc, monotonic)
    }

    pub fn sample(&mut self, floor: u64) -> Result<Sample, Error> {
        let (utc, monotonic) = os_reading();
        self.sample_at(floor, utc, monotonic)
    }

    // The real OS wrappers and private independent fixture tests use this same
    // acceptance boundary. It is not a public clock/provider interface.
    pub(crate) fn start_at(
        floor: u64,
        utc: Option<Duration>,
        monotonic: Instant,
    ) -> Result<Self, Error> {
        let utc = utc.ok_or(Error::Unavailable)?;
        if utc < Duration::from_secs(floor) {
            return Err(Error::Backwards);
        }
        let reading = Reading { utc, monotonic };
        Ok(Self {
            accepted: Sample {
                anchor: reading,
                accepted: reading,
                floor,
            },
        })
    }

    pub(crate) fn sample_at(
        &mut self,
        floor: u64,
        utc: Option<Duration>,
        monotonic: Instant,
    ) -> Result<Sample, Error> {
        let candidate = self.accepted.observe(floor, utc, monotonic)?;
        self.accepted = candidate.clone();
        Ok(candidate)
    }
}

fn os_reading() -> (Option<Duration>, Instant) {
    let utc = SystemTime::now().duration_since(UNIX_EPOCH).ok();
    (utc, Instant::now())
}

fn assess(
    anchor: Reading,
    accepted: Reading,
    accepted_floor: u64,
    candidate: Reading,
    floor: u64,
) -> Result<(), Error> {
    if floor < accepted_floor
        || candidate.utc < Duration::from_secs(floor)
        || candidate.utc < accepted.utc
        || candidate.monotonic < accepted.monotonic
    {
        return Err(Error::Backwards);
    }
    let wall_elapsed = candidate
        .utc
        .checked_sub(anchor.utc)
        .ok_or(Error::Backwards)?;
    let monotonic_elapsed = candidate
        .monotonic
        .checked_duration_since(anchor.monotonic)
        .ok_or(Error::Backwards)?;
    if wall_elapsed.abs_diff(monotonic_elapsed) > MAX_DRIFT {
        return Err(Error::Drift);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn independent_health_sequences_preserve_precise_highs_and_original_anchor() {
        // Exact integer literals were frozen independently before this source
        // was inspected; provenance is clock-freshness-fixtures-v1.json.
        let base = Instant::now();
        let mut monitor: Option<ClockMonitor> = None;
        let mut sequence = "";
        let mut count = 0;
        for line in include_str!("../tests/fixtures/clock-health-v1.tsv")
            .lines()
            .filter(|line| !line.starts_with('#') && !line.is_empty())
        {
            let row: Vec<_> = line.split('\t').collect();
            assert_eq!(row.len(), 7);
            if sequence != row[0] {
                sequence = row[0];
                monitor = None;
            }
            let utc = (row[2] != "-").then(|| Duration::from_nanos(row[2].parse().unwrap()));
            let monotonic = base
                .checked_add(Duration::from_nanos(row[3].parse().unwrap()))
                .unwrap();
            let floor = row[4].parse().unwrap();
            let healthy = if let Some(monitor) = &mut monitor {
                monitor.sample_at(floor, utc, monotonic).is_ok()
            } else {
                match ClockMonitor::start_at(floor, utc, monotonic) {
                    Ok(value) => {
                        monitor = Some(value);
                        true
                    }
                    Err(_) => false,
                }
            };
            assert_eq!(
                healthy,
                row[5].parse::<bool>().unwrap(),
                "{}:{}",
                row[0],
                row[1]
            );
            let expected = (row[6] != "-").then(|| row[6].parse::<u128>().unwrap());
            assert_eq!(
                monitor
                    .as_ref()
                    .map(|monitor| monitor.accepted.accepted.utc.as_nanos()),
                expected,
                "{}:{}",
                row[0],
                row[1]
            );
            count += 1;
        }
        assert_eq!(count, 32);
    }
}

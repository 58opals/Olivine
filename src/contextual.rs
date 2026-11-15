//! A checkpoint-authenticated, linear contextual-header validator.
//! This is not fork selection, chainwork accounting or full block validation.

use std::fmt;

use crate::{asert, hash::sha256d, pow};

pub const CONTEXT_HEADERS: usize = 11;
pub const FUTURE_LIMIT_SECONDS: u64 = 7_200;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    Mainnet,
    Chipnet,
}

impl Profile {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Mainnet => "mainnet",
            Self::Chipnet => "chipnet",
        }
    }

    pub const fn checkpoint_height(self) -> u32 {
        match self {
            Self::Mainnet => 970_892,
            Self::Chipnet => 325_627,
        }
    }

    /// The hash in internal/wire byte order, not displayed hexadecimal order.
    pub const fn checkpoint_hash(self) -> [u8; 32] {
        match self {
            Self::Mainnet => [
                0xd8, 0x8c, 0xa6, 0xc0, 0x26, 0x51, 0x93, 0x84, 0x59, 0x69, 0xa1, 0x46, 0xdb, 0x82,
                0xb2, 0xd2, 0xbb, 0x4e, 0x7f, 0xe5, 0x70, 0x62, 0xe7, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00,
            ],
            Self::Chipnet => [
                0x69, 0x30, 0xcf, 0x96, 0xb5, 0xe6, 0x11, 0x09, 0x1a, 0x6e, 0x62, 0x0d, 0x77, 0x39,
                0xc1, 0x7d, 0x0e, 0xb1, 0x70, 0x53, 0x2e, 0x02, 0xb1, 0xd6, 0x2b, 0xa3, 0xb8, 0x2b,
                0x00, 0x00, 0x00, 0x00,
            ],
        }
    }

    pub const fn parent_mtp_cutoff(self) -> u32 {
        match self {
            Self::Mainnet => 1_810_382_400,
            Self::Chipnet => 1_794_744_000,
        }
    }

    /// Required target for the next header, before its proof of work is known.
    pub fn required_bits(
        self,
        parent_height: u32,
        parent_timestamp: u32,
        candidate_timestamp: u32,
    ) -> Result<u32, asert::Error> {
        let (height, bits, timestamp, half_life) = match self {
            Self::Mainnet => (661_647, 0x1804_dafe, 1_605_447_844, 172_800),
            Self::Chipnet => (16_844, 0x1d00_ffff, 1_605_451_779, 3_600),
        };
        let difference = parent_height
            .checked_sub(height)
            .ok_or(asert::Error::InvalidParameters)?;
        if self == Self::Chipnet
            && u64::from(candidate_timestamp) > u64::from(parent_timestamp) + 1_200
        {
            return Ok(0x1d00_ffff);
        }
        asert::calculate_asert(
            bits,
            600,
            i64::from(parent_timestamp) - timestamp,
            i64::from(difference),
            half_life,
        )
    }
}

/// Clock health is a caller prerequisite, never inferred from peer timestamps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Clock {
    Healthy(u64),
    Unavailable,
}

impl From<u64> for Clock {
    fn from(now: u64) -> Self {
        Self::Healthy(now)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    ContextLength {
        actual: usize,
    },
    CheckpointMismatch {
        profile: Profile,
    },
    ContextLinkage {
        index: usize,
    },
    ContextProofOfWork {
        index: usize,
    },
    HeightOverflow,
    Linkage {
        height: u32,
    },
    Version {
        height: u32,
        version: i32,
    },
    RequiredTarget {
        height: u32,
        expected: u32,
        actual: u32,
    },
    MedianTimePast {
        height: u32,
        timestamp: u32,
        median: u32,
    },
    ProofOfWork {
        height: u32,
    },
    UnsupportedInterval {
        height: u32,
        parent_mtp: u32,
        cutoff: u32,
    },
    ClockUnavailable,
    FutureTimestamp {
        height: u32,
        timestamp: u32,
        maximum: u64,
    },
    Asert(asert::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ContextLength { actual } => write!(
                formatter,
                "checkpoint context requires 11 headers, received {actual}"
            ),
            Self::CheckpointMismatch { profile } => write!(
                formatter,
                "checkpoint context does not match the {} profile",
                profile.name()
            ),
            Self::ContextLinkage { index } => write!(
                formatter,
                "checkpoint context linkage failed at index {index}"
            ),
            Self::ContextProofOfWork { index } => write!(
                formatter,
                "checkpoint context proof of work failed at index {index}"
            ),
            Self::HeightOverflow => {
                formatter.write_str("header height exceeds the supported signed wire-height range")
            }
            Self::Linkage { height } => write!(
                formatter,
                "header at height {height} does not extend the validated tip"
            ),
            Self::Version { height, version } => write!(
                formatter,
                "header at height {height} has unsupported signed version {version}"
            ),
            Self::RequiredTarget {
                height,
                expected,
                actual,
            } => write!(
                formatter,
                "header at height {height} declares target {actual:08x}, required {expected:08x}"
            ),
            Self::MedianTimePast {
                height,
                timestamp,
                median,
            } => write!(
                formatter,
                "header at height {height} has timestamp {timestamp}, not greater than preceding MTP {median}"
            ),
            Self::ProofOfWork { height } => {
                write!(formatter, "header proof of work failed at height {height}")
            }
            Self::UnsupportedInterval {
                height,
                parent_mtp,
                cutoff,
            } => write!(
                formatter,
                "unsupported rule interval at height {height}: preceding MTP {parent_mtp} reaches profile cutoff {cutoff}"
            ),
            Self::ClockUnavailable => formatter.write_str("healthy admission clock unavailable"),
            Self::FutureTimestamp {
                height,
                timestamp,
                maximum,
            } => write!(
                formatter,
                "temporarily defer future header at height {height}: timestamp {timestamp} exceeds admission limit {maximum}"
            ),
            Self::Asert(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Asert(error) => Some(error),
            _ => None,
        }
    }
}

/// Bounded state for one linear branch rooted at the selected checkpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Validator {
    profile: Profile,
    height: u32,
    hash: [u8; 32],
    timestamps: [u32; CONTEXT_HEADERS],
}

impl Validator {
    /// Authenticate exactly the checkpoint header and its ten predecessors,
    /// supplied oldest first. The fixed checkpoint binds all preceding links;
    /// no peer-reported height, time or chainwork substitutes for that binding.
    pub fn new(profile: Profile, context: &[[u8; 80]]) -> Result<Self, Error> {
        if context.len() != CONTEXT_HEADERS {
            return Err(Error::ContextLength {
                actual: context.len(),
            });
        }
        if sha256d(&context[CONTEXT_HEADERS - 1]) != profile.checkpoint_hash() {
            return Err(Error::CheckpointMismatch { profile });
        }
        for (index, header) in context.iter().enumerate() {
            if index != 0 && header[4..36] != sha256d(&context[index - 1]) {
                return Err(Error::ContextLinkage { index });
            }
            pow::validate_header(header).map_err(|_| Error::ContextProofOfWork { index })?;
        }
        Ok(Self {
            profile,
            height: profile.checkpoint_height(),
            hash: profile.checkpoint_hash(),
            timestamps: std::array::from_fn(|index| timestamp(&context[index])),
        })
    }

    pub const fn profile(&self) -> Profile {
        self.profile
    }

    pub const fn tip_height(&self) -> u32 {
        self.height
    }

    pub const fn tip_hash(&self) -> [u8; 32] {
        self.hash
    }

    /// Deterministic revalidation. Today's wall clock is not a stored rule.
    /// No state advances unless every header in this batch passes.
    pub fn replay_batch(&mut self, headers: &[[u8; 80]]) -> Result<(), Error> {
        self.validate_batch(headers, None)
    }

    /// Live admission additionally requires an explicitly healthy clock and
    /// temporarily defers future headers. `u64` is accepted as Healthy(now).
    pub fn admit_batch(
        &mut self,
        headers: &[[u8; 80]],
        clock: impl Into<Clock>,
    ) -> Result<(), Error> {
        let Clock::Healthy(now) = clock.into() else {
            return Err(Error::ClockUnavailable);
        };
        let maximum = now
            .checked_add(FUTURE_LIMIT_SECONDS)
            .ok_or(Error::ClockUnavailable)?;
        self.validate_batch(headers, Some(maximum))
    }

    fn validate_batch(&mut self, headers: &[[u8; 80]], maximum: Option<u64>) -> Result<(), Error> {
        let mut candidate = self.clone();
        for header in headers {
            candidate.validate_next(header, maximum)?;
        }
        *self = candidate;
        Ok(())
    }

    fn validate_next(&mut self, header: &[u8; 80], maximum: Option<u64>) -> Result<(), Error> {
        let height = self
            .height
            .checked_add(1)
            .filter(|height| *height <= i32::MAX as u32)
            .ok_or(Error::HeightOverflow)?;
        let mut sorted = self.timestamps;
        sorted.sort_unstable();
        let median = sorted[CONTEXT_HEADERS / 2];
        let cutoff = self.profile.parent_mtp_cutoff();
        if median >= cutoff {
            return Err(Error::UnsupportedInterval {
                height,
                parent_mtp: median,
                cutoff,
            });
        }
        if header[4..36] != self.hash {
            return Err(Error::Linkage { height });
        }
        let version = i32::from_le_bytes(header[..4].try_into().unwrap());
        if version < 4 {
            return Err(Error::Version { height, version });
        }
        let timestamp = timestamp(header);
        let expected = self
            .profile
            .required_bits(self.height, self.timestamps[CONTEXT_HEADERS - 1], timestamp)
            .map_err(Error::Asert)?;
        let actual = u32::from_le_bytes(header[72..76].try_into().unwrap());
        if actual != expected {
            return Err(Error::RequiredTarget {
                height,
                expected,
                actual,
            });
        }
        if timestamp <= median {
            return Err(Error::MedianTimePast {
                height,
                timestamp,
                median,
            });
        }
        let hash = pow::validate_header(header).map_err(|_| Error::ProofOfWork { height })?;
        if let Some(maximum) = maximum
            && u64::from(timestamp) > maximum
        {
            return Err(Error::FutureTimestamp {
                height,
                timestamp,
                maximum,
            });
        }
        self.height = height;
        self.hash = hash;
        self.timestamps.copy_within(1.., 0);
        self.timestamps[CONTEXT_HEADERS - 1] = timestamp;
        Ok(())
    }
}

fn timestamp(header: &[u8; 80]) -> u32 {
    u32::from_le_bytes(header[68..72].try_into().unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supported_interval_stops_at_the_preceding_mtp_cutoff() {
        // Future cutoff headers cannot be a present-day mined fixture. Exercise
        // the bounded state precondition directly, without a production bypass
        // or a claim that this synthetic state is checkpoint-authenticated.
        for (profile, cutoff, context) in [
            (
                Profile::Mainnet,
                1_810_382_400,
                include_str!("../tests/fixtures/mainnet-970882-970892.headers.hex"),
            ),
            (
                Profile::Chipnet,
                1_794_744_000,
                include_str!("../tests/fixtures/chipnet-325617-325627.headers.hex"),
            ),
        ] {
            let context: Vec<[u8; 80]> = context
                .lines()
                .map(|line| {
                    std::array::from_fn(|index| {
                        u8::from_str_radix(&line[index * 2..index * 2 + 2], 16).unwrap()
                    })
                })
                .collect();
            let mut validator = Validator::new(profile, &context).unwrap();
            // An outlier parent timestamp alone must not reach the boundary.
            // Mixed windows exercise the 11-header median, not wall time or
            // the latest header's timestamp.
            validator.timestamps = [
                cutoff,
                cutoff - 1,
                cutoff,
                cutoff - 1,
                cutoff,
                cutoff - 1,
                cutoff,
                cutoff - 1,
                cutoff - 1,
                cutoff - 1,
                cutoff,
            ];
            let below = validator.clone();
            assert_eq!(
                validator.admit_batch(&[[0; 80]], Clock::Healthy(u64::from(cutoff) + 1)),
                Err(Error::Linkage {
                    height: profile.checkpoint_height() + 1,
                })
            );
            assert_eq!(validator, below);

            // The last timestamp is still below the boundary, but the
            // median has reached it. The same rule governs replay and live
            // admission independently of the supplied wall-clock value.
            validator.timestamps[9] = cutoff;
            validator.timestamps[10] = cutoff - 1;
            validator.timestamps[8] = cutoff;
            let original = validator.clone();
            let expected = Err(Error::UnsupportedInterval {
                height: profile.checkpoint_height() + 1,
                parent_mtp: cutoff,
                cutoff,
            });
            assert_eq!(validator.replay_batch(&[[0; 80]]), expected);
            assert_eq!(
                validator.admit_batch(&[[0; 80]], Clock::Healthy(u64::from(cutoff) - 1)),
                expected
            );
            assert_eq!(validator, original);
        }
    }
}

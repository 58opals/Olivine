//! A checkpoint-authenticated, linear contextual-header validator.
//! This is not fork selection, chainwork accounting or full block validation.

use std::fmt;

use crate::{asert, hash::sha256d, pow};

pub const CONTEXT_HEADERS: usize = 11;
pub const FUTURE_LIMIT_SECONDS: u64 = 7_200;
const CHIPNET_FASTER_BLOCKS_MTP: u32 = 1_794_744_000;
const CHIPNET_ASERT_HEIGHT: u32 = 16_844;
const CHIPNET_ASERT_BITS: u32 = 0x1d00_ffff;
const CHIPNET_ASERT_PARENT_TIME: i64 = 1_605_451_779;
const CHIPNET_ASERT_HALF_LIFE: i64 = 3_600;
const LEGACY_BLOCK_TICKS: u64 = 600;
const FASTER_BLOCK_TICKS: u64 = 60;
const COINBASE_MATURITY_TICKS: u64 = 60_000;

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
            Self::Chipnet => 1_826_280_000,
        }
    }

    /// Required target under the original 600-tick schedule. Chipnet callers
    /// through Faster Blocks need the authenticated branch state in `Validator`.
    pub fn required_bits(
        self,
        parent_height: u32,
        parent_timestamp: u32,
        candidate_timestamp: u32,
    ) -> Result<u32, asert::Error> {
        let (height, bits, timestamp, half_life) = match self {
            Self::Mainnet => (661_647, 0x1804_dafe, 1_605_447_844, 172_800),
            Self::Chipnet => (
                CHIPNET_ASERT_HEIGHT,
                CHIPNET_ASERT_BITS,
                CHIPNET_ASERT_PARENT_TIME,
                CHIPNET_ASERT_HALF_LIFE,
            ),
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

/// Decode the profile's bundled checkpoint and ten preceding headers, oldest first.
pub fn checkpoint_context(profile: Profile) -> Result<[[u8; 80]; CONTEXT_HEADERS], &'static str> {
    let text = match profile {
        Profile::Mainnet => include_str!("../tests/fixtures/mainnet-970882-970892.headers.hex"),
        Profile::Chipnet => include_str!("../tests/fixtures/chipnet-325617-325627.headers.hex"),
    };
    const ERROR: &str = "The built-in checkpoint context is invalid.";
    let mut lines = text.lines();
    let mut headers = [[0; 80]; CONTEXT_HEADERS];
    for header in &mut headers {
        let line = lines.next().filter(|line| line.len() == 160).ok_or(ERROR)?;
        for (byte, pair) in header.iter_mut().zip(line.as_bytes().as_chunks::<2>().0) {
            let hex = std::str::from_utf8(pair).map_err(|_| ERROR)?;
            *byte = u8::from_str_radix(hex, 16).map_err(|_| ERROR)?;
        }
    }
    if lines.next().is_some() {
        return Err(ERROR);
    }
    Ok(headers)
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
    chipnet_activation_height: Option<u32>,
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
            chipnet_activation_height: None,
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

    /// Last 600-tick block on this branch once its own MTP reaches activation.
    pub(crate) fn chipnet_activation_height(&self) -> Option<u32> {
        self.activation_at(self.median_time_past())
    }

    #[cfg(test)]
    pub(crate) fn synthetic_chipnet_descendant(
        mut self,
        hash: [u8; 32],
        time: u32,
        activates: bool,
    ) -> Self {
        assert_eq!(self.profile, Profile::Chipnet);
        let inherited = self.chipnet_activation_height();
        assert!(!activates || inherited.is_none());
        self.height += 1;
        self.hash = hash;
        self.timestamps.copy_within(1.., 0);
        self.timestamps[CONTEXT_HEADERS - 1] = time;
        self.chipnet_activation_height = inherited.or(activates.then_some(self.height));
        self
    }

    fn activation_at(&self, median: u32) -> Option<u32> {
        self.chipnet_activation_height.or_else(|| {
            (self.profile == Profile::Chipnet && median >= CHIPNET_FASTER_BLOCKS_MTP)
                .then_some(self.height)
        })
    }

    fn median_time_past(&self) -> u32 {
        let mut sorted = self.timestamps;
        sorted.sort_unstable();
        sorted[CONTEXT_HEADERS / 2]
    }

    fn next_bits(&self, timestamp: u32, activation: Option<u32>) -> Result<u32, asert::Error> {
        let parent_time = self.timestamps[CONTEXT_HEADERS - 1];
        let Some(activation) = activation else {
            return self
                .profile
                .required_bits(self.height, parent_time, timestamp);
        };
        if u64::from(timestamp) > u64::from(parent_time) + 2 * FASTER_BLOCK_TICKS {
            return Ok(CHIPNET_ASERT_BITS);
        }
        let tick_diff = block_ticks(self.height, Some(activation))
            .checked_sub(u64::from(CHIPNET_ASERT_HEIGHT) * LEGACY_BLOCK_TICKS)
            .ok_or(asert::Error::InvalidParameters)?;
        asert::calculate_faster_blocks(
            CHIPNET_ASERT_BITS,
            i64::from(parent_time) - CHIPNET_ASERT_PARENT_TIME,
            tick_diff,
            CHIPNET_ASERT_HALF_LIFE,
        )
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
        let median = self.median_time_past();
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
        let activation = self.activation_at(median);
        let expected = self
            .next_bits(timestamp, activation)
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
        self.chipnet_activation_height = activation;
        Ok(())
    }
}

fn block_ticks(height: u32, activation: Option<u32>) -> u64 {
    let last_legacy = activation.map_or(height, |last| last.min(height));
    u64::from(last_legacy) * LEGACY_BLOCK_TICKS
        + u64::from(height - last_legacy) * FASTER_BLOCK_TICKS
}

/// Next-block spend eligibility on one authenticated selected branch. `None`
/// describes the legacy schedule, including Mainnet's supported interval.
pub(crate) fn coinbase_mature(
    selected_height: u32,
    creation_height: u32,
    chipnet_activation_height: Option<u32>,
) -> bool {
    if creation_height > selected_height
        || chipnet_activation_height.is_some_and(|height| height > selected_height)
    {
        return false;
    }
    selected_height.checked_add(1).is_some_and(|next| {
        block_ticks(next, chipnet_activation_height)
            - block_ticks(creation_height, chipnet_activation_height)
            >= COINBASE_MATURITY_TICKS
    })
}

fn timestamp(header: &[u8; 80]) -> u32 {
    u32::from_le_bytes(header[68..72].try_into().unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex<const N: usize>(text: &str) -> [u8; N] {
        assert_eq!(text.len(), N * 2);
        std::array::from_fn(|index| {
            u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).unwrap()
        })
    }

    fn headers(source: &str) -> Vec<[u8; 80]> {
        source.lines().map(hex).collect()
    }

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
                1_826_280_000,
                include_str!("../tests/fixtures/chipnet-325617-325627.headers.hex"),
            ),
        ] {
            let mut validator = Validator::new(profile, &headers(context)).unwrap();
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

    #[test]
    fn chipnet_uses_each_parent_median_and_branch_activation_for_required_targets() {
        const MTP: u32 = 1_794_744_000;
        const A: u32 = 332_400;
        let context = headers(include_str!(
            "../tests/fixtures/chipnet-325617-325627.headers.hex"
        ));
        let mut first_branch = Validator::new(Profile::Chipnet, &context).unwrap();
        assert_eq!(first_branch.chipnet_activation_height(), None);
        // Synthetic windows isolate the required-target step. No test claims
        // these windows are historical chain data or have mined descendants.
        first_branch.height = A;
        first_branch.timestamps = [MTP - 1; CONTEXT_HEADERS];
        first_branch.timestamps[5..10].fill(MTP);
        first_branch.timestamps[10] = MTP + 10;

        // Independent integer reference calculation follows the pinned BCHN
        // preview anchor and accepted CHIP exponent, shift, scale, clamp and
        // compact order. The below case moves one slot, keeping newest equal.
        let mut pending = first_branch.clone();
        pending.timestamps[5] = MTP - 1;
        assert_eq!(pending.chipnet_activation_height(), None);
        assert_eq!(first_branch.chipnet_activation_height(), Some(A));
        let candidate = |validator: &Validator, time: u32, bits: u32| {
            let mut header = [0; 80];
            header[..4].copy_from_slice(&4_u32.to_le_bytes());
            header[4..36].copy_from_slice(&validator.hash);
            header[68..72].copy_from_slice(&time.to_le_bytes());
            header[72..76].copy_from_slice(&bits.to_le_bytes());
            header
        };
        let requested = candidate(&first_branch, MTP + 130, 0);
        for (validator, bits) in [
            (&mut pending, 0x1b14_473b),
            (&mut first_branch, 0x1c00_cac8),
        ] {
            let original = validator.clone();
            let expected = Err(Error::RequiredTarget {
                height: A + 1,
                expected: bits,
                actual: 0,
            });
            assert_eq!(validator.replay_batch(&[requested]), expected);
            assert_eq!(
                validator.admit_batch(&[requested], Clock::Healthy(u64::from(MTP) + 200)),
                expected
            );
            assert_eq!(*validator, original);
        }
        // +120 seconds used ASERT above. +121 uses the post-upgrade
        // minimum-difficulty target, even though it is within 20 minutes.
        let beyond_minimum = candidate(&first_branch, MTP + 131, 0x1c00_cac8);
        assert_eq!(
            first_branch.replay_batch(&[beyond_minimum]),
            Err(Error::RequiredTarget {
                height: A + 1,
                expected: 0x1d00_ffff,
                actual: 0x1c00_cac8,
            })
        );

        let mut later_branch = first_branch.clone();
        later_branch.height = A + 1;
        later_branch.timestamps[10] = MTP + 30;
        first_branch = later_branch.clone();
        first_branch.chipnet_activation_height = Some(A);
        assert_eq!(first_branch.chipnet_activation_height(), Some(A));
        assert_eq!(later_branch.chipnet_activation_height(), Some(A + 1));
        let request = candidate(&first_branch, MTP + 90, 0);
        for (validator, bits) in [
            (&mut first_branch, 0x1c00_c93a),
            (&mut later_branch, 0x1c00_b561),
        ] {
            assert_eq!(
                validator.replay_batch(&[request]),
                Err(Error::RequiredTarget {
                    height: A + 2,
                    expected: bits,
                    actual: 0,
                })
            );
        }
    }

    #[test]
    fn mined_tempnet_slice_replays_faster_targets_and_proof_of_work() {
        const A: u32 = 327_988;
        const TEMPNET_ACTIVATION_MTP: u32 = 1_792_065_600;
        let mined = headers(include_str!(
            "../tests/fixtures/tempnet-327977-328004.headers.hex"
        ));
        assert_eq!(mined.len(), 28);
        let mut tip_hash = hex("000000000f42d74eaf61f17c698183659e4a0232aeb5a597007c8b4a92717146");
        tip_hash.reverse();
        assert_eq!(sha256d(&mined[mined.len() - 1]), tip_hash);
        let (context, descendants) = mined.split_at(CONTEXT_HEADERS);
        for (index, header) in context.iter().enumerate() {
            if index > 0 {
                assert_eq!(header[4..36], sha256d(&context[index - 1]));
            }
            pow::validate_header(header).unwrap();
        }
        let mut validator = Validator {
            profile: Profile::Chipnet,
            height: A - 1,
            hash: sha256d(&context[CONTEXT_HEADERS - 1]),
            timestamps: std::array::from_fn(|index| timestamp(&context[index])),
            chipnet_activation_height: None,
        };
        assert_eq!(validator.median_time_past(), 1_792_065_300);
        assert!(validator.median_time_past() < TEMPNET_ACTIVATION_MTP);
        validator.replay_batch(&descendants[..1]).unwrap();
        assert_eq!(validator.median_time_past(), 1_792_066_514);
        assert!(validator.median_time_past() >= TEMPNET_ACTIVATION_MTP);

        // The public experiment used an October MTP override. Use its observed
        // last legacy height here, while production derives A from Chipnet MTP.
        let faster = &descendants[1..];
        assert!(matches!(
            validator.replay_batch(&faster[..1]),
            Err(Error::RequiredTarget {
                height: 327_989,
                actual: 0x1d00_ffff,
                ..
            })
        ));
        validator.chipnet_activation_height = Some(A);
        validator.replay_batch(faster).unwrap();
        assert_eq!(validator.tip_height(), 328_004);
        assert_eq!(validator.tip_hash(), tip_hash);
        assert_eq!(validator.chipnet_activation_height(), Some(A));
    }

    #[test]
    fn coinbase_maturity_checks_next_block_ticks_across_activation() {
        // Accepted CHIP transaction locktime/sequence vectors require a
        // creation-to-spend distance of 60,000 ticks. A = last legacy block.
        const A: u32 = 332_400;
        assert!(!coinbase_mature(A - 1, A - 99, None));
        assert!(coinbase_mature(A, A - 99, None));
        assert!(!coinbase_mature(A, A - 99, Some(A)));
        assert!(!coinbase_mature(A + 8, A - 99, Some(A)));
        assert!(coinbase_mature(A + 9, A - 99, Some(A)));
        assert!(!coinbase_mature(A + 999, A + 1, Some(A)));
        assert!(coinbase_mature(A + 1000, A + 1, Some(A)));
        assert!(!coinbase_mature(A, A + 1, Some(A)));
        assert!(!coinbase_mature(A, A, Some(A + 1)));
        assert!(!coinbase_mature(u32::MAX, A, Some(A)));
    }
}

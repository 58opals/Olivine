//! BCH ASERT target arithmetic. See the pinned chain-profile references.
//! This module calculates a target; network-specific admission belongs to the
//! contextual validator. No floating point or external integer library is used.

use std::fmt;

use crate::pow::decode_target;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidParameters,
    InvalidReferenceTarget,
    ArithmeticOverflow,
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidParameters => {
                "ASERT requires positive spacing/half-life and nonnegative height difference"
            }
            Self::InvalidReferenceTarget => "invalid ASERT reference target",
            Self::ArithmeticOverflow => "ASERT exponent exceeds the supported arithmetic range",
        })
    }
}

impl std::error::Error for Error {}

/// Compute the next compact target from the anchor and its parent's time.
///
/// `time_diff` is the preceding block's timestamp minus the anchor parent's
/// timestamp. `height_diff` is that preceding block's height minus the anchor
/// height. This arithmetic API is intentionally independent of wire-height and
/// timestamp admission bounds.
pub fn calculate_asert(
    reference_bits: u32,
    spacing: i64,
    time_diff: i64,
    height_diff: i64,
    half_life: i64,
) -> Result<u32, Error> {
    if spacing <= 0 || half_life <= 0 || height_diff < 0 {
        return Err(Error::InvalidParameters);
    }
    let scheduled = i128::from(spacing)
        .checked_mul(i128::from(height_diff) + 1)
        .ok_or(Error::ArithmeticOverflow)?;
    calculate_target(reference_bits, time_diff, scheduled, half_life, 1)
}

/// The deployed Faster Blocks schedule uses a 600-tick ASERT anchor and a
/// 60-tick next-block interval. Scale the shifted target before the clamp.
pub(crate) fn calculate_faster_blocks(
    reference_bits: u32,
    time_diff: i64,
    tick_diff: u64,
    half_life: i64,
) -> Result<u32, Error> {
    if half_life <= 0 {
        return Err(Error::InvalidParameters);
    }
    calculate_target(
        reference_bits,
        time_diff,
        i128::from(tick_diff) + 600,
        half_life,
        10,
    )
}

fn calculate_target(
    reference_bits: u32,
    time_diff: i64,
    scheduled: i128,
    half_life: i64,
    scale: u32,
) -> Result<u32, Error> {
    let reference = decode_target(reference_bits).map_err(|_| Error::InvalidReferenceTarget)?;
    let deviation = i128::from(time_diff)
        .checked_sub(scheduled)
        .ok_or(Error::ArithmeticOverflow)?;
    // Division truncates towards zero, then the arithmetic shift below floors
    // the integer part. The two rounding operations are deliberately different.
    let exponent = deviation
        .checked_mul(65_536)
        .ok_or(Error::ArithmeticOverflow)?
        / i128::from(half_life);
    let integer = exponent >> 16;
    let fraction = (exponent - (integer << 16)) as u128;
    let polynomial = 195_766_423_245_049_u128 * fraction
        + 971_821_376_u128 * fraction * fraction
        + 5_127_u128 * fraction * fraction * fraction
        + (1_u128 << 47);
    let factor = 65_536 + (polynomial >> 48) as u32;

    // The decoded reference occupies at most 224 bits. Its 17-bit factor
    // product therefore fits in 256 bits without truncation.
    let product = multiply(reference, factor).expect("224-bit target times 17-bit factor");

    let shift = integer - 16;
    let mut target = if shift < 0 {
        shift_right(product, (-shift).min(256) as usize)
    } else if shift >= 256 {
        pow_limit()
    } else {
        shift_left(product, shift as usize).unwrap_or_else(pow_limit)
    };
    if scale != 1 {
        target = multiply(target, scale).unwrap_or_else(pow_limit);
    }
    if target == [0; 32] {
        target[0] = 1;
    } else if target.iter().rev().cmp(pow_limit().iter().rev()).is_gt() {
        target = pow_limit();
    }
    Ok(encode_compact(target))
}

fn multiply(mut value: [u8; 32], factor: u32) -> Option<[u8; 32]> {
    let mut carry = 0_u64;
    for byte in &mut value {
        let part = u64::from(*byte) * u64::from(factor) + carry;
        *byte = part as u8;
        carry = part >> 8;
    }
    (carry == 0).then_some(value)
}

fn pow_limit() -> [u8; 32] {
    let mut target = [0_u8; 32];
    target[..28].fill(0xff);
    target
}

fn shift_right(input: [u8; 32], bits: usize) -> [u8; 32] {
    let mut output = [0; 32];
    if bits >= 256 {
        return output;
    }
    let whole = bits / 8;
    let partial = bits % 8;
    for (index, byte) in output.iter_mut().enumerate() {
        if let Some(value) = input.get(index + whole) {
            *byte = value >> partial;
            if partial != 0
                && let Some(next) = input.get(index + whole + 1)
            {
                *byte |= next << (8 - partial);
            }
        }
    }
    output
}

fn shift_left(input: [u8; 32], bits: usize) -> Option<[u8; 32]> {
    let mut output = [0; 32];
    let whole = bits / 8;
    let partial = bits % 8;
    for (index, byte) in input.into_iter().enumerate() {
        let part = u16::from(byte) << partial;
        let destination = index + whole;
        if part & 0xff != 0 {
            *output.get_mut(destination)? |= part as u8;
        }
        if part >> 8 != 0 {
            *output.get_mut(destination + 1)? |= (part >> 8) as u8;
        }
    }
    Some(output)
}

fn encode_compact(target: [u8; 32]) -> u32 {
    let mut size = target.iter().rposition(|byte| *byte != 0).unwrap() + 1;
    let mut word = if size <= 3 {
        u32::from_le_bytes(target[..4].try_into().unwrap()) << (8 * (3 - size))
    } else {
        let offset = size - 3;
        u32::from(target[offset])
            | (u32::from(target[offset + 1]) << 8)
            | (u32::from(target[offset + 2]) << 16)
    };
    if word & 0x0080_0000 != 0 {
        word >>= 8;
        size += 1;
    }
    ((size as u32) << 24) | word
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn independent_faster_blocks_targets_preserve_shift_scale_and_clamp_order() {
        // Source vectors tests/asert/asert.json at CHIP revision
        // 2b15bb825adf84d82aab2100fc1cc38479d59666 (SHA-256
        // 1b609251aa35a3989f12a2f056c0566581a96566c67b2b2d7543b43d2793b9f1).
        // Uniform and scaled equivalents, with the nonzero tick delta retained.
        assert_eq!(
            calculate_asert(0x1a01_0000, 600, 2400, 1, 172_800),
            Ok(0x1a01_013d)
        );
        assert_eq!(
            calculate_faster_blocks(0x1a01_0000, 2400, 600, 172_800),
            Ok(0x1a0a_0c62)
        );
        assert_eq!(
            calculate_faster_blocks(0x1a01_0000, 660, 60, 172_800),
            Ok(0x1a0a_0000)
        );
        // The source ratio_guard_wrap_low vector uses an 8x ratio to force
        // 2^253 * 8 to wrap to zero unless checked. This tests the shared
        // calculation, not an offered 75-tick network schedule.
        assert_eq!(
            calculate_target(0x1a01_0000, 9_159_000, 600, 172_800, 8),
            Ok(0x1d00_ffff)
        );
        // The source calc_args[11] reference floors its shifted zero to 1
        // under either ratio. Scaling a prematurely clamped 1 would give 10.
        assert_eq!(
            calculate_faster_blocks(0x0101_0000, 600, 38_707_200, 172_800),
            Ok(0x0101_0000)
        );
        assert_eq!(
            calculate_faster_blocks(0, 600, 0, 3600),
            Err(Error::InvalidReferenceTarget)
        );
        assert_eq!(
            calculate_faster_blocks(0x1a01_0000, 600, 0, 0),
            Err(Error::InvalidParameters)
        );
    }
}

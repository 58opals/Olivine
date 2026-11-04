//! Checked relative chainwork, using BCH's floor(2^256 / (target + 1)).

use std::{cmp::Ordering, fmt};

use crate::pow::decode_target;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Work([u8; 32]);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidTarget;

impl fmt::Display for InvalidTarget {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("invalid BCH chainwork target")
    }
}

impl std::error::Error for InvalidTarget {}

impl Work {
    pub const ZERO: Self = Self([0; 32]);

    pub const fn from_le_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn to_le_bytes(self) -> [u8; 32] {
        self.0
    }

    pub fn from_compact(bits: u32) -> Result<Self, InvalidTarget> {
        let target = decode_target(bits).map_err(|_| InvalidTarget)?;
        let mut denominator = target;
        let mut carry = true;
        for byte in &mut denominator {
            let (sum, overflow) = byte.overflowing_add(u8::from(carry));
            *byte = sum;
            carry = overflow;
        }
        // Target <= 2^224-1, so target+1 and twice a division remainder
        // fit in 256 bits. Divide ~target and add one to avoid representing
        // the otherwise 257-bit numerator 2^256.
        let numerator = target.map(|byte| !byte);
        let mut remainder = [0_u8; 32];
        let mut quotient = [0_u8; 32];
        for bit in (0..256).rev() {
            let mut incoming = (numerator[bit / 8] >> (bit % 8)) & 1;
            for byte in &mut remainder {
                let next = *byte >> 7;
                *byte = (*byte << 1) | incoming;
                incoming = next;
            }
            if remainder.iter().rev().cmp(denominator.iter().rev()).is_ge() {
                let mut borrow = false;
                for (byte, divisor) in remainder.iter_mut().zip(denominator) {
                    let (part, first) = byte.overflowing_sub(divisor);
                    let (part, second) = part.overflowing_sub(u8::from(borrow));
                    *byte = part;
                    borrow = first || second;
                }
                quotient[bit / 8] |= 1 << (bit % 8);
            }
        }
        let mut one = [0; 32];
        one[0] = 1;
        // The smallest admitted target is one, so work cannot exceed 2^255.
        Ok(Self(quotient).checked_add(Self(one)).unwrap())
    }

    pub fn checked_add(self, other: Self) -> Option<Self> {
        let mut output = [0; 32];
        let mut carry = false;
        for ((byte, left), right) in output.iter_mut().zip(self.0).zip(other.0) {
            let (sum, first) = left.overflowing_add(right);
            let (sum, second) = sum.overflowing_add(u8::from(carry));
            *byte = sum;
            carry = first || second;
        }
        (!carry).then_some(Self(output))
    }
}

impl Ord for Work {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.iter().rev().cmp(other.0.iter().rev())
    }
}

impl PartialOrd for Work {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for Work {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0.iter().rev() {
            write!(formatter, "{byte:02x}")?;
        }
        Ok(())
    }
}

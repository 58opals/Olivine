//! HKDF-SHA-256 extract and expand, following RFC 5869.
//!
//! HKDF separates strong keys; it does not stretch human passwords. Expansion
//! writes into caller-provided storage and rejects an excessive length before
//! modifying any output byte.

use std::{error::Error, fmt};

use crate::hmac::{HmacSha256, hmac_sha256};

pub const HKDF_SHA256_MAX_OUTPUT: usize = 255 * 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutputLengthExceeded;

impl fmt::Display for OutputLengthExceeded {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("HKDF-SHA-256 output exceeds 8160 bytes")
    }
}

impl Error for OutputLengthExceeded {}

/// Extract a 32-byte pseudorandom key. An empty salt is equivalent to the
/// RFC's absent-salt default of 32 zero bytes under HMAC's key padding.
pub fn hkdf_sha256_extract(salt: &[u8], input_key_material: &[u8]) -> [u8; 32] {
    hmac_sha256(salt, input_key_material)
}

/// Expand an extracted key to at most 8160 bytes. An empty output is valid.
pub fn hkdf_sha256_expand(
    pseudorandom_key: &[u8; 32],
    info: &[u8],
    output: &mut [u8],
) -> Result<(), OutputLengthExceeded> {
    if output.len() > HKDF_SHA256_MAX_OUTPUT {
        return Err(OutputLengthExceeded);
    }

    let mut previous = [0; 32];
    let mut previous_length = 0;
    for (index, chunk) in output.chunks_mut(32).enumerate() {
        let mut engine = HmacSha256::new(pseudorandom_key);
        engine.update(&previous[..previous_length]);
        engine.update(info);
        // The validated output bound limits this counter to 1 through 255.
        engine.update(&[(index + 1) as u8]);
        previous = engine.finalize();
        previous_length = 32;
        chunk.copy_from_slice(&previous[..chunk.len()]);
    }
    Ok(())
}

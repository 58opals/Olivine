//! HMAC-SHA-256 and HMAC-SHA-512, following RFC 2104.
//!
//! Each streaming engine retains only the two prefixed hash states. Finalizing
//! consumes the engine and returns the complete tag; protocol-specific tag
//! comparison and permitted truncation belong to the caller.

use crate::hash::{Sha256, sha256};
use crate::sha512::{Sha512, sha512};

pub struct HmacSha256 {
    inner: Sha256,
    outer: Sha256,
}

impl HmacSha256 {
    pub fn new(key: &[u8]) -> Self {
        let mut pad = [0; 64];
        if key.len() > pad.len() {
            pad[..32].copy_from_slice(&sha256(key));
        } else {
            pad[..key.len()].copy_from_slice(key);
        }
        for byte in &mut pad {
            *byte ^= 0x36;
        }
        let mut inner = Sha256::new();
        inner.update(&pad);

        for byte in &mut pad {
            *byte ^= 0x36 ^ 0x5c;
        }
        let mut outer = Sha256::new();
        outer.update(&pad);
        Self { inner, outer }
    }

    /// Add message bytes under SHA-256's checked message-length limit.
    pub fn update(&mut self, bytes: &[u8]) {
        self.inner.update(bytes);
    }

    pub fn finalize(mut self) -> [u8; 32] {
        self.outer.update(&self.inner.finalize());
        self.outer.finalize()
    }
}

pub struct HmacSha512 {
    inner: Sha512,
    outer: Sha512,
}

impl HmacSha512 {
    pub fn new(key: &[u8]) -> Self {
        let mut pad = [0; 128];
        if key.len() > pad.len() {
            pad[..64].copy_from_slice(&sha512(key));
        } else {
            pad[..key.len()].copy_from_slice(key);
        }
        for byte in &mut pad {
            *byte ^= 0x36;
        }
        let mut inner = Sha512::new();
        inner.update(&pad);

        for byte in &mut pad {
            *byte ^= 0x36 ^ 0x5c;
        }
        let mut outer = Sha512::new();
        outer.update(&pad);
        Self { inner, outer }
    }

    /// Add message bytes under SHA-512's checked message-length limit.
    pub fn update(&mut self, bytes: &[u8]) {
        self.inner.update(bytes);
    }

    pub fn finalize(mut self) -> [u8; 64] {
        self.outer.update(&self.inner.finalize());
        self.outer.finalize()
    }
}

pub fn hmac_sha256(key: &[u8], bytes: &[u8]) -> [u8; 32] {
    let mut engine = HmacSha256::new(key);
    engine.update(bytes);
    engine.finalize()
}

pub fn hmac_sha512(key: &[u8], bytes: &[u8]) -> [u8; 64] {
    let mut engine = HmacSha512::new(key);
    engine.update(bytes);
    engine.finalize()
}

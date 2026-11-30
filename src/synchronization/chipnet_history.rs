//! Optional historic locator for a fresh Chipnet HTTPS header request.

use std::sync::OnceLock;

use crate::{
    hash::{sha256, sha256d},
    wallet_scan::ChainPoint,
};

const BYTES: &[u8; 1_558_960] = include_bytes!("chipnet_history.bin");
const DIGEST: [u8; 32] = [
    0x9b, 0x2c, 0xbd, 0xf7, 0x71, 0x1e, 0xe5, 0xa1, 0xd7, 0x2d, 0x71, 0x61, 0x48, 0xcd, 0xba, 0xf2,
    0x48, 0x2d, 0x73, 0x4d, 0xd6, 0x33, 0x50, 0x20, 0xb0, 0x13, 0x11, 0xc9, 0x2e, 0xb4, 0x40, 0x03,
];

pub(super) struct History {
    pub(super) tip: ChainPoint,
    pub(super) headers: &'static [[u8; 80]],
}

pub(super) fn checked() -> Option<&'static History> {
    static HISTORY: OnceLock<Option<History>> = OnceLock::new();
    HISTORY
        .get_or_init(|| {
            if sha256(BYTES) != DIGEST {
                return None;
            }
            let (headers, tail) = BYTES.as_chunks::<80>();
            if !tail.is_empty() {
                return None;
            }
            Some(History {
                tip: ChainPoint {
                    height: 345_114,
                    hash: sha256d(headers.last()?),
                },
                headers,
            })
        })
        .as_ref()
}

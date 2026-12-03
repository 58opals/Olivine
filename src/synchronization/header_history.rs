//! Optional historic locators for fresh HTTPS header requests.

use std::sync::OnceLock;

use crate::{
    contextual::Profile,
    hash::{sha256, sha256d},
    wallet_scan::ChainPoint,
};

const CHIPNET: &[u8; 1_558_960] = include_bytes!("chipnet_history.bin");
const CHIPNET_DIGEST: [u8; 32] = [
    0x9b, 0x2c, 0xbd, 0xf7, 0x71, 0x1e, 0xe5, 0xa1, 0xd7, 0x2d, 0x71, 0x61, 0x48, 0xcd, 0xba, 0xf2,
    0x48, 0x2d, 0x73, 0x4d, 0xd6, 0x33, 0x50, 0x20, 0xb0, 0x13, 0x11, 0xc9, 0x2e, 0xb4, 0x40, 0x03,
];
const MAINNET: &[u8; 733_440] = include_bytes!("mainnet_history.bin");
const MAINNET_DIGEST: [u8; 32] = [
    0x70, 0x5f, 0x67, 0xc8, 0x1d, 0xba, 0xa9, 0xf4, 0x60, 0x93, 0x61, 0x44, 0xd1, 0xc5, 0xcd, 0x9e,
    0x47, 0xa4, 0x40, 0x69, 0xef, 0x8a, 0x68, 0x1a, 0x21, 0xec, 0x6a, 0xf9, 0x9d, 0xc3, 0x47, 0xb7,
];

pub(super) struct History {
    pub(super) tip: ChainPoint,
    pub(super) headers: &'static [[u8; 80]],
}

pub(super) fn checked(profile: Profile) -> Option<&'static History> {
    static CHIPNET_HISTORY: OnceLock<Option<History>> = OnceLock::new();
    static MAINNET_HISTORY: OnceLock<Option<History>> = OnceLock::new();
    let (history, bytes, digest, height): (_, &[u8], _, _) = match profile {
        Profile::Chipnet => (&CHIPNET_HISTORY, CHIPNET, CHIPNET_DIGEST, 345_114),
        Profile::Mainnet => (&MAINNET_HISTORY, MAINNET, MAINNET_DIGEST, 980_060),
    };
    history
        .get_or_init(|| {
            if sha256(bytes) != digest {
                return None;
            }
            let (headers, tail) = bytes.as_chunks::<80>();
            if !tail.is_empty() {
                return None;
            }
            Some(History {
                tip: ChainPoint {
                    height,
                    hash: sha256d(headers.last()?),
                },
                headers,
            })
        })
        .as_ref()
}

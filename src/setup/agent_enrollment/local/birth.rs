//! Anchors for new Mainnet keys, captured before generating the private vault.

use super::{BAD_RECORD, STORAGE, sha256};
use crate::{
    chain_store::ChainStore, contextual::Profile, hash::sha256d, setup::Result,
    wallet_scan::ChainPoint,
};

pub(super) const MAX_BYTES: usize = 8 * 1024 * 1024;

pub(super) struct Birth(Vec<[u8; 80]>);

impl Birth {
    #[cfg(target_os = "macos")]
    pub(super) fn capture() -> Result<Self> {
        let chain = crate::setup::peer_discovery::verified_mainnet_birth()?;
        let path = chain.selected_path();
        let headers = path
            .iter()
            .skip(1)
            .map(|hash| chain.header(hash).copied().ok_or(BAD_RECORD))
            .collect::<Result<Vec<_>>>()?;
        if headers.is_empty() || headers.len() > MAX_BYTES / 80 {
            return Err(BAD_RECORD);
        }
        Ok(Self(headers))
    }

    pub(super) fn decode(input: &[u8], expected: [u8; 32]) -> Result<Self> {
        let (headers, tail) = input.as_chunks();
        if input.is_empty()
            || input.len() > MAX_BYTES
            || !tail.is_empty()
            || sha256(input) != expected
        {
            return Err(BAD_RECORD);
        }
        Ok(Self(headers.to_vec()))
    }

    pub(super) fn bytes(&self) -> &[u8] {
        self.0.as_flattened()
    }

    pub(super) fn point(&self) -> ChainPoint {
        ChainPoint {
            height: Profile::Mainnet.checkpoint_height() + self.0.len() as u32,
            hash: sha256d(self.0.last().expect("birth anchor has a header")),
        }
    }

    pub(super) fn install(&self, store: &mut ChainStore) -> Result<()> {
        let path = store.chain().selected_path();
        let retained = store.chain().header_count();
        if store.chain().profile() != Profile::Mainnet
            || path.len() != retained + 1
            || retained > self.0.len()
            || !path
                .iter()
                .skip(1)
                .zip(&self.0)
                .all(|(hash, header)| *hash == sha256d(header))
        {
            return Err(BAD_RECORD);
        }
        for batch in self.0[retained..].chunks(crate::chain::MAX_BATCH) {
            if store.replay_batch(batch).map_err(|_| STORAGE)?.added != batch.len() {
                return Err(BAD_RECORD);
            }
        }
        let selected = store.chain().selected_tip();
        let expected = self.point();
        if selected.height != expected.height || selected.hash != expected.hash {
            return Err(BAD_RECORD);
        }
        Ok(())
    }

    #[cfg(all(test, target_os = "macos"))]
    pub(super) fn fixture() -> Self {
        let bytes = &include_bytes!("../../../synchronization/mainnet_history.bin")[..160];
        Self::decode(bytes, sha256(bytes)).unwrap()
    }
}

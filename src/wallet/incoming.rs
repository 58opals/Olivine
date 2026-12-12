//! Receipt ingestion for the owner of the local receive monitor.

use crate::block::ParsedTransaction;
use crate::local_protocol::PeerError;

use super::{Chain, Error, OsEntropy, Result, Sample, Wallet, ordinary_publish, payments};
use crate::peer::observe::Status;

#[derive(Clone, Copy)]
pub(super) enum ConfirmedSource {
    Directory,
    Https,
}

impl ConfirmedSource {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Directory => "directory",
            Self::Https => "https",
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct ConfirmedSourceStatus {
    pub(super) source: ConfirmedSource,
    pub(super) status: Status,
    pub(super) checked_at: Option<u64>,
    pub(super) failure: Option<PeerError>,
}

impl Wallet {
    #[cfg(target_os = "macos")]
    pub(crate) fn empty_receipt_position(&self) -> Option<u64> {
        let book = self.authority().ok()?.state.scan.receipts.as_ref()?;
        (!book.rebuilding && !book.replay_pending && book.rows.is_empty()).then_some(book.position)
    }

    pub(super) fn set_confirmed_source_status(
        &mut self,
        source: ConfirmedSource,
        status: Status,
        checked_at: Option<u64>,
        failure: Option<PeerError>,
    ) -> Result<()> {
        self.available()?;
        let unlocked = self.unlocked.as_mut().ok_or(Error::Locked)?;
        let checked_at = checked_at.or_else(|| {
            unlocked
                .receive_confirmed_source
                .and_then(|source| source.checked_at)
        });
        unlocked.receive_confirmed_source = Some(ConfirmedSourceStatus {
            source,
            status,
            checked_at,
            failure,
        });
        Ok(())
    }

    pub(crate) fn enable_incoming_receipts(&mut self) -> Result<()> {
        let unlocked = self.authority()?;
        if unlocked.state.scan.receipts.is_some() {
            return Ok(());
        }
        self.current_bytes()?;
        let mut state = unlocked.state.clone();
        state.scan.enable_receipts();
        self.commit_payment_candidate(state, None, &mut OsEntropy, ordinary_publish)
    }

    pub(crate) fn sync_begin_receipt_backfill(
        &mut self,
        chain: &Chain,
        sample: &Sample,
    ) -> Result<()> {
        let state = &self.authority()?.state;
        if !state
            .scan
            .receipts
            .as_ref()
            .is_some_and(|book| book.replay_pending)
            || payments::active_id(state).is_some()
        {
            return Ok(());
        }
        // Keep legacy accounting and outgoing payment evidence during offline
        // startup and while a payment preparation is active. A peer has now
        // supplied the selected header tip for replay.
        let mut state = self.sync_candidate(chain, sample)?;
        payments::invalidate_watch(&mut state)?;
        state.scan.reset();
        self.commit_scan(state, &mut OsEntropy, ordinary_publish)
    }

    pub(crate) fn observe_incoming_transaction(
        &mut self,
        tx: &ParsedTransaction<'_>,
    ) -> Result<bool> {
        let unlocked = self.authority()?;
        if unlocked
            .watch_cache
            .as_ref()
            .is_none_or(|cache| !cache.matches(&unlocked.state))
        {
            let state = unlocked.state.clone();
            self.ensure_watch_cache(&state)?;
        }
        let unlocked = self.authority()?;
        let watches = &unlocked
            .watch_cache
            .as_ref()
            .ok_or(Error::InvalidState)?
            .watches;
        if !unlocked.state.scan.would_observe_receipts(tx, watches) {
            return Ok(false);
        }
        self.current_bytes()?;
        let mut state = self.authority()?.state.clone();
        let previous = state
            .scan
            .receipts
            .as_ref()
            .ok_or(Error::InvalidState)?
            .position;
        let matched = state.scan.observe_receipts(tx, watches)?;
        if state
            .scan
            .receipts
            .as_ref()
            .ok_or(Error::InvalidState)?
            .position
            != previous
        {
            self.commit_payment_candidate(state, None, &mut OsEntropy, ordinary_publish)?;
        }
        Ok(matched)
    }

    pub(crate) fn mark_incoming_observation_gap(&mut self) -> Result<()> {
        let unlocked = self.authority()?;
        let Some(receipts) = &unlocked.state.scan.receipts else {
            return Err(Error::InvalidState);
        };
        if receipts.observation_gap {
            return Ok(());
        }
        let mut state = unlocked.state.clone();
        state
            .scan
            .receipts
            .as_mut()
            .ok_or(Error::InvalidState)?
            .note_gap()?;
        self.commit_payment_candidate(state, None, &mut OsEntropy, ordinary_publish)
    }
}

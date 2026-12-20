//! Bounded projections of one complete durable watch view.

use std::{fs::File, io::Read};

use super::{State, Value, hex, number, object, projected_view, string};
use crate::wallet_scan::{ScanState, Totals};

const PAGE_ROWS: usize = 128;

pub(super) enum Error {
    Invalid,
    Uncertain,
}

struct Generation {
    token: [u8; 16],
    totals: Totals,
}

#[derive(Default)]
pub(super) struct Pager(Option<Generation>);

impl Pager {
    pub(super) fn invalidate(&mut self) {
        self.0 = None;
    }

    pub(super) fn first(&mut self, state: &State) -> Result<Value, Error> {
        let (scripts, scan) = state.page_source()?;
        if self.0.is_none() {
            let totals = scan.totals().map_err(|_| Error::Uncertain)?;
            let mut token = [0; 16];
            File::open("/dev/urandom")
                .and_then(|mut file| file.read_exact(&mut token))
                .map_err(|_| Error::Uncertain)?;
            self.0 = Some(Generation { token, totals });
        }
        self.0.as_ref().unwrap().page(scripts, scan, 0)
    }

    pub(super) fn next(
        &self,
        state: &State,
        token: [u8; 16],
        offset: usize,
    ) -> Result<Value, Error> {
        let generation = self.0.as_ref().ok_or(Error::Invalid)?;
        if token != generation.token || offset == 0 || !offset.is_multiple_of(PAGE_ROWS) {
            return Err(Error::Invalid);
        }
        let (scripts, scan) = state.page_source()?;
        generation.page(scripts, scan, offset)
    }
}

impl Generation {
    fn page(&self, scripts: &[[u8; 25]], scan: &ScanState, offset: usize) -> Result<Value, Error> {
        let history = &scan.transaction_history;
        let utxos = &scan.utxos;
        let total = history.len() + utxos.len();
        if offset >= total {
            return Err(Error::Invalid);
        }
        let end = (offset + PAGE_ROWS).min(total);
        let history_range = offset.min(history.len())..end.min(history.len());
        let utxo_range = offset.saturating_sub(history.len())..end.saturating_sub(history.len());
        let view = projected_view(
            scan.selected_tip,
            scripts,
            self.totals,
            &history[history_range],
            &utxos[utxo_range],
        )
        .ok_or(Error::Uncertain)?;
        Ok(object([
            ("generation", string(hex(&self.token))),
            ("offset", number(offset)),
            ("historyCount", number(history.len())),
            ("utxoCount", number(utxos.len())),
            ("view", view),
        ]))
    }
}

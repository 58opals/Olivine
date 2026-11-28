//! Durable fulfillment intents from a pinned, authenticated local MCP client.

use super::{Layout, Result, USAGE, checkpoint, connection, embedded, receipts};
use crate::{contextual::Profile, runtime_client::CredentialName, wallet_state::unhex};
use std::{collections::BTreeMap, ffi::OsString, path::PathBuf, thread, time::Duration};

mod bridge;
mod state;

#[derive(Clone, Copy)]
struct Scope {
    profile: Profile,
    wallet: [u8; 16],
    account: [u8; 16],
    receive: [u8; 16],
}

pub(super) struct Options {
    path: PathBuf,
    wallet: [u8; 16],
    account: [u8; 16],
    receive: [u8; 16],
    client: String,
    source: Option<embedded::Options>,
    new: bool,
    once: bool,
}

impl Options {
    pub(super) fn uses_embedded_authority(&self) -> bool {
        self.source.is_some()
    }

    pub(super) fn take(options: &mut BTreeMap<OsString, OsString>) -> Result<Self> {
        let source = match embedded::Options::take_live(options)? {
            Some(source) => Some(source),
            None => embedded::Options::take_directory(options)?,
        };
        let mut take = |flag: &str| options.remove(&OsString::from(flag));
        let path = checkpoint::absolute_file(take("--state"))?;
        let wallet = identity(take("--wallet-id"))?;
        let account = identity(take("--account-id"))?;
        let receive = receipts::receive_operation_id(take("--receive-operation-id").ok_or(USAGE)?)?;
        let client = take("--client")
            .map(|value| value.into_string().map_err(|_| USAGE))
            .transpose()?
            .unwrap_or_else(connection::default_client);
        CredentialName::new(client.clone()).map_err(|_| USAGE)?;
        Ok(Self {
            path,
            wallet,
            account,
            receive,
            client,
            source,
            new: take("--new").is_some(),
            once: take("--once").is_some(),
        })
    }
}

fn identity(value: Option<OsString>) -> Result<[u8; 16]> {
    value
        .as_deref()
        .and_then(|value| value.to_str())
        .and_then(|value| unhex(value).ok())
        .filter(|id| *id != [0; 16])
        .ok_or("Use the 32 lowercase hexadecimal digits of the wallet and account IDs.")
}

pub(super) fn follow(layout: &Layout, options: Options) -> Result<()> {
    let scope = Scope {
        profile: layout.profile,
        wallet: options.wallet,
        account: options.account,
        receive: options.receive,
    };
    if let Some(source) = &options.source {
        source.check(layout.profile)?;
    }
    let entry = connection::host_entry(layout, &options.client, options.source.as_ref())?;
    let mut state = state::State::open(options.path, scope, options.new)?;
    let mut bridge = bridge::Bridge::open(entry, scope)?;
    let mut cursor = state.cursor();
    loop {
        let page = match bridge.page(cursor)? {
            bridge::Page::Stale if cursor.is_some() => {
                cursor = None;
                continue;
            }
            bridge::Page::Stale => return Err("The wallet refused a new receipt snapshot."),
            bridge::Page::Receipts(page) => page,
        };
        let next = page
            .next_cursor
            .or(page.change_position)
            .ok_or("The receipt feed did not return a resume position.")?;
        if page.next_cursor.is_some() && Some(next) == cursor {
            return Err("The receipt feed did not advance its page position.");
        }
        let confirmed = page
            .payments
            .into_iter()
            .filter(|row| {
                row.evidence == "confirmed" && row.confirmations > 0 && !row.token_bearing
            })
            .map(|row| (row.txid, row.output_index, row.amount_sat));
        state.commit(next, confirmed)?;
        cursor = Some(next);
        if page.next_cursor.is_none() {
            if options.once {
                return bridge.finish();
            }
            thread::sleep(Duration::from_secs(1));
        }
    }
}

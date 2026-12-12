//! Durable fulfillment intents from a pinned, authenticated local MCP client.

use super::{Flags, Layout, Result, USAGE, checkpoint, connection, embedded, receipts};
use crate::{contextual::Profile, runtime_client::CredentialName, wallet_state::unhex};
use std::{ffi::OsString, path::PathBuf, thread, time::Duration};

mod bridge;
mod state;

#[cfg(target_os = "macos")]
pub(in crate::setup) use bridge::ready_funding_address;

#[cfg(target_os = "macos")]
pub(in crate::setup) struct FundingProbe {
    pub point: crate::wallet_scan::ChainPoint,
    pub result: FundingProbeResult,
}

#[cfg(target_os = "macos")]
pub(in crate::setup) enum FundingProbeResult {
    Empty([u8; 41]),
    Resumed {
        original: [u8; 41],
        current: [u8; 41],
    },
    Ready,
}

#[cfg(target_os = "macos")]
#[derive(Clone, Copy)]
pub(in crate::setup) enum FundingProbePhase {
    Snapshot,
    Resume([u8; 41]),
    Published([u8; 41]),
}

#[cfg(target_os = "macos")]
pub(in crate::setup) fn probe_local_funding(
    entry: connection::HostEntry,
    ids: [[u8; 16]; 3],
    reserve: crate::wallet::LocalReceive,
    policy: crate::authority::Policy,
    phase: FundingProbePhase,
) -> Result<Option<FundingProbe>> {
    let mut bridge = bridge::Bridge::open(
        entry,
        Scope {
            profile: Profile::Mainnet,
            wallet: ids[0],
            account: ids[2],
            receive: reserve.operation,
        },
    )?;
    let observed = bridge.funding_probe(reserve, policy, phase)?;
    bridge.finish()?;
    Ok(observed)
}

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

    pub(super) fn take(options: &mut Flags) -> Result<Self> {
        let source = embedded::Options::take(options)?;
        let path = checkpoint::absolute_file(options.take("--state"))?;
        let wallet = identity(options.take("--wallet-id"))?;
        let account = identity(options.take("--account-id"))?;
        let receive = receipts::receive_operation_id(options.required("--receive-operation-id")?)?;
        let client = options
            .parse_optional("--client", |value| value.into_string().map_err(|_| USAGE))?
            .unwrap_or_else(connection::default_client);
        CredentialName::new(client.clone()).map_err(|_| USAGE)?;
        Ok(Self {
            path,
            wallet,
            account,
            receive,
            client,
            source,
            new: options.take("--new").is_some(),
            once: options.take("--once").is_some(),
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

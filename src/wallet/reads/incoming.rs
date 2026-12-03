//! Account-scoped receipt snapshots and resumable, coalesced changes.

use super::*;
use crate::{
    local_protocol::{ReceiptMonitor, ReceiptPoint},
    transaction::AssetKind,
    wallet_scan::{IncomingReceipt, ReceiptEvidence},
};
use std::collections::BTreeMap;

const PAGE_SIZE: usize = 40;

pub(super) fn payments(
    wallet: &Wallet,
    state: &State,
    chain: &Chain,
    session: ReadSession<'_>,
    runtime: &RuntimeContext,
    filter: Option<[u8; 16]>,
    cursor: Option<[u8; 41]>,
) -> Result<Value> {
    let requests = visible_receive_requests(state, session);
    if let Some(id) = filter
        && !requests.values().any(|request| *request == id)
    {
        return Err(Error::AuthorityUnavailable);
    }

    let mut digest = crate::hash::Sha256::new();
    digest.update(b"olivine/incoming-receipts/cursor/v1\0");
    digest.update(&state.wallet_id);
    digest.update(&state.account);
    digest.update(&state.generation);
    if let Some(restore) = state.restore {
        digest.update(&restore.instance);
    }
    digest.update(&session.principal());
    digest.update(&filter.unwrap_or_default());
    let scope = digest.finalize();

    let book = state.scan.receipts.as_ref();
    let position = book.map_or(0, |book| book.position);
    let (snapshot, after) = if let Some(cursor) = cursor {
        let after = u64::from_be_bytes(cursor[33..].try_into().expect("eight cursor bytes"));
        let snapshot = cursor[0] == 0;
        if cursor[0] > 1
            || cursor[1..33] != scope
            || after > position
            || (!snapshot && book.is_some_and(|book| after < book.floor))
        {
            return Err(Error::StaleCursor);
        }
        (snapshot, after)
    } else {
        (true, 0)
    };
    let token = |snapshot: bool, revision: u64| {
        let mut bytes = [0; 41];
        bytes[0] = u8::from(!snapshot);
        bytes[1..33].copy_from_slice(&scope);
        bytes[33..].copy_from_slice(&revision.to_be_bytes());
        hex(&bytes)
    };

    let mut rows: Vec<_> = book
        .into_iter()
        .flat_map(|book| book.rows.values())
        .filter_map(|receipt| {
            let request = requests.get(&(receipt.chain, receipt.child_index)).copied();
            (receipt.revision > after && filter.is_none_or(|id| request == Some(id)))
                .then_some((receipt, request))
        })
        .collect();
    rows.sort_unstable_by_key(|(receipt, _)| receipt.revision);
    let next = (rows.len() > PAGE_SIZE).then(|| token(snapshot, rows[PAGE_SIZE - 1].0.revision));
    rows.truncate(PAGE_SIZE);
    let selected = chain.selected_tip();
    let path = rows
        .iter()
        .any(|(row, _)| matches!(row.evidence, ReceiptEvidence::Confirmed(_)))
        .then(|| chain.selected_path());
    let confirmations = |point: ChainPoint| {
        let offset = point.height.checked_sub(state.profile.checkpoint_height());
        if offset.is_some_and(|height| {
            path.as_ref().and_then(|path| path.get(height as usize)) == Some(&point.hash)
        }) {
            u64::from(selected.height - point.height) + 1
        } else {
            0
        }
    };
    let payments = rows
        .into_iter()
        .map(|(row, request)| receipt_json(row, request, confirmations))
        .collect();
    let subscription_scope = match session.actor() {
        Actor::Owner => Value::Null,
        Actor::Integration(principal, generation) => {
            hex(&runtime.subscription_scope(principal, generation))
        }
    };
    let monitor = monitor(wallet, state, chain)?;
    let fields = [
        ("peer", string(&monitor.peer)),
        ("catching_up", Value::Bool(monitor.catching_up)),
        ("rebuilding", Value::Bool(monitor.rebuilding)),
        ("observation_gap", Value::Bool(monitor.observation_gap)),
        ("last_checked_utc", optional_uint(monitor.last_checked_utc)),
        ("verified_tip", monitor_point(&monitor.verified_tip)),
        (
            "scan_tip",
            monitor.scan_tip.as_ref().map_or(Value::Null, monitor_point),
        ),
    ]
    .into_iter()
    .chain(
        monitor
            .source
            .as_deref()
            .map(|source| ("source", string(source))),
    )
    .chain(
        monitor
            .relay_reachable
            .map(|reachable| ("relay_reachable", Value::Bool(reachable))),
    )
    .map(|(key, value)| (key.to_owned(), value))
    .collect();
    Ok(object([
        ("wallet_id", hex(&state.wallet_id)),
        ("account_id", hex(&state.account)),
        ("network", network(state.profile)),
        (
            "receive_operation_id",
            filter.map_or(Value::Null, |id| hex(&id)),
        ),
        ("payments", Value::Array(payments)),
        ("feed_revision", uint(position)),
        ("subscription_scope", subscription_scope),
        (
            "change_position",
            if next.is_none() {
                token(false, position)
            } else {
                Value::Null
            },
        ),
        ("next_cursor", next.unwrap_or(Value::Null)),
        ("monitor", Value::Object(fields)),
    ]))
}

pub(super) fn monitor(wallet: &Wallet, state: &State, chain: &Chain) -> Result<ReceiptMonitor> {
    let book = state.scan.receipts.as_ref();
    let selected = chain.selected_tip();
    let unlocked = wallet.authority()?;
    let confirmed_source = unlocked.receive_confirmed_source;
    let (source_status, last_checked) = match confirmed_source {
        Some(source) => (source.status, source.checked_at),
        None => (
            wallet.receive_peer_status(),
            state.observation.map(|row| row.observed_utc),
        ),
    };
    let rebuilding = book.map_or(!state.scan.transaction_history.is_empty(), |book| {
        book.rebuilding
    });
    let verified_tip = ChainPoint {
        height: selected.height,
        hash: selected.hash,
    };
    fn display(point: ChainPoint) -> ReceiptPoint {
        let mut hash = point.hash;
        hash.reverse();
        ReceiptPoint {
            height: point.height,
            hash,
        }
    }

    Ok(ReceiptMonitor {
        peer: source_status.as_str().into(),
        source: confirmed_source.map(|status| status.source.as_str().into()),
        relay_reachable: confirmed_source
            .filter(|status| status.source.as_str() == "https")
            .and_then(|_| unlocked.https_relay_reachable()),
        catching_up: rebuilding
            || !state.scan.complete()
            || state.scan.scan_tip != Some(verified_tip),
        rebuilding,
        observation_gap: confirmed_source.is_some()
            || wallet.receive_observation_gap()
            || book.is_some_and(|book| book.observation_gap),
        last_checked_utc: last_checked,
        verified_tip: display(verified_tip),
        scan_tip: state.scan.scan_tip.map(display),
    })
}

fn monitor_point(point: &ReceiptPoint) -> Value {
    object([
        ("height", uint(point.height.into())),
        ("hash", hex(&point.hash)),
    ])
}

pub(super) fn first_receive_request(state: &State, session: ReadSession<'_>) -> Option<[u8; 16]> {
    visible_receive_requests(state, session)
        .into_iter()
        .find_map(|((chain, _), id)| (chain == DerivationChain::Receive).then_some(id))
}

fn visible_receive_requests(
    state: &State,
    session: ReadSession<'_>,
) -> BTreeMap<(DerivationChain, u32), [u8; 16]> {
    let operations: BTreeMap<_, _> = state
        .authority
        .operations
        .iter()
        .filter_map(|operation| {
            if let OperationDetail::Receive { allocation_id, .. } = operation.detail
                && operation.account_id == state.account
                && (matches!(session, ReadSession::Owner(_))
                    || operation.origin_principal_id == session.principal())
            {
                return Some((allocation_id, operation.operation_id));
            }
            None
        })
        .collect();
    state
        .allocations
        .iter()
        .filter_map(|allocation| {
            operations
                .get(&allocation.id)
                .map(|id| ((allocation.chain, allocation.index), *id))
        })
        .collect()
}

fn receipt_point(point: Option<ChainPoint>) -> Value {
    point.map_or(Value::Null, |point| {
        object([
            ("height", uint(point.height.into())),
            ("hash", displayed_txid(point.hash)),
        ])
    })
}

fn receipt_json(
    receipt: &IncomingReceipt,
    request: Option<[u8; 16]>,
    confirmations: impl FnOnce(ChainPoint) -> u64,
) -> Value {
    let (evidence, block, competing_txid) = match receipt.evidence {
        ReceiptEvidence::Unconfirmed => ("unconfirmed", None, None),
        ReceiptEvidence::Confirmed(point) => ("confirmed", Some(point), None),
        ReceiptEvidence::ConfirmationRemoved => ("confirmationRemoved", None, None),
        ReceiptEvidence::Conflicted {
            point,
            transaction_id,
            ..
        } => ("conflicted", Some(point), Some(transaction_id)),
        ReceiptEvidence::WalletTransfer { .. } => ("walletTransfer", None, None),
    };
    let count = if let ReceiptEvidence::Confirmed(point) = receipt.evidence {
        confirmations(point)
    } else {
        0
    };
    object([
        ("txid", displayed_txid(receipt.outpoint.txid)),
        ("output_index", uint(receipt.outpoint.index.into())),
        ("amount_sat", uint(receipt.amount_sat)),
        ("revision", uint(receipt.revision)),
        ("evidence", string(evidence)),
        (
            "token_bearing",
            Value::Bool(receipt.asset_kind == AssetKind::TokenBearing),
        ),
        ("block", receipt_point(block)),
        ("confirmations", uint(count)),
        (
            "receive_operation_id",
            request.map_or(Value::Null, |id| hex(&id)),
        ),
        (
            "competing_txid",
            competing_txid.map_or(Value::Null, displayed_txid),
        ),
    ])
}

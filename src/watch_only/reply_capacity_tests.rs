//! Synthetic projections exercise the reply limits without chain or store caps.

use super::*;
use crate::{
    transaction::{AssetKind, Outpoint},
    wallet_scan::{ChainPoint, DerivationChain, Totals, TransactionRecord, Utxo},
};

const PROFILE: Profile = Profile::Chipnet;
const ID: u32 = u32::MAX;
const SCRIPT: &str = "76a914000000000000000000000000000000000000000088ac";
const CHECKPOINT_HASH: &str = "000000002bb8a32bd6b1022e5370b10e7dc139770d626e1a0911e6b596cf3069";

fn txid(index: u32) -> [u8; 32] {
    let mut hash = [0; 32];
    hash[..4].copy_from_slice(&(index + 1).to_be_bytes());
    hash
}

fn history_view(history_count: u32, unspent: u32) -> View {
    let checkpoint = ChainPoint {
        height: PROFILE.checkpoint_height(),
        hash: PROFILE.checkpoint_hash(),
    };
    let script = decode_hex(SCRIPT).unwrap();
    View {
        scripts: vec![script],
        selected_tip: checkpoint,
        totals: Totals {
            confirmed_sat: u64::from(unspent),
            immature_sat: 0,
            eligible_plain_sat: u64::from(unspent),
            unsupported_token_sat: 0,
            unsupported_token_output_count: 0,
        },
        history: (0..history_count)
            .map(|index| TransactionRecord {
                txid: txid(index),
                chain_point: checkpoint,
                incoming_sat: 1,
                outgoing_sat: u64::from(index >= unspent),
                fee_sat: None,
            })
            .collect(),
        utxos: (0..unspent)
            .map(|index| Utxo {
                outpoint: Outpoint {
                    txid: txid(index),
                    index: 0,
                },
                amount_sat: 1,
                asset_kind: AssetKind::PlainBch,
                script: script.to_vec(),
                chain: DerivationChain::Receive,
                child_index: 0,
                creation_point: checkpoint,
                coinbase: false,
            })
            .collect(),
    }
}

fn outpoint_view(unspent: u32) -> View {
    let mut view = history_view(1, 1);
    view.totals.confirmed_sat = u64::from(unspent);
    view.totals.eligible_plain_sat = u64::from(unspent);
    view.history[0].incoming_sat = u64::from(unspent);
    let template = view.utxos.pop().unwrap();
    view.utxos = (0..unspent)
        .map(|index| {
            let mut row = template.clone();
            row.outpoint.index = index;
            row
        })
        .collect();
    view
}

fn fields(value: &Value) -> &[(String, Value)] {
    let Value::Object(fields) = value else {
        panic!("expected a reply object");
    };
    fields
}

fn entries<'a>(object: &'a [(String, Value)], name: &str) -> &'a [Value] {
    let Some(Value::Array(entries)) = field(object, name) else {
        panic!("expected array {name}");
    };
    entries
}

fn assert_txid(row: &[(String, Value)], expected: [u8; 32]) {
    let index = u32::from_be_bytes(expected[..4].try_into().unwrap());
    let displayed = format!("{:056x}{:08x}", 0, index.swap_bytes());
    assert_eq!(field(row, "transactionID"), Some(&Value::String(displayed)));
}

fn assert_frame(frame: &[u8], expected: &View, stale_bytes: Option<usize>) {
    let (prefix, body) = frame.split_at(4);
    assert_eq!(
        u32::from_be_bytes(prefix.try_into().unwrap()) as usize,
        body.len()
    );
    let value = json::parse(body, Limits::WIRE).unwrap();
    let reply = fields(&value);
    assert_eq!(integer(reply, "version"), Some(1));
    assert_eq!(integer(reply, "id"), Some(ID));
    assert_eq!(field(reply, "network"), Some(&string("chipnet")));
    let checkpoint = fields(field(reply, "checkpoint").unwrap());
    assert_eq!(integer(checkpoint, "height"), Some(325_627));
    assert_eq!(field(checkpoint, "hash"), Some(&string(CHECKPOINT_HASH)));

    let Some(bytes) = stale_bytes else {
        assert_eq!(field(reply, "state"), Some(&string("unsupported")));
        assert_eq!(reply.len(), 5);
        assert!(field(reply, "view").is_none());
        return;
    };

    assert_eq!(body.len(), bytes);
    assert_eq!(field(reply, "state"), Some(&string("stale")));
    let view = fields(field(reply, "view").unwrap());
    assert_eq!(
        field(view, "satoshis"),
        Some(&number(expected.totals.confirmed_sat))
    );
    assert_eq!(field(view, "immatureSatoshis"), Some(&number(0)));
    assert_eq!(entries(view, "scripts"), [string(SCRIPT)]);
    let tip = fields(field(view, "tip").unwrap());
    assert_eq!(integer(tip, "height"), Some(325_627));
    assert_eq!(field(tip, "hash"), Some(&string(CHECKPOINT_HASH)));

    let history = entries(view, "history");
    assert_eq!(history.len(), expected.history.len());
    for (row, expected) in history.iter().zip(&expected.history) {
        let row = fields(row);
        assert_txid(row, expected.txid);
        assert_eq!(integer(row, "height"), Some(325_627));
        assert_eq!(
            field(row, "receivedSatoshis"),
            Some(&number(expected.incoming_sat))
        );
        assert_eq!(
            field(row, "spentSatoshis"),
            Some(&number(expected.outgoing_sat))
        );
    }
    let utxos = entries(view, "utxos");
    assert_eq!(utxos.len(), expected.utxos.len());
    for (row, expected) in utxos.iter().zip(&expected.utxos) {
        let row = fields(row);
        assert_txid(row, expected.outpoint.txid);
        assert_eq!(integer(row, "index"), Some(expected.outpoint.index));
        assert_eq!(field(row, "satoshis"), Some(&number(1)));
        assert_eq!(field(row, "script"), Some(&string(SCRIPT)));
        assert_eq!(integer(row, "height"), Some(325_627));
        assert_eq!(field(row, "coinbase"), Some(&Value::Bool(false)));
        assert_eq!(field(row, "tokenBearing"), Some(&Value::Bool(false)));
    }
}

fn check_reply(make_view: impl Fn() -> View, complete_bytes: usize, fits_arrays: bool) {
    let expected = make_view();
    let view = view_value(&expected).unwrap();
    let reply = Reply {
        profile: PROFILE,
        version: VERSION_1,
        id: ID,
    };
    // Confirm fixture size outside the wire limits, so either limit can be
    // tested independently even when the reply writer refuses the view.
    let unbounded = json::encode(
        &reply.value("stale", Some(("view", view.clone()))),
        Limits::SNAPSHOT,
    )
    .unwrap();
    assert_eq!(unbounded.len(), complete_bytes);
    let stale_bytes = (fits_arrays && complete_bytes <= 262_144).then_some(complete_bytes);

    let mut frame = Vec::new();
    reply
        .write(&mut frame, "stale", Some(("view", view)))
        .unwrap();
    assert_frame(&frame, &expected, stale_bytes);

    let cached = encoded_view(make_view());
    if !fits_arrays {
        assert_eq!(cached, Err(true));
        return;
    }
    // The cached view itself fits even in the case where the full envelope
    // exceeds the limit. Exercise the actual cached writer's fallback.
    let cached = cached.expect("a view within both JSON array caps fits on its own");
    frame.clear();
    if !reply.write_cached(&mut frame, &cached).unwrap() {
        assert!(frame.is_empty());
        reply.write(&mut frame, "unsupported", None).unwrap();
    }
    assert_frame(&frame, &expected, stale_bytes);
}

#[test]
fn v1_reply_array_caps_refuse_whole_views() {
    // Complete compact JSON sizes counted from the documented fields,
    // including the longest request ID and the fixed Chipnet envelope.
    for (rows, history_bytes, utxo_bytes) in [
        (1_023, 143_842, 231_655),
        (1_024, 143_982, 231_882),
        (1_025, 144_122, 232_109),
    ] {
        check_reply(|| history_view(rows, 1), history_bytes, rows <= 1_024);
        check_reply(|| outpoint_view(rows), utxo_bytes, rows <= 1_024);
    }
}

#[test]
fn v1_reply_byte_cap_counts_the_full_envelope() {
    // With 768 history rows and 688 outpoints, using zero for each output
    // index yields 262,032 bytes of complete compact JSON. Give the first
    // 111 indices one additional digit, then vary the final index's width.
    for (last_index, bytes) in [(0, 262_143), (10, 262_144), (100, 262_145)] {
        check_reply(
            || {
                let mut view = history_view(768, 688);
                for row in &mut view.utxos[..111] {
                    row.outpoint.index = 10;
                }
                view.utxos.last_mut().unwrap().outpoint.index = last_index;
                view
            },
            bytes,
            true,
        );
    }
}

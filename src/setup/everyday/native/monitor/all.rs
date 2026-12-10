//! Merge independently verified public-account observations.

use super::{
    Selected,
    activity::{self, Observation, Snapshot},
    delivery, number,
};
use crate::{
    contextual::Profile,
    json::{Limits, Value, encode, object, string},
    setup::layout::PrivateDirectory,
    transaction::{MAX_MONEY, Outpoint},
    wallet_scan::{ChainPoint, OwnedOutpoint, TransactionOwnership, TransactionRecord},
};
use std::{cmp::Reverse, collections::BTreeMap};

struct Account<'a> {
    monitor: &'a Selected,
    snapshot: Option<Snapshot>,
}

impl Account<'_> {
    fn observation(&self) -> Option<&Observation> {
        self.snapshot.as_ref()?.last_verified.as_ref()
    }

    fn status(&self) -> &'static str {
        self.monitor.verification_status(self.snapshot.as_ref())
    }

    fn complete(&self) -> Option<&Observation> {
        let snapshot = self.snapshot.as_ref()?;
        let observation = snapshot.last_verified.as_ref()?;
        self.monitor
            .complete_at(snapshot, observation)
            .then_some(observation)
    }
}

pub(super) fn snapshot(
    root: &PrivateDirectory,
    others: &BTreeMap<String, super::Result<Selected>>,
    selected: Option<(&Selected, Option<Snapshot>)>,
) -> Value {
    let mut monitors = Vec::new();
    let mut accounts = Vec::new();
    let mut unknown = false;
    let others = others.iter().map(|(name, result)| {
        let account = result.as_ref().ok().map(|monitor| Account {
            monitor,
            snapshot: monitor.activity_snapshot(),
        });
        (name.as_str(), account)
    });
    let selected = selected
        .map(|(monitor, snapshot)| (monitor.name.as_str(), Some(Account { monitor, snapshot })));
    for (name, account) in others.chain(selected) {
        let mut fields = vec![("name", string(name))];
        if let Some(account) = account.filter(|account| account.monitor.directory.verify().is_ok())
        {
            let monitor = account.monitor;
            fields.push(("status", string(account.status())));
            fields.push(("displayName", string(monitor.display_name())));
            fields.push(("network", string(monitor.offer.profile.name())));
            if let Some(platform) = monitor.platform() {
                fields.push(("platform", string(platform)));
            }
            accounts.push(account);
        } else {
            fields.push(("status", string("unavailable")));
            unknown = true;
        }
        monitors.push((name, object(fields)));
    }
    monitors.sort_unstable_by_key(|(name, _)| *name);
    let mut networks = Vec::new();
    let mut rows = Vec::new();
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let network: Vec<_> = accounts
            .iter()
            .filter(|account| account.monitor.offer.profile == profile)
            .collect();
        if network.is_empty() {
            continue;
        }
        let current = network
            .iter()
            .all(|account| account.status() == "connected");
        let total = (!unknown).then(|| network_total(&network)).flatten();
        let mut fields = vec![
            ("network", string(profile.name())),
            ("complete", Value::Bool(total.is_some())),
            ("current", Value::Bool(current && total.is_some())),
        ];
        if let Some((point, confirmed, checked)) = total {
            fields.extend([
                ("height", number(point.height)),
                ("blockHash", string(activity::display_hash(point.hash))),
                ("confirmed", number(confirmed)),
                ("checkedAt", number(checked)),
            ]);
        }
        networks.push(object(fields));
        let mut transactions = BTreeMap::<_, Vec<_>>::new();
        for account in &network {
            if let Some(observation) = account.observation() {
                for row in observation.history.iter() {
                    transactions.entry(row.txid).or_default().push(Entry {
                        monitor: account.monitor,
                        row,
                        ownership: observation
                            .ledger
                            .as_ref()
                            .and_then(|ledger| ledger.activity.as_ref()?.get(&row.txid)),
                        time: observation.block_time(row.chain_point),
                    });
                }
            }
        }
        let mut transactions: Vec<_> = transactions.into_iter().collect();
        transactions.sort_unstable_by_key(|(txid, entries)| {
            (
                Reverse(
                    entries
                        .iter()
                        .map(|entry| entry.row.chain_point.height)
                        .max(),
                ),
                *txid,
            )
        });
        // A mismatch in current chain tips makes confirmations unavailable.
        // The matching last verified observations can still give a known delta.
        let observed_same_point = if unknown {
            None
        } else {
            common_point(&network)
        };
        let mut size = 0;
        for (txid, entries) in transactions.into_iter().take(activity::DISPLAY_LIMIT) {
            let row = transaction(root, profile, txid, &entries, observed_same_point);
            let Ok(bytes) = encode(&row, Limits::WIRE) else {
                break;
            };
            size += bytes.len();
            if size > 32 * 1024 {
                break;
            }
            rows.push(row);
        }
    }
    object([
        (
            "accounts",
            Value::Array(monitors.into_iter().map(|(_, row)| row).collect()),
        ),
        ("networks", Value::Array(networks)),
        ("transactions", Value::Array(rows)),
    ])
}

fn common_point(accounts: &[&Account<'_>]) -> Option<ChainPoint> {
    let point = accounts.first()?.complete()?.selected_tip;
    accounts
        .iter()
        .all(|account| {
            account
                .complete()
                .is_some_and(|view| view.selected_tip == point)
        })
        .then_some(point)
}

fn network_total(accounts: &[&Account<'_>]) -> Option<(ChainPoint, u64, u64)> {
    let point = common_point(accounts)?;
    let mut coins = Coins::default();
    let mut checked = u64::MAX;
    for account in accounts {
        let observation = account.complete()?;
        coins.include(&observation.ledger.as_ref()?.unspent)?;
        checked = checked.min(observation.checked_utc);
    }
    Some((point, coins.satoshis()?, checked))
}

#[derive(Default)]
struct Coins(BTreeMap<Outpoint, u64>);

impl Coins {
    fn include(&mut self, owned: &[OwnedOutpoint]) -> Option<()> {
        for coin in owned {
            if self
                .0
                .insert(coin.outpoint, coin.satoshis)
                .is_some_and(|prior| prior != coin.satoshis)
            {
                return None;
            }
        }
        Some(())
    }

    fn satoshis(&self) -> Option<u64> {
        self.0.values().try_fold(0_u64, |sum, &amount| {
            sum.checked_add(amount).filter(|&sum| sum <= MAX_MONEY)
        })
    }
}

fn delta(incoming: u64, outgoing: u64) -> Option<i64> {
    i64::try_from(incoming)
        .ok()?
        .checked_sub(i64::try_from(outgoing).ok()?)
}

struct Entry<'a> {
    monitor: &'a Selected,
    row: &'a TransactionRecord,
    ownership: Option<&'a TransactionOwnership>,
    time: Option<u32>,
}

struct Combined {
    inputs: Coins,
    outputs: Coins,
    fee: Option<u64>,
    transfer: Option<u64>,
}

impl Combined {
    fn from_matching_rows(
        rows: &[&TransactionRecord],
        ownership: &[&TransactionOwnership],
    ) -> Option<Self> {
        let first = *ownership.first()?;
        let mut inputs = Coins::default();
        let mut outputs = Coins::default();
        let mut sender_outputs = Coins::default();
        let mut receiver_outputs = Coins::default();
        for (row, item) in rows.iter().zip(ownership) {
            if item.input_count != first.input_count || item.output_total != first.output_total {
                return None;
            }
            inputs.include(&item.inputs)?;
            outputs.include(&item.outputs)?;
            if !item.inputs.is_empty() {
                sender_outputs.include(&item.outputs)?;
            } else if row.incoming_sat > 0 {
                receiver_outputs.include(&item.outputs)?;
            }
        }
        let transfer = if !inputs.0.is_empty() {
            receiver_outputs
                .0
                .retain(|coin, _| !sender_outputs.0.contains_key(coin));
            receiver_outputs.satoshis().filter(|&satoshis| satoshis > 0)
        } else {
            None
        };
        let fee = (first.input_count != 0 && inputs.0.len() == first.input_count)
            .then(|| inputs.satoshis()?.checked_sub(first.output_total))
            .flatten()
            .or_else(|| rows.iter().find_map(|row| row.fee_sat));
        let fee = fee.filter(|fee| {
            rows.iter()
                .all(|row| row.fee_sat.is_none_or(|known| known == *fee))
        });
        Some(Self {
            inputs,
            outputs,
            fee,
            transfer,
        })
    }
}

fn transaction(
    root: &PrivateDirectory,
    profile: Profile,
    txid: [u8; 32],
    entries: &[Entry<'_>],
    common_point: Option<ChainPoint>,
) -> Value {
    let point = entries[0].row.chain_point;
    let matching = entries.iter().all(|entry| entry.row.chain_point == point);
    let accounts = entries
        .iter()
        .map(|entry| {
            let mut fields = vec![
                ("name", string(&entry.monitor.name)),
                ("displayName", string(entry.monitor.display_name())),
                ("incoming", number(entry.row.incoming_sat)),
                ("outgoing", number(entry.row.outgoing_sat)),
            ];
            if let Some(change) = delta(entry.row.incoming_sat, entry.row.outgoing_sat) {
                fields.push(("delta", number(change)));
            }
            if let Some(paid) = delivery::payment(root, entry.monitor, entry.row) {
                fields.push(("confirmedBy", string(&entry.monitor.offer.installation)));
                fields.push(("paid", number(paid)));
            }
            object(fields)
        })
        .collect();
    let mut fields = vec![
        ("id", string(activity::display_hash(txid))),
        ("network", string(profile.name())),
        ("accounts", Value::Array(accounts)),
        ("conflictingBlocks", Value::Bool(!matching)),
    ];
    if matching {
        fields.push(("height", number(point.height)));
        if let Some(time) = entries.iter().find_map(|entry| entry.time) {
            fields.push(("blockTime", number(time)));
        }
        if let Some(confirmations) = common_point
            .and_then(|tip| tip.height.checked_sub(point.height))
            .and_then(|depth| depth.checked_add(1))
        {
            fields.push(("confirmations", number(confirmations)));
        }
        if common_point.is_some()
            && let Some(ownership) = entries
                .iter()
                .map(|entry| entry.ownership)
                .collect::<Option<Vec<_>>>()
            && let Some(combined) = Combined::from_matching_rows(
                &entries.iter().map(|entry| entry.row).collect::<Vec<_>>(),
                &ownership,
            )
        {
            if let Some(change) = combined
                .outputs
                .satoshis()
                .zip(combined.inputs.satoshis())
                .and_then(|(incoming, outgoing)| delta(incoming, outgoing))
            {
                fields.push(("delta", number(change)));
            }
            if let Some(fee) = combined.fee {
                fields.push(("fee", number(fee)));
            }
            if let Some(transfer) = combined.transfer {
                fields.push(("transfer", number(transfer)));
            }
        }
    }
    object(fields)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn coin(id: u8, index: u32, satoshis: u64) -> OwnedOutpoint {
        OwnedOutpoint {
            outpoint: Outpoint {
                txid: [id; 32],
                index,
            },
            satoshis,
        }
    }

    #[test]
    fn transfer_counts_change_once_when_the_sender_is_watched_twice() {
        let point = ChainPoint {
            height: 100,
            hash: [1; 32],
        };
        let row = |incoming_sat, outgoing_sat, fee_sat| TransactionRecord {
            txid: [2; 32],
            chain_point: point,
            incoming_sat,
            outgoing_sat,
            fee_sat,
        };
        let sender = row(5_781, 10_000, Some(219));
        let recipient = row(4_000, 0, None);
        let change = coin(2, 1, 5_781);
        let payment = coin(2, 0, 4_000);
        let outgoing = TransactionOwnership {
            inputs: vec![coin(1, 0, 10_000)],
            outputs: vec![change],
            input_count: 1,
            output_total: 9_781,
        };
        let incoming = TransactionOwnership {
            inputs: Vec::new(),
            outputs: vec![payment],
            input_count: 1,
            output_total: 9_781,
        };
        let combined = Combined::from_matching_rows(
            &[&sender, &recipient, &sender],
            &[&outgoing, &incoming, &outgoing],
        )
        .unwrap();
        assert_eq!(combined.transfer, Some(4_000));
        assert_eq!(combined.fee, Some(219));
        assert_eq!(delta(5_781, 10_000), Some(-4_219));
        assert_eq!(delta(4_000, 0), Some(4_000));
        assert_eq!(
            delta(
                combined.outputs.satoshis().unwrap(),
                combined.inputs.satoshis().unwrap()
            ),
            Some(-219)
        );
        let mut balance = Coins::default();
        for utxos in [&[change][..], &[payment][..], &[change][..]] {
            balance.include(utxos).unwrap();
        }
        assert_eq!(balance.satoshis(), Some(9_781));
    }
}

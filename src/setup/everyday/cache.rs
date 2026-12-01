//! Owner-private, display-only snapshot of one fully scanned wallet view.

use super::Selected;
use crate::{
    contextual::Profile, transaction::MAX_MONEY, wallet::ChainPoint, wallet_disk::PrivateStateFile,
};
use std::path::Path;

const RECORD: &str = "browser-view";
const VERSION: &[u8] = b"OLIVBV01";
const ROOT_LEN: usize = 8 + 3 * 16 + 1 + 4 + 32 + 8 + 1;
const ROW_LEN: usize = 32 + 4 + 8 + 8 + 8;
pub(super) const HISTORY_LIMIT: usize = 12;
const MAX_BYTES: usize = ROOT_LEN + ROW_LEN * HISTORY_LIMIT;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Transaction {
    /// Byte order as displayed by the authenticated transaction read.
    pub(super) txid: [u8; 32],
    pub(super) height: u32,
    pub(super) incoming: u64,
    pub(super) outgoing: u64,
    pub(super) fee: Option<u64>,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Snapshot {
    pub(super) point: ChainPoint,
    pub(super) confirmed: u64,
    pub(super) history: Vec<Transaction>,
}

impl Snapshot {
    fn valid(&self, network: Profile) -> bool {
        let first = network.checkpoint_height();
        self.point.height >= first
            && self.point.height <= i32::MAX as u32
            && self.point.hash != [0; 32]
            && (self.point.height != first || self.point.hash == network.checkpoint_hash())
            && self.confirmed <= MAX_MONEY
            && self.history.len() <= HISTORY_LIMIT
            && self
                .history
                .windows(2)
                .all(|pair| pair[0].height >= pair[1].height)
            && self.history.iter().enumerate().all(|(index, row)| {
                (first..=self.point.height).contains(&row.height)
                    && row.txid != [0; 32]
                    && row.incoming <= MAX_MONEY
                    && row.outgoing <= MAX_MONEY
                    && row.fee.is_none_or(|fee| fee <= MAX_MONEY)
                    && self.history[..index]
                        .iter()
                        .all(|previous| previous.txid != row.txid)
            })
    }
}

#[derive(Clone, Copy)]
struct Scope {
    wallet: [u8; 16],
    account: [u8; 16],
    generation: [u8; 16],
    network: Profile,
}

impl Scope {
    fn prefix(self) -> Vec<u8> {
        let network = match self.network {
            Profile::Mainnet => 1,
            Profile::Chipnet => 2,
        };
        let mut bytes = Vec::with_capacity(ROOT_LEN);
        bytes.extend_from_slice(VERSION);
        bytes.extend_from_slice(&self.wallet);
        bytes.extend_from_slice(&self.account);
        bytes.extend_from_slice(&self.generation);
        bytes.push(network);
        bytes
    }
}

pub(super) struct Cache {
    file: PrivateStateFile,
    scope: Scope,
    saved: Option<Snapshot>,
}

impl Cache {
    pub(super) fn open(selected: &Selected) -> Option<Self> {
        let scope = Scope {
            wallet: selected.wallet_id,
            account: selected.account_id,
            generation: selected.generation,
            network: selected.layout.profile,
        };
        Self::open_scoped(&selected.layout.root.child(RECORD), scope)
    }

    fn open_scoped(path: &Path, scope: Scope) -> Option<Self> {
        let file = PrivateStateFile::open(path).ok()?;
        let saved = match file.read_bounded(MAX_BYTES).ok()? {
            Some(bytes) => Some(decode(&bytes, scope)?),
            None => None,
        };
        Some(Self { file, scope, saved })
    }

    pub(super) fn into_saved(self) -> Option<Snapshot> {
        self.saved
    }

    pub(super) fn save(&mut self, snapshot: Snapshot) -> Option<()> {
        if self.saved.as_ref() != Some(&snapshot) {
            let bytes = encode(&snapshot, self.scope)?;
            self.file.publish(&bytes).ok()?;
            self.saved = Some(snapshot);
        }
        Some(())
    }
}

fn encode(snapshot: &Snapshot, scope: Scope) -> Option<Vec<u8>> {
    if !snapshot.valid(scope.network) {
        return None;
    }
    let mut bytes = scope.prefix();
    bytes.extend_from_slice(&snapshot.point.height.to_le_bytes());
    bytes.extend_from_slice(&snapshot.point.hash);
    bytes.extend_from_slice(&snapshot.confirmed.to_le_bytes());
    bytes.push(snapshot.history.len() as u8);
    for row in &snapshot.history {
        bytes.extend_from_slice(&row.txid);
        bytes.extend_from_slice(&row.height.to_le_bytes());
        bytes.extend_from_slice(&row.incoming.to_le_bytes());
        bytes.extend_from_slice(&row.outgoing.to_le_bytes());
        bytes.extend_from_slice(&row.fee.unwrap_or(u64::MAX).to_le_bytes());
    }
    Some(bytes)
}

fn take<const N: usize>(input: &mut &[u8]) -> Option<[u8; N]> {
    let (field, remaining) = input.split_at_checked(N)?;
    *input = remaining;
    field.try_into().ok()
}

fn decode(bytes: &[u8], scope: Scope) -> Option<Snapshot> {
    let mut input = bytes.strip_prefix(scope.prefix().as_slice())?;
    let point = ChainPoint {
        height: u32::from_le_bytes(take(&mut input)?),
        hash: take(&mut input)?,
    };
    let confirmed = u64::from_le_bytes(take(&mut input)?);
    let [count] = take(&mut input)?;
    let count = usize::from(count);
    if count > HISTORY_LIMIT || input.len() != count * ROW_LEN {
        return None;
    }
    let mut history = Vec::with_capacity(count);
    for _ in 0..count {
        history.push(Transaction {
            txid: take(&mut input)?,
            height: u32::from_le_bytes(take(&mut input)?),
            incoming: u64::from_le_bytes(take(&mut input)?),
            outgoing: u64::from_le_bytes(take(&mut input)?),
            fee: match u64::from_le_bytes(take(&mut input)?) {
                u64::MAX => None,
                fee => Some(fee),
            },
        });
    }
    let snapshot = Snapshot {
        point,
        confirmed,
        history,
    };
    snapshot.valid(scope.network).then_some(snapshot)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_fixture::ScratchDirectory;

    #[test]
    fn confirmed_snapshot_reopens_and_refuses_every_wrong_scope_component() {
        let scratch = ScratchDirectory::new("olivine-browser-view");
        let path = scratch.path(RECORD);
        let scope = Scope {
            wallet: [1; 16],
            account: [2; 16],
            generation: [3; 16],
            network: Profile::Chipnet,
        };
        let snapshot = || Snapshot {
            point: ChainPoint {
                height: 325_628,
                hash: [4; 32],
            },
            confirmed: 1_002,
            history: vec![Transaction {
                txid: [5; 32],
                height: 325_628,
                incoming: 1_002,
                outgoing: 0,
                fee: None,
            }],
        };
        assert!(
            Cache::open_scoped(&path, scope)
                .unwrap()
                .into_saved()
                .is_none()
        );
        let mut cache = Cache::open_scoped(&path, scope).unwrap();
        cache.save(snapshot()).unwrap();
        drop(cache);
        let persisted = std::fs::read(&path).unwrap();
        let reopened = Cache::open_scoped(&path, scope).unwrap();
        assert_eq!(reopened.into_saved(), Some(snapshot()));

        for wrong in [
            Scope {
                wallet: [6; 16],
                ..scope
            },
            Scope {
                account: [6; 16],
                ..scope
            },
            Scope {
                generation: [6; 16],
                ..scope
            },
            Scope {
                network: Profile::Mainnet,
                ..scope
            },
        ] {
            assert!(Cache::open_scoped(&path, wrong).is_none());
        }
        assert_eq!(std::fs::read(&path).unwrap(), persisted);
        assert!(decode(&persisted[..persisted.len() - 1], scope).is_none());
        assert!(decode(&[persisted.as_slice(), &[0]].concat(), scope).is_none());
        let mut invalid = snapshot();
        invalid.history[0].height += 1;
        assert!(encode(&invalid, scope).is_none());
    }
}

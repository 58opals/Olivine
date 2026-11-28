//! One resumable receipt scope with its local fulfillment queue.

use super::{Result, Scope};
use crate::{
    contextual::Profile,
    json::{self, Limits, Value},
    wallet_disk::PrivateStateFile,
    wallet_state::{hex, unhex},
};
use std::{
    collections::{BTreeMap, btree_map::Entry},
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
};

const FORMAT: &str = "olivine-receipt-client-v1";
const MAX_BYTES: usize = 16 * 1024 * 1024;
const MAX_INTENTS: usize = 65_536;
const BAD_STATE: &str = "Unrecognized or unreadable receipt state. Keep the file and its sidecars. Legacy SQLite state cannot be opened by this client.";
const BAD_SCOPE: &str =
    "This receipt state belongs to a different network, wallet, account, or receive request.";
const CAPACITY: &str =
    "The receipt state is full. Keep the file and its saved fulfillment intents.";
const WRITE_FAILED: &str =
    "Could not commit the receipt state. Reopen the saved file before resuming.";

type Intents = BTreeMap<([u8; 32], u32), u64>;

pub(super) struct State {
    file: PrivateStateFile,
    scope: Scope,
    cursor: Option<[u8; 41]>,
    intents: Intents,
}

impl State {
    pub(super) fn open(path: PathBuf, scope: Scope, new: bool) -> Result<Self> {
        let mut file = PrivateStateFile::open(&path).map_err(|_| {
            "Choose an absolute --state file in an owner-private directory with no other receipt client running there."
        })?;
        let (cursor, intents) =
            if let Some(bytes) = file.read_bounded(MAX_BYTES).map_err(|_| BAD_STATE)? {
                let decoded = decode(&bytes, &scope)?;
                if new {
                    return Err("This receipt state already exists. Omit --new to resume it.");
                }
                decoded
            } else {
                check_legacy_sidecars(&path)?;
                if !new {
                    return Err(
                        "Receipt state is missing. Use --new only for a new fulfillment queue.",
                    );
                }
                let intents = Intents::new();
                file.publish(&encode(&scope, None, &intents)?)
                    .map_err(|_| WRITE_FAILED)?;
                (None, intents)
            };
        Ok(Self {
            file,
            scope,
            cursor,
            intents,
        })
    }

    pub(super) fn cursor(&self) -> Option<[u8; 41]> {
        self.cursor
    }

    pub(super) fn commit(
        &mut self,
        cursor: [u8; 41],
        confirmed: impl IntoIterator<Item = ([u8; 32], u32, u64)>,
    ) -> Result<()> {
        let mut updated = self.intents.clone();
        for (txid, index, amount) in confirmed {
            match updated.entry((txid, index)) {
                Entry::Occupied(row) if *row.get() != amount => {
                    return Err(
                        "A receipt conflicts with the saved fulfillment amount. Receipt state was preserved.",
                    );
                }
                Entry::Occupied(_) => {}
                Entry::Vacant(row) => {
                    row.insert(amount);
                }
            }
        }
        if self.cursor == Some(cursor) && updated == self.intents {
            return Ok(());
        }
        self.file
            .publish(&encode(&self.scope, Some(cursor), &updated)?)
            .map_err(|_| WRITE_FAILED)?;
        self.cursor = Some(cursor);
        self.intents = updated;
        Ok(())
    }
}

fn check_legacy_sidecars(path: &Path) -> Result<()> {
    let name = path.file_name().ok_or(BAD_STATE)?;
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut sidecar = name.to_owned();
        sidecar.push(suffix);
        match fs::symlink_metadata(path.with_file_name(sidecar)) {
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            _ => return Err(BAD_STATE),
        }
    }
    Ok(())
}

fn network(profile: Profile) -> Value {
    Value::Number(match profile {
        Profile::Mainnet => "1".into(),
        Profile::Chipnet => "2".into(),
    })
}

fn object<const N: usize>(fields: [(&str, Value); N]) -> Value {
    Value::Object(fields.map(|(key, value)| (key.into(), value)).into())
}

fn encode(scope: &Scope, cursor: Option<[u8; 41]>, intents: &Intents) -> Result<Vec<u8>> {
    if intents.len() > MAX_INTENTS {
        return Err(CAPACITY);
    }
    let queue = intents
        .iter()
        .map(|((txid, index), amount)| {
            object([
                ("txid", Value::String(hex(txid))),
                ("output_index", Value::String(index.to_string())),
                ("amount_sat", Value::String(amount.to_string())),
            ])
        })
        .collect();
    let snapshot = object([
        ("format", Value::String(FORMAT.into())),
        ("network", network(scope.profile)),
        ("wallet_id", Value::String(hex(&scope.wallet))),
        ("account_id", Value::String(hex(&scope.account))),
        ("receive_operation_id", Value::String(hex(&scope.receive))),
        (
            "cursor",
            cursor.map_or(Value::Null, |cursor| Value::String(hex(&cursor))),
        ),
        ("fulfillment_intents", Value::Array(queue)),
    ]);
    let mut bytes = json::encode(&snapshot, Limits::SNAPSHOT).map_err(|_| CAPACITY)?;
    if bytes.len() >= MAX_BYTES {
        return Err(CAPACITY);
    }
    bytes.push(b'\n');
    Ok(bytes)
}

fn decode(bytes: &[u8], scope: &Scope) -> Result<(Option<[u8; 41]>, Intents)> {
    let value = json::parse(bytes, Limits::SNAPSHOT).map_err(|_| BAD_STATE)?;
    let fields = fields::<7>(&value)?;
    if text(member(fields, "format")?)? != FORMAT {
        return Err(BAD_STATE);
    }
    if member(fields, "network")? != &network(scope.profile)
        || bytes_field::<16>(member(fields, "wallet_id")?)? != scope.wallet
        || bytes_field::<16>(member(fields, "account_id")?)? != scope.account
        || bytes_field::<16>(member(fields, "receive_operation_id")?)? != scope.receive
    {
        return Err(BAD_SCOPE);
    }
    let cursor = match member(fields, "cursor")? {
        Value::Null => None,
        other => Some(bytes_field(other)?),
    };
    let Value::Array(queue) = member(fields, "fulfillment_intents")? else {
        return Err(BAD_STATE);
    };
    if queue.len() > MAX_INTENTS || (cursor.is_none() && !queue.is_empty()) {
        return Err(BAD_STATE);
    }
    let mut intents = Intents::new();
    for row in queue {
        let row = self::fields::<3>(row)?;
        let txid = bytes_field(member(row, "txid")?)?;
        let index = u32::try_from(decimal(member(row, "output_index")?)?).map_err(|_| BAD_STATE)?;
        let amount = decimal(member(row, "amount_sat")?)?;
        if intents.insert((txid, index), amount).is_some() {
            return Err(BAD_STATE);
        }
    }
    Ok((cursor, intents))
}

fn fields<const N: usize>(value: &Value) -> Result<&[(String, Value)]> {
    match value {
        Value::Object(fields) if fields.len() == N => Ok(fields),
        _ => Err(BAD_STATE),
    }
}

fn member<'a>(fields: &'a [(String, Value)], name: &str) -> Result<&'a Value> {
    fields
        .iter()
        .find_map(|(key, value)| (key == name).then_some(value))
        .ok_or(BAD_STATE)
}

fn text(value: &Value) -> Result<&str> {
    match value {
        Value::String(text) => Ok(text),
        _ => Err(BAD_STATE),
    }
}

fn bytes_field<const N: usize>(value: &Value) -> Result<[u8; N]> {
    unhex(text(value)?).map_err(|_| BAD_STATE)
}

fn decimal(value: &Value) -> Result<u64> {
    let token = text(value)?;
    let number = token.parse::<u64>().map_err(|_| BAD_STATE)?;
    if number.to_string() != token {
        return Err(BAD_STATE);
    }
    Ok(number)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs::DirBuilder,
        io::Write,
        os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    };

    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            let id = hex(&crate::wallet::fresh_client_nonce().unwrap());
            let path = std::env::temp_dir().join(format!("olivine-receipt-state-{id}"));
            DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }

        fn state(&self) -> PathBuf {
            self.0.join("state.json")
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn scope() -> Scope {
        Scope {
            profile: Profile::Chipnet,
            wallet: [1; 16],
            account: [2; 16],
            receive: [3; 16],
        }
    }

    fn private_file(path: &Path, bytes: &[u8]) {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .unwrap()
            .write_all(bytes)
            .unwrap();
    }

    #[test]
    fn legacy_receipt_database_and_sidecars_remain_intact() {
        let scratch = Scratch::new();
        let path = scratch.state();
        let wal = scratch.0.join("state.json-wal");
        private_file(&wal, b"legacy write-ahead log");
        assert_eq!(
            State::open(path.clone(), scope(), true).err(),
            Some(BAD_STATE)
        );
        assert!(!path.exists());

        let database = b"SQLite format 3\0existing fulfillment data";
        private_file(&path, database);
        for new in [false, true] {
            assert_eq!(
                State::open(path.clone(), scope(), new).err(),
                Some(BAD_STATE)
            );
        }
        assert_eq!(fs::read(&path).unwrap(), database);
        assert_eq!(fs::read(wal).unwrap(), b"legacy write-ahead log");
        assert_eq!(fs::read_dir(&scratch.0).unwrap().count(), 2);
    }

    #[test]
    fn reopening_preserves_intents_and_progress_and_failed_commits_preserve_both() {
        let scratch = Scratch::new();
        let path = scratch.state();
        assert!(State::open(path.clone(), scope(), false).is_err());
        assert!(!path.exists());
        let mut state = State::open(path.clone(), scope(), true).unwrap();
        assert!(State::open(path.clone(), scope(), false).is_err());
        let receipt = ([4; 32], 0, 546);
        state.commit([5; 41], [receipt]).unwrap();
        drop(state);

        assert!(State::open(path.clone(), scope(), true).is_err());
        let mut other = scope();
        other.receive = [6; 16];
        assert_eq!(
            State::open(path.clone(), other, false).err(),
            Some(BAD_SCOPE)
        );
        let mut state = State::open(path.clone(), scope(), false).unwrap();
        assert_eq!(state.cursor(), Some([5; 41]));
        state.commit([6; 41], [receipt, receipt]).unwrap();
        let saved = fs::read(&path).unwrap();
        let (cursor, intents) = decode(&saved, &scope()).unwrap();
        assert_eq!(cursor, Some([6; 41]));
        assert_eq!(intents, BTreeMap::from([(([4; 32], 0), 546)]));

        assert!(state.commit([7; 41], [([4; 32], 0, 547)]).is_err());
        assert_eq!(fs::read(&path).unwrap(), saved);
        assert_eq!(state.cursor(), Some([6; 41]));

        let retained = scratch.0.join("retained.json");
        fs::rename(&path, &retained).unwrap();
        private_file(&path, b"unknown replacement");
        assert_eq!(state.commit([8; 41], [([8; 32], 1, 1)]), Err(WRITE_FAILED));
        assert_eq!(state.cursor(), Some([6; 41]));
        assert_eq!(fs::read(&path).unwrap(), b"unknown replacement");
        assert_eq!(fs::read(retained).unwrap(), saved);
    }
}

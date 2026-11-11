//! The inherited-pipe endpoint for the bounded public chain reader.

mod paging;
mod state;
mod store;

#[cfg(test)]
mod reply_capacity_tests;

use std::{
    ffi::OsString,
    fs::{self, File},
    io::{self, Read, Write},
    net::SocketAddr,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::ExitCode,
};

use crate::{
    contextual::Profile,
    json::{self, Limits, Value},
    wallet_scan::{ChainPoint, Totals, TransactionRecord, Utxo},
};

use state::{Outcome, StartError, State, View};

const VERSION_1: u32 = 1;
const VERSION_2: u32 = 2;
const REQUEST_BYTES: usize = 4096;
const CONTEXT_BYTES: usize = 2048;
const REPLY_BYTES: usize = 262_144;
const HELP: &str = "Usage: olivine watch-only --profile mainnet|chipnet \
--peer NUMERIC_LOOPBACK:PORT --context FILE --spool EMPTY_PRIVATE_DIRECTORY \
[--create-store EMPTY_PRIVATE_DIRECTORY | --store PRIVATE_DIRECTORY]\n\n\
The process serves the version 1 and 2 framed watch-only protocols over inherited stdin and stdout.\n\
See Documentation/WatchOnly.md for coverage, privacy and operating limits.\n";

struct Config {
    profile: Profile,
    peer: SocketAddr,
    context: PathBuf,
    spool: PathBuf,
    store: Option<(PathBuf, bool)>,
}

/// Serve one owner-controlled pipe session. Stdout carries only framed replies.
pub fn run(args: impl Iterator<Item = OsString>) -> ExitCode {
    let args: Vec<_> = args.take(11).collect();
    if args.len() == 1 && args[0] == "--help" {
        return if io::stdout().write_all(HELP.as_bytes()).is_ok() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }
    let Some(config) = parse_config(args) else {
        eprintln!("watch-only: invalid configuration");
        return ExitCode::FAILURE;
    };
    let Some(context) = read_context(&config.context) else {
        eprintln!("watch-only: invalid context");
        return ExitCode::FAILURE;
    };
    let state =
        State::new(config.profile, config.peer, &context, config.spool).and_then(|mut state| {
            if let Some((path, create)) = config.store {
                state.enable_store(path, create)?;
            }
            Ok(state)
        });
    let mut state = match state {
        Ok(state) => state,
        Err(error) => {
            eprintln!("watch-only: {}", startup_failure(error));
            return ExitCode::FAILURE;
        }
    };
    let stdin = io::stdin();
    let stdout = io::stdout();
    if serve(config.profile, &mut state, stdin.lock(), stdout.lock()).is_ok() {
        ExitCode::SUCCESS
    } else {
        eprintln!("watch-only: pipe unavailable");
        ExitCode::FAILURE
    }
}

fn parse_config(args: Vec<OsString>) -> Option<Config> {
    if !matches!(args.len(), 8 | 10) {
        return None;
    }
    let (mut profile, mut peer, mut context, mut spool, mut store) = (None, None, None, None, None);
    let mut args = args.into_iter();
    while let Some(flag) = args.next() {
        let value = args.next()?;
        match flag.to_str()? {
            "--profile" if profile.is_none() => {
                profile = Some(match value.to_str()? {
                    "mainnet" => Profile::Mainnet,
                    "chipnet" => Profile::Chipnet,
                    _ => return None,
                });
            }
            "--peer" if peer.is_none() => {
                let address: SocketAddr = value.to_str()?.parse().ok()?;
                if !address.ip().is_loopback() || address.port() == 0 {
                    return None;
                }
                peer = Some(address);
            }
            "--context" if context.is_none() => context = Some(PathBuf::from(value)),
            "--spool" if spool.is_none() => spool = Some(PathBuf::from(value)),
            flag @ ("--store" | "--create-store") if store.is_none() => {
                let path = PathBuf::from(value);
                if !path.is_absolute() {
                    return None;
                }
                store = Some((path, flag == "--create-store"));
            }
            _ => return None,
        }
    }
    let (context, spool) = (context?, spool?);
    if !context.is_absolute() || !spool.is_absolute() {
        return None;
    }
    Some(Config {
        profile: profile?,
        peer: peer?,
        context,
        spool,
        store,
    })
}

fn startup_failure(error: StartError) -> &'static str {
    match error {
        StartError::Invalid => "invalid configuration",
        StartError::Uncertain => "unavailable",
        StartError::Store(error) => match error {
            store::Error::Missing => "store missing or uninitialized",
            store::Error::Incompatible => "incompatible store identity or version",
            store::Error::Corrupt => "corrupt committed store",
            store::Error::Busy => "store already has a writer",
            store::Error::Uncertain => "store durability or ownership uncertain",
            store::Error::Limit => "store capacity exceeded",
            store::Error::AlreadyExists => "store creation requires an empty directory",
        },
    }
}

fn read_context(path: &Path) -> Option<Vec<[u8; 80]>> {
    let listed = fs::symlink_metadata(path).ok()?;
    if !listed.is_file() || listed.len() > CONTEXT_BYTES as u64 {
        return None;
    }
    let file = File::open(path).ok()?;
    let held = file.metadata().ok()?;
    if !held.is_file() || (held.dev(), held.ino()) != (listed.dev(), listed.ino()) {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(CONTEXT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() > CONTEXT_BYTES {
        return None;
    }
    let headers: Vec<_> = std::str::from_utf8(&bytes)
        .ok()?
        .lines()
        .map(decode_hex)
        .collect::<Option<_>>()?;
    (headers.len() == 11).then_some(headers)
}

enum Registration {
    Scope {
        from_height: u32,
        scripts: Vec<[u8; 25]>,
    },
    Unsupported,
    Invalid,
}

enum Request {
    Register(Registration),
    Refresh,
    Snapshot,
    Page { generation: [u8; 16], offset: u32 },
    Shutdown,
    Unsupported,
    Invalid,
}

fn decode_request(bytes: &[u8]) -> (u32, u32, Request) {
    let Ok(Value::Object(fields)) = json::parse(bytes, Limits::WIRE) else {
        return (VERSION_1, 0, Request::Invalid);
    };
    let id = integer(&fields, "id").unwrap_or(0);
    let version = match integer(&fields, "version") {
        Some(version @ (VERSION_1 | VERSION_2)) => version,
        _ => return (VERSION_1, id, Request::Invalid),
    };
    let method = match field(&fields, "method") {
        Some(Value::String(value)) if id != 0 => value,
        _ => return (version, id, Request::Invalid),
    };
    let request = match method.as_str() {
        "register" => Request::Register(register_request(&fields)),
        "refresh" if fields.len() == 3 => Request::Refresh,
        "snapshot" if fields.len() == 3 => Request::Snapshot,
        "shutdown" if fields.len() == 3 => Request::Shutdown,
        "page" if version == VERSION_2 => page_request(&fields),
        "refresh" | "snapshot" | "shutdown" => Request::Invalid,
        _ if fields.len() == 3 => Request::Unsupported,
        _ => Request::Invalid,
    };
    (version, id, request)
}

fn register_request(fields: &[(String, Value)]) -> Registration {
    if fields.len() != 5 {
        return Registration::Invalid;
    }
    let (Some(from_height), Some(Value::Array(scripts))) =
        (integer(fields, "fromHeight"), field(fields, "scripts"))
    else {
        return Registration::Invalid;
    };
    if scripts.is_empty() {
        return Registration::Invalid;
    }
    if scripts.len() > state::MAX_SCRIPTS {
        return Registration::Unsupported;
    }
    let mut decoded = Vec::with_capacity(scripts.len());
    for script in scripts {
        let Value::String(script) = script else {
            return Registration::Invalid;
        };
        let Some(bytes) = decode_hex::<25>(script) else {
            return Registration::Unsupported;
        };
        decoded.push(bytes);
    }
    Registration::Scope {
        from_height,
        scripts: decoded,
    }
}

fn page_request(fields: &[(String, Value)]) -> Request {
    match (
        fields.len(),
        field(fields, "generation"),
        integer(fields, "offset"),
    ) {
        (5, Some(Value::String(generation)), Some(offset)) => match decode_hex(generation) {
            Some(generation) => Request::Page { generation, offset },
            None => Request::Invalid,
        },
        _ => Request::Invalid,
    }
}

fn field<'a>(fields: &'a [(String, Value)], name: &str) -> Option<&'a Value> {
    fields
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value)
}

fn integer(fields: &[(String, Value)], name: &str) -> Option<u32> {
    let Value::Number(value) = field(fields, name)? else {
        return None;
    };
    value.parse().ok()
}

fn decode_hex<const N: usize>(input: &str) -> Option<[u8; N]> {
    if input.len() != N * 2 {
        return None;
    }
    fn nibble(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            _ => None,
        }
    }
    let mut output = [0; N];
    for (byte, pair) in output.iter_mut().zip(input.as_bytes().as_chunks::<2>().0) {
        *byte = nibble(pair[0])? << 4 | nibble(pair[1])?;
    }
    Some(output)
}

fn serve(
    profile: Profile,
    state: &mut State,
    mut input: impl Read,
    mut output: impl Write,
) -> io::Result<()> {
    let mut pager = paging::Pager::default();
    loop {
        let mut prefix = [0; 4];
        match input.read_exact(&mut prefix[..1]) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(error) => return Err(error),
        }
        input.read_exact(&mut prefix[1..])?;
        let size = u32::from_be_bytes(prefix) as usize;
        if !(1..=REQUEST_BYTES).contains(&size) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut bytes = vec![0; size];
        input.read_exact(&mut bytes)?;
        let (version, id, request) = decode_request(&bytes);
        let reply = Reply {
            profile,
            version,
            id,
        };
        let outcome = match request {
            Request::Register(registration) => {
                pager.invalidate();
                match registration {
                    Registration::Scope {
                        from_height,
                        scripts,
                    } => state.register(from_height, scripts),
                    Registration::Unsupported => Outcome::Unsupported,
                    Registration::Invalid => Outcome::Invalid,
                }
            }
            Request::Refresh => {
                pager.invalidate();
                state.refresh()
            }
            Request::Snapshot => state.snapshot(),
            Request::Page { generation, offset } => {
                reply.write_page(&mut output, pager.next(state, generation, offset as usize))?;
                continue;
            }
            Request::Unsupported => Outcome::Unsupported,
            Request::Invalid => Outcome::Invalid,
            Request::Shutdown => {
                reply.write(&mut output, "stopped", None)?;
                return Ok(());
            }
        };
        let (status, view) = match outcome {
            Outcome::Incomplete => ("incomplete", None),
            Outcome::Stale(view) => match view_value(&view) {
                Some(view) => ("stale", Some(("view", view))),
                None => ("uncertain", None),
            },
            Outcome::Cached(view) => {
                if !reply.write_cached(&mut output, &view)? {
                    reply.write_overflow(&mut output, state, &mut pager)?;
                }
                continue;
            }
            Outcome::ReplyLimit => {
                reply.write_overflow(&mut output, state, &mut pager)?;
                continue;
            }
            Outcome::Unavailable => ("unavailable", None),
            Outcome::Unsupported => ("unsupported", None),
            Outcome::Uncertain => ("uncertain", None),
            Outcome::Invalid => ("invalid", None),
        };
        reply.write(&mut output, status, view)?;
    }
}

struct Reply {
    profile: Profile,
    version: u32,
    id: u32,
}

impl Reply {
    fn write(
        &self,
        output: &mut impl Write,
        status: &str,
        accounting: Option<(&str, Value)>,
    ) -> io::Result<()> {
        let body = json::encode(&self.value(status, accounting), Limits::WIRE)
            .or_else(|_| json::encode(&self.value("unsupported", None), Limits::WIRE))
            .map_err(|_| io::ErrorKind::InvalidData)?;
        output.write_all(&(body.len() as u32).to_be_bytes())?;
        output.write_all(&body)?;
        output.flush()
    }

    fn value(&self, status: &str, accounting: Option<(&str, Value)>) -> Value {
        let network = match self.profile {
            Profile::Mainnet => "mainnet",
            Profile::Chipnet => "chipnet",
        };
        let mut fields = vec![
            ("version".into(), number(self.version)),
            ("id".into(), number(self.id)),
            ("state".into(), string(status)),
            ("network".into(), string(network)),
            (
                "checkpoint".into(),
                point(
                    self.profile.checkpoint_height(),
                    self.profile.checkpoint_hash(),
                ),
            ),
        ];
        if let Some((field, value)) = accounting {
            fields.push((field.into(), value));
        }
        Value::Object(fields)
    }

    /// An overflow leaves the pipe untouched for an explicit refusal or page.
    fn write_cached(&self, output: &mut impl Write, view: &[u8]) -> io::Result<bool> {
        let envelope = json::encode(&self.value("stale", None), Limits::WIRE)
            .map_err(|_| io::ErrorKind::InvalidData)?;
        let field = b",\"view\":";
        let len = envelope.len() + field.len() + view.len();
        if len > REPLY_BYTES {
            return Ok(false);
        }
        output.write_all(&(len as u32).to_be_bytes())?;
        output.write_all(&envelope[..envelope.len() - 1])?;
        output.write_all(field)?;
        output.write_all(view)?;
        output.write_all(b"}")?;
        output.flush()?;
        Ok(true)
    }

    fn write_overflow(
        &self,
        output: &mut impl Write,
        state: &State,
        pager: &mut paging::Pager,
    ) -> io::Result<()> {
        if self.version == VERSION_2 {
            return self.write_page(output, pager.first(state));
        }
        self.write(output, "unsupported", None)
    }

    fn write_page(
        &self,
        output: &mut impl Write,
        page: Result<Value, paging::Error>,
    ) -> io::Result<()> {
        match page {
            Ok(page) => self.write(output, "page", Some(("page", page))),
            Err(paging::Error::Invalid) => self.write(output, "invalid", None),
            Err(paging::Error::Uncertain) => self.write(output, "uncertain", None),
        }
    }
}

fn encoded_view(view: View) -> Result<Vec<u8>, bool> {
    let value = view_value(&view).ok_or(false)?;
    json::encode(&value, Limits::WIRE).map_err(|_| true)
}

fn number(value: impl ToString) -> Value {
    Value::Number(value.to_string())
}

fn string(value: impl Into<String>) -> Value {
    Value::String(value.into())
}

fn object<const N: usize>(fields: [(&str, Value); N]) -> Value {
    Value::Object(
        fields
            .into_iter()
            .map(|(key, value)| (key.into(), value))
            .collect(),
    )
}

fn hex(bytes: impl IntoIterator<Item = u8>) -> String {
    use std::fmt::Write as _;
    let mut result = String::new();
    for byte in bytes {
        write!(result, "{byte:02x}").expect("writing to String succeeds");
    }
    result
}

fn hash_string(hash: [u8; 32]) -> Value {
    string(hex(hash.into_iter().rev()))
}

fn point(height: u32, hash: [u8; 32]) -> Value {
    object([("height", number(height)), ("hash", hash_string(hash))])
}

fn view_value(view: &View) -> Option<Value> {
    projected_view(
        view.selected_tip,
        &view.scripts,
        view.totals,
        &view.history,
        &view.utxos,
    )
}

fn projected_view(
    tip: ChainPoint,
    scripts: &[[u8; 25]],
    totals: Totals,
    history: &[TransactionRecord],
    utxos: &[Utxo],
) -> Option<Value> {
    let history = history
        .iter()
        .map(|row| {
            object([
                ("transactionID", hash_string(row.txid)),
                ("height", number(row.chain_point.height)),
                ("receivedSatoshis", number(row.incoming_sat)),
                ("spentSatoshis", number(row.outgoing_sat)),
            ])
        })
        .collect();
    let utxos = utxos
        .iter()
        .map(|row| {
            let script = scripts.get(row.child_index as usize)?;
            Some(object([
                ("transactionID", hash_string(row.outpoint.txid)),
                ("index", number(row.outpoint.index)),
                ("satoshis", number(row.amount_sat)),
                ("script", string(hex(*script))),
                ("height", number(row.creation_point.height)),
                ("coinbase", Value::Bool(row.coinbase)),
                (
                    "tokenBearing",
                    Value::Bool(row.asset_kind == crate::transaction::AssetKind::TokenBearing),
                ),
            ]))
        })
        .collect::<Option<_>>()?;
    Some(object([
        ("tip", point(tip.height, tip.hash)),
        (
            "scripts",
            Value::Array(scripts.iter().map(|script| string(hex(*script))).collect()),
        ),
        ("satoshis", number(totals.confirmed_sat)),
        ("immatureSatoshis", number(totals.immature_sat)),
        ("history", Value::Array(history)),
        ("utxos", Value::Array(utxos)),
    ]))
}

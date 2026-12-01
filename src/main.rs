#![forbid(unsafe_code)]
mod backup_handoff_cli;
mod client;
mod header_files;
mod protocol;
mod runtime_cli;
mod store;
mod verify;
mod wire_cursor;

use olivine::{hash, pow};

use std::{
    env,
    io::{self, Write},
    path::PathBuf,
    process::ExitCode,
    time::Duration,
};

use client::{Checkpoint, Config};
use protocol::{display_hash, parse_hash};
use store::HeaderStore;

const WALLET_HELP: &str = "Olivine — self-custodial Bitcoin Cash wallet

Open or create a local wallet:
  macOS: olivine setup wallet
  Linux: olivine setup onboard --directory \"$HOME/olivine-wallet\"

For a new wallet, choose a path under an existing local directory you control.
Guided setup opens or creates a private wallet and prints the executable and
arguments for a local MCP client. New ordinary wallets start in Owner Approval.

Use 'olivine setup dedicated' for a fresh autonomous payment wallet with one
named client. Its payment grant covers the full eligible BCH balance, including
later receipts, without per-payment approval from Olivine. Existing wallets keep
their payment policies. See 'olivine setup --help' for setup options.
";

const COMMAND_HELP: &str = "
Wallet and utility commands:
  olivine setup --help       Wallet and client setup
  olivine runtime --help     Foreground authority and local clients
  olivine backup-handoff --help  Pair and verify a separately saved backup
  olivine watch-only --help  Local historical chain reader
  olivine request-key        Fresh request key for a new intention

Headers commands:
  olivine --peer HOST:PORT --checkpoint-height HEIGHT --checkpoint-hash HASH
          [--headers-file PATH] [--sync | --watch [--poll-seconds SECONDS]]
          [--timeout-seconds SECONDS]
  olivine verify-headers --profile mainnet|chipnet --context PATH --headers PATH
          [--format hex|raw|olivhdr1]

The legacy headers flags connect to one trusted mainnet peer, complete
version/verack, and request one batch
of up to 2,000 headers extending the checkpoint. HASH is the 64-character
block hash in its usual displayed order. No peer or checkpoint is selected
automatically. The default timeout is 30 seconds per network phase.

With --headers-file, validate saved progress before connecting, resume from
its tip, and durably save the downloaded batch. Keep supplying the original
checkpoint on later runs. The parent directory must already exist.

--sync requires --headers-file and saves successive batches until the peer
returns no headers. --watch additionally polls for new headers every 30
seconds by default. --poll-seconds accepts 1 through 3600 with --watch.
Stop watching with Ctrl-C. Without either mode, download one batch and exit.
Sync/watch retry transient connection failures up to three times per run,
after delays of 1, 2, and 4 seconds, using the same configured peer and saved
tip. Progress does not reset the retry budget. One-batch mode is fail-fast.

This command checks message integrity, header linkage and proof of work
against each header's declared target and the BCH mainnet limit. It trusts
the peer for required difficulty, timestamps and chain selection. Invalid
data and storage errors stop immediately without discarding saved progress.

Options:
  --help, -h    Show this help
";

struct Arguments {
    config: Config,
    headers_file: Option<PathBuf>,
    mode: Mode,
    poll_interval: Duration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Once,
    Sync,
    Watch,
}

fn parse_args(mut args: impl Iterator<Item = String>) -> io::Result<Option<Arguments>> {
    let mut peer = None;
    let mut height = None;
    let mut hash = None;
    let mut timeout = None;
    let mut headers_file = None;
    let mut mode = None;
    let mut poll_interval = None;
    while let Some(flag) = args.next() {
        if flag == "--help" || flag == "-h" {
            return Ok(None);
        }
        if flag == "--sync" || flag == "--watch" {
            let selected = if flag == "--sync" {
                Mode::Sync
            } else {
                Mode::Watch
            };
            if mode.replace(selected).is_some() {
                return Err(input_error("specify --sync or --watch only once"));
            }
            continue;
        }
        if !matches!(
            flag.as_str(),
            "--peer"
                | "--checkpoint-height"
                | "--checkpoint-hash"
                | "--timeout-seconds"
                | "--headers-file"
                | "--poll-seconds"
        ) {
            return Err(input_error(format!("unknown option: {flag}")));
        }
        let value = args
            .next()
            .ok_or_else(|| input_error(format!("missing value for {flag}")))?;
        match flag.as_str() {
            "--peer" => {
                if peer.replace(value).is_some() {
                    return Err(input_error("--peer specified more than once"));
                }
            }
            "--checkpoint-height" => {
                let value: u32 = value
                    .parse()
                    .map_err(|_| input_error("invalid checkpoint height"))?;
                if value > i32::MAX as u32 {
                    return Err(input_error(
                        "checkpoint height exceeds the protocol's signed height range",
                    ));
                }
                if height.replace(value).is_some() {
                    return Err(input_error("--checkpoint-height specified more than once"));
                }
            }
            "--checkpoint-hash" => {
                if hash.replace(parse_hash(&value)?).is_some() {
                    return Err(input_error("--checkpoint-hash specified more than once"));
                }
            }
            "--timeout-seconds" => {
                let value: u64 = value.parse().map_err(|_| input_error("invalid timeout"))?;
                if !(1..=3600).contains(&value) {
                    return Err(input_error("timeout must be between 1 and 3600 seconds"));
                }
                if timeout.replace(Duration::from_secs(value)).is_some() {
                    return Err(input_error("--timeout-seconds specified more than once"));
                }
            }
            "--headers-file" => {
                if value.is_empty() {
                    return Err(input_error("--headers-file must not be empty"));
                }
                if headers_file.replace(PathBuf::from(value)).is_some() {
                    return Err(input_error("--headers-file specified more than once"));
                }
            }
            "--poll-seconds" => {
                let value: u64 = value
                    .parse()
                    .map_err(|_| input_error("invalid polling interval"))?;
                if !(1..=3600).contains(&value) {
                    return Err(input_error(
                        "polling interval must be between 1 and 3600 seconds",
                    ));
                }
                if poll_interval.replace(Duration::from_secs(value)).is_some() {
                    return Err(input_error("--poll-seconds specified more than once"));
                }
            }
            _ => unreachable!(),
        }
    }
    let peer = peer.ok_or_else(|| input_error("--peer is required"))?;
    if peer.trim().is_empty() {
        return Err(input_error("--peer must be a host:port endpoint"));
    }
    let mode = mode.unwrap_or(Mode::Once);
    if mode != Mode::Once && headers_file.is_none() {
        return Err(input_error("--sync and --watch require --headers-file"));
    }
    if mode != Mode::Watch && poll_interval.is_some() {
        return Err(input_error("--poll-seconds requires --watch"));
    }
    Ok(Some(Arguments {
        config: Config {
            peer,
            checkpoint: Checkpoint {
                height: height.ok_or_else(|| input_error("--checkpoint-height is required"))?,
                hash: hash.ok_or_else(|| input_error("--checkpoint-hash is required"))?,
            },
            timeout: timeout.unwrap_or(Duration::from_secs(30)),
        },
        headers_file,
        mode,
        poll_interval: poll_interval.unwrap_or(Duration::from_secs(30)),
    }))
}

fn input_error(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

fn run() -> io::Result<()> {
    let mut args = env::args().skip(1).peekable();
    if args.peek().is_none() {
        print!("{WALLET_HELP}\nRun 'olivine --help' for the full command reference.\n");
        return Ok(());
    }
    if args.peek().is_some_and(|arg| arg == "verify-headers") {
        args.next();
        return verify::run(args);
    }
    let Some(Arguments {
        mut config,
        headers_file,
        mode,
        poll_interval,
    }) = parse_args(args)?
    else {
        print!("{WALLET_HELP}{COMMAND_HELP}");
        return Ok(());
    };
    let mut store = headers_file
        .as_deref()
        .map(|path| HeaderStore::open(path, config.checkpoint).map_err(store_error))
        .transpose()?;
    if let Some(store) = &store {
        config.checkpoint = store.tip();
        println!(
            "Loaded {} stored headers; height {} hash {}",
            store.header_count(),
            config.checkpoint.height,
            display_hash(&config.checkpoint.hash)
        );
    }
    let mut retries = 0;
    let mut session = connect_with_retry(&config, mode, &mut retries)?;
    let mut at_tip = false;
    let mut watching = false;
    loop {
        let download = match session.request_headers(config.checkpoint) {
            Ok(download) => download,
            Err(error) => {
                drop(session);
                retry_network(error, mode, &mut retries)?;
                session = connect_with_retry(&config, mode, &mut retries)?;
                at_tip = false;
                watching = false;
                continue;
            }
        };
        if let Some(store) = &mut store {
            store.append(&download.headers).map_err(store_error)?;
        }
        // Advance the next locator only after durable storage has succeeded.
        config.checkpoint = download.tip;
        if !download.headers.is_empty() || mode == Mode::Once {
            println!(
                "Received {} linked headers; height {} hash {}",
                download.headers.len(),
                download.tip.height,
                display_hash(&download.tip.hash)
            );
            if let Some(store) = &store {
                println!(
                    "Stored {} headers; height {} hash {}",
                    store.header_count(),
                    store.tip().height,
                    display_hash(&store.tip().hash)
                );
            }
        }
        if mode == Mode::Once {
            return Ok(());
        }
        if download.headers.is_empty() {
            if !at_tip {
                println!(
                    "Caught up with peer; height {} hash {}",
                    download.tip.height,
                    display_hash(&download.tip.hash)
                );
                at_tip = true;
            }
            if mode == Mode::Sync {
                return Ok(());
            }
            if !watching {
                println!(
                    "Watching for new headers every {} seconds",
                    poll_interval.as_secs()
                );
                watching = true;
            }
            io::stdout().flush()?;
            if let Err(error) = session.wait_for_poll(poll_interval) {
                drop(session);
                retry_network(error, mode, &mut retries)?;
                session = connect_with_retry(&config, mode, &mut retries)?;
                at_tip = false;
                watching = false;
            }
        } else {
            at_tip = false;
            io::stdout().flush()?;
        }
    }
}

fn connect_with_retry(
    config: &Config,
    mode: Mode,
    retries: &mut u32,
) -> io::Result<client::PeerSession> {
    loop {
        println!(
            "Connecting to {} from height {} hash {}",
            config.peer,
            config.checkpoint.height,
            display_hash(&config.checkpoint.hash)
        );
        io::stdout().flush()?;
        match client::PeerSession::connect(config) {
            Ok(session) => {
                println!(
                    "Handshake complete with {} (protocol {}, services {:#x}, advertised height {})",
                    session.peer(),
                    session.version().protocol,
                    session.version().services,
                    session.version().start_height
                );
                return Ok(session);
            }
            Err(error) => retry_network(error, mode, retries)?,
        }
    }
}

fn retry_network(error: client::ClientError, mode: Mode, retries: &mut u32) -> io::Result<()> {
    const MAX_RETRIES: u32 = 3;
    if mode == Mode::Once || !error.is_retryable() {
        return Err(error.into());
    }
    if *retries == MAX_RETRIES {
        let error: io::Error = error.into();
        return Err(io::Error::new(
            error.kind(),
            format!("reconnect retry budget exhausted after {MAX_RETRIES} retries: {error}"),
        ));
    }
    let delay = 1_u64 << *retries;
    *retries += 1;
    eprintln!("Connection failed: {error}; retry {retries}/{MAX_RETRIES} in {delay} seconds");
    std::thread::sleep(Duration::from_secs(delay));
    Ok(())
}

fn store_error(error: io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("header store: {error}"))
}

fn main() -> ExitCode {
    let mut invocation = env::args_os();
    if let Some(invoked) = invocation.next() {
        let arguments = invocation.next().is_some();
        #[cfg(target_os = "macos")]
        if !arguments && in_wallet_bundle() {
            return olivine::setup::run(["wallet".into()].into_iter());
        }
        if let Some(exit) = olivine::setup::run_launcher(&invoked, arguments) {
            return exit;
        }
    }
    if let Some(command) = env::args_os().nth(1) {
        if command == "--version" && env::args_os().count() == 2 {
            println!("olivine {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        if command == "setup" {
            return olivine::setup::run(env::args_os().skip(2));
        }
        if command == "request-key" {
            if env::args_os().nth(2).is_some() {
                eprintln!("Usage: olivine request-key");
                return ExitCode::from(2);
            }
            return olivine::setup::request_key();
        }
        if command == "runtime" {
            return runtime_cli::run(env::args_os().skip(2));
        }
        if command == "backup-handoff" {
            return backup_handoff_cli::run(env::args_os().skip(2));
        }
        if command == "watch-only" {
            return olivine::watch_only::run(env::args_os().skip(2));
        }
    }
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("olivine: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(target_os = "macos")]
fn in_wallet_bundle() -> bool {
    use std::ffi::OsStr;
    let Ok(executable) = env::current_exe() else {
        return false;
    };
    let mut path = executable.components().rev().map(|part| part.as_os_str());
    path.next() == Some(OsStr::new("Olivine"))
        && path.next() == Some(OsStr::new("MacOS"))
        && path.next() == Some(OsStr::new("Contents"))
        && path.next().is_some_and(|bundle| {
            std::path::Path::new(bundle).extension() == Some(OsStr::new("app"))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(extra: &[&str]) -> Vec<String> {
        [
            "--peer",
            "127.0.0.1:8333",
            "--checkpoint-height",
            "0",
            "--checkpoint-hash",
            "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
        ]
        .iter()
        .chain(extra)
        .map(|value| (*value).to_owned())
        .collect()
    }

    #[test]
    fn explicit_inputs_and_defaults() {
        let arguments = parse_args(args(&[]).into_iter()).unwrap().unwrap();
        assert!(arguments.headers_file.is_none());
        assert_eq!(arguments.mode, Mode::Once);
        let config = arguments.config;
        assert_eq!(config.peer, "127.0.0.1:8333");
        assert_eq!(config.checkpoint.height, 0);
        assert_eq!(config.timeout, Duration::from_secs(30));
        assert_eq!(
            display_hash(&config.checkpoint.hash),
            "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
        );
    }

    #[test]
    fn accepts_an_explicit_headers_file() {
        let arguments = parse_args(args(&["--headers-file", "headers.dat"]).into_iter())
            .unwrap()
            .unwrap();
        assert_eq!(arguments.headers_file, Some(PathBuf::from("headers.dat")));
    }

    #[test]
    fn sync_and_watch_require_storage_and_validate_polling() {
        for extra in [
            vec!["--sync"],
            vec!["--watch"],
            vec!["--poll-seconds", "1"],
            vec!["--headers-file", "a", "--sync", "--watch"],
            vec!["--headers-file", "a", "--sync", "--sync"],
            vec!["--headers-file", "a", "--watch", "--poll-seconds", "0"],
            vec!["--headers-file", "a", "--watch", "--poll-seconds", "3601"],
        ] {
            assert!(parse_args(args(&extra).into_iter()).is_err());
        }
        let watch = parse_args(args(&["--headers-file", "a", "--watch"]).into_iter())
            .unwrap()
            .unwrap();
        assert_eq!(watch.mode, Mode::Watch);
        assert_eq!(watch.poll_interval, Duration::from_secs(30));
        let sync = parse_args(args(&["--headers-file", "a", "--sync"]).into_iter())
            .unwrap()
            .unwrap();
        assert_eq!(sync.mode, Mode::Sync);
    }

    #[test]
    fn rejects_missing_duplicate_and_unknown_inputs() {
        for values in [
            vec!["--peer"],
            vec!["--peer", "localhost:8333"],
            vec!["--unexpected"],
        ] {
            assert!(parse_args(values.into_iter().map(str::to_owned)).is_err());
        }
        for extra in [
            vec!["--peer", "other:8333"],
            vec!["--checkpoint-height", "1"],
            vec!["--timeout-seconds", "0"],
            vec!["--timeout-seconds", "3601"],
            vec!["--timeout-seconds", "invalid"],
            vec!["--checkpoint-height", "2147483648"],
            vec!["--headers-file", ""],
            vec!["--headers-file", "a", "--headers-file", "b"],
        ] {
            assert!(parse_args(args(&extra).into_iter()).is_err());
        }
    }
}

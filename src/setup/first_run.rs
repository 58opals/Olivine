//! Guided first-run states over the existing authority, layout and grant contracts.

use super::{
    INCOMPLETE_SETUP, Layout, Owner, Result, connection, create_layout_with, lifecycle, output,
    unlock_with,
};
use crate::{
    contextual::Profile,
    json::{self, Limits, Value},
    local_client::{self, read_terminal_passphrase},
    local_protocol::{Command, ProcessState, SetupAccount, UnlockMaterial},
    wallet::Wallet,
    wallet_freshness::Blocker,
};
#[cfg(target_os = "macos")]
use std::os::unix::process::CommandExt;
use std::{
    env,
    ffi::OsString,
    fs::{self, File},
    io::{self, IsTerminal, Write},
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    os::fd::AsFd,
    path::{Path, PathBuf},
    process::{Command as Process, Stdio},
    thread,
    time::{Duration, Instant},
};

pub(super) use crate::json::{object, string};

mod network;
pub(super) use network::OnboardRoute;

pub(super) const OFFLINE: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
const VERIFY_WAIT: Duration = Duration::from_secs(150);
const RECOVERY_REQUIRED: &str =
    "This wallet is restricted. Follow its owner recovery procedure before connecting a host.";
const VERSION: &str = env!("CARGO_PKG_VERSION");
pub(super) const PRIVATE_INPUT: &str =
    "Enter the passphrase privately in Terminal. Use 16–1024 bytes.";
pub(super) const TERMINAL_CHILD: &str = "--terminal-guard-child";
pub(super) const STTY: &str = if cfg!(target_os = "macos") {
    "/bin/stty"
} else {
    "/usr/bin/stty"
};

#[derive(Clone, Copy)]
pub(super) enum TerminalInput<'a> {
    Unguarded(&'a [OsString]),
    Guarded,
}

pub(super) fn emit(value: Value) -> Result<()> {
    let mut line = json::encode(&value, Limits::WIRE).map_err(|_| "Cannot encode setup output.")?;
    line.push(b'\n');
    output(&line)
}

pub(super) fn blocked(code: &str, next: &str, message: &str) -> Result<()> {
    emit(object([
        ("schema_version", Value::Number("1".into())),
        ("status", string("blocked")),
        ("code", string(code)),
        ("next_action", string(next)),
        ("message", string(message)),
    ]))
}

fn open_layout(directory: &Path) -> Result<Option<Layout>> {
    match fs::symlink_metadata(directory) {
        Ok(_) => {
            let layout = Layout::open(directory.into())?;
            layout.check_existing()?;
            Ok(Some(layout))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err("Cannot inspect the requested wallet directory. Preserve its files."),
    }
}

fn authority_state(state: ProcessState) -> &'static str {
    match state {
        ProcessState::Locked => "locked",
        ProcessState::Unlocking => "unlocking",
        ProcessState::Unlocked => "unlocked",
        ProcessState::Locking => "locking",
        ProcessState::Stopping => "stopping",
    }
}

fn authority(
    selection: lifecycle::Selection,
    peer: SocketAddr,
) -> (ProcessState, &'static str, &'static str) {
    match selection {
        lifecycle::Selection::Started(state) => (
            state,
            "started",
            if peer.port() == 0 {
                "unconfigured"
            } else {
                "configured"
            },
        ),
        lifecycle::Selection::Reused(state) => (state, "existing", "unknown"),
    }
}

pub(super) fn start(layout: &Layout, peer: Option<SocketAddr>) -> Result<()> {
    let peer = match peer {
        Some(peer) => peer,
        None => OnboardRoute::Saved.existing_peer(layout)?,
    };
    let (state, authority_selection, network_configuration) =
        authority(lifecycle::ensure(layout, peer)?, peer);
    emit(object([
        ("schema_version", Value::Number("1".into())),
        ("status", string("authorityAvailable")),
        ("next_action", string("retryPrepare")),
        ("runtime_version", string(VERSION)),
        ("authority_selection", string(authority_selection)),
        ("authority_state", string(authority_state(state))),
        ("network_configuration", string(network_configuration)),
    ]))
}

fn owner_command(directory: &Path, use_default: bool) -> Result<Value> {
    let executable = env::current_exe()
        .ok()
        .and_then(|path| path.into_os_string().into_string().ok())
        .ok_or("Cannot determine the installed executable path.")?;
    let path = directory
        .to_str()
        .ok_or("Cannot represent the selected path.")?;
    let mut args = vec![
        string("setup"),
        string("authorize"),
        string("--expected-directory"),
        string(path),
    ];
    if !use_default {
        args.extend([string("--directory"), string(path)]);
    }
    Ok(object([
        ("command", string(executable)),
        ("args", Value::Array(args)),
    ]))
}

fn owner_input_needed(
    directory: &Path,
    use_default: bool,
    exists: bool,
    network: &str,
) -> Result<()> {
    emit(object([
        ("schema_version", Value::Number("1".into())),
        ("status", string("ownerInputRequired")),
        ("runtime_version", string(VERSION)),
        (
            "wallet_state",
            string(if exists { "existing" } else { "absent" }),
        ),
        (
            "authority_state",
            string(if exists { "locked" } else { "stopped" }),
        ),
        ("network_configuration", string(network)),
        ("spend_ready", Value::Null),
        ("next_action", string("privateTerminal")),
        ("owner_command", owner_command(directory, use_default)?),
    ]))
}

pub(super) fn prepare(directory: PathBuf, name: &str, use_default: bool) -> Result<()> {
    prepare_with_output(directory, name, use_default, None)
}

pub(super) fn onboard(
    directory: PathBuf,
    name: &str,
    use_default: bool,
    terminal: TerminalInput<'_>,
    route: OnboardRoute,
) -> Result<()> {
    if !super::MANAGED_SETUP_AVAILABLE || !io::stdin().is_terminal() {
        return Err(
            "Run setup onboard in an interactive terminal on macOS or Linux. For automated setup, use setup prepare.",
        );
    }
    let (state, network) = authorize_wallet(&directory, use_default, terminal, Some(route))?;
    if state != ProcessState::Unlocked {
        return Err(
            "The wallet is busy. Wait for the current action to finish, then run setup onboard again.",
        );
    }
    prepare_with_output(directory, name, use_default, Some(network == "configured"))
}

fn prepare_with_output(
    directory: PathBuf,
    name: &str,
    use_default: bool,
    terminal_online: Option<bool>,
) -> Result<()> {
    const LOCKED: &str =
        "The wallet locked during setup. Run setup onboard again in your Terminal.";
    const BUSY: &str =
        "The wallet is busy. Wait for the current action to finish, then run setup onboard again.";
    const CLOCK: &str =
        "The authority cannot accept the clock. Inspect setup status before reconnecting.";
    let text = terminal_online.is_some();
    let Some(layout) = open_layout(&directory)? else {
        if text {
            return Err(
                "The selected wallet is no longer available. Check the wallet directory before continuing.",
            );
        }
        return owner_input_needed(&directory, use_default, false, "unconfigured");
    };
    let (_, authority_selection, network) = if text {
        (lifecycle::check_running(&layout)?, "existing", "unknown")
    } else {
        let peer = OnboardRoute::Saved.existing_peer(&layout)?;
        authority(lifecycle::ensure(&layout, peer)?, peer)
    };
    let status = layout.status()?;
    match status.process_state {
        ProcessState::Locked if text => return Err(LOCKED),
        ProcessState::Locked => return owner_input_needed(&directory, use_default, true, network),
        ProcessState::Unlocked => {}
        _ if text => return Err(BUSY),
        _ => {
            return emit(object([
                ("schema_version", Value::Number("1".into())),
                ("status", string("authorityBusy")),
                (
                    "authority_state",
                    string(authority_state(status.process_state)),
                ),
                ("next_action", string("retryPrepare")),
            ]));
        }
    }
    let owner = Owner::unlocked(&layout, status)?;
    let recovery = owner.recovery()?;
    if recovery.blocker().is_some() {
        return if text {
            Err(RECOVERY_REQUIRED)
        } else {
            blocked("recoveryRequired", "inspectRecovery", RECOVERY_REQUIRED)
        };
    }
    if !owner
        .call(Command::GetClockStatus)?
        .into_clock_accepted()
        .unwrap_or(false)
    {
        return if text {
            Err(CLOCK)
        } else {
            blocked("clockUnavailable", "inspectClock", CLOCK)
        };
    }
    let account = owner.account(recovery.account_id)?;
    connection::ensure_grant(
        &owner,
        recovery.account_id,
        name,
        Some(connection::Scope::Receive),
        None,
        None,
    )?;
    let launcher = connection::host_entry(&layout, name, None)?;
    let wallet_id = crate::wallet_state::hex(&owner.wallet_id);
    let account_id = crate::wallet_state::hex(&recovery.account_id);
    if text {
        if terminal_online == Some(true) {
            show_verified_scan(&owner, recovery.account_id, account)?;
        }
        return show_host_setup(&launcher, &wallet_id, &account_id);
    }
    let launcher = launcher.into_value();
    emit(object([
        ("schema_version", Value::Number("1".into())),
        ("status", string("hostRegistrationRequired")),
        ("next_action", string("registerHost")),
        ("runtime_version", string(VERSION)),
        ("wallet_state", string("existing")),
        ("authority_state", string("unlocked")),
        ("authority_selection", string(authority_selection)),
        ("network_configuration", string(network)),
        (
            "network_profile",
            string(match layout.profile {
                Profile::Mainnet => "mainnet",
                Profile::Chipnet => "chipnet",
            }),
        ),
        (
            "sync_coverage",
            string(if account.scan_complete {
                "complete"
            } else {
                "incomplete"
            }),
        ),
        ("spend_ready", Value::Bool(account.spend_ready)),
        (
            "spend_blocker",
            account
                .blocker
                .map_or(Value::Null, |reason| string(reason.as_str())),
        ),
        ("payment_policy", string(account.policy.as_str())),
        ("local_grant", string("activeReadReceive")),
        ("mcp_discovery", string("unverified")),
        ("mcp_authentication", string("unverified")),
        (
            "expected_identity",
            object([
                ("wallet_id", string(wallet_id)),
                ("account_id", string(account_id)),
            ]),
        ),
        ("launcher", launcher.clone()),
        ("host_launcher", launcher),
    ]))
}

fn show_verified_scan(
    owner: &Owner<'_>,
    account_id: [u8; 16],
    mut account: SetupAccount,
) -> Result<()> {
    let deadline = Instant::now() + VERIFY_WAIT;
    let network = match owner.layout.profile {
        Profile::Mainnet => "Mainnet",
        Profile::Chipnet => "Chipnet",
    };
    eprintln!("Checking the BCH {network} chain and scanning a full block…");
    loop {
        if account.scan_complete
            && account.scan_height == Some(account.selected_height)
            && (account.spend_ready || account.blocker == Some(Blocker::InsufficientFunds))
        {
            return output(
                format!(
                    "Verified {network} through block {}.\n",
                    account.selected_height
                )
                .as_bytes(),
            );
        }
        if Instant::now() >= deadline {
            return output(format!("Olivine is still checking {network}. Synchronization will continue in the background.\n").as_bytes());
        }
        thread::sleep(Duration::from_millis(750));
        account = owner.account(account_id)?;
    }
}

fn show_host_setup(
    launcher: &connection::HostEntry,
    wallet_id: &str,
    account_id: &str,
) -> Result<()> {
    // Do not render control characters as Terminal instructions. The same
    // connection is available as structured arguments via prepare.
    if launcher.command.chars().any(char::is_control)
        || launcher
            .args
            .iter()
            .any(|arg| arg.chars().any(char::is_control))
    {
        return output(b"Wallet ready for reads and receive requests. This connection cannot make payments.\nRun setup prepare and use host_launcher to connect your host. The connection contains characters that cannot be displayed safely here.\n");
    }
    let command = &launcher.command;
    let args = launcher.args.join("\n  ");
    output(
        format!(
            "\
Wallet ready for reads and receive requests. This connection cannot make payments.

For a local STDIO host, use an unused name (for example, olivine).
Command to launch: {command}
Arguments, one per field in this order:
  {args}
Leave environment and working directory empty.
Reuse a matching entry. If the name is taken by a different entry, choose a new name.

Reconnect if your host still uses old settings. Check that your host can read:
  Wallet:  {wallet_id}
  Account: {account_id}
"
        )
        .as_bytes(),
    )
}

#[cfg(target_os = "linux")]
pub(super) fn guard_terminal<T>(args: &[OsString]) -> Result<T> {
    super::terminal_linux::start(args)
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub(super) fn guard_terminal<T>(_: &[OsString]) -> Result<T> {
    Err(PRIVATE_INPUT)
}

#[cfg(target_os = "macos")]
pub(super) fn guard_terminal<T>(args: &[OsString]) -> Result<T> {
    // Replace the foreground PID so Ctrl-C cannot report completion while
    // the terminal restore is pending. The Rust child reads the passphrase
    // directly from the protected terminal. This guard handles no secret.
    let executable = env::current_exe().map_err(|_| PRIVATE_INPUT)?;
    let _ = Process::new("/bin/zsh")
        .env_remove("ENV")
        .env_remove("BASH_ENV")
        .env_remove("ZDOTDIR")
        .args([
            "-dfc",
            r#"
            stty=$1
            shift
            mode=$("$stty" -g) || exit 1
            zmodload zsh/system || exit 1
            restore_terminal() {
                trap '' HUP INT QUIT TERM
                # Discard queued input while it is still hidden. On Darwin,
                # returning to canonical mode can retype pending input.
                while sysread -t 0 -s 4096 -o 1 >/dev/null; do :; done
                "$stty" "$mode" -echo -echonl || return 1
                sysread -t 0 -s 4096 -o 1 >/dev/null
                "$stty" "$mode"
            }
            trap 'restore_terminal || exit 1' 0
            trap 'exit 130' INT
            trap 'exit 1' HUP QUIT TERM
            "$stty" -icanon min 1 time 0 isig -echo -echonl -noflsh -istrip -parmrk || exit 1
            "$@"
            "#,
            "olivine-terminal-guard",
            STTY,
        ])
        .arg(executable)
        .args(["setup", TERMINAL_CHILD])
        .args(args)
        .exec();
    Err(PRIVATE_INPUT)
}

pub(super) fn check_guarded_terminal() -> Result<()> {
    if !io::stdin().is_terminal() {
        return Err(PRIVATE_INPUT);
    }
    let mode = Process::new(STTY)
        .arg("-a")
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::inherit())
        .stderr(Stdio::null())
        .output()
        .map_err(|_| PRIVATE_INPUT)?;
    let flags = std::str::from_utf8(&mode.stdout).map_err(|_| PRIVATE_INPUT)?;
    let line_mode = if cfg!(target_os = "macos") {
        "-icanon"
    } else {
        "icanon"
    };
    if !mode.status.success()
        || ![line_mode, "isig", "-echo", "-echonl"].iter().all(|flag| {
            flags
                .split_ascii_whitespace()
                .any(|field| field.trim_end_matches(';') == *flag)
        })
    {
        return Err("Olivine could not verify that terminal input is hidden. Run setup again.");
    }
    Ok(())
}

pub(super) fn read_private_terminal(
    creating: bool,
    terminal: TerminalInput<'_>,
) -> Result<UnlockMaterial> {
    if !super::MANAGED_SETUP_AVAILABLE || !io::stdin().is_terminal() {
        return Err(PRIVATE_INPUT);
    }
    if let TerminalInput::Unguarded(args) = terminal {
        return guard_terminal(args);
    }
    let prompt = if creating {
        "Choose a new Olivine wallet passphrase (16–1024 bytes): "
    } else {
        "Enter the Olivine wallet passphrase: "
    };
    let material = read_hidden_line(prompt)?;
    if creating {
        let confirmation = read_hidden_line("Confirm the new passphrase: ")?;
        if material.as_bytes() != confirmation.as_bytes() {
            return Err("Passphrases did not match.");
        }
    }
    Ok(material)
}

pub(super) fn read_hidden_line(prompt: &str) -> Result<UnlockMaterial> {
    prompt_hidden(
        prompt,
        read_terminal_passphrase,
        "Use one line of 16–1024 bytes. Run setup again to retry.",
    )
}

pub(super) fn read_seed_passphrase() -> Result<local_client::PrivateLine> {
    prompt_hidden(
        "Enter the BIP39 seed passphrase (separate from the vault passphrase): ",
        local_client::read_terminal_line,
        "Use one line of at most 1024 UTF-8 bytes for the BIP39 seed passphrase.",
    )
}

fn prompt_hidden<T>(
    prompt: &str,
    read: impl FnOnce(&mut File, bool) -> std::result::Result<T, local_client::ClientError>,
    invalid: &'static str,
) -> Result<T> {
    let tty = io::stdin()
        .as_fd()
        .try_clone_to_owned()
        .map_err(|_| PRIVATE_INPUT)?;
    let mut stderr = io::stderr().lock();
    stderr
        .write_all(prompt.as_bytes())
        .and_then(|()| stderr.flush())
        .map_err(|_| PRIVATE_INPUT)?;
    let material = read(&mut File::from(tty), !cfg!(target_os = "macos"));
    stderr.write_all(b"\n").map_err(|_| PRIVATE_INPUT)?;
    material.map_err(|_| invalid)
}

fn authorize_wallet(
    directory: &Path,
    use_default: bool,
    terminal: TerminalInput<'_>,
    onboard_route: Option<OnboardRoute>,
) -> Result<(ProcessState, &'static str)> {
    let layout = open_layout(directory)?;
    let route = if layout.is_none() && matches!(onboard_route, Some(OnboardRoute::Saved)) {
        if let TerminalInput::Unguarded(args) = terminal {
            return guard_terminal(args);
        }
        network::read_choice()?
    } else {
        onboard_route.unwrap_or(OnboardRoute::Saved)
    };
    if let Some(layout) = &layout
        && route.needs_public_peer(layout)?
    {
        let material = read_private_terminal(false, terminal)?;
        let peer = network::attach_public_peer(layout, material.as_bytes())?;
        if matches!(
            lifecycle::ensure(layout, peer)?,
            lifecycle::Selection::Reused(_)
        ) {
            return Err(
                "The public peer is saved. Stop the running authority and run setup onboard to use the saved route.",
            );
        }
        return Ok((unlock_with(layout, material)?.process_state, "configured"));
    }
    let mut peer = match &layout {
        Some(layout) => route.existing_peer(layout)?,
        None => OFFLINE,
    };
    let (state, mut network) = match &layout {
        Some(layout)
            if matches!(terminal, TerminalInput::Unguarded(_))
                && super::MANAGED_SETUP_AVAILABLE
                && io::stdin().is_terminal() =>
        {
            // A stopped authority starts locked. Let the guarded child own
            // that startup and repeat the layout and authority checks there.
            if layout.endpoints_absent() {
                (ProcessState::Locked, "unconfigured")
            } else {
                if matches!(route, OnboardRoute::Offline | OnboardRoute::Peer(_)) {
                    return Err(network::STOP_FIRST);
                }
                (lifecycle::check_running(layout)?, "unknown")
            }
        }
        Some(layout) => {
            let selection = lifecycle::ensure(layout, peer)?;
            if matches!(route, OnboardRoute::Offline | OnboardRoute::Peer(_))
                && matches!(selection, lifecycle::Selection::Reused(_))
            {
                return Err(network::STOP_FIRST);
            }
            let (state, _, network) = authority(selection, peer);
            (state, network)
        }
        None => (ProcessState::Locked, "unconfigured"),
    };
    let state = match state {
        ProcessState::Locked => {
            let material = read_private_terminal(layout.is_none(), terminal)?;
            let layout = match layout {
                Some(layout) => layout,
                None => {
                    let selected = route.fresh_peer()?;
                    peer = selected
                        .as_ref()
                        .map_or(OFFLINE, |selected| selected.address);
                    let layout = create_layout_with(
                        directory.to_owned(),
                        Profile::Mainnet,
                        use_default,
                        |layout| {
                            if let Some(selected) = selected {
                                selected.save(layout)?;
                            }
                            Wallet::create_guided(
                                &layout.wallet(),
                                Profile::Mainnet,
                                material.as_bytes(),
                                peer.port() != 0,
                            )
                            .map_err(|_| INCOMPLETE_SETUP)?;
                            Ok(())
                        },
                    )?;
                    let selection = lifecycle::ensure(&layout, peer)?;
                    if matches!(selection, lifecycle::Selection::Reused(_)) {
                        return Err(network::STOP_FIRST);
                    }
                    (_, _, network) = authority(selection, peer);
                    layout
                }
            };
            unlock_with(&layout, material)?.process_state
        }
        state => state,
    };
    Ok((state, network))
}

pub(super) fn authorize(
    directory: PathBuf,
    use_default: bool,
    terminal: TerminalInput<'_>,
) -> Result<()> {
    let (state, network) = authorize_wallet(&directory, use_default, terminal, None)?;
    emit(object([
        ("schema_version", Value::Number("1".into())),
        (
            "status",
            string(if state == ProcessState::Unlocked {
                "ownerReady"
            } else {
                "authorityBusy"
            }),
        ),
        ("authority_state", string(authority_state(state))),
        ("network_configuration", string(network)),
        ("next_action", string("retryPrepare")),
    ]))
}

//! Guided first-run states over the existing authority, layout and grant contracts.

use super::{Layout, Owner, Result, connection, create_layout, lifecycle, output, unlock_with};
use crate::{
    contextual::Profile,
    json::{self, Limits, Value},
    local_client::read_terminal_passphrase,
    local_protocol::{Command, ProcessState, UnlockMaterial},
};
use std::{
    env,
    ffi::OsString,
    fs::{self, File},
    io::{self, IsTerminal, Write},
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    os::{fd::AsFd, unix::process::CommandExt},
    path::{Path, PathBuf},
    process::{Command as Process, Stdio},
};

pub(super) const OFFLINE: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
const VERSION: &str = env!("CARGO_PKG_VERSION");
const PRIVATE_INPUT: &str = "Enter the passphrase privately in Terminal. Use 16–1024 bytes.";
pub(super) const TERMINAL_CHILD: &str = "--terminal-guard-child";
const STTY: &str = if cfg!(target_os = "macos") {
    "/bin/stty"
} else {
    "/usr/bin/stty"
};

#[derive(Clone, Copy)]
pub(super) enum TerminalInput<'a> {
    Unguarded(&'a [OsString]),
    Guarded,
}

pub(super) fn object(fields: impl IntoIterator<Item = (&'static str, Value)>) -> Value {
    Value::Object(
        fields
            .into_iter()
            .map(|(key, value)| (key.into(), value))
            .collect(),
    )
}

pub(super) fn string(value: impl Into<String>) -> Value {
    Value::String(value.into())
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

pub(super) fn start(layout: &Layout, peer: SocketAddr) -> Result<()> {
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
    prepare_with_output(directory, name, use_default, false)
}

pub(super) fn onboard(
    directory: PathBuf,
    name: &str,
    use_default: bool,
    terminal: TerminalInput<'_>,
) -> Result<()> {
    if !super::MANAGED_SETUP_AVAILABLE || !io::stdin().is_terminal() {
        return Err(
            "Run setup onboard in an interactive terminal on macOS or Linux. For automated setup, use setup prepare.",
        );
    }
    let (state, _) = authorize_wallet(&directory, use_default, terminal)?;
    if state != ProcessState::Unlocked {
        return Err(
            "The wallet is busy. Wait for the current action to finish, then run setup onboard again.",
        );
    }
    prepare_with_output(directory, name, use_default, true)
}

fn prepare_with_output(
    directory: PathBuf,
    name: &str,
    use_default: bool,
    text: bool,
) -> Result<()> {
    const LOCKED: &str =
        "The wallet locked during setup. Run setup onboard again in your Terminal.";
    const BUSY: &str =
        "The wallet is busy. Wait for the current action to finish, then run setup onboard again.";
    const RECOVERY: &str =
        "This wallet is restricted. Follow its owner recovery procedure before connecting a host.";
    const CLOCK: &str =
        "The authority cannot accept the clock. Inspect setup status before reconnecting.";
    let Some(layout) = open_layout(&directory)? else {
        if text {
            return Err(
                "The selected wallet is no longer available. Check the wallet directory before continuing.",
            );
        }
        return owner_input_needed(&directory, use_default, false, "unconfigured");
    };
    let (_, authority_selection, network) =
        authority(lifecycle::ensure(&layout, OFFLINE)?, OFFLINE);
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
            Err(RECOVERY)
        } else {
            blocked("recoveryRequired", "inspectRecovery", RECOVERY)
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

fn guard_terminal(args: &[OsString]) -> Result<UnlockMaterial> {
    // Replace the foreground PID so Ctrl-C cannot report completion while
    // the terminal restore is pending. The Rust child reads the passphrase
    // directly from the protected terminal. This guard handles no secret.
    let executable = env::current_exe().map_err(|_| PRIVATE_INPUT)?;
    let (shell, options, line_mode) = if cfg!(target_os = "macos") {
        ("/bin/zsh", "-dfc", "noncanonical")
    } else {
        ("/bin/sh", "-c", "canonical")
    };
    let _ = Process::new(shell)
        .env_remove("ENV")
        .env_remove("BASH_ENV")
        .env_remove("ZDOTDIR")
        .args([
            options,
            r#"
            stty=$1
            line_mode=$2
            shift 2
            mode=$("$stty" -g) || exit 1
            if [ "$line_mode" = noncanonical ]; then
                zmodload zsh/system || exit 1
            fi
            restore_terminal() {
                trap '' HUP INT QUIT TERM
                if [ "$line_mode" = noncanonical ]; then
                    # Discard queued input while it is still hidden. On Darwin,
                    # returning to canonical mode can retype pending input.
                    while sysread -t 0 -s 4096 -o 1 >/dev/null; do :; done
                    "$stty" "$mode" -echo -echonl || return 1
                    sysread -t 0 -s 4096 -o 1 >/dev/null
                fi
                "$stty" "$mode"
            }
            trap 'restore_terminal || exit 1' 0
            trap 'exit 130' INT
            trap 'exit 1' HUP QUIT TERM
            if [ "$line_mode" = noncanonical ]; then
                "$stty" -icanon min 1 time 0 isig -echo -echonl -noflsh -istrip -parmrk || exit 1
            else
                "$stty" icanon isig -echo -echonl -noflsh -istrip -parmrk || exit 1
            fi
            "$@"
            "#,
            "olivine-terminal-guard",
            STTY,
            line_mode,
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

#[cfg(target_os = "linux")]
pub(super) fn discard_terminal_input() -> Result<()> {
    // A refused first line can leave a pasted confirmation queued. Consume
    // it while input is still hidden, without waiting for more input.
    let tty = io::stdin()
        .as_fd()
        .try_clone_to_owned()
        .map_err(|_| PRIVATE_INPUT)?;
    let mode = Process::new(STTY)
        .args(["-icanon", "min", "0", "time", "0", "-echo", "-echonl"])
        .env_clear()
        .stdin(Stdio::inherit())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|_| PRIVATE_INPUT)?;
    if !mode.success() {
        return Err(PRIVATE_INPUT);
    }
    crate::local_client::discard_terminal_input(&mut File::from(tty)).map_err(|_| PRIVATE_INPUT)
}

fn read_private_terminal(creating: bool, terminal: TerminalInput<'_>) -> Result<UnlockMaterial> {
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

fn read_hidden_line(prompt: &str) -> Result<UnlockMaterial> {
    let tty = io::stdin()
        .as_fd()
        .try_clone_to_owned()
        .map_err(|_| PRIVATE_INPUT)?;
    let mut stderr = io::stderr().lock();
    stderr
        .write_all(prompt.as_bytes())
        .and_then(|()| stderr.flush())
        .map_err(|_| PRIVATE_INPUT)?;
    let material = read_terminal_passphrase(&mut File::from(tty), !cfg!(target_os = "macos"));
    stderr.write_all(b"\n").map_err(|_| PRIVATE_INPUT)?;
    material.map_err(|_| "Use one line of 16–1024 bytes. Run setup again to retry.")
}

fn authorize_wallet(
    directory: &Path,
    use_default: bool,
    terminal: TerminalInput<'_>,
) -> Result<(ProcessState, &'static str)> {
    let layout = open_layout(directory)?;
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
                (lifecycle::check_running(layout)?, "unknown")
            }
        }
        Some(layout) => {
            let (state, _, network) = authority(lifecycle::ensure(layout, OFFLINE)?, OFFLINE);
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
                    let layout = create_layout(
                        directory.to_owned(),
                        Profile::Mainnet,
                        use_default,
                        material.as_bytes(),
                    )?;
                    (_, _, network) = authority(lifecycle::ensure(&layout, OFFLINE)?, OFFLINE);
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
    let (state, network) = authorize_wallet(&directory, use_default, terminal)?;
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

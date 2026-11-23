//! Guided first-run states over the existing authority, layout and grant contracts.

use super::{Layout, Owner, Result, connection, create_layout, lifecycle, output, unlock_with};
use crate::{
    contextual::Profile,
    json::{self, Limits, Value},
    local_client::read_terminal_passphrase,
    local_protocol::{Command, ProcessState, UnlockMaterial},
};
use std::{
    env, fs,
    io::{self, IsTerminal},
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    path::{Path, PathBuf},
    process::{Command as Process, Stdio},
};

pub(super) const OFFLINE: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
const VERSION: &str = env!("CARGO_PKG_VERSION");
const PRIVATE_INPUT: &str = "Enter the passphrase privately in Terminal. Use 16–1024 bytes.";

fn object(fields: impl IntoIterator<Item = (&'static str, Value)>) -> Value {
    Value::Object(
        fields
            .into_iter()
            .map(|(key, value)| (key.into(), value))
            .collect(),
    )
}

fn string(value: impl Into<String>) -> Value {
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

pub(super) fn onboard(directory: PathBuf, name: &str, use_default: bool) -> Result<()> {
    if !super::MANAGED_SETUP_AVAILABLE || !io::stdin().is_terminal() {
        return Err(
            "Run setup onboard in an interactive terminal on macOS or Linux. For automated setup, use setup prepare.",
        );
    }
    let (state, _) = authorize_wallet(&directory, use_default)?;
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
    // Obtain a launch path before enrollment and use the existing durable intent
    // for every retry under this client name.
    let launcher = connection::launcher(layout.root.path(), name)?;
    connection::ensure_grant(
        &owner,
        recovery.account_id,
        name,
        Some(connection::Scope::Receive),
        None,
    )?;
    let host_launcher = connection::host_launcher(&layout, name)?;
    let host_command = host_launcher
        .to_str()
        .ok_or("Cannot represent the host launcher path.")?;
    let wallet_id = crate::wallet_state::hex(&owner.wallet_id);
    let account_id = crate::wallet_state::hex(&recovery.account_id);
    if text {
        return show_host_setup(host_command, &wallet_id, &account_id);
    }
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
        ("launcher", launcher),
        (
            "host_launcher",
            object([
                ("command", string(host_command)),
                ("args", Value::Array(Vec::new())),
            ]),
        ),
    ]))
}

fn show_host_setup(command: &str, wallet_id: &str, account_id: &str) -> Result<()> {
    // Do not render control characters as Terminal instructions. The same
    // launcher is available as a structured argument via prepare.
    if command.chars().any(char::is_control) {
        return output(b"Wallet ready for reads and receive requests. This connection cannot make payments.\nRun setup prepare and use host_launcher to connect your host. The launcher path contains characters that cannot be displayed safely here.\n");
    }
    output(
        format!(
            "\
Wallet ready for reads and receive requests. This connection cannot make payments.

For a local STDIO host, use an unused name (for example, olivine).
Command to launch: {command}
Leave arguments, environment and working directory empty.
Reuse a matching entry. If the name is taken by a different entry, choose a new name.

Reconnect if your host still uses old settings. Check that your host can read:
  Wallet:  {wallet_id}
  Account: {account_id}
"
        )
        .as_bytes(),
    )
}

fn read_private_terminal(creating: bool) -> Result<UnlockMaterial> {
    if !super::MANAGED_SETUP_AVAILABLE || !io::stdin().is_terminal() {
        return Err(PRIVATE_INPUT);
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
    // Disable echo before displaying the prompt. Each helper returns one
    // newline-terminated line through the private pipe, including any spaces.
    let (shell, flags, script) = if cfg!(target_os = "linux") {
        (
            "/bin/sh",
            "-c",
            r#"
            mode=$(/usr/bin/stty -g) || exit 1
            trap '/usr/bin/stty "$mode" || exit 1' 0
            trap 'exit 1' HUP INT QUIT TERM
            # Draw the prompt in the reader so an immediate interrupt reaches it.
            (
                trap - HUP INT QUIT TERM
                /usr/bin/stty icanon -echo -echonl || exit 1
                printf '%s' "$1" >&2 || exit 1
                exec /usr/bin/head -n 1
            ) || exit 1
            printf '\n' >&2
        "#,
        )
    } else {
        (
            "/bin/zsh",
            "-dfc",
            r#"
            [[ -n $TTY ]] || exit 1
            TRAPINT() { return 130 }
            IFS= builtin read -rs "phrase?$1"
            result=$?
            builtin print -u2
            (( result == 0 )) || exit 1
            builtin print -r -- "$phrase"
        "#,
        )
    };
    let mut prompt_process = Process::new(shell)
        .args([flags, script, "olivine-owner-input", prompt])
        .env_clear()
        .stdin(Stdio::inherit())
        .stderr(Stdio::inherit())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|_| PRIVATE_INPUT)?;
    // Taking the pipe here closes it before wait even when the bounded reader
    // rejects oversized input.
    let material =
        read_terminal_passphrase(&mut prompt_process.stdout.take().expect("requested pipe"));
    if !prompt_process.wait().is_ok_and(|status| status.success()) {
        return Err(PRIVATE_INPUT);
    }
    material.map_err(|_| PRIVATE_INPUT)
}

fn authorize_wallet(directory: &Path, use_default: bool) -> Result<(ProcessState, &'static str)> {
    let layout = open_layout(directory)?;
    let (state, mut network) = if let Some(layout) = &layout {
        let (state, _, network) = authority(lifecycle::ensure(layout, OFFLINE)?, OFFLINE);
        (state, network)
    } else {
        (ProcessState::Locked, "unconfigured")
    };
    let state = match state {
        ProcessState::Locked => {
            let material = read_private_terminal(layout.is_none())?;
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

pub(super) fn authorize(directory: PathBuf, use_default: bool) -> Result<()> {
    let (state, network) = authorize_wallet(&directory, use_default)?;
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

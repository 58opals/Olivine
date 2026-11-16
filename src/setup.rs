//! Guided local setup over the existing locked wallet and owner interfaces.

use crate::{
    chain_store::ChainStore,
    contextual::Profile,
    local_client,
    local_protocol::{
        Command, CorrelationId, OwnerStatus, ProcessState, Reply, Request, SetupAccount,
    },
    runtime::{Config, Runtime},
    runtime_client::{self, CredentialName, OwnerContext},
    wallet::{ReadRequest, RecoveryProjection, Wallet},
};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs,
    io::{self, Write},
    net::SocketAddr,
    path::PathBuf,
    process::ExitCode,
};

mod checkpoint;
mod connection;
mod layout;
pub(crate) mod payment;
mod recovery;
mod status;
use layout::{Layout, MacLocations, PrivateDirectory, checkpoint_context, setup_path};

const HELP: &str = "Olivine guided setup
Usage:
  olivine setup paths
  olivine setup init [--directory ABS] --profile mainnet|chipnet
  olivine setup serve [--directory ABS] --peer IP:PORT
  olivine setup status [--directory ABS] [--client NAME]
  olivine setup unlock [--directory ABS]
  olivine setup connect [--directory ABS] [--client NAME] [--scope receive|payments]
  olivine setup mcp [--directory ABS] [--client NAME]
  olivine setup revoke [--directory ABS] [--client NAME]
  olivine setup stop [--directory ABS]
  olivine setup recover-endpoints [--directory ABS]
  olivine setup payments [--directory ABS] [--cursor CURSOR]
  olivine setup payment [--directory ABS] --operation-id ID
  olivine setup approve-payment [--directory ABS] --operation-id ID --preview-digest HEX --request-key HEX
  olivine setup reject-payment [--directory ABS] --operation-id ID --preview-digest HEX --request-key HEX
  olivine setup export-recovery [--directory ABS] --filename NAME
  olivine setup restore --directory NEW_ABS --profile mainnet|chipnet --recovery-package PATH
  olivine setup seal-recovery [--directory ABS] --output ABS_FILE
  olivine setup resume-sealed-recovery [--directory ABS] --output ABS_FILE
  olivine setup restore-checkpoint --directory NEW_ABS --profile mainnet|chipnet --package ABS_FILE --point HEX
  olivine setup activate-recovery [--directory ABS] --point HEX --confirm-exclusive yes

On macOS, omitted --directory selects ~/Library/Application Support/Olivine/wallets/default.
Use setup paths to display locations without creating files. Use --directory for another
wallet or an existing custom layout; restore always requires an explicit fresh destination.
Init creates only the private live-state parents it needs. Documents/Olivine is for explicitly
saved encrypted checkpoints, exports and reports; it is never the default live wallet.
Other platforms require --directory. Keep live state on local storage, outside cloud sync.
Initialize a fresh private directory or select an existing setup of the same profile.
Fresh init and unlock read the vault passphrase through a protected FIFO on stdin.
Serve runs the authority locked in the foreground. Use unlock from a second Terminal.
Connect defaults to wallet reads and receive requests. The payments scope also permits
preparation, submission requests and cancellation under the wallet's approval policy.
Use payments to find retained approvals and liabilities, then payment to inspect the exact preview.
The default client name is mcp. Revoke retires its grant while preserving wallet data.
Stop and wait for the authority to exit before sealing. Sealing retires the source.
Seal uses protected restore input with the current vault phrase and a recovery phrase.
Resume uses only the recovery phrase. Restore uses it and a new vault phrase.
Activate only after confirming all other writers are fenced and none advanced past the point.
";
const USAGE: &str = "Invalid setup arguments. Use olivine setup --help.";
const AUTHORITY_UNAVAILABLE: &str = "Owner authority is unavailable. Check the foreground process. After an abrupt exit, use setup recover-endpoints before starting again.";
const AUTHORITY_OFFLINE: &str = "Wallet authority is offline. Run setup serve with the intended numeric peer, then unlock. If this source was retired, use the checkpoint recovery procedure.";

type Result<T> = std::result::Result<T, &'static str>;

enum Invocation {
    Help,
    Paths,
    At(Option<OsString>, Action),
}

enum Action {
    Init(Profile),
    Restore(Profile, PathBuf),
    RestoreCheckpoint(Profile, PathBuf, [u8; 32]),
    SealCheckpoint(PathBuf),
    ResumeCheckpoint(PathBuf),
    ActivateCheckpoint([u8; 32]),
    Serve(SocketAddr),
    Unlock,
    Stop,
    RecoverEndpoints,
    Status(String),
    Connect(String, Option<connection::Scope>),
    Revoke(String),
    Mcp(String),
    Payment([u8; 16]),
    Payments(Option<String>),
    DecidePayment(payment::Decision, [u8; 16], [u8; 32], [u8; 32]),
    ExportRecovery(String),
}

fn parse(mut args: impl Iterator<Item = OsString>) -> Result<Invocation> {
    let Some(action) = args.next() else {
        return Ok(Invocation::Help);
    };
    if matches!(action.to_str(), Some("--help" | "-h")) && args.next().is_none() {
        return Ok(Invocation::Help);
    }
    let mut options = BTreeMap::new();
    while let Some(flag) = args.next() {
        let value = args.next().ok_or(USAGE)?;
        if options.insert(flag, value).is_some() {
            return Err(USAGE);
        }
    }
    if action == "paths" && options.is_empty() {
        return Ok(Invocation::Paths);
    }
    let directory = options.remove(&OsString::from("--directory"));
    let action = match action.to_str() {
        Some(action @ ("init" | "restore" | "restore-checkpoint")) => {
            let profile = match options
                .remove(&OsString::from("--profile"))
                .as_deref()
                .and_then(|s| s.to_str())
            {
                Some("mainnet") => Profile::Mainnet,
                Some("chipnet") => Profile::Chipnet,
                _ => return Err(USAGE),
            };
            if action == "restore-checkpoint" {
                let package =
                    checkpoint::absolute_file(options.remove(&OsString::from("--package")))?;
                let point = checkpoint::point(options.remove(&OsString::from("--point")))?;
                Action::RestoreCheckpoint(profile, package, point)
            } else if action == "restore" {
                let package = options
                    .remove(&OsString::from("--recovery-package"))
                    .filter(|path| !path.is_empty())
                    .ok_or(USAGE)?;
                Action::Restore(profile, package.into())
            } else {
                Action::Init(profile)
            }
        }
        Some("serve") => {
            let peer: SocketAddr = options
                .remove(&OsString::from("--peer"))
                .as_deref()
                .and_then(|s| s.to_str())
                .and_then(|s| s.parse().ok())
                .ok_or("Choose a numeric peer IP and port for setup serve.")?;
            if peer.port() == 0 && !peer.ip().is_loopback() {
                return Err("Port zero is reserved for an explicit loopback rehearsal target.");
            }
            Action::Serve(peer)
        }
        Some("unlock") => Action::Unlock,
        Some("stop") => Action::Stop,
        Some("recover-endpoints") => Action::RecoverEndpoints,
        Some("payments") => Action::Payments(
            options
                .remove(&OsString::from("--cursor"))
                .map(payment::cursor)
                .transpose()?,
        ),
        Some(action @ ("seal-recovery" | "resume-sealed-recovery")) => {
            let path = checkpoint::absolute_file(options.remove(&OsString::from("--output")))?;
            if action == "seal-recovery" {
                Action::SealCheckpoint(path)
            } else {
                Action::ResumeCheckpoint(path)
            }
        }
        Some("activate-recovery") => {
            let point = checkpoint::point(options.remove(&OsString::from("--point")))?;
            if !options
                .remove(&OsString::from("--confirm-exclusive"))
                .is_some_and(|value| value == "yes")
            {
                return Err(
                    "Confirm only after every other writer is fenced and none advanced past the recovery point. Then use --confirm-exclusive yes.",
                );
            }
            Action::ActivateCheckpoint(point)
        }
        Some("export-recovery") => {
            let filename = options
                .remove(&OsString::from("--filename"))
                .and_then(|name| name.into_string().ok())
                .filter(|name| crate::wallet::valid_filename(name))
                .ok_or(
                    "Choose a new recovery package filename without a directory or separators.",
                )?;
            Action::ExportRecovery(filename)
        }
        Some(action @ ("payment" | "approve-payment" | "reject-payment")) => {
            let operation = payment::operation_id(
                options
                    .remove(&OsString::from("--operation-id"))
                    .ok_or(USAGE)?,
            )?;
            if action == "payment" {
                Action::Payment(operation)
            } else {
                let digest = payment::preview_digest(
                    options
                        .remove(&OsString::from("--preview-digest"))
                        .ok_or(USAGE)?,
                )?;
                let key = payment::request_key(
                    options
                        .remove(&OsString::from("--request-key"))
                        .ok_or(USAGE)?,
                )?;
                let decision = if action == "approve-payment" {
                    payment::Decision::Approve
                } else {
                    payment::Decision::Reject
                };
                Action::DecidePayment(decision, operation, digest, key)
            }
        }
        Some(action @ ("status" | "connect" | "revoke" | "mcp")) => {
            let client = match options.remove(&OsString::from("--client")) {
                Some(value) => value.into_string().map_err(|_| USAGE)?,
                None => connection::default_client(),
            };
            CredentialName::new(client.clone()).map_err(|_| "Choose a client name of 1–64 ASCII letters, digits, periods, underscores or hyphens that starts with a letter or digit.")?;
            match action {
                "status" => Action::Status(client),
                "connect" => {
                    let scope = match options.remove(&OsString::from("--scope")).as_deref() {
                        None => None,
                        Some(value) if value == "receive" => Some(connection::Scope::Receive),
                        Some(value) if value == "payments" => Some(connection::Scope::Payments),
                        Some(_) => return Err("Choose receive or payments for the client scope."),
                    };
                    Action::Connect(client, scope)
                }
                "revoke" => Action::Revoke(client),
                _ => Action::Mcp(client),
            }
        }
        _ => return Err(USAGE),
    };
    if !options.is_empty() {
        return Err(USAGE);
    }
    if directory.is_none() && matches!(action, Action::Restore(..) | Action::RestoreCheckpoint(..))
    {
        return Err(
            "Restore requires an explicit --directory NEW_ABS destination. Keep the existing wallet and choose a fresh path.",
        );
    }
    Ok(Invocation::At(directory, action))
}

fn output(bytes: &[u8]) -> Result<()> {
    let mut stdout = io::stdout().lock();
    stdout
        .write_all(bytes)
        .and_then(|()| stdout.flush())
        .map_err(|_| "Could not write setup output. Check the setup before repeating an action.")
}

/// Run an explicit guided-setup CLI invocation.
pub fn run(args: impl Iterator<Item = OsString>) -> ExitCode {
    let invocation = match parse(args) {
        Ok(invocation) => invocation,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::from(2);
        }
    };
    match execute(invocation) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}

/// Print a fresh request key for one new intention.
pub fn request_key() -> ExitCode {
    let result = crate::wallet::fresh_client_nonce()
        .ok()
        .filter(|key| *key != [0; 32])
        .ok_or("Cannot generate a request key from OS randomness.")
        .and_then(|key| {
            let mut line = crate::wallet_state::hex(&key);
            line.push('\n');
            output(line.as_bytes())
        });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}

fn execute(invocation: Invocation) -> Result<()> {
    let (directory, action) = match invocation {
        Invocation::Help => return output(HELP.as_bytes()),
        Invocation::Paths => return show_paths(),
        Invocation::At(directory, action) => (directory, action),
    };
    let use_default = directory.is_none();
    let directory = match directory {
        Some(directory) => setup_path(&directory)?,
        None => MacLocations::current()?.default_directory()?,
    };
    let action = match action {
        Action::Init(profile) => return initialize(directory, profile, use_default),
        Action::Restore(profile, package) => return recovery::restore(directory, profile, package),
        Action::RestoreCheckpoint(profile, package, point) => {
            return checkpoint::restore(directory, profile, package, point);
        }
        action => action,
    };
    let layout = Layout::open(directory)?;
    match action {
        Action::Init(_) | Action::Restore(..) | Action::RestoreCheckpoint(..) => {
            unreachable!("creator handled before opening the layout")
        }
        Action::Serve(peer) => serve(&layout, peer),
        Action::Unlock => unlock(&layout),
        Action::Stop => stop(&layout),
        Action::RecoverEndpoints => recover_endpoints(&layout),
        Action::Connect(name, scope) => connection::connect(&layout, &name, scope),
        Action::Revoke(name) => connection::revoke(&layout, &name),
        Action::Mcp(name) => connection::serve_stdio(&layout, &name),
        Action::Payment(operation) => payment::show(&layout, operation),
        Action::Payments(cursor) => payment::list(&layout, cursor),
        Action::DecidePayment(decision, operation, digest, key) => {
            payment::decide(&layout, decision, operation, digest, key)
        }
        Action::ExportRecovery(filename) => recovery::export(&layout, filename),
        Action::SealCheckpoint(path) => checkpoint::seal(&layout, &path),
        Action::ResumeCheckpoint(path) => checkpoint::resume(&layout, &path),
        Action::ActivateCheckpoint(point) => checkpoint::activate(&layout, point),
        Action::Status(name) => status::show(&layout, &name),
    }
}

fn show_paths() -> Result<()> {
    use crate::json::{self, Limits, Value};
    let locations = MacLocations::current()?;
    let paths = Value::Object(
        [
            ("wallet_directory", locations.wallet()),
            ("installation_parent", locations.support.join("installs")),
            ("documents_directory", locations.documents),
        ]
        .into_iter()
        .map(|(key, value)| {
            (
                key.into(),
                Value::String(value.to_str().expect("validated Unicode home").into()),
            )
        })
        .collect(),
    );
    let mut bytes = json::encode(&paths, Limits::WIRE)
        .map_err(|_| "Cannot display the macOS locations. Use an explicit --directory path.")?;
    bytes.push(b'\n');
    output(&bytes)
}

fn initialize(directory: PathBuf, profile: Profile, use_default: bool) -> Result<()> {
    match fs::symlink_metadata(&directory) {
        Ok(_) => {
            let layout = Layout::open(directory)?;
            if layout.profile != profile {
                return Err(
                    "The existing setup belongs to a different network. Select the matching profile or choose a new directory.",
                );
            }
            layout.check_existing()?;
            return output(
                b"Selected the existing setup. Use setup status to inspect its authority.\n",
            );
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return Err("Cannot inspect the requested setup path. Keep any existing files."),
    }
    let context = checkpoint_context(profile)?;
    let material = local_client::read_unlock_stdin().map_err(
        |_| "Provide the vault passphrase through a protected FIFO on stdin. Use 16–1024 bytes.",
    )?;
    if use_default {
        layout::prepare_default_parent(&directory)?;
    }
    let root = PrivateDirectory::create(directory).map_err(|_| {
        "Cannot create a fresh private setup directory. Keep any existing files and choose a new path if this setup is incomplete."
    })?;
    let layout = Layout { root, profile };
    const PARTIAL: &str = "Initialization stopped before completion. Keep the setup directory. Choose a new path for a fresh setup, or use the owner recovery procedure for any existing wallet data.";
    PrivateDirectory::create(layout.root.child("clients")).map_err(|_| PARTIAL)?;
    ChainStore::create(&layout.headers(), profile, &context).map_err(|_| PARTIAL)?;
    Wallet::create(&layout.wallet(), profile, material.as_bytes()).map_err(|_| PARTIAL)?;
    drop(material);
    layout.finish_initialization()?;
    output(b"Created a locked wallet and its checkpoint store. Run setup serve to start the authority.\n")
}

fn recover_endpoints(layout: &Layout) -> Result<()> {
    let wallet = layout.wallet();
    if Wallet::recover_local_endpoints(&wallet, layout.profile).is_err() {
        return Err(if layout.endpoints_absent() {
            "No socket names were found. Try ordinary setup serve. If startup fails, keep the setup files and inspect the owner recovery procedure."
        } else {
            "Could not recover recorded endpoints. Check that the authority has stopped. Preserve ambiguous endpoint files and use the owner recovery procedure."
        });
    }
    output(
        b"Recorded stale endpoints recovered. Start the authority again; it will start locked.\n",
    )
}

fn serve(layout: &Layout, peer: SocketAddr) -> Result<()> {
    layout.check_existing()?;
    let context = checkpoint_context(layout.profile)?;
    let headers = ChainStore::open(&layout.headers(), layout.profile, &context).map_err(|_| {
        "Cannot open the contextual header store. Check for an existing authority or use the owner recovery procedure. Keep the store files."
    })?;
    let runtime = Runtime::open(Config {
        profile: layout.profile,
        state_dir: layout.wallet(),
        peer,
        headers: Some(headers),
    })
    .map_err(|_| checkpoint::startup_error(layout))?;
    let _ = writeln!(
        io::stderr().lock(),
        "Olivine authority started locked. Use setup unlock in the owner Terminal."
    );
    runtime.run().map_err(|_| AUTHORITY_UNAVAILABLE)
}

impl Layout {
    fn request(&self, context: OwnerContext, command: Command) -> Result<Reply> {
        self.root
            .verify()
            .map_err(|_| "The setup directory changed. Keep its files and inspect it.")?;
        runtime_client::owner_request(
            &self.wallet(),
            self.profile,
            context,
            Request {
                id: CorrelationId::new("setup").expect("fixed ASCII ID"),
                command,
            },
        )
        .map_err(|_| AUTHORITY_UNAVAILABLE)
    }

    fn status(&self) -> Result<OwnerStatus> {
        self.root
            .verify()
            .map_err(|_| "The setup directory changed. Keep its files and inspect it.")?;
        runtime_client::inspect_owner(&self.wallet(), self.profile)
            .ok()
            .and_then(|reply| reply.into_owner_status().ok())
            .filter(|status| status.profile == self.profile)
            .ok_or_else(|| {
                if self.endpoints_absent() {
                    AUTHORITY_OFFLINE
                } else {
                    AUTHORITY_UNAVAILABLE
                }
            })
    }

    fn endpoints_absent(&self) -> bool {
        ["owner.sock", "agent.sock"].iter().all(|name| {
            fs::symlink_metadata(self.wallet().join(name))
                .is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
        })
    }
}

struct Owner<'a> {
    layout: &'a Layout,
    wallet_id: [u8; 16],
    recovery_generation: [u8; 16],
}
impl<'a> Owner<'a> {
    fn unlocked(layout: &'a Layout, status: OwnerStatus) -> Result<Self> {
        match (
            status.process_state,
            status.wallet_id,
            status.recovery_generation,
        ) {
            (ProcessState::Unlocked, Some(wallet_id), Some(recovery_generation)) => Ok(Self {
                layout,
                wallet_id,
                recovery_generation,
            }),
            (ProcessState::Locked, _, _) => {
                Err("Wallet is locked. Run setup unlock from the owner Terminal.")
            }
            _ => Err(
                "The wallet is changing state. Wait for the foreground action to finish and run setup status.",
            ),
        }
    }

    fn context(&self) -> OwnerContext {
        OwnerContext::Unlocked {
            wallet_id: self.wallet_id,
            recovery_generation: self.recovery_generation,
        }
    }

    fn call(&self, command: Command) -> Result<Reply> {
        self.layout.request(self.context(), command)
    }

    fn recovery(&self) -> Result<RecoveryProjection> {
        let view = self
            .call(Command::Read(ReadRequest::GetRecoveryStatus {
                wallet_id: self.wallet_id,
            }))?
            .into_setup_recovery()
            .map_err(|_| "Cannot inspect wallet recovery status. Check the owner authority.")?;
        if view.wallet_id != self.wallet_id
            || view.generation != self.recovery_generation
            || view.profile != self.layout.profile
        {
            return Err(
                "The wallet identity changed. Select the intended setup and inspect its owner status.",
            );
        }
        Ok(view)
    }

    fn account(&self, account_id: [u8; 16]) -> Result<SetupAccount> {
        self.call(Command::Read(ReadRequest::ListAccounts {
            wallet_id: self.wallet_id,
        }))?
        .into_setup_account(self.wallet_id, account_id, self.layout.profile)
        .map_err(|_| "Cannot inspect authenticated account coverage or payment policy.")
    }
}

fn unlock(layout: &Layout) -> Result<()> {
    match layout.status()?.process_state {
        ProcessState::Locked => {}
        ProcessState::Unlocked => return output(b"Wallet is already unlocked.\n"),
        _ => {
            return Err(
                "The wallet is changing state. Wait for the foreground action to finish and run setup status.",
            );
        }
    }
    let material = local_client::read_unlock_stdin().map_err(
        |_| "Provide the vault passphrase through a protected FIFO on stdin. Use 16–1024 bytes.",
    )?;
    let reply = layout.request(OwnerContext::Locked, Command::Unlock(material))?;
    let status = reply.into_owner_status().map_err(|_| {
        "Unlock could not be confirmed. Run setup status first, then retry with the vault passphrase if it is still locked."
    })?;
    match status.process_state {
        ProcessState::Unlocked => {
            output(b"Wallet unlocked. Run setup connect to enroll or select an integration.\n")
        }
        ProcessState::Unlocking => {
            output(b"Wallet is unlocking and reconciling. Run setup status before connecting.\n")
        }
        _ => Err("Unlock could not be confirmed. Run setup status."),
    }
}

fn stop(layout: &Layout) -> Result<()> {
    let status = layout.status()?;
    let context = match status.process_state {
        ProcessState::Locked => OwnerContext::Locked,
        _ => Owner::unlocked(layout, status)?.context(),
    };
    let status = layout
        .request(context, Command::Shutdown)?
        .into_owner_status()
        .map_err(
            |_| "Could not confirm shutdown. Check the foreground process before restarting.",
        )?;
    if status.process_state != ProcessState::Stopping {
        return Err("Could not confirm shutdown. Check the foreground process before restarting.");
    }
    output(b"Shutdown acknowledged. Wait for the foreground process to exit before restarting.\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guided_defaults_do_not_supply_a_restore_destination() {
        let invocation = |args: &[&str]| parse(args.iter().map(OsString::from));
        assert!(matches!(invocation(&["paths"]), Ok(Invocation::Paths)));
        assert!(invocation(&["paths", "--directory", "/tmp/example"]).is_err());
        assert!(matches!(
            invocation(&["status"]),
            Ok(Invocation::At(None, Action::Status(_)))
        ));
        assert!(matches!(
            invocation(&["init", "--profile", "mainnet"]),
            Ok(Invocation::At(None, Action::Init(Profile::Mainnet)))
        ));
        assert!(matches!(
            invocation(&["status", "--directory", "/tmp/existing"]),
            Ok(Invocation::At(Some(path), Action::Status(_))) if path == "/tmp/existing"
        ));
        for args in [
            vec![
                "restore",
                "--profile",
                "mainnet",
                "--recovery-package",
                "/tmp/package",
            ],
            vec![
                "restore-checkpoint",
                "--profile",
                "mainnet",
                "--package",
                "/tmp/package",
                "--point",
                "1111111111111111111111111111111111111111111111111111111111111111",
            ],
        ] {
            assert!(
                matches!(invocation(&args), Err(message) if message.contains("explicit --directory"))
            );
        }
    }
}

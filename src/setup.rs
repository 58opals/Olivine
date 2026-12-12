//! Guided local setup over the existing locked wallet and owner interfaces.

use crate::{
    authority::Policy,
    bip32::AccountPath,
    cashaddr,
    chain_https::ChainSource,
    chain_store::ChainStore,
    contextual::Profile,
    https::Endpoint,
    local_client,
    local_protocol::{
        Command, CorrelationId, OwnerStatus, PeerError, ProcessState, Reply, Request, SetupAccount,
    },
    macos_paths::MacLocations,
    runtime::{Config, Runtime},
    runtime_client::{self, CredentialName, OwnerContext},
    wallet::{MnemonicOptions, ReadRequest, RecoveryProjection, Wallet},
};
use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    fs,
    io::{self, Write},
    net::SocketAddr,
    path::PathBuf,
    process::ExitCode,
};

#[cfg(any(target_os = "macos", target_os = "linux"))]
mod agent_enrollment;
mod checkpoint;
mod connection;
mod dedicated;
mod embedded;
mod everyday;
mod everyday_payment;
mod first_run;
mod funding;
mod install;
mod launcher;
mod layout;
mod lifecycle;
mod mode;
mod monitor_offer;
mod monitor_recovery;
mod owner_browser;
mod pairing;
mod peer_discovery;
mod peer_witness;
#[cfg(test)]
pub(crate) use owner_browser::test_serve_payment;
pub(crate) mod payment;
mod receipt_client;
mod receipts;
mod recovery;
mod recovery_sweep;
mod status;
#[cfg(target_os = "linux")]
mod terminal_linux;
use layout::{Layout, PrivateDirectory, checkpoint_context, setup_path};

const MANAGED_SETUP_AVAILABLE: bool = cfg!(any(target_os = "macos", target_os = "linux"));

const HELP: &str = "Olivine guided setup
Usage:
  olivine setup paths
  olivine setup agent-enrollment-request --directory ABS [--access-socket ABS]
  olivine setup agent-enrollment-activate --directory ABS [--access-socket ABS]
  olivine setup agent-enrollment-resume --directory ABS [--access-socket ABS]
  olivine setup agent-enrollment-funding --directory ABS [--access-socket ABS]
  olivine setup agent-enrollment-review --directory ABS [--access-socket ABS]
  olivine setup agent-enrollment-report --directory ABS [--operation-id ID] [--access-socket ABS]
  olivine setup agent-enrollment-mcp --directory ABS [--access-socket ABS]
  olivine setup agent-enrollment-serve --directory ABS --access-socket ABS
  olivine setup local-enrollment-create --directory ABS --profile mainnet|chipnet --review owner|full-delegation --executable-sha256 HEX [--account-path M] [--peer IP:PORT] [--expires-at UTC_SECONDS]
  olivine setup local-enrollment-words --directory ABS
  olivine setup local-enrollment-recovery --directory ABS_OWNER_COPY
  olivine setup local-enrollment-verify --directory ABS
  olivine setup local-enrollment-activate --directory ABS [--acknowledge-local-spending yes]
  olivine setup local-enrollment-stop --directory ABS
  olivine setup local-enrollment-revoke --directory ABS
  olivine setup local-enrollment-upgrade --directory ABS --previous-sha256 HEX --executable-sha256 HEX
  olivine setup local-enrollment-payment --directory ABS --operation-id ID
  olivine setup local-enrollment-approve --directory ABS --operation-id ID --preview-digest HEX --request-key HEX
  olivine setup local-enrollment-reject --directory ABS --operation-id ID --preview-digest HEX --request-key HEX
  Local owner input uses pipe EOF. Create takes three little-endian u16-length fields (vault password, confirmation, optional BIP39 passphrase). Verify takes vault password, offline words and BIP39 passphrase in the same format. Other owner actions take the raw vault password. Recovery opens a private directory containing the encrypted vault and sends four u16-length fields (network, account path, words, BIP39 passphrase) through an owner-operated output pipe.
  Every client with access to a local registration can use the eligible account. This puts the eligible balance, including future deposits, within the trusted local login. The owner review setting requires a separate decision on the exact payment preview. Same-login access and copies of account keys can survive revocation.
  olivine setup install --archive ABS --sha256 HEX [--destination ABS] [--format text]
  olivine setup uninstall --archive ABS --sha256 HEX [--destination ABS]
  olivine setup onboard [--directory ABS] [--client NAME] [--passphrase-stdin] [--discover-peers | --offline | --peer IP:PORT]
  olivine setup prepare [--directory ABS] [--client NAME]
  olivine setup authorize [--directory ABS] [--expected-directory ABS] [--passphrase-stdin]
  olivine setup dedicated --directory ABS --profile mainnet|chipnet --client NAME [--peer IP:PORT]
  olivine setup dedicated --directory ABS --profile chipnet --client NAME --stdio-unlock-fifo ABS --receive-directory ABS
  olivine setup dedicated --directory ABS --profile mainnet|chipnet --client NAME --stdio-unlock-fifo ABS --peer IP:PORT [--scan-start current]
  olivine setup dedicated --directory ABS --profile mainnet --client NAME --stdio-unlock-fifo ABS --discover-peers [--scan-start current | --retry-discovered-peer IP:PORT]
  olivine setup corroborate-tip --directory ABS --peer IP:PORT --height N --hash HASH
  olivine setup dedicated --directory ABS --profile mainnet --client NAME --stdio-unlock-fifo ABS --https-tip URL --https-headers URL --https-block URL_TEMPLATE [--https-broadcast URL] [--scan-start current]
  olivine setup dedicated --directory ABS --profile chipnet --client NAME --stdio-unlock-fifo ABS --https-tip URL --https-headers URL --https-block URL_TEMPLATE --https-broadcast URL [--scan-start current]
  olivine setup start [--directory ABS] [--peer IP:PORT]
  olivine setup wallet --print-url [--directory ABS]
  olivine setup init [--directory ABS] --profile mainnet|chipnet [--account-path M] [--seed-passphrase]
  olivine setup serve [--directory ABS] --peer IP:PORT
  olivine setup serve [--directory ABS] --receive-directory ABS
  olivine setup serve [--directory ABS] --https-tip URL --https-headers URL --https-block URL_TEMPLATE [--https-broadcast URL]
  olivine setup status [--directory ABS] [--client NAME]
  olivine setup status --directory ABS --client NAME --stdio-unlock-fifo ABS --https-tip URL --https-headers URL --https-block URL_TEMPLATE [--https-broadcast URL]
  olivine setup unlock [--directory ABS]
  olivine setup set-payment-mode --directory ABS --mode owner-approval|yolo --expected-policy-revision N --request-key HEX [--acknowledge-wallet-wide-spending yes]
  olivine setup connect [--directory ABS] [--client NAME] [--scope receive|payments] [--payment-mode owner-approval|yolo]
  olivine setup connect --directory ABS --client NAME --scope receive --stdio-unlock-fifo ABS --https-tip URL --https-headers URL --https-block URL_TEMPLATE
  olivine setup connect --directory ABS --client NAME --scope payments --payment-mode yolo --stdio-unlock-fifo ABS --https-tip URL --https-headers URL --https-block URL_TEMPLATE --https-broadcast URL
  olivine setup launcher [--directory ABS] --client NAME [--format json]
  olivine setup launcher --directory ABS --client NAME --stdio-unlock-fifo ABS --discover-peers
  olivine setup launcher --directory ABS --client NAME --stdio-unlock-fifo ABS --https-tip URL --https-headers URL --https-block URL_TEMPLATE [--https-broadcast URL]
  olivine setup mcp [--directory ABS] [--client NAME]
  The socket-free MCP launcher accepts --follow-receipts to display incoming payments on stderr.
  olivine setup revoke [--directory ABS] [--client NAME]
  olivine setup revoke --directory ABS --client NAME --stdio-unlock-fifo ABS --https-tip URL --https-headers URL --https-block URL_TEMPLATE [--https-broadcast URL]
  Mainnet HTTPS is receive-only unless --https-broadcast selects a permitted relay. Chipnet HTTPS requires --https-broadcast.
  For binary headers, replace --https-headers URL with --https-binary-headers HTTPS_ORIGIN.
  olivine setup stop [--directory ABS]
  olivine setup recover-endpoints [--directory ABS]
  olivine setup receipts [--directory ABS] [--follow] [--receive-operation-id ID]
  olivine setup receipt-client --directory ABS --state ABS --wallet-id ID --account-id ID --receive-operation-id ID [--client NAME] [--new] [--once]
  olivine setup payments [--directory ABS] [--cursor CURSOR]
  olivine setup payment [--directory ABS] --operation-id ID
  olivine setup owner-review [--directory ABS] --operation-id ID
  olivine setup owner-review [--directory ABS] --grant-client NAME
  olivine setup owner-review [--directory ABS] --revoke-client NAME
  olivine setup approve-payment [--directory ABS] --operation-id ID --preview-digest HEX --request-key HEX
  olivine setup reject-payment [--directory ABS] --operation-id ID --preview-digest HEX --request-key HEX
  olivine setup export-recovery [--directory ABS] --filename NAME
  olivine setup backup-words [--directory ABS]
  olivine setup restore-words --directory NEW_ABS --profile mainnet|chipnet [--account-path M] [--seed-passphrase] [--expected-first-receive ADDRESS] [--passphrase-stdin]
  olivine setup restore-saved-words --directory NEW_ABS --pairing-directory ABS --backup-directory ABS --invitation HEX
  olivine setup pair-wallet-offer --directory ABS --pairing-directory ABS --owner-code-key ABS --outbox ABS --operation-id ID --receive-end N --change-end N
  olivine setup pair-wallet-accept --directory NEW_ABS --pairing-directory ABS --inbox ABS --expected-first-receive ADDRESS --ack-directory ABS
  olivine setup pair-wallet-verify --pairing-directory ABS --outbox ABS --acknowledgment ABS
  olivine setup monitor-offer --directory ABS --pairing-directory ABS --outbox ABS --installation NAME --operation-id ID --receive-end N --change-end N [--client NAME [--review-preference ask|default]]
  olivine setup monitor-receipt --directory ABS --pairing-directory ABS --offer ABS_FILE --outbox ABS --operation-id ID
  olivine setup enable-monitor-delivery --directory ABS --pairing-directory ABS --offer ABS_FILE --client NAME
  olivine setup monitor-recovery-enrollment --directory ABS --pairing-directory ABS --outbox ABS --installation NAME --client NAME --operation-id ID --receive-end N --change-end N [--approved-plan SHA256 [--wait-for-proof-seconds N]] --stdio-unlock-fifo ABS (--peer IP:PORT | --https-tip ABS_URL ... | --receive-directory ABS)
  olivine setup monitor-review --directory ABS --client NAME --expected-connection HEX --review-preference ask|default|unavailable
  olivine setup prove-recovery-words --directory ABS --pairing-directory ABS --invitation HEX --signed-request HEX [--account-path PATH] [--seed-passphrase] [--passphrase-stdin]
  olivine setup issue-recovery-words --directory ABS --pairing-directory ABS --wallet-id ID --recovery-generation ID --account-id ID --operation-id ID --child-index N
  olivine setup funding-address --directory ABS --client NAME [--stdio-unlock-fifo ABS [--peer IP:PORT]]
  olivine setup funding-address --directory ABS --client NAME --stdio-unlock-fifo ABS --https-tip URL --https-headers URL --https-block URL_TEMPLATE --https-broadcast URL
  olivine setup funding-readiness --directory ABS --profile mainnet|chipnet --client NAME --pairing-directory ABS --operation-id ID [--retain-evidence yes]
  For a socket-free Mainnet funding-readiness check, add the original --stdio-unlock-fifo and native peer or payment-capable HTTPS options.
  olivine setup issue-backup-handoff --directory ABS --pairing-directory ABS --outbox ABS --wallet-id ID --recovery-generation ID --account-id ID --operation-id ID --child-index N (--owner-code-key ABS | --recovery-package ABS)
  olivine setup restore --directory NEW_ABS --profile mainnet|chipnet --recovery-package PATH
  olivine setup recovery-sweep --directory ABS --peer IP:PORT (--destination ABS | --approve DIGEST | --operation-id ID) [--passphrase-stdin] [--format json]
  olivine setup seal-recovery [--directory ABS] --output ABS_FILE
  olivine setup resume-sealed-recovery [--directory ABS] --output ABS_FILE
  olivine setup restore-checkpoint --directory NEW_ABS --profile mainnet|chipnet --package ABS_FILE --point HEX
  olivine setup activate-recovery [--directory ABS] --point HEX --confirm-exclusive yes

On macOS, omitted --directory selects the existing catalog or defaults to
~/Library/Application Support/Olivine/Private/wallets/default.
Use setup paths to display locations without creating files. Use --directory for another
wallet or an existing custom layout; restore always requires an explicit fresh destination.
Init creates only the private live-state parents it needs. Documents/Olivine is for explicitly
saved encrypted checkpoints, exports and reports; it is never the default live wallet.
On Linux, specify --directory under an existing local parent. Keep live state outside cloud sync.
Initialize a fresh private directory or select an existing setup of the same profile.
Fresh init and unlock read the vault passphrase through a protected FIFO on stdin.
Start runs a locked local authority without keeping a Terminal window open.
Onboard creates or unlocks the wallet and shows how to connect a local MCP host for wallet reads
and receive requests. Linux supports private Terminal entry. On macOS, use protected FIFO
input or open Olivine.app.
Prepare returns the next setup action as JSON for automated use.
Authorize accepts protected FIFO input with --passphrase-stdin. Linux can also prompt privately
in Terminal. For authorize and onboard, send a raw vault passphrase for an existing wallet or
two matching length-prefixed passphrases for a fresh wallet. With protected input, fresh onboard
requires an explicit network choice.
Dedicated provisions a fresh autonomous wallet for one named local payment client and
uses protected FIFO input when the wallet needs a vault passphrase.
With an explicit stdio unlock FIFO and Chipnet receive directory, the returned launcher
owns a receive-only authority. With the unlock FIFO and a numeric BCH peer, it uses
the native BCH peer and returns the executable and arguments for STDIO. Closing stdin
shuts down the launcher-owned authority.
Use --discover-peers for a new Mainnet stdio wallet only when the host permits DNS
and public BCH connections on TCP port 8333. It retains the selected numeric peer.
Serve runs the authority locked in the foreground for explicit owner operation.
Receive directory serves verified confirmed Chipnet receipts with no spending.
The HTTPS options select tip, header lookup and raw block services explicitly.
Only Chipnet HTTPS uses a relay service.
In the raw block URL template put {hash} in the path for a display-order block hash.
Connect defaults to wallet reads and receive requests. The payments scope also permits
preparation, submission requests and cancellation under the wallet's current payment mode.
New payment grants expect Owner Approval unless you specify --payment-mode yolo.
Use a dedicated wallet per Yolo agent. Enabling Yolo Mode requires acknowledgment:
every payment grant on that wallet can spend its full eligible BCH, including later
receipts, without per-payment approval. Run status for the current policy revision.
Use payments to find retained approvals and liabilities, then payment to inspect the exact preview.
Receipt-client saves confirmed BCH fulfillment intents and the matching MCP resume position.
Use --new for a genuinely new receiving workflow and --once to process available pages and exit.
Owner-review opens a short-lived local browser page for a payment decision, spending grant,
or revocation. A trusted local launcher can request the private URL with --print-url yes.
The default client name is mcp. Revoke retires its grant while preserving wallet data.
Launcher with --format json prints the direct STDIO command and arguments.
Without this option it prints a legacy launcher path, except for a socket-free peer,
which always uses JSON. It does not unlock the wallet or change the grant or payment mode.
Use a private unlock FIFO with an explicit BCH peer or HTTPS route for socket-free STDIO.
Stop its authority before connecting, inspecting or revoking a named client over that route.
For a socket-free payment client, deliberately select both --scope payments and
--payment-mode yolo. The wallet must already be in Yolo Mode.
Stop and wait for the authority to exit before sealing. Sealing retires the source.
Seal uses protected restore input with the current vault phrase and a recovery phrase.
Resume uses only the recovery phrase. Restore-checkpoint uses it and a new vault phrase.
Restore accepts the backup recovery code and new vault passphrase as two length-prefixed
fields on a protected FIFO. Linux also supports a private Terminal prompt.
For socket-free export, use --stdio-unlock-fifo with the same --peer or Chipnet HTTPS
options as the saved launcher. Stop that launcher first. Export reads the separate
recovery phrase on protected FIFO stdin. Handoff issuance reads the saved receive operation
and prints only its invitation. It also supports a socket-free receive-directory launcher.
Activate only after confirming all other writers are fenced and none advanced past the point.
On macOS, open the selected wallet in Olivine.app to view its recovery words.
On Linux, stop the selected wallet before using setup backup-words in the owner Terminal.
Restore-words accepts checksum-valid 12, 15, 18, 21
or 24 words and creates a restricted wallet. New wallets default to 24 words and an
empty BIP39 seed passphrase. The default account paths are m/44'/145'/0' (Mainnet)
and m/44'/1'/0' (Chipnet). Use --account-path for an absolute BIP32 account path.
On an owner-controlled device, restore-words and prove-recovery-words accept
--passphrase-stdin with protected FIFO input containing the words and local vault
passphrase in the same two-field format as restore.
With --seed-passphrase, restore-words and prove-recovery-words take words, BIP39
seed passphrase and vault passphrase by FIFO. Linux also supports a private Terminal prompt. Init with
--seed-passphrase takes vault passphrase, seed passphrase and seed confirmation by
FIFO. The seed passphrase uses UTF-8. Each field starts with a u16 little-endian
byte length and the last field ends at EOF. Use separate vault and seed passphrases.
Restore-saved-words uses the protected two-field input with the saved backup
recovery code and a new local vault passphrase. It returns only the words proof.
";
const USAGE: &str = "Invalid setup arguments. Use olivine setup --help.";
const AUTHORITY_UNAVAILABLE: &str = "Owner authority is unavailable. Check setup status for the selected wallet. If startup refuses stale endpoints, confirm the authority stopped before running setup recover-endpoints.";
const AUTHORITY_OFFLINE: &str = "Wallet authority is offline. Run setup start or use setup serve in the foreground. Use the intended peer if configured, then unlock. If this source was retired, use the checkpoint recovery procedure.";

type Result<T> = std::result::Result<T, &'static str>;

enum Invocation {
    Help,
    Paths,
    DesktopWallet(Option<OsString>, everyday::Mode),
    #[cfg(target_os = "macos")]
    ProtectedPresentationCheck,
    PairWallet(pairing::Action),
    Monitor(monitor_offer::Action),
    MonitorDelivery(monitor_offer::Delivery),
    MonitorRecovery(monitor_recovery::Enrollment),
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    AgentEnrollment(String, OsString, Option<[u8; 16]>, Option<PathBuf>),
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    LocalEnrollment(agent_enrollment::local::Action, PathBuf),
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    ProtectedInstallation(agent_enrollment::selector::Action, PathBuf),
    Install(InstallAction, PathBuf, [u8; 32], Option<PathBuf>),
    At(Option<OsString>, Action),
}

enum InstallAction {
    Install { text: bool },
    Uninstall,
}

enum Action {
    Init(Profile, SeedSetup),
    Restore(Profile, PathBuf),
    RestoreWords(Profile, bool, SeedSetup, Option<[u8; 20]>),
    RestoreSavedWords(recovery::WordsFromBackup),
    RecoverySweep(recovery_sweep::Options),
    BackupWords,
    ProveRecoveryWords(recovery::WordsProof, bool),
    RestoreCheckpoint(Profile, PathBuf, [u8; 32]),
    SealCheckpoint(PathBuf),
    ResumeCheckpoint(PathBuf),
    ActivateCheckpoint([u8; 32]),
    Serve(SocketAddr),
    ServeDirectory(PathBuf),
    ServeHttps(ChainSource, Option<Endpoint>),
    AuthorityServe(SocketAddr),
    AuthorityProbe,
    Start(Option<SocketAddr>),
    Onboard(String, first_run::OnboardRoute, bool),
    Prepare(String),
    Authorize(Option<PathBuf>, bool),
    Dedicated(dedicated::Options),
    CorroborateTip(peer_witness::Options),
    Unlock,
    Stop,
    RecoverEndpoints,
    Status(String, Option<embedded::Options>),
    Connect(
        String,
        Option<connection::Scope>,
        Option<Policy>,
        Option<embedded::Options>,
    ),
    Launcher(String, Option<embedded::Options>, bool),
    DiscoveredLauncher(String, PathBuf),
    SetPaymentMode(mode::Change),
    Revoke(String, Option<embedded::Options>),
    Mcp(String, Option<[u8; 32]>, Option<embedded::Options>, bool),
    Payment([u8; 16]),
    Payments(Option<String>),
    OwnerReview(owner_browser::Action, bool),
    Receipts {
        follow: bool,
        receive_operation_id: Option<[u8; 16]>,
    },
    ReceiptClient(receipt_client::Options),
    DecidePayment(payment::Decision, [u8; 16], [u8; 32], [u8; 32]),
    ExportRecovery(String, Option<embedded::Options>),
    IssueRecoveryWords(Box<recovery::HandoffReceive>, Option<embedded::Options>),
    IssueBackupHandoff(Box<recovery::Handoff>, Option<embedded::Options>),
    FundingReadiness(Box<funding::Options>),
    FundingAddress(funding::AddressOptions),
}

impl Action {
    fn needs_unix_socket_path(&self) -> bool {
        match self {
            Self::Init(..)
            | Self::Restore(..)
            | Self::RestoreWords(..)
            | Self::RestoreSavedWords(_)
            | Self::RecoverySweep(_)
            | Self::BackupWords
            | Self::ProveRecoveryWords(..)
            | Self::RestoreCheckpoint(..)
            | Self::SealCheckpoint(_)
            | Self::ResumeCheckpoint(_)
            | Self::DiscoveredLauncher(..)
            | Self::CorroborateTip(_) => false,
            Self::Dedicated(options) => {
                options.embedded.is_none() && options.discovery_fifo.is_none()
            }
            Self::Status(_, source)
            | Self::Connect(_, _, _, source)
            | Self::Launcher(_, source, _)
            | Self::Revoke(_, source)
            | Self::ExportRecovery(_, source)
            | Self::IssueRecoveryWords(_, source)
            | Self::IssueBackupHandoff(_, source)
            | Self::Mcp(_, _, source, _) => source.is_none(),
            Self::ReceiptClient(options) => !options.uses_embedded_authority(),
            Self::FundingReadiness(options) => options.embedded.is_none(),
            Self::FundingAddress(options) => !options.uses_embedded_authority(),
            Self::ActivateCheckpoint(_)
            | Self::Serve(_)
            | Self::ServeDirectory(_)
            | Self::ServeHttps(..)
            | Self::AuthorityServe(_)
            | Self::AuthorityProbe
            | Self::Start(_)
            | Self::Onboard(..)
            | Self::Prepare(_)
            | Self::Authorize(..)
            | Self::Unlock
            | Self::Stop
            | Self::RecoverEndpoints
            | Self::SetPaymentMode(_)
            | Self::Payment(_)
            | Self::Payments(_)
            | Self::OwnerReview(..)
            | Self::Receipts { .. }
            | Self::DecidePayment(..) => true,
        }
    }
}

fn take_https_routes(options: &mut Flags) -> Result<(ChainSource, Option<Endpoint>)> {
    let binary = options.has("--https-binary-headers");
    if binary && options.has("--https-headers") {
        return Err("Choose one HTTPS header source.");
    }
    let mut take_url = |flag: &str| {
        options
            .take(flag)
            .and_then(|value| value.into_string().ok())
            .ok_or(USAGE)
    };
    let tip = take_url("--https-tip")?;
    let headers = take_url(if binary {
        "--https-binary-headers"
    } else {
        "--https-headers"
    })?;
    let block = take_url("--https-block")?;
    let source = if binary {
        ChainSource::new_binary(&tip, &headers, &block)
    } else {
        ChainSource::new(&tip, &headers, &block)
    }
    .map_err(|_| "Choose valid HTTPS routes for the BCH tip, headers and raw blocks.")?;
    let broadcast = options.parse_optional("--https-broadcast", |value| {
        value
            .to_str()
            .and_then(|url| Endpoint::parse(url).ok())
            .ok_or("Choose a valid HTTPS route for BCH broadcast.")
    })?;
    Ok((source, broadcast))
}

fn check_https_profile(profile: Profile, broadcast: bool) -> Result<()> {
    if profile == Profile::Chipnet && !broadcast {
        return Err("Chipnet HTTPS requires --https-broadcast.");
    }
    Ok(())
}

#[derive(Default)]
struct Flags(BTreeMap<OsString, OsString>);

impl Flags {
    fn insert(&mut self, flag: OsString, value: OsString) -> Result<()> {
        if self.0.insert(flag, value).is_some() {
            return Err(USAGE);
        }
        Ok(())
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn names(&self) -> impl Iterator<Item = &OsStr> {
        self.0.keys().map(OsString::as_os_str)
    }

    fn take(&mut self, flag: &str) -> Option<OsString> {
        self.0.remove(OsStr::new(flag))
    }

    fn has(&self, flag: &str) -> bool {
        self.0.contains_key(OsStr::new(flag))
    }

    fn required(&mut self, flag: &str) -> Result<OsString> {
        self.take(flag).ok_or(USAGE)
    }

    fn parse_optional<T>(
        &mut self,
        flag: &str,
        parse: impl FnOnce(OsString) -> Result<T>,
    ) -> Result<Option<T>> {
        self.take(flag).map(parse).transpose()
    }
}

struct SeedSetup {
    path: Option<AccountPath>,
    passphrase: bool,
}

impl SeedSetup {
    fn take(flags: &mut Flags) -> Result<Self> {
        let path = flags.parse_optional("--account-path", |value| {
            value
                .to_str()
                .and_then(|path| path.parse().ok())
                .ok_or("Use a valid absolute BIP32 account path such as m/44'/145'/0'.")
        })?;
        let passphrase = flags.take("--seed-passphrase").is_some();
        Ok(Self { path, passphrase })
    }

    fn is_advanced(&self) -> bool {
        self.path.is_some() || self.passphrase
    }

    fn path_for(&self, profile: Profile) -> AccountPath {
        self.path
            .clone()
            .unwrap_or_else(|| AccountPath::for_network(profile == Profile::Chipnet))
    }

    fn input<'a>(&self, seed_passphrase: &'a [u8]) -> Result<MnemonicOptions<'a>> {
        Ok(MnemonicOptions {
            seed_passphrase: std::str::from_utf8(seed_passphrase).map_err(
                |_| "The BIP39 seed passphrase must be valid UTF-8. No wallet was created.",
            )?,
            account_path: self.path.clone(),
        })
    }
}

fn parse(mut args: impl Iterator<Item = OsString>) -> Result<Invocation> {
    let Some(action) = args.next() else {
        return Ok(Invocation::Help);
    };
    if matches!(action.to_str(), Some("--help" | "-h")) && args.next().is_none() {
        return Ok(Invocation::Help);
    }
    let mut options = Flags::default();
    let mut follow = false;
    while let Some(flag) = args.next() {
        if (action == "receipts" && flag == "--follow")
            || (action == "mcp" && flag == "--follow-receipts")
        {
            if follow {
                return Err(USAGE);
            }
            follow = true;
            continue;
        }
        if (action == "receipt-client" && matches!(flag.to_str(), Some("--new" | "--once")))
            || (matches!(action.to_str(), Some("dedicated" | "onboard" | "launcher"))
                && flag == "--discover-peers")
            || (action == "onboard" && flag == "--offline")
            || (action == "wallet"
                && matches!(
                    flag.to_str(),
                    Some("--print-url" | "--app-session" | "--recovery-session")
                ))
            || (matches!(
                action.to_str(),
                Some("init" | "restore-words" | "prove-recovery-words")
            ) && flag == "--seed-passphrase")
            || (matches!(
                action.to_str(),
                Some(
                    "onboard"
                        | "authorize"
                        | "restore-words"
                        | "prove-recovery-words"
                        | "recovery-sweep"
                )
            ) && flag == "--passphrase-stdin")
        {
            options.insert(flag, OsString::new())?;
            continue;
        }
        let value = args.next().ok_or(USAGE)?;
        options.insert(flag, value)?;
    }
    if action == "paths" && options.is_empty() {
        return Ok(Invocation::Paths);
    }
    #[cfg(target_os = "macos")]
    if action == "protected-presentation-check" && options.is_empty() {
        return Ok(Invocation::ProtectedPresentationCheck);
    }
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    if let Some(action) = agent_enrollment::selector::Action::parse(&action) {
        let directory = PathBuf::from(options.required("--directory")?);
        if !options.is_empty() {
            return Err(USAGE);
        }
        return Ok(Invocation::ProtectedInstallation(action, directory));
    }
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    if let Some(action) = action.to_str()
        && let Some(action) = agent_enrollment::local::Action::parse(action, &mut options)?
    {
        let directory = PathBuf::from(options.required("--directory")?);
        if !options.is_empty() {
            return Err(USAGE);
        }
        return Ok(Invocation::LocalEnrollment(action, directory));
    }
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    if matches!(
        action.to_str(),
        Some(
            "agent-enrollment-request"
                | "agent-enrollment-activate"
                | "agent-enrollment-resume"
                | "agent-enrollment-mcp"
                | "agent-enrollment-serve"
                | "agent-enrollment-open-writer"
                | "agent-enrollment-funding"
                | "agent-enrollment-review"
                | "agent-enrollment-report"
        )
    ) {
        let directory = options.required("--directory")?;
        let operation = if action == "agent-enrollment-report" {
            options.parse_optional("--operation-id", payment::operation_id)?
        } else {
            None
        };
        let access_socket = options
            .take("--access-socket")
            .map(|path| checkpoint::absolute_file(Some(path)))
            .transpose()?;
        if !options.is_empty() {
            return Err(USAGE);
        }
        return Ok(Invocation::AgentEnrollment(
            action.into_string().map_err(|_| USAGE)?,
            directory,
            operation,
            access_socket,
        ));
    }
    if action == "wallet" {
        let directory = options.take("--directory");
        let flags = (
            options.take("--print-url").is_some(),
            options.take("--app-session").is_some(),
            options.take("--recovery-session").is_some(),
        );
        if !options.is_empty() {
            return Err(USAGE);
        }
        let mode = match flags {
            (true, false, false) => everyday::Mode::PrintUrl,
            #[cfg(target_os = "macos")]
            (false, true, false) => everyday::Mode::AppSession,
            #[cfg(target_os = "macos")]
            (false, false, true) if directory.is_some() => everyday::Mode::RecoverySession,
            (false, false, false) => {
                return Err(if cfg!(target_os = "macos") {
                    "Open Olivine.app, or run 'olivine setup wallet --print-url' for a local browser session."
                } else {
                    "Run 'olivine setup wallet --directory ABS --print-url' for a local browser session."
                });
            }
            _ => return Err(USAGE),
        };
        return Ok(Invocation::DesktopWallet(directory, mode));
    }
    if let Some(action @ ("pair-wallet-offer" | "pair-wallet-accept" | "pair-wallet-verify")) =
        action.to_str()
    {
        return pairing::Action::parse(action, options).map(Invocation::PairWallet);
    }
    if let Some(action @ ("monitor-offer" | "monitor-receipt")) = action.to_str() {
        return monitor_offer::Action::parse(action, options).map(Invocation::Monitor);
    }
    if let Some(action @ ("enable-monitor-delivery" | "monitor-review")) = action.to_str() {
        return monitor_offer::Delivery::parse(action, options).map(Invocation::MonitorDelivery);
    }
    if action == "monitor-recovery-enrollment" {
        return monitor_recovery::Enrollment::parse(options).map(Invocation::MonitorRecovery);
    }
    if matches!(action.to_str(), Some("install" | "uninstall")) {
        let archive = checkpoint::absolute_file(options.take("--archive"))?;
        let digest = options
            .take("--sha256")
            .as_deref()
            .and_then(|value| value.to_str())
            .and_then(|value| crate::wallet_state::unhex::<32>(value).ok())
            .ok_or("Supply the archive's trusted SHA-256 as 64 lowercase hexadecimal digits.")?;
        let destination = options.take("--destination").map(PathBuf::from);
        let operation = if action == "install" {
            let text = match options.take("--format").as_deref() {
                None => false,
                Some(format) if format == "text" => true,
                Some(_) => return Err(USAGE),
            };
            InstallAction::Install { text }
        } else {
            InstallAction::Uninstall
        };
        if !options.is_empty() {
            return Err(USAGE);
        }
        return Ok(Invocation::Install(operation, archive, digest, destination));
    }
    let directory = options.take("--directory");
    let action = match action.to_str() {
        Some("recovery-sweep") if directory.is_some() => {
            Action::RecoverySweep(recovery_sweep::Options::take(&mut options)?)
        }
        Some("corroborate-tip") if directory.is_some() => {
            Action::CorroborateTip(peer_witness::Options::take(&mut options)?)
        }
        Some(
            action @ ("init" | "restore" | "restore-words" | "restore-checkpoint" | "dedicated"),
        ) => {
            let profile = match options
                .take("--profile")
                .as_deref()
                .and_then(|s| s.to_str())
            {
                Some("mainnet") => Profile::Mainnet,
                Some("chipnet") => Profile::Chipnet,
                _ => return Err(USAGE),
            };
            if action == "dedicated" {
                if directory.is_none() {
                    return Err("Choose an explicit directory for the dedicated wallet.");
                }
                let client = options
                    .take("--client")
                    .and_then(|name| name.into_string().ok())
                    .ok_or("Choose an explicit client for the dedicated wallet.")?;
                CredentialName::new(client.clone()).map_err(|_| "Choose a client name of 1–64 ASCII letters, digits, periods, underscores or hyphens that starts with a letter or digit.")?;
                let retry_peer = options
                    .parse_optional("--retry-discovered-peer", |value| parse_peer(&value))?;
                let (embedded, discovery_fifo) = if options.take("--discover-peers").is_some() {
                    const DISCOVERY_USAGE: &str = "Use --discover-peers with a dedicated Mainnet wallet and --stdio-unlock-fifo. Choose only one chain source.";
                    if profile != Profile::Mainnet
                        || options.names().any(|flag| {
                            flag == "--peer"
                                || flag == "--receive-directory"
                                || flag
                                    .to_str()
                                    .is_some_and(|flag| flag.starts_with("--https-"))
                        })
                    {
                        return Err(DISCOVERY_USAGE);
                    }
                    let fifo = checkpoint::absolute_file(options.take("--stdio-unlock-fifo"))
                        .map_err(|_| DISCOVERY_USAGE)?;
                    (None, Some(fifo))
                } else {
                    (embedded::Options::take(&mut options)?, None)
                };
                let peer = options.parse_optional("--peer", |value| parse_peer(&value))?;
                if retry_peer.is_some() && (discovery_fifo.is_none() || options.has("--scan-start"))
                {
                    return Err(
                        "Use --retry-discovered-peer only with --discover-peers on an existing wallet. Keep its original scan start.",
                    );
                }
                if let Some(embedded) = &embedded {
                    if peer.is_some() {
                        return Err("Use one chain source for embedded stdio.");
                    }
                    embedded.check_profile(profile)?;
                }
                let fast_start = match options.take("--scan-start").as_deref() {
                    None => false,
                    Some(value)
                        if value == "current"
                            && (discovery_fifo.is_some()
                                || embedded.as_ref().is_some_and(|settings| {
                                    matches!(
                                        settings.source,
                                        embedded::Source::Peer(_) | embedded::Source::Https(..)
                                    )
                                })) =>
                    {
                        true
                    }
                    Some(_) => {
                        return Err(
                            "Use --scan-start current with a dedicated stdio wallet and a native BCH peer or live HTTPS route.",
                        );
                    }
                };
                Action::Dedicated(dedicated::Options {
                    profile,
                    client,
                    peer,
                    embedded,
                    discovery_fifo,
                    retry_peer,
                    fast_start,
                })
            } else if action == "restore-checkpoint" {
                let package = checkpoint::absolute_file(options.take("--package"))?;
                let point = checkpoint::point(options.take("--point"))?;
                Action::RestoreCheckpoint(profile, package, point)
            } else if action == "restore" {
                let package = options
                    .take("--recovery-package")
                    .filter(|path| !path.is_empty())
                    .ok_or(USAGE)?;
                Action::Restore(profile, package.into())
            } else if action == "restore-words" {
                let protected_stdin = options.take("--passphrase-stdin").is_some();
                let seed = SeedSetup::take(&mut options)?;
                let expected = options.parse_optional("--expected-first-receive", |value| {
                    value
                        .to_str()
                        .and_then(|address| {
                            cashaddr::decode(crate::wallet_state::address_network(profile), address)
                                .ok()
                        })
                        .ok_or("Use the full first receive CashAddr for the selected network.")
                })?;
                Action::RestoreWords(profile, protected_stdin, seed, expected)
            } else {
                Action::Init(profile, SeedSetup::take(&mut options)?)
            }
        }
        Some("backup-words") => Action::BackupWords,
        Some("restore-saved-words") => {
            Action::RestoreSavedWords(recovery::WordsFromBackup::take(&mut options)?)
        }
        Some("prove-recovery-words") if directory.is_some() => {
            let protected_stdin = options.take("--passphrase-stdin").is_some();
            Action::ProveRecoveryWords(recovery::WordsProof::take(&mut options)?, protected_stdin)
        }
        Some("serve") if options.has("--receive-directory") => {
            let path = PathBuf::from(options.required("--receive-directory")?);
            if !path.is_absolute() {
                return Err("Choose an absolute directory for confirmed Chipnet blocks.");
            }
            Action::ServeDirectory(path)
        }
        Some("serve") if options.has("--https-tip") => {
            let (source, broadcast) = take_https_routes(&mut options)?;
            Action::ServeHttps(source, broadcast)
        }
        Some(action @ ("serve" | "start" | "__authority-serve")) => {
            let peer: Option<SocketAddr> = options.parse_optional("--peer", |value| {
                value
                    .to_str()
                    .and_then(|s| s.parse().ok())
                    .ok_or("Choose a numeric peer IP and port.")
            })?;
            if peer.is_some_and(|peer| peer.port() == 0 && !peer.ip().is_loopback()) {
                return Err("Port zero is reserved for an explicit loopback rehearsal target.");
            }
            match action {
                "start" => Action::Start(peer),
                "__authority-serve" if directory.is_some() => Action::AuthorityServe(
                    peer.ok_or("Choose a numeric peer IP and port for setup serve.")?,
                ),
                "__authority-serve" => return Err(USAGE),
                _ => {
                    Action::Serve(peer.ok_or("Choose a numeric peer IP and port for setup serve.")?)
                }
            }
        }
        Some("__authority-probe") if directory.is_some() => Action::AuthorityProbe,
        Some("authorize") => Action::Authorize(
            options.parse_optional("--expected-directory", |value| {
                checkpoint::absolute_file(Some(value))
            })?,
            options.take("--passphrase-stdin").is_some(),
        ),
        Some("unlock") => Action::Unlock,
        Some("set-payment-mode") => {
            if directory.is_none() {
                return Err("Select the wallet explicitly with --directory ABS.");
            }
            let policy = mode::parse(options.take("--mode").as_deref())?;
            let acknowledgment = options.take("--acknowledge-wallet-wide-spending");
            match (policy, acknowledgment.as_deref()) {
                (Policy::Autonomous, Some(value)) if value == "yes" => {}
                (Policy::Autonomous, _) => return Err(mode::ACKNOWLEDGMENT_REQUIRED),
                (Policy::ApprovalRequired, None) => {}
                _ => return Err(USAGE),
            }
            let expected_revision =
                mode::revision(options.take("--expected-policy-revision").as_deref())?;
            let request_key = payment::request_key(options.required("--request-key")?)?;
            Action::SetPaymentMode(mode::Change {
                policy,
                expected_revision,
                request_key,
            })
        }
        Some("stop") => Action::Stop,
        Some("recover-endpoints") => Action::RecoverEndpoints,
        Some("payments") => Action::Payments(options.parse_optional("--cursor", payment::cursor)?),
        Some("owner-review") => {
            let review = if let Some(id) = options.take("--operation-id") {
                owner_browser::Action::Payment(payment::operation_id(id)?)
            } else {
                let (name, revoke) = if let Some(name) = options.take("--grant-client") {
                    (name, false)
                } else {
                    (options.required("--revoke-client")?, true)
                };
                let name = name.into_string().map_err(|_| USAGE)?;
                CredentialName::new(name.clone()).map_err(|_| USAGE)?;
                if revoke {
                    owner_browser::Action::Revoke(name)
                } else {
                    owner_browser::Action::Grant(name)
                }
            };
            let print_url = match options.take("--print-url").as_deref() {
                None => false,
                Some(value) if value == "yes" => true,
                _ => return Err(USAGE),
            };
            Action::OwnerReview(review, print_url)
        }
        Some("receipts") => Action::Receipts {
            follow,
            receive_operation_id: options
                .parse_optional("--receive-operation-id", receipts::receive_operation_id)?,
        },
        Some("receipt-client") if directory.is_some() => {
            Action::ReceiptClient(receipt_client::Options::take(&mut options)?)
        }
        Some(action @ ("seal-recovery" | "resume-sealed-recovery")) => {
            let path = checkpoint::absolute_file(options.take("--output"))?;
            if action == "seal-recovery" {
                Action::SealCheckpoint(path)
            } else {
                Action::ResumeCheckpoint(path)
            }
        }
        Some("activate-recovery") => {
            let point = checkpoint::point(options.take("--point"))?;
            if !options
                .take("--confirm-exclusive")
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
                .take("--filename")
                .and_then(|name| name.into_string().ok())
                .filter(|name| crate::wallet::valid_filename(name))
                .ok_or(
                    "Choose a new recovery package filename without a directory or separators.",
                )?;
            Action::ExportRecovery(filename, embedded::Options::take_live(&mut options)?)
        }
        Some("funding-address") if directory.is_some() => {
            Action::FundingAddress(funding::AddressOptions::take(&mut options)?)
        }
        Some("funding-readiness") if directory.is_some() => {
            Action::FundingReadiness(Box::new(funding::Options::take(&mut options)?))
        }
        Some(action @ ("issue-backup-handoff" | "issue-recovery-words")) => {
            if directory.is_none() {
                return Err("Choose the existing wallet with an explicit --directory.");
            }
            if action == "issue-recovery-words" {
                Action::IssueRecoveryWords(
                    Box::new(recovery::HandoffReceive::take(&mut options)?),
                    embedded::Options::take(&mut options)?,
                )
            } else {
                Action::IssueBackupHandoff(
                    Box::new(recovery::Handoff::take(&mut options)?),
                    embedded::Options::take(&mut options)?,
                )
            }
        }
        Some(action @ ("payment" | "approve-payment" | "reject-payment")) => {
            let operation = payment::operation_id(options.required("--operation-id")?)?;
            if action == "payment" {
                Action::Payment(operation)
            } else {
                let digest = payment::preview_digest(options.required("--preview-digest")?)?;
                let key = payment::request_key(options.required("--request-key")?)?;
                let decision = if action == "approve-payment" {
                    payment::Decision::Approve
                } else {
                    payment::Decision::Reject
                };
                Action::DecidePayment(decision, operation, digest, key)
            }
        }
        Some(
            action @ ("status" | "connect" | "launcher" | "revoke" | "mcp" | "prepare" | "onboard"),
        ) => {
            let client = options.take("--client");
            let explicit_client = client.is_some();
            let client = match client {
                Some(value) => value.into_string().map_err(|_| USAGE)?,
                None if action == "launcher" => {
                    return Err("Choose the enrolled client with --client NAME.");
                }
                None => connection::default_client(),
            };
            CredentialName::new(client.clone()).map_err(|_| "Choose a client name of 1–64 ASCII letters, digits, periods, underscores or hyphens that starts with a letter or digit.")?;
            match action {
                "onboard" => {
                    use first_run::OnboardRoute;
                    let discover = options.take("--discover-peers").is_some();
                    let offline = options.take("--offline").is_some();
                    let peer = options.take("--peer");
                    let route = match (discover, offline, peer) {
                        (true, false, None) => OnboardRoute::Discover,
                        (false, true, None) => OnboardRoute::Offline,
                        (false, false, Some(peer)) => OnboardRoute::Peer(parse_peer(&peer)?),
                        (false, false, None) => OnboardRoute::Saved,
                        _ => return Err("Choose one network option for setup onboard."),
                    };
                    Action::Onboard(client, route, options.take("--passphrase-stdin").is_some())
                }
                "prepare" => Action::Prepare(client),
                "status" | "revoke" => {
                    let embedded = embedded::Options::take_live(&mut options)?;
                    if embedded.is_some() && (directory.is_none() || !explicit_client) {
                        return Err("Choose the wallet directory and client explicitly.");
                    }
                    if action == "status" {
                        Action::Status(client, embedded)
                    } else {
                        Action::Revoke(client, embedded)
                    }
                }
                "launcher" => {
                    let json = match options.take("--format").as_deref() {
                        None => false,
                        Some(format) if format == "json" => true,
                        _ => return Err(USAGE),
                    };
                    if options.take("--discover-peers").is_some() {
                        let fifo = checkpoint::absolute_file(options.take("--stdio-unlock-fifo"))?;
                        if directory.is_none() {
                            return Err(
                                "Choose the original wallet directory for the discovery launcher.",
                            );
                        }
                        Action::DiscoveredLauncher(client, fifo)
                    } else {
                        let embedded = embedded::Options::take(&mut options)?;
                        if embedded.is_some() && directory.is_none() {
                            return Err(
                                "Choose an explicit wallet directory for the embedded launcher.",
                            );
                        }
                        Action::Launcher(client, embedded, json)
                    }
                }
                "connect" => {
                    let scope = match options.take("--scope").as_deref() {
                        None => None,
                        Some(value) if value == "receive" => Some(connection::Scope::Receive),
                        Some(value) if value == "payments" => Some(connection::Scope::Payments),
                        Some(_) => return Err("Choose receive or payments for the client scope."),
                    };
                    let expected_mode = options
                        .parse_optional("--payment-mode", |mode| mode::parse(Some(&mode)))?;
                    if expected_mode.is_some() && scope != Some(connection::Scope::Payments) {
                        return Err("Use --payment-mode only with --scope payments.");
                    }
                    let embedded = embedded::Options::take_live(&mut options)?;
                    if let Some(settings) = &embedded {
                        if directory.is_none() || !explicit_client {
                            return Err("Choose the wallet directory and client explicitly.");
                        }
                        if settings.is_receive_only_https() {
                            if scope != Some(connection::Scope::Receive) {
                                return Err(
                                    "For receive-only HTTPS access, select --scope receive.",
                                );
                            }
                        } else if scope != Some(connection::Scope::Payments)
                            || expected_mode != Some(Policy::Autonomous)
                        {
                            return Err(
                                "For socket-free payment access, select --scope payments --payment-mode yolo.",
                            );
                        }
                    }
                    Action::Connect(client, scope, expected_mode, embedded)
                }
                _ => {
                    let expected = options.parse_optional("--expected-connection", |value| {
                        crate::wallet_state::unhex(value.to_str().ok_or(USAGE)?).map_err(|_| USAGE)
                    })?;
                    let embedded = embedded::Options::take(&mut options)?;
                    if embedded.is_some() && (expected.is_none() || directory.is_none()) {
                        return Err("Use the generated embedded stdio launcher for this wallet.");
                    }
                    if follow && embedded.is_none() {
                        return Err(
                            "Use setup receipts --follow with a separate wallet authority.",
                        );
                    }
                    Action::Mcp(client, expected, embedded, follow)
                }
            }
        }
        _ => return Err(USAGE),
    };
    if !options.is_empty() {
        return Err(USAGE);
    }
    if directory.is_none()
        && matches!(
            action,
            Action::Restore(..)
                | Action::RestoreCheckpoint(..)
                | Action::RestoreWords(..)
                | Action::RestoreSavedWords(_)
        )
    {
        return Err(
            "Restore requires an explicit --directory NEW_ABS destination. Keep the existing wallet and choose a fresh path.",
        );
    }
    Ok(Invocation::At(directory, action))
}

fn parse_peer(value: &OsStr) -> Result<SocketAddr> {
    value
        .to_str()
        .and_then(|text| text.parse::<SocketAddr>().ok())
        .filter(|peer| peer.port() != 0)
        .ok_or("Choose a numeric peer IP and nonzero port.")
}

fn output(bytes: &[u8]) -> Result<()> {
    let mut stdout = io::stdout().lock();
    stdout
        .write_all(bytes)
        .and_then(|()| stdout.flush())
        .map_err(|_| "Could not write setup output. Check the setup before repeating an action.")
}

/// Run an explicit guided-setup CLI invocation.
/// Dispatch when a host starts the exact native command-only MCP entry.
pub fn run_launcher(invoked: &OsStr, with_arguments: bool) -> Option<ExitCode> {
    launcher::run(invoked, with_arguments)
}

pub fn run(args: impl Iterator<Item = OsString>) -> ExitCode {
    let args: Vec<_> = args.collect();
    #[cfg(target_os = "linux")]
    let terminal_supervisor = args
        .first()
        .is_some_and(|arg| arg == terminal_linux::SUPERVISOR);
    #[cfg(not(target_os = "linux"))]
    let terminal_supervisor = false;
    #[cfg(target_os = "linux")]
    let terminal_child = args
        .first()
        .is_some_and(|arg| arg == first_run::TERMINAL_CHILD);
    #[cfg(not(target_os = "linux"))]
    let terminal_child = false;
    let forwarded = &args[usize::from(terminal_child || terminal_supervisor)..];
    let invocation = match parse(forwarded.iter().cloned()) {
        Ok(invocation) => invocation,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::from(2);
        }
    };
    let terminal_action = matches!(
        &invocation,
        Invocation::At(
            _,
            Action::Onboard(_, _, false)
                | Action::Authorize(_, false)
                | Action::BackupWords
                | Action::ProveRecoveryWords(_, false)
                | Action::Restore(..)
                | Action::RestoreWords(_, false, ..)
        )
    ) || matches!(&invocation, Invocation::At(_, Action::RecoverySweep(options)) if options.uses_terminal());
    if (terminal_child || terminal_supervisor) && !terminal_action {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    }
    #[cfg(target_os = "linux")]
    if terminal_supervisor {
        return terminal_linux::supervise(forwarded);
    }
    let operation = match &invocation {
        Invocation::Install(InstallAction::Install { text: false }, ..) => {
            Some(("installRefused", "inspectInstallation"))
        }
        Invocation::Install(InstallAction::Uninstall, ..) => {
            Some(("uninstallRefused", "inspectInstallation"))
        }
        Invocation::At(_, Action::Prepare(_)) => Some(("prepareRefused", "inspectSetup")),
        Invocation::At(_, Action::Authorize(..)) => Some(("authorizationRefused", "inspectSetup")),
        Invocation::At(_, Action::Dedicated(_)) => Some(("dedicatedSetupRefused", "inspectSetup")),
        Invocation::At(_, Action::CorroborateTip(_)) => {
            Some(("tipCorroborationRefused", "inspectSetup"))
        }
        Invocation::At(_, Action::Start(_)) => Some(("startRefused", "inspectAuthority")),
        _ => None,
    };
    let result = if terminal_child {
        first_run::check_guarded_terminal()
            .and_then(|()| execute(invocation, first_run::TerminalInput::Guarded))
    } else {
        execute(invocation, first_run::TerminalInput::Unguarded(forwarded))
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            if let Some((code, next)) = operation {
                let (code, next) = match message {
                    _ if code == "tipCorroborationRefused" => peer_witness::refusal(message),
                    lifecycle::AUTHORITY_INCOMPATIBLE => {
                        ("authorityIncompatible", "reviewInstalledVersion")
                    }
                    lifecycle::START_PENDING | lifecycle::AUTHORITY_BUSY => {
                        ("authorityPending", "retryPrepare")
                    }
                    lifecycle::PROBE_FAILED => ("authorityUnverified", "inspectAuthority"),
                    _ => (code, next),
                };
                if first_run::blocked(code, next, message).is_err() {
                    eprintln!("{message}");
                }
            } else {
                eprintln!("{message}");
            }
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

fn execute(invocation: Invocation, terminal: first_run::TerminalInput<'_>) -> Result<()> {
    let (directory, action) = match invocation {
        Invocation::Help => return output(HELP.as_bytes()),
        Invocation::Paths => return show_paths(),
        Invocation::DesktopWallet(directory, mode) => {
            return everyday::open(directory, mode);
        }
        #[cfg(target_os = "macos")]
        Invocation::ProtectedPresentationCheck => {
            return agent_enrollment::owner::launch::presentation_check();
        }
        Invocation::PairWallet(action) => return action.run(),
        Invocation::Monitor(action) => return action.run(),
        Invocation::MonitorDelivery(action) => return action.run(),
        Invocation::MonitorRecovery(action) => return action.run(),
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        Invocation::AgentEnrollment(action, directory, operation, access_socket) => {
            return agent_enrollment::run(&action, directory, operation, access_socket);
        }
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        Invocation::LocalEnrollment(action, directory) => return action.run(directory),
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        Invocation::ProtectedInstallation(action, directory) => return action.run(&directory),
        Invocation::Install(InstallAction::Install { text }, archive, digest, destination) => {
            return install::install(&archive, digest, destination.as_deref(), text);
        }
        Invocation::Install(InstallAction::Uninstall, archive, digest, destination) => {
            return install::uninstall(&archive, digest, destination.as_deref());
        }
        Invocation::At(directory, action) => (directory, action),
    };
    let use_default = directory.is_none();
    let directory = match directory {
        Some(directory) => setup_path(&directory)?,
        None => MacLocations::current()?.default_directory()?,
    };
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    if !use_default && agent_enrollment::local::is_enrollment(&directory) {
        use agent_enrollment::local;
        return match action {
            Action::Mcp(name, expected, None, false) => local::serve(directory, &name, expected),
            Action::Launcher(name, None, _) => local::launcher(directory, &name),
            _ => Err("Use the local enrollment commands for this delegated wallet."),
        };
    }
    if action.needs_unix_socket_path() {
        layout::check_socket_path(&directory)?;
    }
    let action = match action {
        Action::Init(profile, seed) => return initialize(directory, profile, use_default, seed),
        Action::Restore(profile, package) => {
            return recovery::restore(directory, profile, package, terminal);
        }
        Action::RestoreWords(profile, protected_stdin, seed, expected) => {
            return recovery::restore_words(
                directory,
                profile,
                protected_stdin,
                terminal,
                seed,
                expected,
            );
        }
        Action::RestoreSavedWords(backup) => {
            return recovery::restore_saved_words(directory, backup);
        }
        Action::RestoreCheckpoint(profile, package, point) => {
            return checkpoint::restore(directory, profile, package, point);
        }
        Action::Onboard(name, route, protected_stdin) => {
            return first_run::onboard(
                directory,
                &name,
                use_default,
                terminal,
                route,
                protected_stdin,
            );
        }
        Action::Prepare(name) => return first_run::prepare(directory, &name, use_default),
        Action::Dedicated(options) => return dedicated::provision(directory, options),
        Action::Authorize(expected, protected_stdin) => {
            if expected.as_ref().is_some_and(|path| path != &directory) {
                return Err(
                    "The owner command resolved a different wallet directory. Return to the setup that requested owner input.",
                );
            }
            return first_run::authorize(directory, use_default, terminal, protected_stdin);
        }
        action => action,
    };
    let mut layout = Layout::open(directory)?;
    match action {
        Action::Init(..)
        | Action::Restore(..)
        | Action::RestoreWords(..)
        | Action::RestoreSavedWords(_)
        | Action::RestoreCheckpoint(..)
        | Action::Onboard(..)
        | Action::Prepare(_)
        | Action::Dedicated(_)
        | Action::Authorize(..) => {
            unreachable!("creator handled before opening the layout")
        }
        Action::BackupWords => recovery::backup_words(&layout, terminal),
        Action::RecoverySweep(options) => recovery_sweep::run(&layout, options, terminal),
        Action::ProveRecoveryWords(proof, protected_stdin) => {
            recovery::prove_words(&layout, &proof, protected_stdin, terminal)
        }
        Action::CorroborateTip(options) => peer_witness::corroborate(&layout, options),
        Action::Serve(peer) => serve(open_authority(&layout, peer)?),
        Action::ServeDirectory(path) => {
            if layout.profile != Profile::Chipnet || !path.is_dir() {
                return Err("Use an existing receive directory with a Chipnet wallet.");
            }
            let config = authority_config(&layout, first_run::OFFLINE)?;
            let runtime = Runtime::open_receive_directory(config, path)
                .map_err(|_| checkpoint::startup_error(&layout))?;
            serve(runtime)
        }
        Action::ServeHttps(source, broadcast) => {
            check_https_profile(layout.profile, broadcast.is_some())?;
            let config = authority_config(&layout, first_run::OFFLINE)?;
            let runtime = Runtime::open_https(config, source, broadcast)
                .map_err(|_| checkpoint::startup_error(&layout))?;
            serve(runtime)
        }
        Action::AuthorityServe(peer) => lifecycle::serve(&layout, peer),
        Action::AuthorityProbe => lifecycle::probe(&layout),
        Action::Start(peer) => first_run::start(&layout, peer),
        Action::Unlock => unlock(&layout),
        Action::Stop => stop(&layout),
        Action::RecoverEndpoints => recover_endpoints(&layout),
        Action::Connect(name, scope, expected_mode, embedded) => {
            connection::connect(&mut layout, &name, scope, expected_mode, embedded.as_ref())
        }
        Action::Launcher(name, embedded, json) => {
            connection::show_host_launcher(&layout, &name, embedded.as_ref(), json)
        }
        Action::DiscoveredLauncher(name, fifo) => {
            dedicated::show_discovered_launcher(&mut layout, &name, fifo)
        }
        Action::SetPaymentMode(change) => mode::set(&layout, change),
        Action::Revoke(name, embedded) => {
            embedded::with_owner(&mut layout, embedded.as_ref(), |layout| {
                connection::revoke(layout, &name)
            })
        }
        Action::Mcp(name, expected, embedded, follow) => {
            connection::serve_stdio(&mut layout, &name, expected, embedded.as_ref(), follow)
        }
        Action::Payment(operation) => payment::show(&layout, operation),
        Action::Payments(cursor) => payment::list(&layout, cursor),
        Action::OwnerReview(action, print_url) => owner_browser::open(&layout, action, print_url),
        Action::Receipts {
            follow,
            receive_operation_id,
        } => receipts::show(&layout, follow, receive_operation_id),
        Action::ReceiptClient(options) => receipt_client::follow(&layout, options),
        Action::DecidePayment(decision, operation, digest, key) => {
            payment::decide(&layout, decision, operation, digest, key)
        }
        Action::ExportRecovery(filename, source) => {
            recovery::export(&mut layout, filename, source.as_ref())
        }
        Action::IssueRecoveryWords(receive, source) => {
            recovery::issue_words_request(&mut layout, &receive, source.as_ref())
        }
        Action::IssueBackupHandoff(handoff, source) => {
            recovery::issue(&mut layout, *handoff, source.as_ref())
        }
        Action::FundingReadiness(options) => funding::show(&mut layout, &options),
        Action::FundingAddress(options) => funding::show_first(&mut layout, &options),
        Action::SealCheckpoint(path) => checkpoint::seal(&layout, &path),
        Action::ResumeCheckpoint(path) => checkpoint::resume(&layout, &path),
        Action::ActivateCheckpoint(point) => checkpoint::activate(&layout, point),
        Action::Status(name, embedded) => {
            embedded::with_owner(&mut layout, embedded.as_ref(), |layout| {
                status::show(layout, &name)
            })
        }
    }
}

fn show_paths() -> Result<()> {
    use crate::json::{self, Limits, Value};
    let locations = MacLocations::current()?;
    let paths = Value::Object(
        [
            ("wallet_directory", locations.default_directory()?),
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

fn initialize(
    directory: PathBuf,
    profile: Profile,
    use_default: bool,
    seed: SeedSetup,
) -> Result<()> {
    match fs::symlink_metadata(&directory) {
        Ok(_) => {
            let layout = Layout::open(directory)?;
            if layout.profile != profile {
                return Err(
                    "The existing setup belongs to a different network. Select the matching profile or choose a new directory.",
                );
            }
            layout.check_existing()?;
            if seed.is_advanced() {
                return Err(
                    "Advanced account options can only be set when creating a fresh wallet.",
                );
            }
            return output(
                b"Selected the existing setup. Use setup status to inspect its authority.\n",
            );
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return Err("Cannot inspect the requested setup path. Keep any existing files."),
    }
    let raw_vault;
    let framed;
    let (vault, seed_passphrase) = if seed.passphrase {
        framed = local_client::read_account_stdin().map_err(|_| {
            "Provide the vault passphrase, BIP39 seed passphrase and seed confirmation through a protected FIFO."
        })?;
        let [vault, passphrase, confirmation] = framed.fields();
        if passphrase != confirmation {
            return Err("BIP39 seed passphrases did not match. No wallet was created.");
        }
        if !(16..=1024).contains(&vault.len()) {
            return Err("Use a vault passphrase of 16–1024 bytes. No wallet was created.");
        }
        (vault, passphrase)
    } else {
        raw_vault = local_client::read_unlock_stdin().map_err(
            |_| "Provide the vault passphrase through a protected FIFO on stdin. Use 16–1024 bytes.",
        )?;
        (raw_vault.as_bytes(), &[][..])
    };
    if seed.is_advanced() {
        let mnemonic = seed.input(seed_passphrase)?;
        create_layout_with(directory, profile, use_default, |layout| {
            Wallet::create_with_mnemonic_options(&layout.wallet(), profile, vault, mnemonic, false)
                .map(|_| ())
                .map_err(|_| INCOMPLETE_SETUP)
        })?;
        output(
            format!(
                "Network: {}\nAccount path: {}\n",
                profile.name(),
                seed.path_for(profile)
            )
            .as_bytes(),
        )?;
    } else {
        create_layout(directory, profile, use_default, vault)?;
    }
    output(b"Created a locked wallet and its checkpoint store. Run setup start or use setup serve in the foreground.\n")
}

fn create_layout(
    directory: PathBuf,
    profile: Profile,
    use_default: bool,
    passphrase: &[u8],
) -> Result<Layout> {
    create_layout_with(directory, profile, use_default, |layout| {
        Wallet::create(&layout.wallet(), profile, passphrase).map_err(|_| INCOMPLETE_SETUP)?;
        Ok(())
    })
}

const INCOMPLETE_SETUP: &str = "Initialization stopped before completion. Keep the setup directory. Choose a new path for a fresh setup, or use the owner recovery procedure for any existing wallet data.";

fn create_layout_with(
    directory: PathBuf,
    profile: Profile,
    use_default: bool,
    initialize_wallet: impl FnOnce(&Layout) -> Result<()>,
) -> Result<Layout> {
    let context = checkpoint_context(profile)?;
    if use_default {
        MacLocations::current()?.prepare_catalog(&directory)?;
    }
    let root = PrivateDirectory::create(directory).map_err(|_| {
        "Cannot create a fresh private setup directory. Keep any existing files and choose a new path if this setup is incomplete."
    })?;
    let layout = Layout::new(root, profile);
    PrivateDirectory::create(layout.root.child("clients")).map_err(|_| INCOMPLETE_SETUP)?;
    ChainStore::create(&layout.headers(), profile, &context).map_err(|_| INCOMPLETE_SETUP)?;
    initialize_wallet(&layout)?;
    layout.finish_initialization()?;
    Ok(layout)
}

fn recover_endpoints(layout: &Layout) -> Result<()> {
    let wallet = layout.wallet();
    if Wallet::recover_local_endpoints(&wallet, layout.profile).is_err() {
        return Err(if layout.endpoints_absent() {
            "No socket names were found. Retry startup using the previous mode and peer. If startup fails, keep the setup files and inspect the owner recovery procedure."
        } else {
            "Could not recover recorded endpoints. Check that the authority has stopped. Preserve ambiguous endpoint files and use the owner recovery procedure."
        });
    }
    output(
        b"Recorded stale endpoints recovered. Start the authority again; it will start locked.\n",
    )
}

fn authority_config(layout: &Layout, peer: SocketAddr) -> Result<Config> {
    layout.check_existing()?;
    let context = checkpoint_context(layout.profile)?;
    let headers = ChainStore::open(&layout.headers(), layout.profile, &context).map_err(|_| {
        "Cannot open the contextual header store. Check for an existing authority or use the owner recovery procedure. Keep the store files."
    })?;
    Ok(Config {
        profile: layout.profile,
        state_dir: layout.wallet(),
        peer,
        headers: Some(headers),
    })
}

fn open_authority(layout: &Layout, peer: SocketAddr) -> Result<Runtime> {
    Runtime::open(authority_config(layout, peer)?).map_err(|_| checkpoint::startup_error(layout))
}

fn serve(runtime: Runtime) -> Result<()> {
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
        runtime_client::owner_request_via(
            &self.wallet(),
            self.profile,
            context,
            Request {
                id: CorrelationId::new("setup").expect("fixed ASCII ID"),
                command,
            },
            self.embedded.as_ref(),
        )
        .map_err(|_| AUTHORITY_UNAVAILABLE)
    }

    fn status(&self) -> Result<OwnerStatus> {
        self.root
            .verify()
            .map_err(|_| "The setup directory changed. Keep its files and inspect it.")?;
        runtime_client::inspect_owner_via(&self.wallet(), self.profile, self.embedded.as_ref())
            .ok()
            .and_then(|reply| reply.into_owner_status().ok())
            .filter(|status| status.profile == self.profile)
            .ok_or_else(|| {
                if self.embedded.is_none() && self.endpoints_absent() {
                    self.require_idle_writers()
                        .err()
                        .unwrap_or(AUTHORITY_OFFLINE)
                } else {
                    AUTHORITY_UNAVAILABLE
                }
            })
    }

    fn require_idle_writers(&self) -> Result<()> {
        self.hold_idle_writers().map(drop)
    }

    fn hold_idle_writers(
        &self,
    ) -> Result<(
        crate::chain_store::WriterLock,
        crate::wallet_disk::Directory,
    )> {
        // Socket names are removed before the old process releases the
        // writers. Preserve the cleanup order and check both actual locks.
        let blocked = |error: io::Error| {
            if error.kind() == io::ErrorKind::WouldBlock {
                lifecycle::AUTHORITY_BUSY
            } else {
                AUTHORITY_UNAVAILABLE
            }
        };
        let headers =
            ChainStore::hold_idle_writer(&self.headers()).map_err(|error| match error {
                crate::chain_store::Error::Io(error) => blocked(error),
                _ => AUTHORITY_UNAVAILABLE,
            })?;
        let wallet =
            crate::wallet_disk::Directory::open_existing(&self.wallet()).map_err(blocked)?;
        self.root.verify().map_err(|_| AUTHORITY_UNAVAILABLE)?;
        Ok((headers, wallet))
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
                "The wallet is changing state. Run setup status and wait for the transition to finish.",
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

    fn peer_error(&self, account_id: [u8; 16]) -> Option<PeerError> {
        self.call(Command::Read(ReadRequest::GetSyncStatus {
            wallet_id: self.wallet_id,
            account_id,
        }))
        .ok()?
        .into_setup_peer_error(self.wallet_id, account_id, self.layout.profile)
        .ok()
        .flatten()
    }
}

fn unlock(layout: &Layout) -> Result<()> {
    match layout.status()?.process_state {
        ProcessState::Locked => {}
        ProcessState::Unlocked => return output(b"Wallet is already unlocked.\n"),
        _ => {
            return Err(
                "The wallet is changing state. Run setup status and wait for the transition to finish.",
            );
        }
    }
    let material = local_client::read_unlock_stdin().map_err(
        |_| "Provide the vault passphrase through a protected FIFO on stdin. Use 16–1024 bytes.",
    )?;
    let status = unlock_with(layout, material)?;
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

fn unlock_with(
    layout: &Layout,
    material: crate::local_protocol::UnlockMaterial,
) -> Result<OwnerStatus> {
    layout.request(OwnerContext::Locked, Command::Unlock(material))?
        .into_owner_status().map_err(|_| {
            "Unlock could not be confirmed. Run setup status first, then retry with the vault passphrase if it is still locked."
        })
}

fn stop(layout: &Layout) -> Result<()> {
    shutdown(layout)?;
    output(b"Shutdown acknowledged. Wait for setup status to report offline before restarting. For foreground operation, also wait for setup serve to exit.\n")
}

fn shutdown(layout: &Layout) -> Result<()> {
    let status = layout.status()?;
    let context = match status.process_state {
        ProcessState::Locked => OwnerContext::Locked,
        _ => Owner::unlocked(layout, status)?.context(),
    };
    const UNCONFIRMED: &str =
        "Could not confirm shutdown. Run setup status for the selected wallet before restarting.";
    let status = layout
        .request(context, Command::Shutdown)?
        .into_owner_status()
        .map_err(|_| UNCONFIRMED)?;
    if status.process_state != ProcessState::Stopping {
        return Err(UNCONFIRMED);
    }
    Ok(())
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
            Ok(Invocation::At(None, Action::Status(..)))
        ));
        assert!(matches!(
            invocation(&["init", "--profile", "mainnet"]),
            Ok(Invocation::At(None, Action::Init(Profile::Mainnet, _)))
        ));
        assert!(matches!(
            invocation(&["status", "--directory", "/tmp/existing"]),
            Ok(Invocation::At(Some(path), Action::Status(..))) if path == "/tmp/existing"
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

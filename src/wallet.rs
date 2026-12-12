//! Owner authority with durable accounting, payment state and private runtime bridges.
//!
//! Creation and recovery return locked, as does every ordinary open. The local
//! OS account and intact private directory are trusted. Safe Rust buffer clears
//! are practical cleanup, not a guarantee of erasure or protected memory.

use std::{
    fmt,
    fs::File,
    io::{self, Read},
    path::Path,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use crate::{
    authority::{
        self, AttemptKind, AuthorityState, BindingResult, EffectTag, Operation, OperationDetail,
        RequestBinding,
    },
    bip32, bip39,
    block::Block,
    cashaddr,
    chain::Chain,
    chain_store::ChainStore,
    contextual::{Clock, Profile},
    custody::{self, Header, Key, Kind},
    hash::sha256,
    runtime_clock::Sample,
    wallet_disk::{Directory, PublishError},
    wallet_freshness::{self, Availability, Context, Proof},
    wallet_scan::{self, Watch},
    wallet_state::{self, Allocation, Recovery, State},
};

pub use crate::authority::PublicErrorCode as RefusalCode;
pub use crate::wallet_freshness::{Availability as ChainAvailability, Blocker};
pub use crate::wallet_scan::{
    ChainPoint, DerivationChain, Error as ScanError, TransactionRecord, Utxo,
};

mod auth;
mod checkpoint;
mod checkpoint_artifact;
mod discovery;
mod incoming;
pub use discovery::{DiscoveryBlockObservation, DiscoveryOutputObservation};
#[cfg(test)]
mod authority_conformance;
#[cfg(test)]
mod coverage_conformance;
#[cfg(test)]
mod enable_conformance;
mod integrations;
mod local_endpoints;
pub(crate) mod monitor;
pub(crate) mod paired;
pub(crate) mod payment_attention;
pub(crate) mod payments;
pub(crate) mod runtime_bridge;
pub use local_endpoints::LocalEndpoints;
pub use payments::{OperationRequest, PrepareRequest};
#[cfg(test)]
mod read_sync_conformance;
mod reads;
pub(crate) mod recovery_sweep;
mod sync_operations;

pub(crate) use auth::RuntimeContext;
pub use auth::{
    AuthAttempt, AuthRole, Challenge, IntegrationHello, IntegrationSession, OwnerSession,
    PendingChallenge,
};
pub use integrations::{
    Acknowledged, CredentialIssue, CredentialKey, Enrollment, OwnerAcknowledged, Revocation,
    Rotation,
};
pub(crate) use reads::{CheckpointProjection, RecoveryProjection};
pub use reads::{
    EffectKind, OperationSelector, ReadContext, ReadRequest, ReadResponse, ReadSession,
    SyncOperationView,
};
pub use sync_operations::{RetainedSyncStep, RetainedSynchronizer, SynchronizeRequest};

const OWNER_FILE: &str = "owner.bootstrap";
type Result<T> = std::result::Result<T, Error>;
type Publisher = fn(&Directory, &[u8], bool) -> std::result::Result<(), PublishError>;

#[derive(Debug)]
pub enum Error {
    Storage(io::Error),
    Entropy(io::Error),
    DurabilityUncertain(io::Error),
    InvalidFormat,
    InvalidState,
    ResourceUnavailable,
    InvalidPassphrase,
    Authentication,
    OwnerMismatch,
    Locked,
    AlreadyUnlocked,
    Restricted,
    ProfileMismatch,
    AccountMismatch,
    RequestConflict,
    InvalidArguments,
    AuthorityUnavailable,
    Busy,
    StaleCursor,
    StaleState,
    UnsupportedData,
    PaymentBlocked(RefusalCode),
    RetainedRefusal(RefusalCode),
    ClockUnavailable,
    ClockBackwards,
    SequenceExhausted,
    Derivation,
    AddressExhausted,
    InvalidRandomIdentity,
    ExternalChange,
    InvalidFilename,
    Scan(ScanError),
    ChainStore(crate::chain_store::Error),
    Freshness(Blocker),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Storage(e) => write!(f, "wallet storage unavailable: {e}"),
            Self::Entropy(e) => write!(f, "OS entropy unavailable: {e}"),
            Self::DurabilityUncertain(e) => {
                write!(f, "wallet durability uncertain; reopen required: {e}")
            }
            Self::Scan(e) => write!(f, "wallet scan unavailable: {e}"),
            Self::ChainStore(e) => write!(f, "wallet header source unavailable: {e}"),
            Self::Freshness(blocker) => write!(f, "wallet view unavailable: {}", blocker.as_str()),
            Self::PaymentBlocked(code) => write!(f, "payment admission blocked: {}", code.as_str()),
            Self::RetainedRefusal(code) => write!(f, "retained request refused: {}", code.as_str()),
            other => f.write_str(match other {
                Self::InvalidFormat => "invalid or unsupported wallet envelope",
                Self::InvalidState => "invalid or unsupported wallet state",
                Self::ResourceUnavailable => "wallet key or snapshot resources unavailable",
                Self::InvalidPassphrase => "passphrase must contain 16 through 1024 raw bytes",
                Self::Authentication => "wallet authentication failed",
                Self::OwnerMismatch => "owner bootstrap does not match the authenticated wallet",
                Self::Locked => "wallet is locked",
                Self::AlreadyUnlocked => "wallet is already unlocked",
                Self::Restricted => "wallet recovery restrictions block allocation",
                Self::ProfileMismatch => "network profile does not match the wallet",
                Self::AccountMismatch => "account does not match the wallet",
                Self::RequestConflict => "request key is already bound to another payload",
                Self::InvalidArguments => "invalid authority command arguments",
                Self::AuthorityUnavailable => "authority unavailable",
                Self::Busy => "authority work capacity unavailable",
                Self::StaleCursor => "read cursor no longer matches the current view",
                Self::StaleState => "read view changed before disclosure",
                Self::UnsupportedData => "unsupported authority data or operation",
                Self::ClockUnavailable => "healthy effect clock unavailable",
                Self::ClockBackwards => "effect clock precedes the retained watermark",
                Self::SequenceExhausted => "wallet snapshot sequence exhausted",
                Self::Derivation => "fixed wallet derivation failed",
                Self::AddressExhausted => "receive address candidates exhausted",
                Self::InvalidRandomIdentity => "entropy produced a reused or invalid identity",
                Self::ExternalChange => "authoritative snapshot changed; reopen required",
                Self::InvalidFilename => "recovery export requires a new unreserved filename",
                Self::Storage(_)
                | Self::Entropy(_)
                | Self::DurabilityUncertain(_)
                | Self::Scan(_)
                | Self::ChainStore(_)
                | Self::Freshness(_)
                | Self::PaymentBlocked(_)
                | Self::RetainedRefusal(_) => {
                    unreachable!()
                }
            }),
        }
    }
}
impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Storage(e) | Self::Entropy(e) | Self::DurabilityUncertain(e) => Some(e),
            Self::Scan(e) => Some(e),
            Self::ChainStore(e) => Some(e),
            _ => None,
        }
    }
}
impl From<custody::Error> for Error {
    fn from(e: custody::Error) -> Self {
        match e {
            custody::Error::Passphrase => Self::InvalidPassphrase,
            custody::Error::Authentication => Self::Authentication,
            custody::Error::Format => Self::InvalidFormat,
            custody::Error::Kdf => Self::ResourceUnavailable,
        }
    }
}

impl From<ScanError> for Error {
    fn from(error: ScanError) -> Self {
        match error {
            ScanError::ResourceUnavailable => Self::ResourceUnavailable,
            _ => Self::Scan(error),
        }
    }
}

/// Historical selected-view diagnostics, never spend authorization. Totals are
/// unknown until both established-range discovery and block coverage complete.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanView {
    pub selected_tip: ChainPoint,
    pub scan_tip: Option<ChainPoint>,
    pub scan_complete: bool,
    pub discovery_complete: bool,
    pub availability: ChainAvailability,
    pub observed_at_utc: Option<u64>,
    pub spend_ready: bool,
    pub blocker: Option<Blocker>,
    pub confirmed_sat: Option<u64>,
    pub immature_sat: Option<u64>,
    pub eligible_plain_sat: Option<u64>,
    pub unsupported_token_sat: Option<u64>,
    pub unsupported_token_output_count: Option<u32>,
    pub utxo_count: usize,
    pub transaction_count: usize,
}

/// Validated owner projection, available only while unlocked. Discovery means
/// retained issued ranges; offline coverage does not establish live freshness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletInfo {
    pub profile: Profile,
    pub wallet_id: [u8; 16],
    pub account_id: [u8; 16],
    pub recovery_generation: [u8; 16],
    pub sequence: u64,
    pub birthday_height: u32,
    pub birthday_hash: [u8; 32],
    pub receive_next: u32,
    pub change_next: u32,
    pub discovery_complete: bool,
    pub authority_history_complete: bool,
    pub restricted: bool,
    pub scan_complete: bool,
    pub availability: ChainAvailability,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receive {
    pub allocation_id: [u8; 16],
    pub operation_id: [u8; 16],
    pub account_id: [u8; 16],
    pub profile: Profile,
    pub address: String,
    pub request_key: [u8; 32],
    pub script: [u8; 25],
}

/// The source hash covers the complete encrypted source snapshot. A recovery
/// package retains known frontiers, never complete execution/authority history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryReceipt {
    pub filename: String,
    pub source_sequence: u64,
    pub source_snapshot_hash: [u8; 32],
    pub package_hash: [u8; 32],
    pub authority_history_complete: bool,
}

struct Unlocked {
    state: State,
    header: Header,
    key: Key,
    proof: Option<Proof>,
    https_receive_observation: Option<(ChainPoint, Sample)>,
    https_relay: Option<HttpsRelayReachability>,
    live_preparation: Option<([u8; 16], Sample)>,
    relay_wait: Option<payments::RelayWait>,
    watch_cache: Option<WatchCache>,
    recovery_watch_build: Option<WatchCache>,
    receive_peer_status: crate::peer::observe::Status,
    receive_observation_gap: bool,
    receive_confirmed_source: Option<incoming::ConfirmedSourceStatus>,
}

enum HttpsRelayReachability {
    Unavailable,
    ReachableUntil(Instant),
}

impl Unlocked {
    fn https_relay_reachable(&self) -> Option<bool> {
        self.https_relay
            .as_ref()
            .map(|observation| match observation {
                HttpsRelayReachability::Unavailable => false,
                HttpsRelayReachability::ReachableUntil(until) => Instant::now() < *until,
            })
    }
}

/// Public scripts only. The containing unlocked owner supplies seed identity;
/// publication drops this cache if that identity changes.
#[derive(Default)]
struct WatchCache {
    receive_watch_next: u32,
    change_watch_next: u32,
    pairing: Option<wallet_state::paired_allocation::PairedAllocation>,
    last_change_child: Option<u32>,
    watches: Vec<Watch>,
}

impl WatchCache {
    fn index(&mut self, expanded: bool) -> Result<()> {
        // Derivation orders receive then change by child index. Capture the
        // last valid change child before indexing by script.
        self.last_change_child = self.watches.iter().rev().find_map(|watch| {
            if watch.chain != DerivationChain::Change {
                return None;
            }
            self.pairing
                .is_none_or(|pairing| {
                    pairing
                        .plan()
                        .branch(DerivationChain::Change)
                        .is_local_candidate(pairing.role(), watch.child_index)
                })
                .then_some(watch.child_index)
        });
        self.watches.sort_unstable_by_key(|watch| watch.script);
        if expanded
            && self
                .watches
                .windows(2)
                .any(|row| row[0].script == row[1].script)
        {
            return Err(Error::InvalidState);
        }
        Ok(())
    }

    fn matches(&self, state: &State) -> bool {
        self.receive_watch_next == state.receive_watch_end()
            && self.change_watch_next == state.change_watch_end()
            && self.pairing == state.pairing
    }

    fn change_covered(&self, state: &State) -> bool {
        // The last valid change child establishes a remaining candidate
        // without doing BIP32 work after the final accepted clock sample.
        self.matches(state)
            && self
                .last_change_child
                .is_some_and(|child| child >= state.change_next)
    }
}
/// The normalized receive intention; authentication context comes from the
/// owning authority's opaque session, never from this caller data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReceiveRequest {
    pub wallet_id: [u8; 16],
    pub account_id: [u8; 16],
    pub profile: Profile,
    pub request_key: [u8; 32],
}

#[derive(Clone, Copy)]
enum EffectOrigin {
    Owner,
    Integration {
        principal: [u8; 16],
        credential_generation: u64,
    },
}
impl EffectOrigin {
    fn principal(self) -> [u8; 16] {
        match self {
            Self::Owner => [0; 16],
            Self::Integration { principal, .. } => principal,
        }
    }
    fn credential_generation(self) -> u64 {
        match self {
            Self::Owner => 1,
            Self::Integration {
                credential_generation,
                ..
            } => credential_generation,
        }
    }
}

pub struct Wallet {
    directory: Directory,
    profile: Profile,
    disk_hash: [u8; 32],
    unlocked: Option<Unlocked>,
    uncertain: bool,
    authentication: auth::Authentication,
    sync_work_lease: std::sync::Weak<()>,
    sync_controller_lease: std::sync::Weak<()>,
    local_receive: Option<LocalReceive>,
    local_funding: Option<Box<dyn Fn(ChainPoint) -> bool + Send + Sync>>,
    receive_publication: Option<Box<dyn Fn() -> bool + Send + Sync>>,
}

#[derive(Clone, Copy)]
pub(crate) struct LocalReceive {
    pub(crate) operation: [u8; 16],
    pub(crate) request: [u8; 32],
    pub(crate) hash: [u8; 20],
}

enum ReceiveFreshness<'a> {
    Offline,
    Chain(&'a Chain, &'a Sample),
    LocalReservation,
}

enum Initialization<'a> {
    Fresh {
        policy: authority::Policy,
        fast_start: bool,
        account: Option<MnemonicOptions<'a>>,
    },
    RecoveryWords(bip32::Seed, Option<[u8; 20]>),
    PairedOwner(
        bip32::Seed,
        wallet_state::paired_allocation::PairedAllocation,
    ),
    Delegated(
        bip32::DelegatedAccount,
        [[u8; 16]; 3],
        authority::Policy,
        Option<LocalWalletCreation<'a>>,
    ),
    #[cfg(test)]
    LegacyFixture,
}

#[derive(Clone, Copy)]
pub(crate) struct LocalWalletCreation<'a> {
    pub(crate) created_at: u64,
    pub(crate) first: Option<ChainPoint>,
    pub(crate) owner: &'a Secret<32>,
    pub(crate) salt: [u8; 16],
    pub(crate) nonce: [u8; 24],
}

pub(crate) struct MnemonicOptions<'a> {
    pub(crate) seed_passphrase: &'a str,
    pub(crate) account_path: Option<bip32::AccountPath>,
}

pub(crate) struct MnemonicBackup {
    pub(crate) words: bip39::Mnemonic,
    pub(crate) path: bip32::AccountPath,
    pub(crate) uses_passphrase: bool,
}

fn mnemonic_backup(state: &State) -> Result<MnemonicBackup> {
    if !state.seed.is_words() {
        return Err(Error::UnsupportedData);
    }
    if state.scan.start == wallet_scan::ScanStart::Pending {
        return Err(Error::StaleState);
    }
    let (path, uses_passphrase) = match &state.seed {
        bip32::Seed::Configured(seed) => (seed.path.clone(), seed.uses_passphrase),
        _ => (
            bip32::AccountPath::for_network(state.profile == Profile::Chipnet),
            false,
        ),
    };
    Ok(MnemonicBackup {
        words: state.seed.mnemonic().ok_or(Error::UnsupportedData)?,
        path,
        uses_passphrase,
    })
}

pub(crate) struct AuthenticatedOwnerSnapshot {
    pub(crate) wallet_id: [u8; 16],
    pub(crate) generation: [u8; 16],
    pub(crate) mnemonic: Option<MnemonicBackup>,
}

impl MnemonicOptions<'_> {
    pub(crate) fn seed(self, entropy: bip39::Entropy, profile: Profile) -> bip32::Seed {
        bip32::Seed::from_mnemonic(
            entropy,
            self.seed_passphrase,
            self.account_path,
            profile == Profile::Chipnet,
        )
    }
}

struct InitializedWallet {
    wallet: Wallet,
    wallet_id: [u8; 16],
    generation: [u8; 16],
    first_addresses: Option<[String; 2]>,
}

pub(crate) struct Secret<const N: usize>([u8; N]);
impl<const N: usize> Secret<N> {
    pub(crate) fn from_bytes(bytes: [u8; N]) -> Self {
        Self(bytes)
    }
    pub(crate) fn as_bytes(&self) -> &[u8; N] {
        &self.0
    }
    pub(crate) fn as_mut_bytes(&mut self) -> &mut [u8; N] {
        &mut self.0
    }
}
impl<const N: usize> Drop for Secret<N> {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}
struct Plaintext(Vec<u8>);
impl Drop for Plaintext {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

pub(crate) trait Entropy {
    fn fill(&mut self, out: &mut [u8]) -> io::Result<()>;
}
pub(crate) struct OsEntropy;
impl Entropy for OsEntropy {
    fn fill(&mut self, out: &mut [u8]) -> io::Result<()> {
        let source = if cfg!(target_os = "linux") {
            "/dev/random"
        } else if cfg!(target_os = "macos") {
            "/dev/urandom"
        } else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "wallet entropy host unsupported",
            ));
        };
        File::open(source)?.read_exact(out)
    }
}
fn random<const N: usize>(entropy: &mut dyn Entropy) -> Result<Secret<N>> {
    let mut out = Secret([0; N]);
    entropy.fill(&mut out.0).map_err(Error::Entropy)?;
    Ok(out)
}
pub(crate) fn fresh_client_nonce() -> Result<[u8; 32]> {
    Ok(random::<32>(&mut OsEntropy)?.0)
}
fn identity(entropy: &mut dyn Entropy, used: impl Fn(&[u8; 16]) -> bool) -> Result<[u8; 16]> {
    let id = random::<16>(entropy)?.0;
    if id == [0; 16] || used(&id) {
        return Err(Error::InvalidRandomIdentity);
    }
    Ok(id)
}
fn retained_identity_in_use(state: &State, id: &[u8; 16]) -> bool {
    [state.wallet_id, state.account, state.generation].contains(id)
        || state
            .allocations
            .iter()
            .any(|allocation| allocation.id == *id)
        || state
            .authority
            .integrations
            .iter()
            .any(|integration| integration.integration_id == *id)
        || state
            .authority
            .operations
            .iter()
            .any(|operation| operation.operation_id == *id)
}
fn effect_time(clock: Clock, previous: u64) -> Result<u64> {
    let Clock::Healthy(now) = clock else {
        return Err(Error::ClockUnavailable);
    };
    if now < previous {
        return Err(Error::ClockBackwards);
    }
    Ok(now)
}
pub(crate) fn system_clock() -> Clock {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(Clock::Unavailable, |t| Clock::Healthy(t.as_secs()))
}
fn passphrase(bytes: &[u8]) -> Result<()> {
    if !(16..=1024).contains(&bytes.len()) {
        return Err(Error::InvalidPassphrase);
    }
    Ok(())
}

fn authenticate_recovery(
    package: &[u8],
    profile: Profile,
    phrase: &[u8],
) -> Result<(Header, Recovery)> {
    let header = Header::parse(package, profile, Kind::Recovery)?;
    let key = Key::derive(phrase, &header.salt)?;
    let plaintext = Plaintext(key.open(&header, package)?);
    let recovery = Recovery::decode(&plaintext.0, &header).map_err(|_| Error::InvalidState)?;
    Ok((header, recovery))
}

fn match_saved_receive_address(
    seed: &bip32::Seed,
    profile: Profile,
    receive_next: u32,
    child_index: u32,
    expected_address: &str,
) -> Result<String> {
    if child_index >= receive_next {
        return Err(Error::AuthorityUnavailable);
    }
    let network = wallet_state::address_network(profile);
    let expected =
        cashaddr::decode(network, expected_address).map_err(|_| Error::AuthorityUnavailable)?;
    // Check the exact child inside the issued range. Look-ahead and
    // derivation that skips an invalid child cannot establish this match.
    let hash = receive_child_hash(seed, profile, child_index)?;
    if hash != expected {
        return Err(Error::AuthorityUnavailable);
    }
    Ok(cashaddr::encode(network, &hash))
}

fn receive_child_hash(seed: &bip32::Seed, profile: Profile, child_index: u32) -> Result<[u8; 20]> {
    let child = seed
        .account(profile == Profile::Chipnet, false)
        .and_then(|branch| branch.child(child_index))
        .map_err(|_| Error::AuthorityUnavailable)?;
    Ok(cashaddr::hash160(&child.public_key()))
}

/// Authenticate a saved encrypted recovery package and match a previously
/// allocated receive child against independently supplied wallet details.
/// The digest identifies the precise bytes checked. This read does not
/// create a wallet or establish the backup's completeness or freshness.
pub fn verify_recovery_file(
    profile: Profile,
    path: &Path,
    recovery_phrase: &[u8],
    wallet_id: [u8; 16],
    account_id: [u8; 16],
    child_index: u32,
    expected_address: &str,
) -> Result<[u8; 32]> {
    passphrase(recovery_phrase)?;
    let package = crate::local_client::read_recovery_package(path).map_err(Error::Storage)?;
    authenticate_saved_receive(
        &package,
        profile,
        recovery_phrase,
        wallet_id,
        account_id,
        child_index,
        expected_address,
    )?;
    Ok(sha256(&package))
}

fn authenticate_saved_receive(
    package: &[u8],
    profile: Profile,
    recovery_phrase: &[u8],
    wallet_id: [u8; 16],
    account_id: [u8; 16],
    child_index: u32,
    expected_address: &str,
) -> Result<Recovery> {
    let (header, recovery) = authenticate_recovery(package, profile, recovery_phrase)?;
    if header.wallet_id != wallet_id
        || recovery.account != account_id
        || !recovery.frontiers_complete
    {
        return Err(Error::AuthorityUnavailable);
    }
    match_saved_receive_address(
        &recovery.seed,
        profile,
        recovery.receive_next,
        child_index,
        expected_address,
    )?;
    Ok(recovery)
}

/// Verify the mnemonic round trip in an authenticated package, preserving
/// the saved account path and derived material for a configured wallet.
pub(crate) fn saved_receive_words(
    package: &[u8],
    profile: Profile,
    recovery_phrase: &[u8],
    wallet_id: [u8; 16],
    account_id: [u8; 16],
    child_index: u32,
    expected_address: &str,
) -> Result<bip32::Seed> {
    passphrase(recovery_phrase)?;
    let recovery = authenticate_saved_receive(
        package,
        profile,
        recovery_phrase,
        wallet_id,
        account_id,
        child_index,
        expected_address,
    )?;
    let words = recovery.seed.mnemonic().ok_or(Error::UnsupportedData)?;
    if matches!(&recovery.seed, bip32::Seed::Words(_)) {
        return crate::bip39::parse(words.as_bytes())
            .map(bip32::Seed::Words)
            .map_err(|_| Error::InvalidState);
    }
    let entropy = crate::bip39::parse_entropy(words.as_bytes()).map_err(|_| Error::InvalidState)?;
    if entropy.as_bytes() != recovery.seed.bytes() {
        return Err(Error::InvalidState);
    }
    Ok(recovery.seed.clone())
}
fn bootstrap(directory: &Directory) -> Result<Secret<32>> {
    let mut bytes = Plaintext(directory.read(OWNER_FILE, 32).map_err(Error::Storage)?);
    let key = Secret(
        bytes
            .0
            .as_slice()
            .try_into()
            .map_err(|_| Error::InvalidFormat)?,
    );
    bytes.0.fill(0);
    Ok(key)
}
fn projection(state: &State, allocation: &Allocation) -> Result<Receive> {
    let binding = state
        .authority
        .find_binding_by_digest(&allocation.binding_digest)
        .ok_or(Error::InvalidState)?;
    let BindingResult::Operation { operation_id } = binding.result else {
        return Err(Error::InvalidState);
    };
    Ok(Receive {
        allocation_id: allocation.id,
        operation_id,
        account_id: state.account,
        profile: state.profile,
        request_key: binding.request_key,
        script: allocation.script,
        address: cashaddr::encode(
            wallet_state::address_network(state.profile),
            &allocation.script[3..23]
                .try_into()
                .expect("fixed P2PKH hash"),
        ),
    })
}
// Authentication factories intentionally use one opaque failure. An already
// authenticated effect must retain concrete uncertain-publication failures.
fn authority_maintenance_error(error: Error) -> Error {
    match error {
        error @ (Error::Storage(_) | Error::DurabilityUncertain(_) | Error::ExternalChange) => {
            error
        }
        _ => Error::AuthorityUnavailable,
    }
}

fn publication_failure(error: PublishError) -> Error {
    if error.uncertain {
        Error::DurabilityUncertain(error.error)
    } else {
        Error::Storage(error.error)
    }
}

fn validated_snapshot(state: &State, header: &Header) -> Result<Plaintext> {
    let plaintext = Plaintext(state.encode().map_err(|_| Error::ResourceUnavailable)?);
    State::decode(&plaintext.0, header).map_err(|_| Error::InvalidState)?;
    Ok(plaintext)
}

fn ordinary_publish(
    directory: &Directory,
    bytes: &[u8],
    create: bool,
) -> std::result::Result<(), PublishError> {
    directory.publish(bytes, create)
}

fn watch_scripts(state: &State) -> Result<Vec<Watch>> {
    let candidates = u64::from(state.receive_watch_end()) + u64::from(state.change_watch_end());
    let limit = if state.has_full_recovery_scope() {
        u64::from(wallet_scan::RECOVERY_BRANCH_LIMIT) * 2
    } else {
        wallet_scan::MAX_WATCHES as u64
    };
    if candidates > limit {
        return Err(Error::ResourceUnavailable);
    }
    let mut watches = Vec::new();
    watches
        .try_reserve_exact(candidates as usize)
        .map_err(|_| Error::ResourceUnavailable)?;
    for (chain, end) in [
        (DerivationChain::Receive, state.receive_watch_end()),
        (DerivationChain::Change, state.change_watch_end()),
    ] {
        append_watch_scripts(&state.seed, state.profile, chain, 0..end, &mut watches)?;
    }
    Ok(watches)
}

fn paired_allocation_error(error: wallet_state::paired_allocation::NextError) -> Error {
    use wallet_state::paired_allocation::NextError;
    match error {
        NextError::InvalidFrontier => Error::InvalidState,
        NextError::Derivation(_) => Error::Derivation,
    }
}

const RECOVERY_ADDRESS_GAP: usize = 20;
const CHANGE_WATCH_WINDOW: u32 = 64;

fn recovery_receive_end(state: &State, start: u32, mut remaining: usize) -> Result<u32> {
    let limit = (wallet_scan::MAX_WATCHES as u32).saturating_sub(state.change_watch_end());
    if start >= limit {
        return Ok(start);
    }
    let branch = state
        .seed
        .account(state.profile == Profile::Chipnet, false)
        .map_err(|_| Error::Derivation)?;
    for index in start..limit {
        match branch.child(index) {
            Ok(_) => remaining -= 1,
            Err(bip32::Error::InvalidChild) => continue,
            Err(_) => return Err(Error::Derivation),
        }
        if remaining == 0 {
            return Ok(index + 1);
        }
    }
    Ok(limit)
}

fn extend_recovery_receive_watch(
    state: &mut State,
    watches: &[Watch],
    last_used: u32,
) -> Result<bool> {
    let already_watched = watches
        .iter()
        .filter(|watch| watch.chain == DerivationChain::Receive && watch.child_index > last_used)
        .take(RECOVERY_ADDRESS_GAP)
        .count();
    if already_watched == RECOVERY_ADDRESS_GAP {
        return Ok(false);
    }
    let old_end = state.receive_watch_end();
    let end = recovery_receive_end(state, old_end, RECOVERY_ADDRESS_GAP - already_watched)?;
    if end == old_end {
        return Ok(false);
    }
    state.receive_watch_next = Some(end);
    Ok(true)
}

fn next_change_watch_end(state: &State) -> u32 {
    let old_end = state.change_watch_end();
    let maximum = (wallet_scan::MAX_WATCHES as u32).saturating_sub(state.receive_watch_end());
    old_end
        .saturating_add(CHANGE_WATCH_WINDOW)
        .min(maximum)
        .max(old_end)
}

fn extend_recovery_watches(
    state: &mut State,
    watches: &WatchCache,
    used: wallet_scan::AddressUse,
) -> Result<bool> {
    let mut widened = false;
    if let Some(child) = used.receive {
        widened = extend_recovery_receive_watch(state, &watches.watches, child)?;
    }
    // Ordinary change issuance is sequential. Refill only at the last valid
    // watched child so up to a full window shares each historical replay.
    if used.change.is_some() && used.change == watches.last_change_child {
        let end = next_change_watch_end(state);
        if end > state.change_watch_end() {
            state.change_watch_next = Some(end);
            widened = true;
        }
    }
    Ok(widened)
}

fn append_watch_scripts(
    seed: &bip32::Seed,
    profile: Profile,
    chain: DerivationChain,
    children: std::ops::Range<u32>,
    watches: &mut Vec<Watch>,
) -> Result<()> {
    if children.is_empty() {
        return Ok(());
    }
    let (_, account) = seed
        .public_account(profile == Profile::Chipnet)
        .map_err(|_| Error::Derivation)?;
    let branch = account
        .child(u32::from(chain == DerivationChain::Change))
        .map_err(|_| Error::Derivation)?;
    for child_index in children {
        let key = match branch.child(child_index) {
            Ok(key) => key,
            Err(bip32::Error::InvalidChild) => continue,
            Err(_) => return Err(Error::Derivation),
        };
        watches.push(Watch {
            chain,
            child_index,
            script: cashaddr::p2pkh_script(&cashaddr::hash160(&key.public_key())),
        });
    }
    Ok(())
}

/// A valid standalone snapshot cannot establish that an earlier fixed intent
/// was preserved. Check that history at the single publication boundary too.
fn preserves_payment_history(old: &State, candidate: &State) -> bool {
    let mut minimum_revision = Some(old.restriction_revision);
    let preserved = old.authority.operations.iter().all(|operation| {
        let OperationDetail::Payment(before) = &operation.detail else {
            return true;
        };
        let Some(after_operation) = candidate.authority.find_operation(&operation.operation_id)
        else {
            return false;
        };
        let OperationDetail::Payment(after) = &after_operation.detail else {
            return false;
        };
        if after.resolution_history.len() < before.resolution_history.len() {
            return false;
        }
        for (previous, next) in before
            .resolution_history
            .iter()
            .zip(&after.resolution_history)
        {
            if previous.valid() && !next.valid() {
                minimum_revision = minimum_revision.and_then(|n| n.checked_add(1));
            }
        }
        for _ in before.resolution_history.len()..after.resolution_history.len() {
            minimum_revision = minimum_revision.and_then(|n| n.checked_add(1));
        }
        operation.origin_principal_id == after_operation.origin_principal_id
            && operation.origin_grant_id == after_operation.origin_grant_id
            && operation.origin_credential_generation
                == after_operation.origin_credential_generation
            && operation.origin_recovery_generation == after_operation.origin_recovery_generation
            && operation.account_id == after_operation.account_id
            && operation.request_binding_digest == after_operation.request_binding_digest
            && before.preparation_created_at_utc == after.preparation_created_at_utc
            && before.preparation_expires_at_utc == after.preparation_expires_at_utc
            && before.policy_revision == after.policy_revision
            && (before.state != crate::authority::PaymentState::ClosedUnsubmitted
                || before == after)
            && before
                .preview
                .as_ref()
                .is_none_or(|p| after.preview.as_ref() == Some(p))
            && before
                .preview_digest
                .is_none_or(|d| after.preview_digest == Some(d))
            && (!before.submission_requested || after.submission_requested)
            && before
                .signed
                .as_ref()
                .is_none_or(|s| after.signed.as_ref() == Some(s))
            && preserves_approval(
                old,
                candidate,
                after_operation,
                before.approval.as_deref(),
                after.approval.as_deref(),
            )
            && preserves_resolution_history(
                &before.resolution_history,
                &after.resolution_history,
                candidate.scan.selected_tip,
            )
            && {
                let added = &after.resolution_history[before.resolution_history.len()..];
                added.is_empty()
                    || (added.len() == 1
                        && added[0].valid()
                        && matches!(
                            after.state,
                            authority::PaymentState::Confirmed
                                | authority::PaymentState::Conflicted
                        )
                        && (before.liability_held()
                            || (matches!(
                                before.state,
                                authority::PaymentState::Confirmed
                                    | authority::PaymentState::Conflicted
                            ) && before
                                .resolution_history
                                .last()
                                .is_some_and(|row| row.valid())
                                && after.resolution_history[before.resolution_history.len() - 1]
                                    .invalidated_at_view
                                    .is_some()))
                        && payments::resolution_supported(candidate, operation.operation_id))
            }
            && (!before.liability_held()
                || after.liability_held()
                || (matches!(
                    after.state,
                    authority::PaymentState::Confirmed | authority::PaymentState::Conflicted
                ) && after.resolution_history.len() > before.resolution_history.len()
                    && payments::resolution_supported(candidate, operation.operation_id)))
            && preserves_attempt_history(&before.attempts, &after.attempts)
    });
    preserved
        && minimum_revision.is_some_and(|minimum| candidate.restriction_revision >= minimum)
        && preserves_owner_admissions(old, candidate)
        && candidate.authority.operations.iter().all(|operation| {
            let OperationDetail::Payment(payment) = &operation.detail else {
                return true;
            };
            old.authority
                .operations
                .iter()
                .any(|previous| previous.operation_id == operation.operation_id)
                || preserves_approval(old, candidate, operation, None, payment.approval.as_deref())
        })
}

/// A standalone reciprocal receipt cannot prove that its intention was fresh
/// in the source being replaced. Each owner invocation consumes one new cause
/// and appends one Attempt in this same publication.
fn preserves_owner_admissions(old: &State, candidate: &State) -> bool {
    let mut added = 0usize;
    for operation in &candidate.authority.operations {
        let OperationDetail::Payment(after) = &operation.detail else {
            continue;
        };
        let before = old
            .authority
            .find_operation(&operation.operation_id)
            .and_then(|previous| match &previous.detail {
                OperationDetail::Payment(payment) => Some(payment),
                _ => None,
            });
        let prefix = before.map_or(0, |payment| payment.attempts.len());
        for attempt in after
            .attempts
            .iter()
            .skip(prefix)
            .filter(|attempt| attempt.kind == AttemptKind::Owner)
        {
            added += 1;
            let Some(before) = before else { return false };
            let Some(cause) = attempt.owner_request_binding_digest else {
                return false;
            };
            let Some(binding) = candidate.authority.find_binding_by_digest(&cause) else {
                return false;
            };
            if added != 1
                || after.attempts.len() != prefix + 1
                || before.state != authority::PaymentState::Uncertain
                || !before.liability_held()
                || !(1..=3).contains(&before.ordinary_admissions())
                || before
                    .attempts
                    .last()
                    .is_none_or(|previous| previous.phase != authority::AttemptPhase::Ended)
                || before.valid_resolution().is_some()
                || before.resolution_history != after.resolution_history
                || before.approval != after.approval
                || old.restricted
                || candidate.restricted
                || !old.authority_complete
                || !candidate.authority_complete
                || !old.discovery_complete
                || !candidate.discovery_complete
                || after.state != authority::PaymentState::Submitting
                || attempt.phase != authority::AttemptPhase::Admitted
                || attempt.transport_outcome != authority::TransportOutcome::Pending
                || attempt.authority.principal_id != [0; 16]
                || attempt.authority.credential_generation != 1
                || attempt.authority.grant_id.is_some()
                || attempt.authority.approval_binding_digest.is_some()
                || attempt.authority.policy_revision != old.policy_revision
                || attempt.authority.recovery_generation != old.generation
                || attempt.admitted_at_utc != candidate.last_effect
                || candidate.policy_revision != old.policy_revision
                || candidate.default_policy != old.default_policy
                || candidate.generation != old.generation
                || old.restriction_revision.checked_add(1) != Some(candidate.restriction_revision)
                || binding.principal_id != [0; 16]
                || binding.effect_tag != EffectTag::AuthorizePaymentRelay
                || old.authority.request_bindings.iter().any(|previous| {
                    previous.namespace() == binding.namespace() || previous.payload_digest == cause
                })
                || !matches!(binding.result, BindingResult::OwnerRelay { operation_id, attempt_id }
                    if operation_id == operation.operation_id && attempt_id == attempt.attempt_id)
                || !matches!(authority::parse_payload(binding.effect_tag, &binding.canonical_payload),
                    Ok(authority::Payload::OwnerRelay {
                        operation_id, transaction_digest, expected_policy_revision,
                        expected_recovery_generation, expected_account_restriction_revision,
                    }) if operation_id == operation.operation_id
                        && Some(transaction_digest) == before.signed.as_ref().map(|signed| signed.digest)
                        && transaction_digest == attempt.signed_transaction_digest
                        && expected_policy_revision == old.policy_revision
                        && expected_recovery_generation == old.generation
                        && expected_account_restriction_revision == old.restriction_revision)
            {
                return false;
            }
        }
    }
    true
}

/// A new key can record a new owner decision. Existing primary, alias and
/// refusal receipts can never install or reactivate an Approval.
fn preserves_approval(
    old: &State,
    candidate: &State,
    operation: &Operation,
    before: Option<&authority::Approval>,
    after: Option<&authority::Approval>,
) -> bool {
    use authority::ApprovalStatus;
    let Some(after) = after else {
        return before.is_none();
    };
    if let Some(before) = before
        && before.owner_request_binding_digest == after.owner_request_binding_digest
    {
        let mut fixed = before.clone();
        fixed.status = after.status;
        return fixed == *after
            && (before.status == after.status
                || (before.status == ApprovalStatus::Active
                    && after.status == ApprovalStatus::Invalidated));
    }
    let OperationDetail::Payment(payment) = &operation.detail else {
        return false;
    };
    let Ok(grant) = auth::current_integration_grant(
        candidate,
        operation.origin_principal_id,
        after.origin_credential_generation,
        8 | 16,
    ) else {
        return false;
    };
    after.status == ApprovalStatus::Active
        && (payment.state == authority::PaymentState::Ready
            || (matches!(payment.state, authority::PaymentState::Submitting | authority::PaymentState::Uncertain)
                && (1..3).contains(&payment.ordinary_admissions())
                && !payment.ordinary_eligibility_retired()))
        && !candidate.restricted
        && candidate.authority_complete
        && candidate.discovery_complete
        && candidate.default_policy == authority::Policy::ApprovalRequired
        && after.policy_revision == candidate.policy_revision
        && after.recovery_generation == candidate.generation
        && after.origin_principal_id == operation.origin_principal_id
        && after.approved_at_utc == candidate.last_effect
        && grant.expires_at.is_none_or(|expires| expires > candidate.last_effect)
        && Some(after.preview_digest) == payment.preview_digest
        && candidate.authority.request_bindings.iter().any(|binding| {
            binding.payload_digest == after.owner_request_binding_digest
                && binding.principal_id == [0; 16]
                && binding.effect_tag == EffectTag::ApprovePayment
                && !old.authority.request_bindings.iter().any(|earlier| earlier.namespace() == binding.namespace()
                    || earlier.payload_digest == binding.payload_digest)
                && matches!(binding.result, BindingResult::Operation { operation_id } if operation_id == operation.operation_id)
                && matches!(authority::parse_payload(binding.effect_tag, &binding.canonical_payload),
                    Ok(authority::Payload::Approval { operation_id, preview_digest, expected_policy_revision, expected_recovery_generation })
                    if operation_id == operation.operation_id
                        && preview_digest == after.preview_digest
                        && expected_policy_revision == after.policy_revision
                        && expected_recovery_generation == after.recovery_generation)
        })
}

fn preserves_owner_payment_bindings(old: &State, candidate: &State) -> bool {
    let retained = candidate
        .authority
        .request_bindings
        .iter()
        .filter(|binding| {
            matches!(
                binding.effect_tag,
                EffectTag::ApprovePayment
                    | EffectTag::RejectPayment
                    | EffectTag::AuthorizePaymentRelay
            )
        })
        .map(|binding| (binding.namespace(), binding))
        .collect::<std::collections::BTreeMap<_, _>>();
    old.authority
        .request_bindings
        .iter()
        .filter(|binding| {
            matches!(
                binding.effect_tag,
                EffectTag::ApprovePayment
                    | EffectTag::RejectPayment
                    | EffectTag::AuthorizePaymentRelay
            )
        })
        .all(|binding| retained.get(&binding.namespace()) == Some(&binding))
}

fn preserves_policy_history(old: &State, candidate: &State) -> bool {
    fn bindings(
        state: &State,
    ) -> std::collections::BTreeMap<([u8; 16], u16, [u8; 32]), &RequestBinding> {
        state
            .authority
            .request_bindings
            .iter()
            .filter(|binding| {
                matches!(
                    binding.effect_tag,
                    EffectTag::SetPaymentPolicy | EffectTag::EnableWallet
                )
            })
            .map(|binding| (binding.namespace(), binding))
            .collect::<std::collections::BTreeMap<_, _>>()
    }
    if old.authority.approval_at_creation != candidate.authority.approval_at_creation {
        return false;
    }
    let previous = bindings(old);
    let next = bindings(candidate);
    if !previous
        .iter()
        .all(|(key, binding)| next.get(key) == Some(binding))
    {
        return false;
    }
    if old.default_policy == candidate.default_policy
        && old.policy_revision == candidate.policy_revision
    {
        return true;
    }
    old.default_policy != candidate.default_policy
        && old.policy_revision.checked_add(1) == Some(candidate.policy_revision)
        && candidate.authority.request_bindings.iter().any(|binding| {
            binding.principal_id == [0; 16]
                && binding.effect_tag == EffectTag::SetPaymentPolicy
                && !previous.contains_key(&binding.namespace())
                && matches!(
                    authority::parse_payload(binding.effect_tag, &binding.canonical_payload),
                    Ok(authority::Payload::Policy { expected_policy_revision, policy, .. })
                        if expected_policy_revision == old.policy_revision
                            && policy == candidate.default_policy
                )
                && matches!(binding.result, BindingResult::Acknowledged {
                    target_id: None,
                    resulting_revision: Some(revision),
                } if revision == candidate.policy_revision)
        })
}

fn preserves_resolution_history(
    before: &[authority::Resolution],
    after: &[authority::Resolution],
    invalidation_view: wallet_scan::ChainPoint,
) -> bool {
    before.len() <= after.len()
        && before.iter().zip(after).all(|(old, new)| {
            let mut fixed = old.clone();
            fixed.invalidated_at_view = new.invalidated_at_view;
            fixed == *new
                && old
                    .invalidated_at_view
                    .is_none_or(|view| new.invalidated_at_view == Some(view))
                && (old.invalidated_at_view.is_some()
                    || new.invalidated_at_view.is_none()
                    || new.invalidated_at_view == Some(invalidation_view))
        })
}

/// Stored syntax cannot prove that earlier admitted authority/progress was
/// preserved. Only forward phase transitions may alter an existing attempt.
fn preserves_attempt_history(before: &[authority::Attempt], after: &[authority::Attempt]) -> bool {
    use authority::{AttemptPhase, TransportOutcome};
    before.len() <= after.len()
        && before.iter().zip(after).all(|(old, new)| {
            let mut fixed = old.clone();
            fixed.phase = new.phase;
            fixed.transport_outcome = new.transport_outcome;
            fixed == *new
                && match old.phase {
                    AttemptPhase::Admitted => match new.phase {
                        AttemptPhase::Admitted | AttemptPhase::HandedOff => {
                            new.transport_outcome == TransportOutcome::Pending
                        }
                        AttemptPhase::Ended => new.transport_outcome != TransportOutcome::Pending,
                    },
                    AttemptPhase::HandedOff => match new.phase {
                        AttemptPhase::Admitted => false,
                        AttemptPhase::HandedOff => {
                            new.transport_outcome == TransportOutcome::Pending
                        }
                        AttemptPhase::Ended => !matches!(
                            new.transport_outcome,
                            TransportOutcome::Pending | TransportOutcome::NoHandoffProven
                        ),
                    },
                    AttemptPhase::Ended => {
                        new.phase == AttemptPhase::Ended
                            && new.transport_outcome == old.transport_outcome
                    }
                }
        })
}

#[cfg(test)]
mod owner_relay_history_tests {
    use super::*;
    use crate::wallet_state::owner_relay_conformance::{
        admission_source, malformed_candidates, reference_case,
    };

    #[test]
    fn independent_owner_malformed_records_and_history_edits_cannot_cross_the_writer() {
        let rows = malformed_candidates();
        assert_eq!(rows.len(), 32);
        let mut history_only = 0;
        for (id, source, raw, header) in rows {
            let candidate = State::decode(&raw, &header);
            if id.ends_with("/rewritten-old-ended-attempt")
                || id.ends_with("/rewritten-old-invalidation")
            {
                let candidate = candidate.unwrap_or_else(|_| {
                    panic!("{id}: standalone grammar is not history preservation")
                });
                assert!(!preserves_payment_history(&source, &candidate), "{id}");
                history_only += 1;
            } else {
                assert!(candidate.is_err(), "{id}: closed populated owner grammar");
            }
        }
        assert_eq!(history_only, 4);
    }

    #[test]
    fn fresh_owner_receipt_is_consumed_with_one_append_and_cannot_replace_a_refusal() {
        for profile in ["mainnet", "chipnet"] {
            let id = format!("{profile}/ownerA/admitted");
            let (source, header) = admission_source(&id);
            let (admitted, _) = reference_case(&id);
            assert!(preserves_payment_history(&source, &admitted));
            assert!(preserves_owner_payment_bindings(&source, &admitted));
            let cause = admitted
                .authority
                .operations
                .iter()
                .find_map(|operation| match &operation.detail {
                    OperationDetail::Payment(payment) => {
                        payment
                            .attempts
                            .last()
                            .unwrap()
                            .owner_request_binding_digest
                    }
                    _ => None,
                })
                .unwrap();
            let mut previous_refusal = source.clone();
            let mut binding = admitted
                .authority
                .request_bindings
                .iter()
                .find(|binding| binding.payload_digest == cause)
                .unwrap()
                .clone();
            binding.result = BindingResult::Refused {
                code: RefusalCode::StaleState,
            };
            previous_refusal.authority.request_bindings.push(binding);
            let encoded = previous_refusal.encode().unwrap();
            State::decode(&encoded, &header)
                .expect("a retained refusal is a valid source, not a consumed cause");
            assert!(!preserves_payment_history(&previous_refusal, &admitted));
            assert!(!preserves_owner_payment_bindings(
                &previous_refusal,
                &admitted
            ));

            let mut wrong_source = source.clone();
            wrong_source.restriction_revision -= 1;
            State::decode(&wrong_source.encode().unwrap(), &header).unwrap();
            assert!(
                !preserves_payment_history(&wrong_source, &admitted),
                "a different old material cannot be grafted onto this new receipt"
            );

            let (mixed, _) = reference_case(&format!("{profile}/ownerD/ended"));
            assert!(preserves_payment_history(&mixed, &mixed));
            assert!(preserves_owner_payment_bindings(&mixed, &mixed));
            let mut changed = mixed.clone();
            let OperationDetail::Payment(payment) = &mut changed
                .authority
                .operations
                .iter_mut()
                .find(|operation| matches!(operation.detail, OperationDetail::Payment(_)))
                .unwrap()
                .detail
            else {
                unreachable!()
            };
            let latest_cause = payment
                .attempts
                .last()
                .unwrap()
                .owner_request_binding_digest;
            payment.attempts[1].owner_request_binding_digest = latest_cause;
            assert!(!preserves_payment_history(&mixed, &changed));
        }
    }
}

fn freshness_context<'a>(
    state: &'a State,
    eligible_plain_sat: u64,
    watch_cache: Option<&WatchCache>,
) -> Context<'a> {
    Context {
        scan: &state.scan,
        discovery_complete: state.discovery_complete,
        recovery_watch_scan: state.needs_recovery_watch_scan(),
        authority_complete: state.authority_complete,
        restricted: state.restricted,
        spending_gate_clear: payments::spending_gate_clear(state),
        change_covered: match state.change_watch_next {
            Some(_) => watch_cache.is_some_and(|cache| cache.change_covered(state)),
            None => matches!(state.seed, bip32::Seed::Raw(_)),
        },
        receive_next: state.receive_watch_end(),
        change_watch_next: state.change_watch_end(),
        last_effect: state.last_effect,
        observation: state.observation.as_ref(),
        availability: state.availability,
        eligible_plain_sat,
    }
}

impl Wallet {
    /// Explicit fresh initialization. Existing or incomplete directories are
    /// never replaced or automatically repaired. The returned wallet is locked
    /// with owner approval required for payments.
    pub fn create(path: &Path, profile: Profile, passphrase: &[u8]) -> Result<Self> {
        Self::create_guided(path, profile, passphrase, false)
    }

    pub(crate) fn create_guided(
        path: &Path,
        profile: Profile,
        passphrase: &[u8],
        fast_start: bool,
    ) -> Result<Self> {
        Self::create_with_policy(
            path,
            profile,
            passphrase,
            authority::Policy::ApprovalRequired,
            fast_start,
            &mut OsEntropy,
            system_clock(),
        )
        .map(|(wallet, _, _)| wallet)
    }

    pub(crate) fn create_with_mnemonic_options(
        path: &Path,
        profile: Profile,
        vault_passphrase: &[u8],
        options: MnemonicOptions<'_>,
        fast_start: bool,
    ) -> Result<Self> {
        Self::initialize_new(
            || Ok(path),
            profile,
            vault_passphrase,
            Initialization::Fresh {
                policy: authority::Policy::ApprovalRequired,
                fast_start,
                account: Some(options),
            },
            &mut OsEntropy,
            system_clock(),
        )
        .map(|initialized| initialized.wallet)
    }

    #[cfg(test)]
    fn create_with(
        path: &Path,
        profile: Profile,
        phrase: &[u8],
        entropy: &mut dyn Entropy,
        clock: Clock,
    ) -> Result<Self> {
        Self::initialize_new(
            || Ok(path),
            profile,
            phrase,
            Initialization::LegacyFixture,
            entropy,
            clock,
        )
        .map(|initialized| initialized.wallet)
    }

    /// Create an empty wallet in autonomous mode for dedicated local setup.
    pub(crate) fn create_dedicated(
        path: &Path,
        profile: Profile,
        phrase: &[u8],
        fast_start: bool,
    ) -> Result<([u8; 16], [u8; 16])> {
        Self::create_with_policy(
            path,
            profile,
            phrase,
            authority::Policy::Autonomous,
            fast_start,
            &mut OsEntropy,
            system_clock(),
        )
        .map(|(_, wallet_id, generation)| (wallet_id, generation))
    }

    pub(crate) fn create_delegated(
        path: &Path,
        profile: Profile,
        phrase: &[u8],
        account: bip32::DelegatedAccount,
        ids: [[u8; 16]; 3],
        policy: authority::Policy,
    ) -> Result<Self> {
        Self::initialize_new(
            || Ok(path),
            profile,
            phrase,
            Initialization::Delegated(account, ids, policy, None),
            &mut OsEntropy,
            system_clock(),
        )
        .map(|result| result.wallet)
    }

    pub(crate) fn create_local_delegated(
        path: &Path,
        profile: Profile,
        phrase: &[u8],
        account: bip32::DelegatedAccount,
        ids: [[u8; 16]; 3],
        policy: authority::Policy,
        reservation: LocalWalletCreation<'_>,
    ) -> Result<Self> {
        Self::initialize_new(
            || Ok(path),
            profile,
            phrase,
            Initialization::Delegated(account, ids, policy, Some(reservation)),
            &mut OsEntropy,
            system_clock(),
        )
        .map(|result| result.wallet)
    }

    fn create_with_policy(
        path: &Path,
        profile: Profile,
        phrase: &[u8],
        policy: authority::Policy,
        fast_start: bool,
        entropy: &mut dyn Entropy,
        clock: Clock,
    ) -> Result<(Self, [u8; 16], [u8; 16])> {
        let initialized = Self::initialize_new(
            || Ok(path),
            profile,
            phrase,
            Initialization::Fresh {
                policy,
                fast_start,
                account: None,
            },
            entropy,
            clock,
        )?;
        Ok((
            initialized.wallet,
            initialized.wallet_id,
            initialized.generation,
        ))
    }

    fn initialize_new<P: AsRef<Path>>(
        destination: impl FnOnce() -> io::Result<P>,
        profile: Profile,
        phrase: &[u8],
        initialization: Initialization<'_>,
        entropy: &mut dyn Entropy,
        clock: Clock,
    ) -> Result<InitializedWallet> {
        passphrase(phrase)?;
        let (policy, fast_start) = match &initialization {
            Initialization::Fresh {
                policy, fast_start, ..
            } => (*policy, *fast_start),
            Initialization::Delegated(_, _, policy, _) => (*policy, false),
            _ => (authority::Policy::ApprovalRequired, false),
        };
        let (delegated_ids, local) = match &initialization {
            Initialization::Delegated(_, ids, _, local) => (Some(*ids), *local),
            _ => (None, None),
        };
        let now = effect_time(clock, local.map_or(0, |local| local.created_at))?;
        let now = local.map_or(now, |local| local.created_at);
        let (seed, restricted, expected_receive, pairing) = match initialization {
            Initialization::RecoveryWords(seed, expected) => (seed, true, expected, None),
            Initialization::PairedOwner(seed, pairing) => (seed, false, None, Some(pairing)),
            Initialization::Delegated(account, _, _, _) => {
                (bip32::Seed::Delegated(Box::new(account)), false, None, None)
            }
            Initialization::Fresh { account, .. } => {
                let generated = random::<32>(entropy)?;
                let seed = if let Some(options) = account {
                    let material = bip39::Entropy::from_slice(generated.as_bytes())
                        .expect("32 bytes are valid BIP39 entropy");
                    options.seed(material, profile)
                } else {
                    bip32::Seed::Words(*generated.as_bytes())
                };
                (seed, false, None, None)
            }
            #[cfg(test)]
            Initialization::LegacyFixture => (
                bip32::Seed::Raw(*random::<32>(entropy)?.as_bytes()),
                false,
                None,
                None,
            ),
        };
        let [wallet_id, generation, account] = if let Some(ids) = delegated_ids {
            if ids.contains(&[0; 16]) || ids[0] == ids[1] || ids[0] == ids[2] || ids[1] == ids[2] {
                return Err(Error::AccountMismatch);
            }
            ids
        } else {
            let wallet_id = identity(entropy, |_| false)?;
            let generation = identity(entropy, |id| *id == wallet_id)?;
            let account = identity(entropy, |id| *id == wallet_id || *id == generation)?;
            [wallet_id, generation, account]
        };
        let (owner, salt, nonce) = match local {
            Some(local) => (
                Secret::from_bytes(*local.owner.as_bytes()),
                local.salt,
                local.nonce,
            ),
            None => (
                random::<32>(entropy)?,
                random::<16>(entropy)?.0,
                random::<24>(entropy)?.0,
            ),
        };
        let header = Header {
            profile,
            wallet_id,
            recovery_generation: generation,
            salt,
            nonce,
            sequence: 1,
            kind: Kind::Snapshot,
            plaintext_schema: 5,
        };
        let authority = AuthorityState {
            approval_at_creation: policy == authority::Policy::ApprovalRequired,
            ..AuthorityState::default()
        };
        let mut scan = wallet_scan::ScanState::new(profile);
        if fast_start {
            scan.start = wallet_scan::ScanStart::Pending;
        } else if let Some(first) = local.and_then(|local| local.first) {
            if profile != Profile::Mainnet
                || first.height <= profile.checkpoint_height()
                || first.hash == [0; 32]
            {
                return Err(Error::InvalidState);
            }
            scan.start = wallet_scan::ScanStart::Bound {
                original: first,
                first,
            };
            scan.selected_tip = first;
        }
        let frontier = |chain| {
            pairing.map_or((0, None), |paired| {
                let branch = paired.plan().branch(chain);
                (branch.start(paired.role()), Some(branch.watch_end()))
            })
        };
        let (receive_next, receive_watch_next) = frontier(DerivationChain::Receive);
        let (change_next, change_watch_next) = frontier(DerivationChain::Change);
        let state = State {
            profile,
            wallet_id,
            generation,
            sequence: 1,
            account,
            seed,
            pairing,
            receive_next,
            receive_watch_next,
            change_next,
            change_watch_next,
            discovery_complete: !restricted,
            authority_complete: !restricted,
            restore: None,
            restricted,
            default_policy: policy,
            policy_revision: authority.initial_policy_revision(),
            last_effect: now,
            restriction_revision: u64::from(restricted),
            owner_commitment: wallet_state::owner_commitment(&owner.0),
            allocations: Vec::new(),
            authority,
            scan,
            recovery_sweeps: Vec::new(),
            observation: None,
            availability: Availability::Unavailable,
        };
        let chipnet = profile == Profile::Chipnet;
        let receive = state
            .seed
            .account(chipnet, false)
            .map_err(|_| Error::Derivation)?;
        let change = state
            .seed
            .account(chipnet, true)
            .map_err(|_| Error::Derivation)?;
        let first_addresses = if restricted {
            let address_hash = |branch: bip32::Key| -> Result<[u8; 20]> {
                let key = branch.child(0).map_err(|_| Error::Derivation)?;
                Ok(cashaddr::hash160(&key.public_key()))
            };
            let receive = address_hash(receive)?;
            if expected_receive.is_some_and(|expected| expected != receive) {
                return Err(Error::AccountMismatch);
            }
            let network = wallet_state::address_network(profile);
            Some([receive, address_hash(change)?].map(|hash| cashaddr::encode(network, &hash)))
        } else {
            None
        };
        let wallet = Self::initialize_at(
            destination,
            state,
            header,
            phrase,
            owner.as_bytes(),
            local.is_some(),
        )?;
        Ok(InitializedWallet {
            wallet,
            wallet_id,
            generation,
            first_addresses,
        })
    }
    fn initialize<P: AsRef<Path>>(
        destination: impl FnOnce() -> io::Result<P>,
        state: State,
        header: Header,
        phrase: &[u8],
        owner: &[u8; 32],
    ) -> Result<Self> {
        Self::initialize_at(destination, state, header, phrase, owner, false)
    }

    fn initialize_at<P: AsRef<Path>>(
        destination: impl FnOnce() -> io::Result<P>,
        state: State,
        mut header: Header,
        phrase: &[u8],
        owner: &[u8; 32],
        reserved: bool,
    ) -> Result<Self> {
        let key = Key::derive(phrase, &header.salt)?;
        header.plaintext_schema = state.snapshot_schema();
        let plaintext = validated_snapshot(&state, &header)?;
        let bytes = key.seal(&header, &plaintext.0)?;
        let path = destination().map_err(Error::Storage)?;
        if reserved {
            let directory = Directory::open(path.as_ref()).map_err(Error::Storage)?;
            directory
                .resume_local_creation(owner, &bytes)
                .map_err(Error::Storage)?;
            return Ok(Self::locked_directory(directory, state.profile, &bytes));
        }
        let directory = Directory::create(path.as_ref()).map_err(Error::Storage)?;
        // Interruption between these writes leaves an incomplete directory that
        // requires explicit recovery, never automatic credential regeneration.
        directory
            .write_new_checked(OWNER_FILE, owner)
            .map_err(publication_failure)?;
        directory
            .publish(&bytes, true)
            .map_err(publication_failure)?;
        Ok(Self::locked_directory(directory, state.profile, &bytes))
    }

    fn locked_directory(directory: Directory, profile: Profile, bytes: &[u8]) -> Self {
        Self {
            directory,
            profile,
            disk_hash: sha256(bytes),
            unlocked: None,
            uncertain: false,
            authentication: auth::Authentication::default(),
            sync_work_lease: std::sync::Weak::new(),
            sync_controller_lease: std::sync::Weak::new(),
            local_receive: None,
            local_funding: None,
            receive_publication: None,
        }
    }

    /// Acquires the exclusive writer. Envelope identity remains unauthenticated
    /// until unlock; this never returns any decrypted wallet projection.
    pub fn open(path: &Path, profile: Profile) -> Result<Self> {
        let directory = Directory::open(path).map_err(Error::Storage)?;
        let bytes = directory.snapshot().map_err(Error::Storage)?;
        Header::parse(&bytes, profile, Kind::Snapshot)?;
        bootstrap(&directory)?;
        Ok(Self::locked_directory(directory, profile, &bytes))
    }
    pub fn is_locked(&self) -> bool {
        self.unlocked.is_none()
    }
    pub fn durability_uncertain(&self) -> bool {
        self.uncertain
    }
    /// Discard in-process keys and sessions, including during failure/Drop.
    /// The runtime durably closes active preparations before acknowledging
    /// owner lock; a force-discarded store is reconciled on ordinary unlock.
    pub fn lock(&mut self) {
        self.authentication.invalidate();
        self.unlocked = None;
    }

    pub fn unlock(&mut self, phrase: &[u8]) -> Result<()> {
        self.unlock_with(phrase, &mut OsEntropy, ordinary_publish)
    }

    fn unlock_with(
        &mut self,
        phrase: &[u8],
        entropy: &mut dyn Entropy,
        publish: Publisher,
    ) -> Result<()> {
        self.unlock_with_chain(phrase, None, entropy, publish, |_| Ok(()))
    }

    fn authenticate_locked_snapshot(&self, phrase: &[u8]) -> Result<(State, Header, Key)> {
        self.available()?;
        passphrase(phrase)?;
        if self.unlocked.is_some() {
            return Err(Error::AlreadyUnlocked);
        }
        let bytes = self.current_bytes()?;
        let header = Header::parse(&bytes, self.profile, Kind::Snapshot)?;
        let key = Key::derive(phrase, &header.salt)?;
        let plaintext = Plaintext(key.open(&header, &bytes)?);
        let state = State::decode(&plaintext.0, &header).map_err(|_| Error::InvalidState)?;
        let owner = bootstrap(&self.directory)?;
        let expected = wallet_state::owner_commitment(&owner.0);
        if expected
            .iter()
            .zip(state.owner_commitment)
            .fold(0, |diff, (a, b)| diff | (a ^ b))
            != 0
        {
            return Err(Error::OwnerMismatch);
        }
        Ok((state, header, key))
    }

    fn unlock_with_chain(
        &mut self,
        phrase: &[u8],
        chain: Option<&Chain>,
        entropy: &mut dyn Entropy,
        publish: Publisher,
        admit: impl FnOnce(&State) -> Result<()>,
    ) -> Result<()> {
        let (state, header, key) = self.authenticate_locked_snapshot(phrase)?;
        admit(&state)?;
        self.unlocked = Some(Unlocked {
            state,
            header,
            key,
            proof: None,
            https_receive_observation: None,
            https_relay: None,
            live_preparation: None,
            relay_wait: None,
            watch_cache: None,
            recovery_watch_build: None,
            receive_peer_status: crate::peer::observe::Status::Unconfigured,
            receive_observation_gap: false,
            receive_confirmed_source: None,
        });
        // Reopened preparations have no compatible process-local lifetime.
        // Reconcile before any SDK session or runtime command may use them.
        let reconciliation = (|| {
            let mut state = self.authority()?.state.clone();
            let revision = state.restriction_revision;
            let detached = if let Some(chain) = chain {
                state.scan.reconcile(chain)?
            } else {
                Vec::new()
            };
            let scan_changed = state.scan != self.authority()?.state.scan;
            if scan_changed {
                state.availability = Availability::Unavailable;
            }
            let normalized = payments::reconcile_startup(&mut state, None)?;
            if let Some(chain) = chain {
                payments::reconcile_detached_observations(&mut state, detached)?;
                payments::invalidate_chain(&mut state, chain)?;
            }
            if scan_changed || normalized || state.restriction_revision != revision {
                self.commit_payment_candidate(state, None, entropy, publish)?;
            }
            Ok(())
        })();
        if let Err(error) = reconciliation {
            // Preserve the original locked context on an ordinary failed
            // unlock; uncertain publication has already retired it. Tentative
            // decrypted material must never survive either failure.
            self.unlocked = None;
            return Err(error);
        }
        self.authentication.invalidate();
        Ok(())
    }
    pub fn info(&self) -> Result<WalletInfo> {
        let state = &self.authority()?.state;
        Ok(WalletInfo {
            profile: state.profile,
            wallet_id: state.wallet_id,
            account_id: state.account,
            recovery_generation: state.generation,
            sequence: state.sequence,
            birthday_height: state.profile.checkpoint_height(),
            birthday_hash: state.profile.checkpoint_hash(),
            receive_next: state.receive_next,
            change_next: state.change_next,
            discovery_complete: state.discovery_complete,
            authority_history_complete: state.authority_complete,
            restricted: state.restricted,
            scan_complete: state.scan.complete(),
            availability: ChainAvailability::Unavailable,
        })
    }

    /// Available only to the local owner of an authenticated word-based wallet.
    #[cfg(any(not(target_os = "macos"), test))]
    pub(crate) fn recovery_words(&self) -> Result<MnemonicBackup> {
        let state = &self.authority()?.state;
        self.current_bytes()?;
        mnemonic_backup(state)
    }

    pub(crate) fn delegated_public_account(
        &self,
        ids: [[u8; 16]; 3],
        policy: authority::Policy,
    ) -> Result<(bip32::AccountPath, bip32::PublicKey)> {
        self.current_bytes()?;
        let state = &self.authority()?.state;
        Self::delegated_account(state, ids, policy)
    }

    pub(crate) fn unlock_delegated_enrollment(
        &mut self,
        phrase: &[u8],
        ids: [[u8; 16]; 3],
        policy: authority::Policy,
        verify: impl FnOnce(bip32::AccountPath, bip32::PublicKey) -> bool,
    ) -> Result<()> {
        self.unlock_with_chain(phrase, None, &mut OsEntropy, ordinary_publish, |state| {
            let (path, key) = Self::delegated_account(state, ids, policy)?;
            if verify(path, key) {
                Ok(())
            } else {
                Err(Error::AccountMismatch)
            }
        })
    }

    fn delegated_account(
        state: &State,
        ids: [[u8; 16]; 3],
        policy: authority::Policy,
    ) -> Result<(bip32::AccountPath, bip32::PublicKey)> {
        if ids != [state.wallet_id, state.generation, state.account]
            || !matches!(state.seed, bip32::Seed::Delegated(_))
            || state.default_policy != policy
            || state.restricted
        {
            return Err(Error::AccountMismatch);
        }
        state
            .seed
            .public_account(state.profile == Profile::Chipnet)
            .map_err(|_| Error::Derivation)
    }

    /// Authenticate the current encrypted snapshot while a separate local
    /// authority holds the writer lock. A browser session still has to pin
    /// subsequent authenticated requests to the returned local identity.
    pub(crate) fn authenticate_owner_snapshot(
        path: &Path,
        profile: Profile,
        phrase: &[u8],
        reveal_words: bool,
    ) -> Result<AuthenticatedOwnerSnapshot> {
        let state = Self::authenticate_owner_state(path, profile, phrase)?;
        Ok(AuthenticatedOwnerSnapshot {
            wallet_id: state.wallet_id,
            generation: state.generation,
            mnemonic: reveal_words.then(|| mnemonic_backup(&state)).transpose()?,
        })
    }

    fn authenticate_owner_state(path: &Path, profile: Profile, phrase: &[u8]) -> Result<State> {
        passphrase(phrase)?;
        let bytes = crate::wallet_disk::read_private_bounded(
            path,
            "wallet.oliv",
            custody::MAX_PLAINTEXT + custody::ENVELOPE_OVERHEAD,
        )
        .map_err(Error::Storage)?;
        let header = Header::parse(&bytes, profile, Kind::Snapshot)?;
        let key = Key::derive(phrase, &header.salt)?;
        let plaintext = Plaintext(key.open(&header, &bytes)?);
        let state = State::decode(&plaintext.0, &header).map_err(|_| Error::InvalidState)?;
        let owner = crate::wallet_disk::read_owner_bootstrap(path).map_err(Error::Storage)?;
        let owner = Secret::from_bytes(owner);
        if wallet_state::owner_commitment(owner.as_bytes()) != state.owner_commitment {
            return Err(Error::OwnerMismatch);
        }
        Ok(state)
    }

    /// Authenticate a stopped wallet for an owner-requested network change.
    /// This leaves its encrypted snapshot and authority history untouched.
    pub(crate) fn verify_guided_connection(&self, phrase: &[u8]) -> Result<[u8; 32]> {
        let (state, _, _) = self.authenticate_locked_snapshot(phrase)?;
        if state.restricted || !state.authority_complete || !state.discovery_complete {
            return Err(Error::Restricted);
        }
        self.current_bytes()?;
        Ok(state.owner_commitment)
    }

    /// Compare the exact receive child in the authenticated restricted wallet
    /// and the words the owner supplied, without opening an authority session.
    pub(crate) fn verify_words_receive_address(
        &self,
        local_phrase: &[u8],
        profile: Profile,
        child_index: u32,
        address_hash: &[u8; 20],
        candidate: &bip32::Seed,
    ) -> Result<()> {
        let (state, _, _) = self.authenticate_locked_snapshot(local_phrase)?;
        if state.profile != profile
            || !state.restricted
            || state.authority_complete
            || state.restore.is_some()
            || !state.seed.is_words()
            || !candidate.is_words()
            || child_index >= bip32::EXHAUSTED
            || receive_child_hash(&state.seed, profile, child_index)? != *address_hash
        {
            return Err(Error::AuthorityUnavailable);
        }
        // Compare canonical options rather than the persisted profile tag.
        let default_path = bip32::AccountPath::for_network(profile == Profile::Chipnet);
        let options = |seed: &bip32::Seed| match seed {
            bip32::Seed::Configured(seed) => (seed.path.clone(), seed.uses_passphrase),
            _ => (default_path.clone(), false),
        };
        if options(&state.seed) != options(candidate)
            || receive_child_hash(candidate, profile, child_index)? != *address_hash
        {
            return Err(Error::AuthorityUnavailable);
        }
        self.current_bytes().map(drop)
    }

    pub(crate) fn scan_first_point(&self) -> Result<Option<ChainPoint>> {
        Ok(self.authority()?.state.scan.first(self.profile))
    }

    pub(crate) fn scan_start_pending(&self) -> Result<bool> {
        Ok(self.authority()?.state.scan.start == wallet_scan::ScanStart::Pending)
    }

    pub(crate) fn allows_mainnet_https_first_receive(&self) -> Result<bool> {
        const PAYMENT_CAPABILITIES: u32 = 8 | 16 | 32;
        let state = &self.authority()?.state;
        Ok(state.profile == Profile::Mainnet
            && state.authority_complete
            && !state.restricted
            && state
                .authority
                .grants
                .iter()
                .all(|grant| grant.capabilities & PAYMENT_CAPABILITIES == 0))
    }

    pub(crate) fn record_https_receive_observation(
        &mut self,
        point: ChainPoint,
        observed: &Sample,
    ) -> Result<()> {
        // The receive-only engine calls this after a post-scan tip recheck.
        // Keep it process-local and separate from the spending proof.
        let unlocked = self.unlocked.as_mut().ok_or(Error::Locked)?;
        unlocked.https_receive_observation = Some((point, observed.clone()));
        Ok(())
    }

    fn https_first_receive_current(&self, chain: &Chain, now: &Sample) -> Result<bool> {
        let unlocked = self.authority()?;
        let Some((point, observed)) = &unlocked.https_receive_observation else {
            return Ok(false);
        };
        let state = &unlocked.state;
        Ok(
            matches!(state.scan.start, wallet_scan::ScanStart::Bound { .. })
                && state.discovery_complete
                && state.scan.scan_tip == Some(*point)
                && state.scan.matches_selected_chain(chain)
                && wallet_freshness::header_observation_current(chain, *point, observed, now)
                && self.allows_mainnet_https_first_receive()?,
        )
    }

    pub(crate) fn permits_https_header_bootstrap(&self) -> Result<bool> {
        let state = &self.authority()?.state;
        Ok(state.seed.is_words()
            && !state.restricted
            && state.scan.start == wallet_scan::ScanStart::Pending)
    }

    pub(crate) fn needs_recovery_watch_scan(&self) -> Result<bool> {
        Ok(self.authority()?.state.needs_recovery_watch_scan())
    }

    pub fn scan_view(&self) -> Result<ScanView> {
        let state = &self.authority()?.state;
        let totals = if state.discovery_complete && state.scan.complete() {
            Some(state.scan.totals()?)
        } else {
            None
        };
        Ok(ScanView {
            selected_tip: state.scan.selected_tip,
            scan_tip: state.scan.scan_tip,
            scan_complete: state.scan.complete(),
            discovery_complete: state.discovery_complete,
            availability: ChainAvailability::Unavailable,
            observed_at_utc: state
                .observation
                .map(|observation| observation.observed_utc),
            spend_ready: false,
            blocker: Some(Blocker::Unavailable),
            confirmed_sat: totals.map(|t| t.confirmed_sat),
            immature_sat: totals.map(|t| t.immature_sat),
            eligible_plain_sat: totals.map(|t| t.eligible_plain_sat),
            unsupported_token_sat: totals.map(|t| t.unsupported_token_sat),
            unsupported_token_output_count: totals.map(|t| t.unsupported_token_output_count),
            utxo_count: state.scan.utxos.len(),
            transaction_count: state.scan.transaction_history.len(),
        })
    }

    /// Checks both durable sources and process-local evidence. This never
    /// refreshes stores, unlocks, synchronizes or turns a stored label into proof.
    pub fn sync_view(&self, store: &ChainStore) -> Result<ScanView> {
        self.sync_view_with(store, None)
    }

    pub(crate) fn sync_view_sampled(
        &self,
        store: &ChainStore,
        sample: &Sample,
    ) -> Result<ScanView> {
        self.sync_view_with(store, Some(sample))
    }

    fn sync_view_with(&self, store: &ChainStore, sample: Option<&Sample>) -> Result<ScanView> {
        self.current_bytes()?;
        store.verify_current().map_err(Error::ChainStore)?;
        self.scan_view_at(store.chain(), sample, None)
    }

    /// Pure evaluation after the caller's actual source barrier. Final clock
    /// guards reuse it without filesystem work after their last sample. The
    /// payment owner proves exact inputs/coverage before excluding its own hold.
    fn scan_view_at(
        &self,
        chain: &Chain,
        sample: Option<&Sample>,
        payment: Option<[u8; 16]>,
    ) -> Result<ScanView> {
        let unlocked = self.authority()?;
        if chain.profile() != unlocked.state.profile {
            return Err(Error::ProfileMismatch);
        }
        let mut view = self.scan_view()?;
        if !unlocked.state.scan.matches_selected_chain(chain) {
            view.blocker = Some(Blocker::StaleState);
            return Ok(view);
        }
        let mut context = freshness_context(
            &unlocked.state,
            view.eligible_plain_sat.unwrap_or(0),
            unlocked.watch_cache.as_ref(),
        );
        if let Some(id) = payment {
            if !unlocked.state.authority.operations.iter().any(|op| {
                op.operation_id == id
                    && matches!(&op.detail, OperationDetail::Payment(detail)
                            if detail.preview.is_some()
                                && (payments::active_id(&unlocked.state) == Some(id)
                                    || detail.liability_held()))
            }) {
                return Err(Error::InvalidState);
            }
            // Exclude only this operation's hold. A different liability still
            // blocks the purpose-specific query, including overlapping claims.
            // The public account view continues to see every persisted hold.
            context.spending_gate_clear = payments::owns_sole_hold(&unlocked.state, id);
            context.change_covered = true;
        }
        let proof = unlocked.proof.as_ref();
        let evaluation = match sample {
            Some(sample) => wallet_freshness::evaluate_at(chain, context, proof, sample),
            None => wallet_freshness::evaluate(chain, context, proof),
        };
        view.availability = evaluation.availability;
        view.spend_ready = evaluation.spend_ready;
        view.blocker = evaluation.blocker;
        Ok(view)
    }

    pub(crate) fn effect_floor(&self) -> Result<u64> {
        let floor = self.authority()?.state.last_effect;
        self.current_bytes()?;
        Ok(floor)
    }

    /// One active detached run per wallet instance. Work/completion keep the
    /// marker alive even if their original run owner is dropped.
    pub(crate) fn claim_sync_run(&mut self, marker: &std::sync::Arc<()>) -> Result<()> {
        self.authority()?;
        self.current_bytes()?;
        if let Some(active) = self.sync_work_lease.upgrade() {
            if !std::sync::Arc::ptr_eq(&active, marker) {
                return Err(Error::Busy);
            }
        } else {
            self.sync_work_lease = std::sync::Arc::downgrade(marker);
        }
        Ok(())
    }

    fn clear_proof(&mut self) {
        if let Some(unlocked) = &mut self.unlocked {
            unlocked.proof = None;
            unlocked.https_receive_observation = None;
        }
    }

    fn ensure_watch_cache(&mut self, state: &State) -> Result<&WatchCache> {
        let unlocked = self.authority()?;
        // Every production candidate belongs to this unlocked identity. Do
        // not reuse a same-sized script set from another wallet or seed.
        if state.profile != unlocked.state.profile
            || state.wallet_id != unlocked.state.wallet_id
            || state.generation != unlocked.state.generation
            || state.account != unlocked.state.account
            || state.seed != unlocked.state.seed
        {
            return Err(Error::InvalidState);
        }
        if unlocked
            .watch_cache
            .as_ref()
            .is_none_or(|cache| !cache.matches(state))
        {
            let mut cache = WatchCache {
                receive_watch_next: state.receive_watch_end(),
                change_watch_next: state.change_watch_end(),
                pairing: state.pairing,
                watches: watch_scripts(state)?,
                last_change_child: None,
            };
            cache.index(state.has_full_recovery_scope())?;
            self.unlocked.as_mut().ok_or(Error::Locked)?.watch_cache = Some(cache);
        }
        Ok(self
            .authority()?
            .watch_cache
            .as_ref()
            .expect("a successful build retains its matching public scripts"))
    }

    fn sync_candidate(&mut self, chain: &Chain, sample: &Sample) -> Result<State> {
        self.clear_proof();
        self.authority()?;
        self.current_bytes()?;
        let mut state = self.authority()?.state.clone();
        if chain.profile() != state.profile {
            return Err(Error::ProfileMismatch);
        }
        state.last_effect = effect_time(Clock::Healthy(sample.utc()), state.last_effect)?;
        state.availability = Availability::CatchingUp;
        Ok(state)
    }

    pub(crate) fn recovery_expansion_due(&self) -> Result<bool> {
        let state = &self.authority()?.state;
        let existing = u64::from(state.receive_watch_end()) + u64::from(state.change_watch_end());
        Ok(state.can_expand_recovery_scope()
            && (state.scan.complete() || existing > wallet_scan::MAX_WATCHES as u64))
    }

    pub(crate) fn recovery_cache_pending(&self) -> Result<bool> {
        let unlocked = self.authority()?;
        Ok(unlocked.state.has_full_recovery_scope()
            && unlocked
                .watch_cache
                .as_ref()
                .is_none_or(|cache| !cache.matches(&unlocked.state)))
    }

    pub(crate) fn prepare_recovery_watches(&mut self, chain: &Chain, now: &Sample) -> Result<bool> {
        let expand = self.recovery_expansion_due()?;
        if !expand && !self.recovery_cache_pending()? {
            return Ok(true);
        }
        // Keep the first covered subtotal readable while deriving in small
        // steps. The wider scope and scan reset become durable together.
        const BATCH: u32 = 256;
        let limit = wallet_scan::RECOVERY_BRANCH_LIMIT;
        let unlocked = self.unlocked.as_mut().ok_or(Error::Locked)?;
        let mut build = unlocked.recovery_watch_build.take().unwrap_or_default();
        let (branch, next) = if build.receive_watch_next < limit {
            (DerivationChain::Receive, &mut build.receive_watch_next)
        } else {
            (DerivationChain::Change, &mut build.change_watch_next)
        };
        let end = (*next + BATCH).min(limit);
        build
            .watches
            .try_reserve((end - *next) as usize)
            .map_err(|_| Error::ResourceUnavailable)?;
        append_watch_scripts(
            &unlocked.state.seed,
            unlocked.state.profile,
            branch,
            *next..end,
            &mut build.watches,
        )?;
        *next = end;
        if build.change_watch_next != limit {
            unlocked.recovery_watch_build = Some(build);
            return Ok(false);
        }

        build.index(true)?;
        if expand {
            let mut state = self.sync_candidate(chain, now)?;
            state.receive_watch_next = Some(limit);
            state.change_watch_next = Some(limit);
            payments::invalidate_watch(&mut state)?;
            state.scan.reset();
            self.commit_scan(state, &mut OsEntropy, ordinary_publish)?;
        }
        self.unlocked.as_mut().ok_or(Error::Locked)?.watch_cache = Some(build);
        Ok(true)
    }

    pub(crate) fn has_reconciliation_history(&self) -> Result<bool> {
        Ok(self
            .authority()?
            .state
            .authority
            .operations
            .iter()
            .any(|operation| {
                matches!(&operation.detail, authority::OperationDetail::Payment(payment)
                if !payment.attempts.is_empty() || !payment.resolution_history.is_empty())
            }))
    }

    pub(crate) fn begin_passive_sync(&mut self, chain: &Chain, sample: &Sample) -> Result<()> {
        if !self.has_reconciliation_history()? {
            return Err(Error::StaleState);
        }
        self.begin_existing_watch_sync(chain, sample)
    }

    pub(crate) fn begin_receive_sync(&mut self, chain: &Chain, sample: &Sample) -> Result<()> {
        if self.authority()?.state.scan.scan_tip.is_none() {
            self.begin_sync(chain, sample)
        } else {
            self.begin_existing_watch_sync(chain, sample)
        }
    }

    fn begin_existing_watch_sync(&mut self, chain: &Chain, sample: &Sample) -> Result<()> {
        let state = &self.authority()?.state;
        if state.seed.is_words()
            && !state.restricted
            && state.change_watch_next.is_none()
            && payments::spending_gate_clear(state)
        {
            // A direct block scan can precede the first network run. Backfill
            // a bounded change scope before allowing new preparations.
            return self.begin_sync(chain, sample);
        }
        let mut state = self.sync_candidate(chain, sample)?;
        let watches = self.ensure_watch_cache(&state)?;
        if state.needs_recovery_watch_scan() && !state.has_full_recovery_scope() {
            // Older snapshots may have scanned a fixed range on either branch.
            let used = state.scan.retained_address_use();
            if extend_recovery_watches(&mut state, watches, used)? {
                payments::invalidate_watch(&mut state)?;
                state.scan.reset();
                self.ensure_watch_cache(&state)?;
            }
        }
        self.commit_scan(state, &mut OsEntropy, ordinary_publish)
    }

    pub(crate) fn begin_sync(&mut self, chain: &Chain, sample: &Sample) -> Result<()> {
        self.begin_sync_with_watches(chain, sample, true)
    }

    pub(crate) fn begin_recovery_sweep_sync(
        &mut self,
        chain: &Chain,
        sample: &Sample,
    ) -> Result<()> {
        self.check_recovery_sweep_source()?;
        self.begin_sync_with_watches(chain, sample, false)
    }

    fn begin_sync_with_watches(
        &mut self,
        chain: &Chain,
        sample: &Sample,
        eager: bool,
    ) -> Result<()> {
        let mut state = self.sync_candidate(chain, sample)?;
        let old_receive_end = state.receive_watch_end();
        let old_end = state.change_watch_end();
        // An offline pair shares immutable bounds, including when one lane
        // has no remaining candidates. Only an unpaired wallet can refill.
        if state.pairing.is_none() {
            if state.needs_recovery_watch_scan() {
                if state.receive_watch_next.is_none() {
                    state.receive_watch_next = Some(recovery_receive_end(
                        &state,
                        old_receive_end,
                        RECOVERY_ADDRESS_GAP,
                    )?);
                }
            } else if payments::active_id(&state).is_none()
                && (state.receive_watch_next.is_none() || state.receive_next == old_receive_end)
            {
                let maximum =
                    (wallet_scan::MAX_WATCHES as u32).saturating_sub(state.change_watch_end());
                let end = old_receive_end
                    .saturating_add(64)
                    .min(maximum)
                    .max(old_receive_end);
                state.receive_watch_next = Some(end);
            }
            if payments::active_id(&state).is_none()
                && (state.change_watch_next.is_none() || !payments::change_covered(&state))
            {
                // Refill outside any preparation lifetime. At the local limit,
                // continue synchronizing the existing scope without claiming that
                // another change candidate exists.
                state.change_watch_next = Some(next_change_watch_end(&state));
            }
        }
        if state.change_watch_end() != old_end || state.receive_watch_end() != old_receive_end {
            payments::invalidate_watch(&mut state)?;
            state.scan.reset();
        }
        // Do derivation during ordinary work, before the controller's final
        // observation sample. The cache itself supplies no scan or peer proof.
        if eager {
            self.ensure_watch_cache(&state)?;
        }
        self.commit_scan(state, &mut OsEntropy, ordinary_publish)
    }

    pub(crate) fn sync_reconcile(&mut self, chain: &Chain, sample: &Sample) -> Result<()> {
        let mut state = self.sync_candidate(chain, sample)?;
        let detached = state.scan.reconcile(chain)?;
        payments::reconcile_detached_observations(&mut state, detached)?;
        payments::invalidate_chain(&mut state, chain)?;
        self.commit_scan(state, &mut OsEntropy, ordinary_publish)
    }

    pub(crate) fn sync_scan_block(
        &mut self,
        chain: &Chain,
        block: &Block<'_>,
        sample: &Sample,
    ) -> Result<()> {
        let mut state = self.sync_candidate(chain, sample)?;
        if !wallet_freshness::supports_next(chain) {
            return Err(Error::Freshness(Blocker::UnsupportedData));
        }
        self.apply_scanned_block(&mut state, chain, block)?;
        self.commit_scan(state, &mut OsEntropy, ordinary_publish)
    }

    pub(crate) fn complete_sync(
        &mut self,
        chain: &Chain,
        observed: &Sample,
        now: &Sample,
    ) -> Result<()> {
        self.complete_sync_with(chain, observed, now, &mut OsEntropy, ordinary_publish)
    }

    pub(crate) fn complete_sync_evidence(
        &mut self,
        chain: &Chain,
        body: &Block<'_>,
        observed: &Sample,
        now: &Sample,
    ) -> Result<()> {
        self.complete_sync_evidence_with(
            chain,
            body,
            observed,
            now,
            &mut OsEntropy,
            ordinary_publish,
        )
    }

    fn complete_sync_with(
        &mut self,
        chain: &Chain,
        observed: &Sample,
        now: &Sample,
        entropy: &mut dyn Entropy,
        publish: Publisher,
    ) -> Result<()> {
        self.complete_sync_candidate_with(chain, None, observed, now, entropy, publish)
    }

    fn complete_sync_evidence_with(
        &mut self,
        chain: &Chain,
        body: &Block<'_>,
        observed: &Sample,
        now: &Sample,
        entropy: &mut dyn Entropy,
        publish: Publisher,
    ) -> Result<()> {
        self.complete_sync_candidate_with(chain, Some(body), observed, now, entropy, publish)
    }

    fn complete_sync_candidate_with(
        &mut self,
        chain: &Chain,
        body: Option<&Block<'_>>,
        observed: &Sample,
        now: &Sample,
        entropy: &mut dyn Entropy,
        publish: Publisher,
    ) -> Result<()> {
        let mut state = self.sync_candidate(chain, now)?;
        if observed.utc() > now.utc() {
            return Err(Error::ClockBackwards);
        }
        self.ensure_watch_cache(&state)?;
        let proof = Proof::mint(
            chain,
            &state.scan,
            state.discovery_complete,
            state.receive_watch_end(),
            state.change_watch_end(),
            observed,
        )
        .map_err(Error::Freshness)?;
        state.observation = Some(proof.observation());
        state.availability = Availability::Current;
        let eligible = state.scan.totals()?.eligible_plain_sat;
        let evaluation = wallet_freshness::evaluate_at(
            chain,
            freshness_context(&state, eligible, self.authority()?.watch_cache.as_ref()),
            Some(&proof),
            now,
        );
        state.availability = evaluation.availability;
        payments::invalidate_chain(&mut state, chain)?;
        if evaluation.availability == Availability::Current {
            let watches = self.ensure_watch_cache(&state)?;
            payments::settle_confirmed_at(&mut state, chain, &watches.watches, now)?;
            if let Some(body) = body {
                payments::settle_conflicts_at(&mut state, chain, body, now)?;
            }
        }
        self.commit_scan(state, entropy, publish)?;
        if evaluation.availability == Availability::Current {
            self.unlocked
                .as_mut()
                .expect("committed unlocked state")
                .proof = Some(proof);
        }
        Ok(())
    }

    pub(crate) fn interrupt_sync(&mut self, availability: Availability) -> Result<()> {
        self.clear_proof();
        if availability == Availability::Current {
            return Err(Error::InvalidState);
        }
        self.authority()?;
        self.current_bytes()?;
        let mut state = self.authority()?.state.clone();
        state.availability = availability;
        self.commit_scan(state, &mut OsEntropy, ordinary_publish)
    }

    /// Raw owner diagnostics include token-bearing and partial-view records.
    /// This is not the future protocol's plain-BCH-only paginated UTXO list.
    pub fn scanned_utxos(&self) -> Result<Vec<Utxo>> {
        Ok(self.authority()?.state.scan.utxos.clone())
    }

    pub fn scanned_transactions(&self) -> Result<Vec<TransactionRecord>> {
        Ok(self.authority()?.state.scan.transaction_history.clone())
    }

    pub fn reconcile_chain(&mut self, chain: &Chain) -> Result<ScanView> {
        self.reconcile_with(chain, &mut OsEntropy, ordinary_publish)
    }

    fn reconcile_with(
        &mut self,
        chain: &Chain,
        entropy: &mut dyn Entropy,
        publish: Publisher,
    ) -> Result<ScanView> {
        self.clear_proof();
        let mut state = self.authority()?.state.clone();
        state.availability = Availability::Unavailable;
        if chain.profile() != state.profile {
            return Err(Error::ProfileMismatch);
        }
        let detached = state.scan.reconcile(chain)?;
        payments::reconcile_detached_observations(&mut state, detached)?;
        payments::invalidate_chain(&mut state, chain)?;
        self.commit_scan(state, entropy, publish)?;
        self.scan_view()
    }

    pub fn scan_block(&mut self, chain: &Chain, block: &Block<'_>) -> Result<ScanView> {
        self.scan_with(chain, block, &mut OsEntropy, ordinary_publish)
    }

    fn scan_with(
        &mut self,
        chain: &Chain,
        block: &Block<'_>,
        entropy: &mut dyn Entropy,
        publish: Publisher,
    ) -> Result<ScanView> {
        self.clear_proof();
        let mut state = self.authority()?.state.clone();
        state.availability = Availability::Unavailable;
        if chain.profile() != state.profile {
            return Err(Error::ProfileMismatch);
        }
        self.apply_scanned_block(&mut state, chain, block)?;
        self.commit_scan(state, entropy, publish)?;
        self.scan_view()
    }

    fn apply_scanned_block(
        &mut self,
        state: &mut State,
        chain: &Chain,
        block: &Block<'_>,
    ) -> Result<()> {
        let detached = state.scan.reconcile(chain)?;
        payments::reconcile_detached_observations(state, detached)?;
        payments::invalidate_chain(state, chain)?;
        let priors = payments::capture_block_priors(state, block)?;
        let watches = self.ensure_watch_cache(state)?;
        let applied = if state.has_full_recovery_scope() {
            state.scan.apply_recovery(chain, block, &watches.watches)?
        } else {
            state.scan.apply(chain, block, &watches.watches)?
        };
        payments::reconcile_detached_observations(state, applied.detached)?;
        let hash = block.hash();
        let height = chain
            .tip(&hash)
            .ok_or(wallet_scan::Error::MissingHeader)?
            .height;
        payments::attach_block_priors(state, wallet_scan::ChainPoint { height, hash }, priors)?;
        payments::invalidate_spent(state, block)?;
        payments::invalidate_chain(state, chain)?;
        if state.needs_recovery_watch_scan()
            && !state.has_full_recovery_scope()
            && extend_recovery_watches(state, watches, applied.address_use)?
        {
            // The wider scope and cleared accounting are committed together.
            // An earlier block can contain a match for a newly watched child.
            payments::invalidate_watch(state)?;
            state.scan.reset();
        }
        Ok(())
    }

    fn commit_scan(
        &mut self,
        mut state: State,
        entropy: &mut dyn Entropy,
        publish: Publisher,
    ) -> Result<()> {
        let unlocked = self.authority()?;
        if state.scan == unlocked.state.scan
            && state.receive_watch_next == unlocked.state.receive_watch_next
            && state.change_watch_next == unlocked.state.change_watch_next
            && state.observation == unlocked.state.observation
            && state.availability == unlocked.state.availability
            && state.last_effect == unlocked.state.last_effect
            && state.authority == unlocked.state.authority
            && state.restriction_revision == unlocked.state.restriction_revision
        {
            return Ok(());
        }
        state.sequence = state
            .sequence
            .checked_add(1)
            .ok_or(Error::SequenceExhausted)?;
        let mut header = unlocked.header.clone();
        header.sequence = state.sequence;
        header.nonce = self.next_nonce(entropy)?;
        self.commit(state, header, None, publish)
    }

    /// Commits the request binding, allocation, operation and exclusive next
    /// candidate together before returning an address. A retained identical
    /// request is read-only and can be replayed without a healthy effect clock.
    pub fn receive(
        &mut self,
        account: [u8; 16],
        profile: Profile,
        request: [u8; 32],
        clock: Clock,
    ) -> Result<Receive> {
        self.receive_with(
            account,
            profile,
            request,
            clock,
            &mut OsEntropy,
            ordinary_publish,
        )
    }
    fn receive_with(
        &mut self,
        account: [u8; 16],
        profile: Profile,
        request: [u8; 32],
        clock: Clock,
        entropy: &mut dyn Entropy,
        publish: Publisher,
    ) -> Result<Receive> {
        let command = ReceiveRequest {
            wallet_id: self.authority()?.state.wallet_id,
            account_id: account,
            profile,
            request_key: request,
        };
        self.receive_principal_with(
            EffectOrigin::Owner,
            command,
            clock,
            ReceiveFreshness::Offline,
            entropy,
            publish,
        )
    }

    pub(crate) fn reserve_local_receive(
        &mut self,
        enrollment: Enrollment,
        grant: [u8; 16],
        key: &Secret<32>,
        request: [u8; 32],
    ) -> Result<Receive> {
        if !matches!(self.authority()?.state.seed, bip32::Seed::Delegated(_)) {
            return Err(Error::InvalidState);
        }
        self.check_local_grant(enrollment, grant, 1, key)?;
        self.receive_principal_with(
            EffectOrigin::Integration {
                principal: grant,
                credential_generation: 1,
            },
            ReceiveRequest {
                wallet_id: enrollment.wallet_id,
                account_id: enrollment.account_id,
                profile: enrollment.profile,
                request_key: request,
            },
            system_clock(),
            ReceiveFreshness::LocalReservation,
            &mut OsEntropy,
            ordinary_publish,
        )
    }

    pub(crate) fn configure_local_receive(
        &mut self,
        reserved: LocalReceive,
        principal: [u8; 16],
    ) -> Result<()> {
        let state = &self.authority()?.state;
        let binding = state
            .authority
            .find_binding(&principal, EffectTag::Receive, &reserved.request)
            .ok_or(Error::InvalidState)?;
        if !matches!(binding.result, BindingResult::Operation { operation_id } if operation_id == reserved.operation)
            || !state.allocations.iter().any(|row| {
                row.index == 0
                    && row.chain == DerivationChain::Receive
                    && row.binding_digest == binding.payload_digest
                    && row.script == cashaddr::p2pkh_script(&reserved.hash)
            })
        {
            return Err(Error::InvalidState);
        }
        self.local_receive = Some(reserved);
        Ok(())
    }

    pub(crate) fn has_local_receive(&self) -> bool {
        self.local_receive.is_some()
    }

    #[cfg(any(target_os = "macos", test))]
    pub(crate) fn set_receive_publication(
        &mut self,
        allowed: impl Fn() -> bool + Send + Sync + 'static,
    ) {
        self.receive_publication = Some(Box::new(allowed));
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn require_local_funding(
        &mut self,
        qualified: impl Fn(ChainPoint) -> bool + Send + Sync + 'static,
    ) {
        self.local_funding = Some(Box::new(qualified));
    }

    fn check_receive_publication(&self) -> Result<()> {
        if self
            .receive_publication
            .as_ref()
            .is_some_and(|allowed| !allowed())
        {
            return Err(Error::AuthorityUnavailable);
        }
        if let Some(qualified) = &self.local_funding
            && (self.receive_peer_status() != crate::peer::observe::Status::Online
                || !qualified(self.authority()?.state.scan.selected_tip))
        {
            return Err(Error::StaleState);
        }
        Ok(())
    }

    fn check_receive_at(&self, store: Option<&ChainStore>, sample: Option<&Sample>) -> Result<()> {
        self.check_receive_publication()?;
        if self.local_funding.is_none() {
            return Ok(());
        }
        let store = store.ok_or(Error::StaleState)?;
        let sample = sample.ok_or(Error::StaleState)?;
        let view = self.scan_view_at(store.chain(), Some(sample), None)?;
        if view.availability != Availability::Current
            || !view.scan_complete
            || !view.discovery_complete
            || view.scan_tip != Some(view.selected_tip)
        {
            return Err(Error::StaleState);
        }
        Ok(())
    }

    /// Receives only through a currently authenticated integration. Maintenance
    /// and current authority are checked before replay and before disclosure.
    pub fn receive_authenticated(
        &mut self,
        session: &IntegrationSession,
        command: ReceiveRequest,
        store: &ChainStore,
        clock: &mut crate::runtime_clock::ClockMonitor,
    ) -> Result<Receive> {
        let floor = self
            .effect_floor()
            .map_err(|_| Error::AuthorityUnavailable)?;
        let sample = clock
            .sample(floor)
            .map_err(|_| Error::AuthorityUnavailable)?;
        let outcome = self.receive_authenticated_with(
            session,
            command,
            store,
            &sample,
            &mut OsEntropy,
            ordinary_publish,
        );
        // Preserve a concrete publication/source failure. It discloses no
        // retained result and may require an explicit locked reopen.
        if matches!(
            &outcome,
            Err(Error::Storage(_) | Error::DurabilityUncertain(_) | Error::ExternalChange)
        ) {
            return outcome;
        }
        let floor = self
            .effect_floor()
            .map_err(|_| Error::AuthorityUnavailable)?;
        let after = clock
            .sample(floor)
            .map_err(|_| Error::AuthorityUnavailable)?;
        self.finish_receive_disclosure(session, store, &after, &mut OsEntropy, ordinary_publish)?;
        outcome
    }

    fn receive_authenticated_with(
        &mut self,
        session: &IntegrationSession,
        command: ReceiveRequest,
        store: &ChainStore,
        sample: &Sample,
        entropy: &mut dyn Entropy,
        publish: Publisher,
    ) -> Result<Receive> {
        self.maintain_expiry_with(sample, entropy, publish)
            .map_err(authority_maintenance_error)?;
        auth::validate_integration(self, store, session, sample, 4)?;
        self.check_receive_at(Some(store), Some(sample))?;
        let state = &self
            .authority()
            .map_err(|_| Error::AuthorityUnavailable)?
            .state;
        if command.wallet_id != state.wallet_id
            || command.account_id != state.account
            || command.profile != state.profile
        {
            return Err(Error::AuthorityUnavailable);
        }
        let origin = EffectOrigin::Integration {
            principal: session.principal_id(),
            credential_generation: session.credential_generation(),
        };
        self.receive_principal_with(
            origin,
            command,
            Clock::Healthy(sample.utc()),
            ReceiveFreshness::Chain(store.chain(), sample),
            entropy,
            publish,
        )
    }

    fn finish_receive_disclosure(
        &mut self,
        session: &IntegrationSession,
        store: &ChainStore,
        sample: &Sample,
        entropy: &mut dyn Entropy,
        publish: Publisher,
    ) -> Result<()> {
        self.maintain_expiry_with(sample, entropy, publish)
            .map_err(authority_maintenance_error)?;
        auth::validate_integration(self, store, session, sample, 4)?;
        self.check_receive_at(Some(store), Some(sample))
    }

    fn receive_principal_with(
        &mut self,
        origin: EffectOrigin,
        command: ReceiveRequest,
        clock: Clock,
        freshness: ReceiveFreshness<'_>,
        entropy: &mut dyn Entropy,
        publish: Publisher,
    ) -> Result<Receive> {
        let ReceiveRequest {
            wallet_id,
            account_id: account,
            profile,
            request_key: request,
        } = command;
        let principal = origin.principal();
        let unlocked = self.authority()?;
        if wallet_id != unlocked.state.wallet_id {
            return Err(Error::AuthorityUnavailable);
        }
        if let Some(binding) =
            unlocked
                .state
                .authority
                .find_binding(&principal, EffectTag::Receive, &request)
        {
            if binding.canonical_payload != authority::account_payload(&account, profile) {
                return Err(Error::RequestConflict);
            }
            self.current_bytes()?;
            return match binding.result {
                BindingResult::Operation { .. } => {
                    let allocation = unlocked
                        .state
                        .allocations
                        .iter()
                        .find(|allocation| allocation.binding_digest == binding.payload_digest)
                        .ok_or(Error::InvalidState)?;
                    projection(&unlocked.state, allocation)
                }
                BindingResult::Refused { code } => Err(Error::RetainedRefusal(code)),
                _ => Err(Error::InvalidState),
            };
        }
        let unlocked = self.authority()?;
        if account != unlocked.state.account {
            return Err(Error::AccountMismatch);
        }
        if profile != self.profile {
            return Err(Error::ProfileMismatch);
        }
        if unlocked.state.restricted {
            return Err(Error::Restricted);
        }
        let first = unlocked.state.receive_next == 0;
        match freshness {
            ReceiveFreshness::LocalReservation if first => {}
            ReceiveFreshness::LocalReservation => return Err(Error::InvalidState),
            ReceiveFreshness::Chain(chain, sample)
                if self.local_receive.is_some()
                    || (first
                        && unlocked.state.scan.start != wallet_scan::ScanStart::Checkpoint) =>
            {
                if self.scan_view_at(chain, Some(sample), None)?.availability
                    != Availability::Current
                    && !self.https_first_receive_current(chain, sample)?
                {
                    return Err(Error::StaleState);
                }
            }
            ReceiveFreshness::Offline
                if self.local_receive.is_some()
                    || first && unlocked.state.scan.start != wallet_scan::ScanStart::Checkpoint =>
            {
                return Err(Error::StaleState);
            }
            _ => {}
        }
        let now = effect_time(clock, unlocked.state.last_effect)?;
        let mut state = unlocked.state.clone();
        let branch = state
            .seed
            .account(self.profile == Profile::Chipnet, false)
            .map_err(|_| Error::Derivation)?;
        let (child, index, next) =
            if let Some((plan, role)) = state.paired_branch(DerivationChain::Receive) {
                plan.next_child(role, state.receive_next, &branch)
                    .map_err(paired_allocation_error)?
                    .ok_or(Error::AddressExhausted)?
            } else {
                branch
                    .next(state.receive_next)
                    .map_err(|error| match error {
                        bip32::Error::Exhausted => Error::AddressExhausted,
                        _ => Error::Derivation,
                    })?
            };
        let used = |id: &[u8; 16]| retained_identity_in_use(&state, id);
        let id = identity(entropy, used)?;
        let operation = identity(entropy, |candidate| *candidate == id || used(candidate))?;
        let public_key = child.public_key();
        let payload = authority::account_payload(&account, profile).to_vec();
        let digest = authority::binding_digest(
            &state.wallet_id,
            &principal,
            EffectTag::Receive,
            &request,
            authority::REQUEST_FORMAT,
            &payload,
        )
        .map_err(|_| Error::InvalidState)?;
        let allocation = Allocation {
            id,
            chain: DerivationChain::Receive,
            index,
            public_key,
            script: cashaddr::p2pkh_script(&cashaddr::hash160(&public_key)),
            binding_digest: digest,
        };
        state.authority.request_bindings.push(RequestBinding {
            principal_id: principal,
            effect_tag: EffectTag::Receive,
            request_key: request,
            request_format: authority::REQUEST_FORMAT,
            canonical_payload: payload,
            payload_digest: digest,
            result: BindingResult::Operation {
                operation_id: operation,
            },
        });
        state.authority.operations.push(Operation {
            operation_id: operation,
            origin_principal_id: principal,
            origin_grant_id: (principal != [0; 16]).then_some(principal),
            origin_credential_generation: origin.credential_generation(),
            origin_recovery_generation: state.generation,
            account_id: state.account,
            request_binding_digest: digest,
            detail: OperationDetail::Receive {
                allocation_id: id,
                published_at_utc: now,
            },
        });
        let response = projection(&state, &allocation)?;
        state.allocations.push(allocation);
        state.receive_next = next;
        if let Some(end) = &mut state.receive_watch_next {
            *end = (*end).max(next);
        }
        if state.receive_watch_end() != unlocked.state.receive_watch_end() {
            if u64::from(state.receive_watch_end()) + u64::from(state.change_watch_end())
                > wallet_scan::MAX_WATCHES as u64
            {
                return Err(Error::ResourceUnavailable);
            }
            // A new script outside the established range has no historical
            // coverage. Retain all authority and restore affected liabilities
            // before requiring genuine inclusive backfill.
            payments::invalidate_watch(&mut state)?;
            state.scan.reset();
            state.availability = Availability::Unavailable;
        }
        state.last_effect = now;
        self.commit_payment_candidate(state, Some(now), entropy, publish)?;
        Ok(response)
    }

    /// Changes only the encryption epoch, not seed, IDs or issued frontiers.
    pub fn rotate_passphrase(&mut self, phrase: &[u8], clock: Clock) -> Result<()> {
        self.rotate_with(phrase, clock, &mut OsEntropy, ordinary_publish)
    }
    fn rotate_with(
        &mut self,
        phrase: &[u8],
        clock: Clock,
        entropy: &mut dyn Entropy,
        publish: Publisher,
    ) -> Result<()> {
        passphrase(phrase)?;
        let unlocked = self.authority()?;
        let now = effect_time(clock, unlocked.state.last_effect)?;
        let mut state = unlocked.state.clone();
        let mut header = unlocked.header.clone();
        state.sequence = state
            .sequence
            .checked_add(1)
            .ok_or(Error::SequenceExhausted)?;
        state.last_effect = now;
        let salt = random::<16>(entropy)?.0;
        if salt == header.salt {
            return Err(Error::InvalidRandomIdentity);
        }
        header.salt = salt;
        header.sequence = state.sequence;
        header.nonce = self.next_nonce(entropy)?;
        let key = Key::derive(phrase, &header.salt)?;
        self.commit(state, header, Some(key), publish)
    }

    /// Creates an independently encrypted package inside this private directory.
    /// Only a single new filename is accepted; this is not a file-reading API.
    pub fn export_recovery(
        &mut self,
        filename: &str,
        phrase: &[u8],
        clock: Clock,
    ) -> Result<RecoveryReceipt> {
        self.export_with(filename, phrase, clock, &mut OsEntropy)
    }
    fn export_with(
        &mut self,
        filename: &str,
        phrase: &[u8],
        clock: Clock,
        entropy: &mut dyn Entropy,
    ) -> Result<RecoveryReceipt> {
        if !valid_filename(filename) {
            return Err(Error::InvalidFilename);
        }
        passphrase(phrase)?;
        let unlocked = self.authority()?;
        effect_time(clock, unlocked.state.last_effect)?;
        self.current_bytes()?;
        let state = &unlocked.state;
        if state
            .recovery_sweeps
            .iter()
            .any(|sweep| sweep.signed.is_some())
        {
            return Err(Error::Busy);
        }
        if state.scan.start == wallet_scan::ScanStart::Pending {
            return Err(Error::StaleState);
        }
        let recovery = Recovery {
            account: state.account,
            seed: state.seed.clone(),
            receive_next: state.receive_next,
            receive_watch_next: state.receive_watch_next,
            change_next: state.change_next,
            change_watch_next: state.change_watch_next,
            default_policy: state.default_policy,
            policy_revision: state.policy_revision,
            frontiers_complete: state.discovery_complete,
            source_sequence: state.sequence,
            source_hash: self.disk_hash,
        };
        let mut header = unlocked.header.clone();
        header.kind = Kind::Recovery;
        header.plaintext_schema = recovery.recovery_schema();
        header.salt = random::<16>(entropy)?.0;
        header.nonce = self.next_nonce(entropy)?;
        if header.salt == unlocked.header.salt {
            return Err(Error::InvalidRandomIdentity);
        }
        let key = Key::derive(phrase, &header.salt)?;
        let plaintext = Plaintext(
            recovery
                .encode(self.profile)
                .map_err(|_| Error::InvalidState)?,
        );
        let bytes = key.seal(&header, &plaintext.0)?;
        let receipt = RecoveryReceipt {
            filename: filename.to_owned(),
            source_sequence: state.sequence,
            source_snapshot_hash: self.disk_hash,
            package_hash: sha256(&bytes),
            authority_history_complete: false,
        };
        self.current_bytes()?;
        if let Err(e) = self.directory.write_new_checked(filename, &bytes) {
            return Err(self.publication_error(e));
        }
        Ok(receipt)
    }

    /// Restores only to a new directory. Known key ranges survive, but history
    /// and old authority do not: the returned wallet is locked and restricted.
    pub fn recover(
        path: &Path,
        profile: Profile,
        package: &[u8],
        recovery_phrase: &[u8],
        new_phrase: &[u8],
    ) -> Result<Self> {
        Self::recover_with(
            path,
            profile,
            package,
            recovery_phrase,
            new_phrase,
            &mut OsEntropy,
            system_clock(),
        )
    }
    fn recover_with(
        path: &Path,
        profile: Profile,
        package: &[u8],
        recovery_phrase: &[u8],
        new_phrase: &[u8],
        entropy: &mut dyn Entropy,
        clock: Clock,
    ) -> Result<Self> {
        Self::recover_with_destination(
            || Ok(path),
            profile,
            package,
            recovery_phrase,
            new_phrase,
            entropy,
            clock,
        )
    }

    /// Allows the guided offline creator to establish a new private parent
    /// only after authenticating the package.
    pub(crate) fn recover_after_authentication(
        destination: impl FnOnce() -> io::Result<std::path::PathBuf>,
        profile: Profile,
        package: &[u8],
        recovery_phrase: &[u8],
        new_phrase: &[u8],
    ) -> Result<Self> {
        Self::recover_with_destination(
            destination,
            profile,
            package,
            recovery_phrase,
            new_phrase,
            &mut OsEntropy,
            system_clock(),
        )
    }

    /// Recover from validated entropy into a new restricted wallet. The
    /// returned receive and change addresses are checks at index zero, with
    /// no allocation or promise of coverage or payment readiness.
    #[cfg(test)]
    pub(crate) fn recover_bip39_after_validation(
        destination: impl FnOnce() -> io::Result<std::path::PathBuf>,
        profile: Profile,
        entropy: &[u8; 32],
        new_phrase: &[u8],
    ) -> Result<(Self, [String; 2])> {
        Self::recover_mnemonic_after_validation(
            destination,
            profile,
            bip32::Seed::Words(*entropy),
            new_phrase,
            None,
        )
    }

    pub(crate) fn recover_mnemonic_after_validation(
        destination: impl FnOnce() -> io::Result<std::path::PathBuf>,
        profile: Profile,
        seed: bip32::Seed,
        new_phrase: &[u8],
        expected_receive: Option<[u8; 20]>,
    ) -> Result<(Self, [String; 2])> {
        let initialized = Self::initialize_new(
            destination,
            profile,
            new_phrase,
            Initialization::RecoveryWords(seed, expected_receive),
            &mut OsEntropy,
            system_clock(),
        )?;
        Ok((
            initialized.wallet,
            initialized
                .first_addresses
                .expect("word restore verifies both branches"),
        ))
    }

    fn recover_with_destination<P: AsRef<Path>>(
        destination: impl FnOnce() -> io::Result<P>,
        profile: Profile,
        package: &[u8],
        recovery_phrase: &[u8],
        new_phrase: &[u8],
        entropy: &mut dyn Entropy,
        clock: Clock,
    ) -> Result<Self> {
        passphrase(recovery_phrase)?;
        passphrase(new_phrase)?;
        let now = effect_time(clock, 0)?;
        let (source, recovery) = authenticate_recovery(package, profile, recovery_phrase)?;
        let sequence = recovery
            .source_sequence
            .checked_add(1)
            .ok_or(Error::SequenceExhausted)?;
        let generation = identity(entropy, |id| {
            *id == source.recovery_generation || *id == source.wallet_id || *id == recovery.account
        })?;
        let owner = random::<32>(entropy)?;
        let header = Header {
            profile,
            wallet_id: source.wallet_id,
            recovery_generation: generation,
            salt: random::<16>(entropy)?.0,
            nonce: random::<24>(entropy)?.0,
            sequence,
            kind: Kind::Snapshot,
            plaintext_schema: 2,
        };
        if header.salt == source.salt || header.nonce == source.nonce {
            return Err(Error::InvalidRandomIdentity);
        }
        let state = State {
            profile,
            wallet_id: source.wallet_id,
            generation,
            sequence,
            account: recovery.account,
            seed: recovery.seed.clone(),
            pairing: None,
            receive_next: recovery.receive_next,
            receive_watch_next: recovery.receive_watch_next,
            change_next: recovery.change_next,
            change_watch_next: recovery.change_watch_next,
            discovery_complete: recovery.frontiers_complete,
            authority_complete: false,
            restore: None,
            restricted: true,
            default_policy: recovery.default_policy,
            policy_revision: recovery.policy_revision,
            last_effect: now,
            restriction_revision: 1,
            owner_commitment: wallet_state::owner_commitment(&owner.0),
            allocations: Vec::new(),
            authority: AuthorityState::default(),
            scan: wallet_scan::ScanState::new(profile),
            recovery_sweeps: Vec::new(),
            observation: None,
            availability: Availability::Unavailable,
        };
        Self::initialize(destination, state, header, new_phrase, &owner.0)
    }

    fn available(&self) -> Result<()> {
        if self.uncertain {
            return Err(Error::DurabilityUncertain(io::Error::other(
                "previous publication requires reopen",
            )));
        }
        Ok(())
    }
    pub(crate) fn set_https_relay_reachability(&mut self, reachable_until: Option<Instant>) {
        if let Some(unlocked) = &mut self.unlocked {
            unlocked.https_relay = Some(match reachable_until {
                Some(until) => HttpsRelayReachability::ReachableUntil(until),
                None => HttpsRelayReachability::Unavailable,
            });
        }
    }

    fn authority(&self) -> Result<&Unlocked> {
        self.available()?;
        self.unlocked.as_ref().ok_or(Error::Locked)
    }
    fn current_bytes(&self) -> Result<Vec<u8>> {
        self.available()?;
        let (bytes, digest) = self
            .directory
            .snapshot_with_digest()
            .map_err(Error::Storage)?;
        if digest != self.disk_hash {
            return Err(Error::ExternalChange);
        }
        Ok(bytes)
    }
    fn next_nonce(&self, entropy: &mut dyn Entropy) -> Result<[u8; 24]> {
        let nonce = random::<24>(entropy)?.0;
        if nonce == self.authority()?.header.nonce {
            return Err(Error::InvalidRandomIdentity);
        }
        Ok(nonce)
    }

    /// The same late maintenance rule is used by the Enable decision and the
    /// common publisher. Enable never publishes an intermediate normalized state.
    fn normalize_active_candidate(&self, candidate: &mut State) -> Result<()> {
        let unlocked = self.authority()?;
        if payments::active_id(&unlocked.state).is_some()
            && payments::active_id(&unlocked.state) == payments::active_id(candidate)
        {
            payments::expire_active(candidate, unlocked.live_preparation.as_ref(), None)?;
        }
        Ok(())
    }

    fn enable_base(&self, accepted_utc: u64) -> Result<State> {
        let mut state = self.authority()?.state.clone();
        state.last_effect = state.last_effect.max(accepted_utc);
        self.normalize_active_candidate(&mut state)?;
        Ok(state)
    }

    /// Historical decode cannot prove a fresh Enable's cause or exact receipt.
    /// Check that relation against this publication's actual source instead.
    fn validate_enable_candidate(&self, candidate: &State, publication: &Header) -> Result<()> {
        let unlocked = self.authority()?;
        let old = &unlocked.state;
        let fresh: Vec<_> = candidate
            .authority
            .request_bindings
            .iter()
            .filter(|binding| {
                binding.effect_tag == EffectTag::EnableWallet
                    && old
                        .authority
                        .find_binding(
                            &binding.principal_id,
                            binding.effect_tag,
                            &binding.request_key,
                        )
                        .is_none()
            })
            .collect();
        if fresh.is_empty() {
            return if old.restore != candidate.restore || old.restricted && !candidate.restricted {
                Err(Error::InvalidState)
            } else {
                Ok(())
            };
        }
        if fresh.len() != 1 || candidate.last_effect < old.last_effect {
            return Err(Error::InvalidState);
        }
        let binding = fresh[0];
        let authority::Payload::Enable {
            expected_recovery_generation,
            expected_state_commitment,
        } = authority::parse_payload(binding.effect_tag, &binding.canonical_payload)
            .map_err(|_| Error::InvalidState)?
        else {
            return Err(Error::InvalidState);
        };
        if binding.principal_id != [0; 16]
            || expected_recovery_generation != old.generation
            || binding.request_format != authority::REQUEST_FORMAT
            || authority::binding_digest(
                &old.wallet_id,
                &binding.principal_id,
                binding.effect_tag,
                &binding.request_key,
                binding.request_format,
                &binding.canonical_payload,
            )
            .map_err(|_| Error::InvalidState)?
                != binding.payload_digest
        {
            return Err(Error::InvalidState);
        }
        let sequence = old
            .sequence
            .checked_add(1)
            .ok_or(Error::SequenceExhausted)?;
        if candidate.sequence != sequence
            || candidate.profile != old.profile
            || candidate.wallet_id != old.wallet_id
            || candidate.generation != old.generation
            || publication.sequence != sequence
            || publication.profile != old.profile
            || publication.wallet_id != old.wallet_id
            || publication.recovery_generation != old.generation
            || publication.kind != Kind::Snapshot
            || publication.salt != unlocked.header.salt
            || publication.nonce == unlocked.header.nonce
        {
            return Err(Error::InvalidState);
        }
        let mut expected = self.enable_base(candidate.last_effect)?;
        let succeeds = expected_state_commitment == reads::recovery_commitment(&expected)?
            && expected.authority_complete
            && expected.discovery_complete;
        let base_commitment = reads::recovery_base_commitment(&expected)?;
        if let Some(restore) = expected.restore.as_mut()
            && restore.activation.is_none()
        {
            if !succeeds {
                return Err(Error::InvalidState);
            }
            restore.activation = Some(wallet_state::RestoreActivation {
                request_key: binding.request_key,
                commitment: expected_state_commitment,
                base_commitment,
            });
        }
        let result = if succeeds {
            if expected.restricted {
                expected.restriction_revision = expected
                    .restriction_revision
                    .checked_add(1)
                    .ok_or(Error::SequenceExhausted)?;
                expected.restricted = false;
            }
            BindingResult::Acknowledged {
                target_id: None,
                resulting_revision: Some(sequence),
            }
        } else {
            BindingResult::Refused {
                code: RefusalCode::StaleState,
            }
        };
        if binding.result != result {
            return Err(Error::InvalidState);
        }
        expected.sequence = sequence;
        expected.authority.request_bindings.push(binding.clone());
        // Use the owned canonical state representation to cover every retained
        // field, including allocations, scan/history and protected obligations.
        let expected_bytes = Plaintext(expected.encode().map_err(|_| Error::ResourceUnavailable)?);
        let candidate_bytes =
            Plaintext(candidate.encode().map_err(|_| Error::ResourceUnavailable)?);
        if expected_bytes.0 != candidate_bytes.0 {
            return Err(Error::InvalidState);
        }
        Ok(())
    }

    fn commit(
        &mut self,
        mut state: State,
        mut header: Header,
        key: Option<Key>,
        publish: Publisher,
    ) -> Result<()> {
        let old = &self.authority()?.state;
        if !old.scan.start.preserves(state.scan.start)
            || !paired::preserves_pairing(old, &state)
            || !recovery_sweep::preserves(&old.recovery_sweeps, &state.recovery_sweeps)
            || !preserves_payment_history(old, &state)
            || !preserves_owner_payment_bindings(old, &state)
            || !preserves_policy_history(old, &state)
        {
            return Err(Error::InvalidState);
        }
        self.validate_enable_candidate(&state, &header)?;
        let unchanged_identity = state.profile == old.profile
            && state.wallet_id == old.wallet_id
            && state.generation == old.generation
            && state.account == old.account
            && state.seed == old.seed;
        self.normalize_active_candidate(&mut state)?;
        self.clear_proof();
        let epoch = key.as_ref().unwrap_or(&self.authority()?.key);
        header.plaintext_schema = state.snapshot_schema();
        let plaintext = validated_snapshot(&state, &header)?;
        let bytes = epoch.seal(&header, &plaintext.0)?;
        self.current_bytes()?;
        if let Err(e) = publish(&self.directory, &bytes, false) {
            return Err(self.publication_error(e));
        }
        self.disk_hash = sha256(&bytes);
        let unlocked = self
            .unlocked
            .as_mut()
            .expect("successful publication retains the owner");
        if !unchanged_identity {
            unlocked.relay_wait = None;
            unlocked.recovery_watch_build = None;
        }
        if !unchanged_identity
            || unlocked
                .watch_cache
                .as_ref()
                .is_some_and(|cache| !cache.matches(&state))
        {
            unlocked.watch_cache = None;
        }
        unlocked.state = state;
        unlocked.header = header;
        if unlocked
            .live_preparation
            .as_ref()
            .is_some_and(|(id, _)| payments::active_id(&unlocked.state) != Some(*id))
        {
            unlocked.live_preparation = None;
        }
        if let Some(key) = key {
            unlocked.key = key;
        }
        Ok(())
    }
    /// Metadata patches clone the complete state, invalidate affected active
    /// preparations atomically and reuse the same whole-state publisher.
    fn commit_authority_candidate(
        &mut self,
        authority: AuthorityState,
        accepted_utc: Option<u64>,
        entropy: &mut dyn Entropy,
        publish: Publisher,
    ) -> Result<()> {
        if let Some(now) = accepted_utc {
            effect_time(Clock::Healthy(now), self.authority()?.state.last_effect)?;
        }
        let mut state = self.authority()?.state.clone();
        state.authority = authority;
        payments::invalidate_authority(&mut state)?;
        self.commit_payment_candidate(state, accepted_utc, entropy, publish)
    }

    /// The existing encrypted publisher owns all durable payment transitions.
    /// Retain only unchanged original chain evidence, never a refreshed sample.
    fn commit_payment_candidate(
        &mut self,
        mut state: State,
        accepted_utc: Option<u64>,
        entropy: &mut dyn Entropy,
        publish: Publisher,
    ) -> Result<()> {
        let unlocked = self.authority()?;
        self.current_bytes()?;
        state.last_effect = state
            .last_effect
            .max(unlocked.state.last_effect)
            .max(accepted_utc.unwrap_or(0));
        state.sequence = unlocked
            .state
            .sequence
            .checked_add(1)
            .ok_or(Error::SequenceExhausted)?;
        let unchanged_chain = state.profile == unlocked.state.profile
            && state.wallet_id == unlocked.state.wallet_id
            && state.account == unlocked.state.account
            && state.generation == unlocked.state.generation
            && state.seed == unlocked.state.seed
            && state.pairing == unlocked.state.pairing
            && state.receive_watch_end() == unlocked.state.receive_watch_end()
            && state.receive_watch_next == unlocked.state.receive_watch_next
            && state.change_watch_next == unlocked.state.change_watch_next
            && state.change_watch_end() == unlocked.state.change_watch_end()
            && state.scan.same_accounting(&unlocked.state.scan)
            && state.observation == unlocked.state.observation
            && state.availability == unlocked.state.availability;
        let proof = unchanged_chain.then(|| unlocked.proof.clone()).flatten();
        let mut header = unlocked.header.clone();
        header.sequence = state.sequence;
        header.nonce = self.next_nonce(entropy)?;
        self.commit(state, header, None, publish)?;
        // Keep the original process-local evidence, without changing its sample
        // or observation time. Age/current-source policy is rechecked on use.
        self.unlocked.as_mut().ok_or(Error::Locked)?.proof = proof;
        Ok(())
    }

    pub(crate) fn close_preparations_for_lock(&mut self, sample: Option<&Sample>) -> Result<()> {
        self.close_preparations_for_lock_with(sample, &mut OsEntropy, ordinary_publish)
    }

    fn close_preparations_for_lock_with(
        &mut self,
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
        publish: Publisher,
    ) -> Result<()> {
        let mut state = self.authority()?.state.clone();
        if payments::close_active(
            &mut state,
            authority::ClosureReason::AuthorizationInvalidated,
            Some(authority::BlockerCode::Error(
                RefusalCode::AuthorizationInvalidated,
            )),
        )? {
            self.commit_payment_candidate(state, sample.map(Sample::utc), entropy, publish)?;
        }
        Ok(())
    }

    fn publication_error(&mut self, error: PublishError) -> Error {
        if error.uncertain {
            self.lock();
            self.uncertain = true;
        }
        publication_failure(error)
    }
}
impl Drop for Wallet {
    fn drop(&mut self) {
        self.lock();
    }
}

pub(crate) fn valid_filename(name: &str) -> bool {
    !matches!(name, OWNER_FILE | "wallet.oliv" | "wallet.lock")
        && name.len() <= 128
        && name
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_fixture::ScratchDirectory;
    use std::{fs, os::unix::fs::PermissionsExt};

    // These fixed, public, permanently disposable seeds/credentials are test
    // fixtures. Tests may draw fresh nonces through production paths; wallet
    // seeds and credentials remain fixed exposed values.
    const PASS: &[u8] = b"public synthetic fixture password";
    const ROTATED: &[u8] = b"\0public rotated fixture bytes\n";
    const RECOVERY: &[u8] = b"public recovery fixture bytes\xff";
    struct FixtureEntropy(u8);
    impl Entropy for FixtureEntropy {
        fn fill(&mut self, out: &mut [u8]) -> io::Result<()> {
            assert_ne!(self.0, 0);
            out.fill(self.0);
            self.0 = self.0.checked_add(1).unwrap();
            Ok(())
        }
    }
    struct NoEntropy;
    impl Entropy for NoEntropy {
        fn fill(&mut self, _: &mut [u8]) -> io::Result<()> {
            Err(io::Error::other("fixture entropy unavailable"))
        }
    }
    fn new_wallet(path: &Path, entropy: &mut FixtureEntropy) -> Wallet {
        let mut wallet =
            Wallet::create_with(path, Profile::Chipnet, PASS, entropy, Clock::Healthy(100))
                .unwrap();
        assert!(wallet.is_locked());
        wallet.unlock(PASS).unwrap();
        wallet
    }
    fn receive(wallet: &mut Wallet, key: u8, now: u64, entropy: &mut FixtureEntropy) -> Receive {
        wallet
            .receive_with(
                wallet.info().unwrap().account_id,
                Profile::Chipnet,
                [key; 32],
                Clock::Healthy(now),
                entropy,
                ordinary_publish,
            )
            .unwrap()
    }

    fn fixture_bytes(hex: &str) -> Vec<u8> {
        hex.trim()
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    fn mainnet_chain() -> Chain {
        let context: Vec<[u8; 80]> =
            include_str!("../tests/fixtures/mainnet-970882-970892.headers.hex")
                .lines()
                .map(|line| fixture_bytes(line).try_into().unwrap())
                .collect();
        Chain::new(Profile::Mainnet, &context).unwrap()
    }

    #[test]
    fn new_scan_start_precedes_any_key_export_and_is_never_restored() {
        let mainnet_block =
            fixture_bytes(include_str!("../tests/fixtures/mainnet-970893.block.hex"));
        check_new_scan_start(mainnet_chain(), mainnet_block[..80].try_into().unwrap());

        let context: Vec<[u8; 80]> =
            include_str!("../tests/fixtures/chipnet-325617-325627.headers.hex")
                .lines()
                .map(|line| fixture_bytes(line).try_into().unwrap())
                .collect();
        let chain = Chain::new(Profile::Chipnet, &context).unwrap();
        let header: [u8; 80] = include_str!("../tests/fixtures/chipnet-325628-325635.headers.hex")
            .lines()
            .next()
            .map(|line| fixture_bytes(line).try_into().unwrap())
            .unwrap();
        check_new_scan_start(chain, header);
    }

    fn check_new_scan_start(mut chain: Chain, header: [u8; 80]) {
        let scratch = ScratchDirectory::new("olivine-owner-unit");
        let profile = chain.profile();
        chain.replay_batch(&[header]).unwrap();
        let time = u64::from(u32::from_le_bytes(header[68..72].try_into().unwrap()));
        let now = Clock::Healthy(time);
        let mut entropy = FixtureEntropy(17);
        let path = scratch.path("dedicated");
        let (mut wallet, _, _) = Wallet::create_with_policy(
            &path,
            profile,
            PASS,
            authority::Policy::Autonomous,
            true,
            &mut entropy,
            now,
        )
        .unwrap();
        wallet.unlock(PASS).unwrap();
        let pending = wallet.directory.snapshot().unwrap();
        let account = wallet.info().unwrap().account_id;
        assert!(matches!(
            wallet.receive(account, profile, [7; 32], now),
            Err(Error::StaleState)
        ));
        assert!(matches!(
            wallet.export_recovery("too-early.oliv", RECOVERY, now),
            Err(Error::StaleState)
        ));
        assert!(matches!(wallet.recovery_words(), Err(Error::StaleState)));
        assert!(!path.join("too-early.oliv").exists());
        assert_eq!(wallet.directory.snapshot().unwrap(), pending);
        drop(wallet);

        let mut wallet = Wallet::open(&path, profile).unwrap();
        wallet.unlock(PASS).unwrap();
        assert!(wallet.scan_start_pending().unwrap());
        let mono = std::time::Instant::now();
        let mut clock = crate::runtime_clock::ClockMonitor::start_at(
            time,
            Some(std::time::Duration::from_secs(time)),
            mono,
        )
        .unwrap();
        let sample = clock
            .sample_at(time, Some(std::time::Duration::from_secs(time)), mono)
            .unwrap();
        wallet.sync_reconcile(&chain, &sample).unwrap();
        let start = wallet.scan_view().unwrap().selected_tip;
        wallet
            .bind_scan_start(&chain, start, &sample, &sample)
            .unwrap();
        assert_eq!(wallet.scan_first_point().unwrap(), Some(start));
        assert!(wallet.scan_view().unwrap().scan_tip.is_none());
        assert!(matches!(
            wallet.receive(account, profile, [7; 32], now),
            Err(Error::StaleState)
        ));
        wallet
            .export_recovery("allowed.oliv", RECOVERY, now)
            .unwrap();
        assert!(wallet.recovery_words().is_ok());
        drop(wallet);

        let mut restored = Wallet::recover_with(
            &scratch.path("restored"),
            profile,
            &fs::read(path.join("allowed.oliv")).unwrap(),
            RECOVERY,
            PASS,
            &mut entropy,
            now,
        )
        .unwrap();
        restored.unlock(PASS).unwrap();
        assert_eq!(
            restored.scan_first_point().unwrap(),
            wallet_scan::ScanState::new(profile).first(profile)
        );
        let mut original = Wallet::open(&path, profile).unwrap();
        original.unlock(PASS).unwrap();
        assert_eq!(original.info().unwrap().account_id, account);
        assert_eq!(original.scan_first_point().unwrap(), Some(start));
    }

    #[test]
    fn word_restore_preserves_derived_checks_but_starts_without_history_or_authority() {
        let scratch = ScratchDirectory::new("olivine-owner-unit");
        let profile = Profile::Chipnet;
        let entropy = [0; 32]; // Public BIP39 vector, never used as a live wallet.
        assert!(matches!(
            Wallet::recover_bip39_after_validation(
                || panic!("invalid protection must not create a destination"),
                profile,
                &entropy,
                b"short",
            ),
            Err(Error::InvalidPassphrase)
        ));
        let path = scratch.path("restored-words");
        let (wallet, checks) =
            Wallet::recover_bip39_after_validation(|| Ok(path.clone()), profile, &entropy, PASS)
                .unwrap();
        assert_eq!(
            checks,
            [
                "bchtest:qqt6j5vyk6c43h9c64m0cxpdndl3gdmaqs77k7kzuj",
                "bchtest:qqe4wrdwtvnnajtpnqmz7mdx4g95zw2gyvrdcf8xjc",
            ]
        );
        assert!(matches!(wallet.recovery_words(), Err(Error::Locked)));
        drop(wallet);

        let mut wallet = Wallet::open(&path, profile).unwrap();
        wallet.unlock(PASS).unwrap();
        let words = wallet.recovery_words().unwrap();
        assert!(words.words.as_bytes() == format!("{}art", "abandon ".repeat(23)).as_bytes());
        let info = wallet.info().unwrap();
        assert!(info.restricted && !info.discovery_complete && !info.authority_history_complete);
        assert_eq!((info.receive_next, info.change_next), (0, 0));
        assert_eq!(wallet.scan_view().unwrap().scan_tip, None);
        let state = &wallet.authority().unwrap().state;
        assert_eq!(state.default_policy, authority::Policy::ApprovalRequired);
        assert!(state.authority.integrations.is_empty() && state.authority.operations.is_empty());
        assert!(matches!(
            wallet.receive(info.account_id, profile, [7; 32], system_clock()),
            Err(Error::Restricted)
        ));
    }

    #[test]
    fn configured_account_reopens_and_encrypted_recovery_retains_identity_and_keys() {
        let scratch = ScratchDirectory::new("olivine-owner-unit");
        let source = scratch.path("configured-source");
        let restored = scratch.path("configured-recovery");
        let profile = Profile::Chipnet;
        let path = "m/44'/1'/7'/3";
        // Synthetic UTF-8; the vault uses a separate fixture password.
        let seed_passphrase = "test café Å";
        let options = || MnemonicOptions {
            seed_passphrase,
            account_path: Some(path.parse().unwrap()),
        };
        let mut wallet =
            Wallet::create_with_mnemonic_options(&source, profile, PASS, options(), false).unwrap();
        wallet.unlock(PASS).unwrap();
        let backup = wallet.recovery_words().unwrap();
        let words = backup.words.as_bytes();
        assert_eq!(words.split(|&byte| byte == b' ').count(), 24);
        assert!(backup.uses_passphrase);
        assert_eq!(backup.path.to_string(), path);
        let expected_seed = options().seed(bip39::parse_entropy(words).unwrap(), profile);
        let initial = wallet.info().unwrap();
        let [receive, change] = [false, true].map(|change| {
            expected_seed
                .account(true, change)
                .unwrap()
                .child(5)
                .unwrap()
                .public_key()
        });
        let allocated = wallet
            .receive(initial.account_id, profile, [7; 32], system_clock())
            .unwrap();
        let export = wallet
            .export_recovery("configured.oliv", RECOVERY, system_clock())
            .unwrap();
        let package = std::fs::read(source.join(export.filename)).unwrap();
        assert_eq!(sha256(&package), export.package_hash);
        assert!(
            !package
                .windows(seed_passphrase.len())
                .any(|part| part == seed_passphrase.as_bytes())
        );
        assert!(
            !wallet
                .directory
                .snapshot()
                .unwrap()
                .windows(words.len())
                .any(|part| part == words)
        );
        drop(wallet);

        let mut reopened = Wallet::open(&source, profile).unwrap();
        reopened.unlock(PASS).unwrap();
        assert_eq!(reopened.info().unwrap().wallet_id, initial.wallet_id);
        let replay = reopened
            .receive(initial.account_id, profile, [7; 32], Clock::Unavailable)
            .unwrap();
        assert_eq!(replay.address, allocated.address);
        let mut recovered = Wallet::recover(&restored, profile, &package, RECOVERY, PASS).unwrap();
        recovered.unlock(PASS).unwrap();
        let info = recovered.info().unwrap();
        assert_eq!(
            (info.wallet_id, info.account_id, info.receive_next),
            (initial.wallet_id, initial.account_id, 1)
        );
        assert_ne!(info.recovery_generation, initial.recovery_generation);
        assert!(info.restricted && !info.authority_history_complete);
        let state = &recovered.authority().unwrap().state;
        assert!(state.authority.grants.is_empty() && state.authority.operations.is_empty());
        assert_eq!(
            state
                .seed
                .account(true, false)
                .unwrap()
                .child(5)
                .unwrap()
                .public_key(),
            receive
        );
        assert_eq!(
            state
                .seed
                .account(true, true)
                .unwrap()
                .child(5)
                .unwrap()
                .public_key(),
            change
        );
        assert!(state.seed == expected_seed);
    }

    #[test]
    fn active_backup_retains_its_first_address_and_starts_bounded_hd_discovery() {
        let scratch = ScratchDirectory::new("olivine-owner-unit");
        let source = scratch.path("active-source");
        let profile = Profile::Chipnet;
        let mut entropy = FixtureEntropy(17);
        let (mut original, _, _) = Wallet::create_with_policy(
            &source,
            profile,
            PASS,
            authority::Policy::Autonomous,
            false,
            &mut entropy,
            Clock::Healthy(100),
        )
        .unwrap();
        original.unlock(PASS).unwrap();
        let first = receive(&mut original, 7, 101, &mut entropy);
        let saved = original.info().unwrap();
        assert!(saved.discovery_complete && saved.authority_history_complete && !saved.restricted);
        let backup = original
            .export_with("first.oliv", RECOVERY, Clock::Healthy(102), &mut entropy)
            .unwrap();
        drop(original);
        let file = source.join("first.oliv");
        assert_eq!(
            verify_recovery_file(
                profile,
                &file,
                RECOVERY,
                saved.wallet_id,
                saved.account_id,
                0,
                &first.address
            )
            .unwrap(),
            backup.package_hash
        );

        let mut restored = Wallet::recover_with(
            &scratch.path("restored"),
            profile,
            &fs::read(file).unwrap(),
            RECOVERY,
            PASS,
            &mut entropy,
            Clock::Healthy(103),
        )
        .unwrap();
        restored.unlock(PASS).unwrap();
        let info = restored.info().unwrap();
        assert_eq!(
            (info.wallet_id, info.account_id),
            (saved.wallet_id, saved.account_id)
        );
        assert_ne!(info.recovery_generation, saved.recovery_generation);
        assert!(info.discovery_complete && !info.authority_history_complete && info.restricted);
        assert_eq!((info.receive_next, info.change_next), (1, 0));

        let context: Vec<[u8; 80]> =
            include_str!("../tests/fixtures/chipnet-325617-325627.headers.hex")
                .lines()
                .map(|line| fixture_bytes(line).try_into().unwrap())
                .collect();
        let chain = Chain::new(profile, &context).unwrap();
        let time = std::time::Duration::from_secs(104);
        let mono = std::time::Instant::now();
        let mut clock =
            crate::runtime_clock::ClockMonitor::start_at(103, Some(time), mono).unwrap();
        let now = clock.sample_at(103, Some(time), mono).unwrap();
        restored.begin_receive_sync(&chain, &now).unwrap();
        let state = &restored.authority().unwrap().state;
        assert_eq!(
            (state.receive_watch_end(), state.change_watch_end()),
            (21, 64)
        );
        assert_eq!((state.receive_next, state.change_next), (1, 0));
        assert!(state.authority.integrations.is_empty() && state.authority.operations.is_empty());
        assert!(state.scan.scan_tip.is_none());
    }

    fn exposed_wallet(path: &Path, table: &str, id: &str) -> (Wallet, Vec<u8>) {
        let line = table
            .lines()
            .find(|line| line.starts_with(&format!("{id}\t")))
            .unwrap();
        let columns: Vec<_> = line.split('\t').collect();
        let directory = Directory::create(path).unwrap();
        directory
            .write_new_checked(
                OWNER_FILE,
                &std::array::from_fn::<_, 32, _>(|i| 0x60 + i as u8),
            )
            .map_err(|error| error.error)
            .unwrap();
        directory
            .publish(&fixture_bytes(columns[11]), true)
            .map_err(|error| error.error)
            .unwrap();
        drop(directory);
        let passphrase = fixture_bytes(columns[3]);
        let mut wallet = Wallet::open(path, Profile::Mainnet).unwrap();
        wallet.unlock(&passphrase).unwrap();
        (wallet, passphrase)
    }

    /// Encrypt an independent public plaintext for the real custody owner.
    /// These encryption bytes are local setup, never an independent oracle.
    fn approval_wallet(path: &Path, id: &str) -> Wallet {
        let (state, header) = crate::wallet_state::approval_conformance::reference_case(id);
        let directory = Directory::create(path).unwrap();
        directory
            .write_new_checked(
                OWNER_FILE,
                &std::array::from_fn::<_, 32, _>(|i| 0x60 + i as u8),
            )
            .map_err(|error| error.error)
            .unwrap();
        let key = Key::derive(PASS, &header.salt).unwrap();
        let file = key.seal(&header, &state.encode().unwrap()).unwrap();
        directory
            .publish(&file, true)
            .map_err(|error| error.error)
            .unwrap();
        drop(directory);
        let mut wallet = Wallet::open(path, header.profile).unwrap();
        wallet
            .unlock_with(PASS, &mut FixtureEntropy(1), ordinary_publish)
            .unwrap();
        wallet
    }

    #[test]
    fn approval_common_publisher_refuses_old_decisions_reactivation_and_history_erasure() {
        use authority::{ApprovalStatus, PublicErrorCode};
        for profile in ["mainnet", "chipnet"] {
            let scratch = ScratchDirectory::new("olivine-owner-unit");
            let mut wallet = approval_wallet(&scratch.path("wallet"), &format!("{profile}/R6"));
            let before = wallet.authority().unwrap().state.clone();
            let disk = wallet.directory.snapshot().unwrap();
            let original = before
                .authority
                .operations
                .iter()
                .find_map(|operation| match &operation.detail {
                    OperationDetail::Payment(payment) => {
                        Some(payment.approval.as_ref().unwrap().clone())
                    }
                    _ => None,
                })
                .unwrap();
            let alias = before
                .authority
                .request_bindings
                .iter()
                .find(|binding| {
                    binding.effect_tag == EffectTag::ApprovePayment
                        && binding.payload_digest != original.owner_request_binding_digest
                        && matches!(binding.result, BindingResult::Operation { .. })
                })
                .unwrap()
                .payload_digest;
            for case in 0..7 {
                let mut candidate = before.clone();
                candidate.sequence += 1;
                let payment = candidate
                    .authority
                    .operations
                    .iter_mut()
                    .find_map(|operation| match &mut operation.detail {
                        OperationDetail::Payment(payment) => Some(payment),
                        _ => None,
                    })
                    .unwrap();
                match case {
                    0 => payment.approval.as_mut().unwrap().status = ApprovalStatus::Active,
                    1 => {
                        let approval = payment.approval.as_mut().unwrap();
                        approval.status = ApprovalStatus::Active;
                        approval.owner_request_binding_digest = alias;
                    }
                    2 => payment.approval = None,
                    3 => payment.approval.as_mut().unwrap().approved_at_utc += 1,
                    4 => payment.attempts[0].attempt_id[0] ^= 1,
                    5 => candidate
                        .authority
                        .request_bindings
                        .retain(|binding| binding.effect_tag != EffectTag::RejectPayment),
                    _ => {
                        let binding = candidate
                            .authority
                            .request_bindings
                            .iter_mut()
                            .find(|binding| binding.effect_tag == EffectTag::RejectPayment)
                            .unwrap();
                        binding.result = BindingResult::Refused {
                            code: PublicErrorCode::StaleState,
                        };
                    }
                }
                let mut header = wallet.authority().unwrap().header.clone();
                header.sequence = candidate.sequence;
                if case != 2 {
                    assert!(
                        State::decode(&candidate.encode().unwrap(), &header).is_ok(),
                        "{profile}/{case} remains structurally valid"
                    );
                }
                assert!(
                    matches!(
                        wallet.commit(candidate, header, None, ordinary_publish),
                        Err(Error::InvalidState)
                    ),
                    "{profile}/{case}"
                );
                assert_eq!(
                    wallet.directory.snapshot().unwrap(),
                    disk,
                    "{profile}/{case} file"
                );
                assert_eq!(
                    wallet.authority().unwrap().state.encode().unwrap(),
                    before.encode().unwrap(),
                    "{profile}/{case} State"
                );
            }
        }
    }

    #[test]
    fn approval_intact_rekey_reopen_and_export_preserve_history_while_recovery_starts_empty() {
        for case in ["chipnet/R11", "chipnet/ownerD/ended"] {
            let scratch = ScratchDirectory::new("olivine-owner-unit");
            let path = scratch.path("wallet");
            let mut wallet = if case == "chipnet/R11" {
                approval_wallet(&path, case)
            } else {
                let (state, header) =
                    crate::wallet_state::owner_relay_conformance::reference_case(case);
                let owner = std::array::from_fn::<_, 32, _>(|index| 0x60 + index as u8);
                let mut wallet =
                    Wallet::initialize(|| Ok(&path), state, header, PASS, &owner).unwrap();
                wallet
                    .unlock_with(PASS, &mut FixtureEntropy(1), ordinary_publish)
                    .unwrap();
                wallet
            };
            let before = wallet.authority().unwrap().state.clone();
            let payment_history = before.authority.operations.clone();
            let bindings = before.authority.request_bindings.clone();
            let mut entropy = FixtureEntropy(1);
            wallet
                .rotate_with(
                    ROTATED,
                    Clock::Healthy(before.last_effect),
                    &mut entropy,
                    ordinary_publish,
                )
                .unwrap();
            assert_eq!(
                wallet.authority().unwrap().state.authority.operations,
                payment_history
            );
            assert_eq!(
                wallet.authority().unwrap().state.authority.request_bindings,
                bindings
            );
            wallet
                .export_with(
                    "approval-recovery.oliv",
                    RECOVERY,
                    Clock::Healthy(before.last_effect),
                    &mut entropy,
                )
                .unwrap();
            assert_eq!(
                wallet.authority().unwrap().state.authority.operations,
                payment_history
            );
            assert_eq!(
                wallet.authority().unwrap().state.authority.request_bindings,
                bindings
            );
            let package = fs::read(path.join("approval-recovery.oliv")).unwrap();
            drop(wallet);
            let mut reopened = Wallet::open(&path, Profile::Chipnet).unwrap();
            reopened
                .unlock_with(ROTATED, &mut entropy, ordinary_publish)
                .unwrap();
            assert_eq!(
                reopened.authority().unwrap().state.authority.operations,
                payment_history
            );
            assert_eq!(
                reopened
                    .authority()
                    .unwrap()
                    .state
                    .authority
                    .request_bindings,
                bindings
            );
            let restored_path = scratch.path("restored");
            let mut restored = Wallet::recover_with(
                &restored_path,
                Profile::Chipnet,
                &package,
                RECOVERY,
                PASS,
                &mut entropy,
                Clock::Healthy(before.last_effect),
            )
            .unwrap();
            restored
                .unlock_with(PASS, &mut entropy, ordinary_publish)
                .unwrap();
            let state = &restored.authority().unwrap().state;
            assert!(state.restricted && !state.authority_complete);
            assert!(
                state.authority.operations.is_empty()
                    && state.authority.request_bindings.is_empty()
            );
            assert_eq!(state.default_policy, before.default_policy);
            assert_eq!(state.policy_revision, before.policy_revision);
            assert_eq!(state.receive_next, before.receive_next);
            assert_eq!(state.change_next, before.change_next);
        }
    }

    #[test]
    fn synchronization_terminal_observation_expires_and_restart_never_restores_proof() {
        use crate::runtime_clock::ClockMonitor;
        use std::time::{Duration, Instant};

        let scratch = ScratchDirectory::new("olivine-owner-unit");
        let path = scratch.path("timed-wallet");
        // This independent prewatched model retains the original nonzero
        // conditional ledger and timing answers. It supplies completed scope;
        // actual legacy range expansion/reset is exercised separately.
        let (mut wallet, passphrase) = exposed_wallet(
            &path,
            include_str!("../tests/fixtures/coverage-timing-envelope-v1.tsv"),
            "mainnet-schema3-receive-scan-synthetic",
        );
        let chain = mainnet_chain();
        let store =
            ChainStore::create(&scratch.path("headers"), chain.profile(), chain.context()).unwrap();
        let mut entropy = FixtureEntropy(30);
        let mut cases = 0;
        for line in include_str!("../tests/fixtures/freshness-observation-timing-v1.tsv")
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
        {
            let c: Vec<_> = line.split('\t').collect();
            let epoch: u64 = c[1].parse().unwrap();
            // Translate the independent elapsed-time recipe to the actual
            // historical accepted checkpoint and this fixture's retained floor.
            let base = wallet.effect_floor().unwrap();
            let monotonic = Instant::now();
            let mut clock =
                ClockMonitor::start_at(base, Some(Duration::from_secs(base)), monotonic).unwrap();
            let observed = clock
                .sample_at(base, Some(Duration::from_secs(base)), monotonic)
                .unwrap();
            // This timing kernel retains the fixture's exact proven scope;
            // requested receive-range expansion has separate backfill checks.
            wallet.sync_reconcile(&chain, &observed).unwrap();
            let body = clock
                .sample_at(
                    wallet.effect_floor().unwrap(),
                    Some(Duration::from_secs(
                        base + c[3].parse::<u64>().unwrap() - epoch,
                    )),
                    monotonic + Duration::from_nanos(c[4].parse().unwrap()),
                )
                .unwrap();
            wallet.sync_reconcile(&chain, &body).unwrap();
            let now = clock
                .sample_at(
                    wallet.effect_floor().unwrap(),
                    Some(Duration::from_secs(
                        base + c[5].parse::<u64>().unwrap() - epoch,
                    )),
                    monotonic + Duration::from_nanos(c[6].parse().unwrap()),
                )
                .unwrap();
            wallet
                .complete_sync_with(&chain, &observed, &now, &mut entropy, ordinary_publish)
                .unwrap();
            let unlocked = wallet.authority().unwrap();
            assert_eq!(
                unlocked.state.observation.unwrap().observed_utc,
                base,
                "{} original observation",
                c[0]
            );
            assert_eq!(
                unlocked.state.last_effect,
                now.utc(),
                "{} publication floor",
                c[0]
            );
            assert_eq!(
                unlocked.state.availability.as_str(),
                c[7],
                "{} persisted availability",
                c[0]
            );
            let evaluation = wallet_freshness::evaluate_at(
                &chain,
                freshness_context(&unlocked.state, 100_000, unlocked.watch_cache.as_ref()),
                unlocked.proof.as_ref(),
                &now,
            );
            assert_eq!(
                evaluation.spend_ready,
                c[8] == "true",
                "{} eligibility",
                c[0]
            );
            assert_eq!(
                evaluation.blocker.map(Blocker::as_str).unwrap_or("-"),
                c[9],
                "{} blocker",
                c[0]
            );
            assert_eq!(unlocked.proof.is_some(), c[7] == "current");
            cases += 1;
        }
        assert_eq!(cases, 3);
        let base = wallet.effect_floor().unwrap();
        let mono = Instant::now();
        let mut clock =
            ClockMonitor::start_at(base, Some(Duration::from_secs(base)), mono).unwrap();
        let sample = clock
            .sample_at(base, Some(Duration::from_secs(base)), mono)
            .unwrap();
        wallet
            .complete_sync_with(&chain, &sample, &sample, &mut entropy, ordinary_publish)
            .unwrap();
        assert!(wallet.authority().unwrap().proof.is_some());
        assert_eq!(
            wallet.scan_view().unwrap().availability,
            Availability::Unavailable
        );
        let published = fs::read(path.join("wallet.oliv")).unwrap();
        drop(wallet);
        let mut wallet = Wallet::open(&path, Profile::Mainnet).unwrap();
        wallet.unlock(&passphrase).unwrap();
        assert_eq!(fs::read(path.join("wallet.oliv")).unwrap(), published);
        assert_eq!(
            wallet.authority().unwrap().state.availability,
            Availability::Current
        );
        assert!(wallet.authority().unwrap().proof.is_none());
        let cold = wallet.sync_view(&store).unwrap();
        assert!(!cold.spend_ready);
        assert_eq!(cold.availability, Availability::Unavailable);
        assert_eq!(cold.blocker, Some(Blocker::StaleState));
        assert_eq!(cold.confirmed_sat, Some(100_800));

        wallet
            .complete_sync_with(&chain, &sample, &sample, &mut entropy, ordinary_publish)
            .unwrap();
        let allocation = wallet.authority().unwrap().state.allocations[0].clone();
        let account = wallet.info().unwrap().account_id;
        let request = wallet
            .authority()
            .unwrap()
            .state
            .authority
            .request_bindings
            .iter()
            .find(|binding| binding.payload_digest == allocation.binding_digest)
            .unwrap()
            .request_key;
        wallet
            .receive_with(
                account,
                Profile::Mainnet,
                request,
                Clock::Unavailable,
                &mut entropy,
                ordinary_publish,
            )
            .unwrap();
        assert!(wallet.authority().unwrap().proof.is_some());
        wallet
            .receive_with(
                account,
                Profile::Mainnet,
                [0x77; 32],
                Clock::Healthy(base + 1),
                &mut entropy,
                ordinary_publish,
            )
            .unwrap();
        assert!(wallet.authority().unwrap().proof.is_none());
        assert_eq!(
            wallet.authority().unwrap().state.availability,
            Availability::Unavailable
        );
        assert!(!wallet.scan_view().unwrap().scan_complete);
    }

    #[test]
    fn clocked_publication_failures_preserve_floor_or_lock_until_reopen() {
        use crate::runtime_clock::ClockMonitor;
        use std::time::{Duration, Instant};

        let scratch = ScratchDirectory::new("olivine-owner-unit");
        let path = scratch.path("clocked-publication");
        let (mut wallet, passphrase) = exposed_wallet(
            &path,
            include_str!("../tests/fixtures/schema2-custody-envelope-v1.tsv"),
            "mainnet-schema2-receive-scan-synthetic",
        );
        let chain = mainnet_chain();
        let floor = wallet.effect_floor().unwrap();
        let mono = Instant::now();
        let mut clock =
            ClockMonitor::start_at(floor, Some(Duration::from_secs(floor)), mono).unwrap();
        let observed = clock
            .sample_at(floor, Some(Duration::from_secs(floor)), mono)
            .unwrap();
        let mut entropy = FixtureEntropy(60);
        wallet
            .complete_sync_with(&chain, &observed, &observed, &mut entropy, ordinary_publish)
            .unwrap();
        let published = fs::read(path.join("wallet.oliv")).unwrap();
        let now = clock
            .sample_at(
                floor,
                Some(Duration::from_secs(floor + 1)),
                mono + Duration::from_secs(1),
            )
            .unwrap();
        assert!(matches!(
            wallet.complete_sync_with(&chain, &observed, &now, &mut entropy, before_publication),
            Err(Error::Storage(_))
        ));
        assert_eq!(wallet.effect_floor().unwrap(), floor);
        assert_eq!(fs::read(path.join("wallet.oliv")).unwrap(), published);
        assert!(wallet.authority().unwrap().proof.is_none());
        wallet.interrupt_sync(Availability::ClockUncertain).unwrap();
        assert_eq!(wallet.effect_floor().unwrap(), floor);
        assert!(matches!(
            wallet.complete_sync_with(&chain, &observed, &now, &mut entropy, after_publication),
            Err(Error::DurabilityUncertain(_))
        ));
        assert!(wallet.is_locked() && wallet.durability_uncertain());
        drop(wallet);
        let mut wallet = Wallet::open(&path, Profile::Mainnet).unwrap();
        wallet.unlock(&passphrase).unwrap();
        assert_eq!(wallet.effect_floor().unwrap(), floor + 1);
        assert!(wallet.authority().unwrap().proof.is_none());
        assert!(matches!(
            wallet.interrupt_sync(Availability::Current),
            Err(Error::InvalidState)
        ));
    }

    #[test]
    fn restored_frontiers_watch_both_chains_without_allocation_rows() {
        // Independent hashlib HASH160 of the frozen bip32-raw.tsv public keys.
        for (name, profile, scripts) in [
            (
                "mainnet-snapshot",
                Profile::Mainnet,
                [
                    "76a914cd5895f02d29d6a777ade8f21f1213344a5cef4788ac",
                    "76a9140421fb6da4ee8dd58d55fdd77b0013fb1d25cc5e88ac",
                    "76a91430818edf32dabdf7215dfabb0aed4322163b229088ac",
                ],
            ),
            (
                "chipnet-snapshot",
                Profile::Chipnet,
                [
                    "76a914a5ef72f023487561f3611a3e8d002689547e7c7388ac",
                    "76a9144ce0a958e60c87e1817d4226a107786ad2492a5988ac",
                    "76a91401c7cc3ab5a423cb9b4c181f8f1d8455b8c1aebd88ac",
                ],
            ),
        ] {
            let row = include_str!("../tests/fixtures/custody-envelope-v1.tsv")
                .lines()
                .find(|row| row.starts_with(&format!("{name}\t")))
                .unwrap();
            let columns: Vec<_> = row.split('\t').collect();
            let header =
                Header::parse(&fixture_bytes(columns[11]), profile, Kind::Snapshot).unwrap();
            let mut state = State::decode(&fixture_bytes(columns[10]), &header).unwrap();
            state.authority_complete = false;
            state.restricted = true;
            state.receive_next = 2;
            state.change_next = 1;
            assert!(state.allocations.is_empty());
            let watches = watch_scripts(&state).unwrap();
            assert_eq!(watches.len(), 3);
            for ((watch, (chain, index)), script) in watches
                .iter()
                .zip([
                    (DerivationChain::Receive, 0),
                    (DerivationChain::Receive, 1),
                    (DerivationChain::Change, 0),
                ])
                .zip(scripts)
            {
                assert_eq!((watch.chain, watch.child_index), (chain, index));
                assert_eq!(watch.script.as_slice(), fixture_bytes(script));
            }
        }
    }

    #[test]
    fn legacy_owner_unlock_is_read_only_and_normal_publication_upgrades_schema() {
        let scratch = ScratchDirectory::new("olivine-owner-unit");
        let path = scratch.path("legacy");
        let row = include_str!("../tests/fixtures/custody-envelope-v1.tsv")
            .lines()
            .find(|line| line.starts_with("mainnet-snapshot\t"))
            .unwrap();
        let columns: Vec<_> = row.split('\t').collect();
        let phrase = fixture_bytes(columns[3]);
        let original = fixture_bytes(columns[11]);
        // Independent v1 envelope's public disposable bootstrap key 0x60..0x7f.
        let owner: [u8; 32] = std::array::from_fn(|i| 0x60 + i as u8);
        let directory = Directory::create(&path).unwrap();
        directory
            .write_new_checked(OWNER_FILE, &owner)
            .map_err(|e| e.error)
            .unwrap();
        directory
            .publish(&original, true)
            .map_err(|e| e.error)
            .unwrap();
        drop(directory);
        let mut wallet = Wallet::open(&path, Profile::Mainnet).unwrap();
        assert!(wallet.is_locked());
        wallet.unlock(&phrase).unwrap();
        assert_eq!(wallet.authority().unwrap().header.plaintext_schema, 1);
        assert_eq!(fs::read(path.join("wallet.oliv")).unwrap(), original);
        let before = wallet.info().unwrap();
        assert!(!before.scan_complete);
        assert_eq!(wallet.scan_view().unwrap().confirmed_sat, None);
        let mut entropy = FixtureEntropy(180);
        wallet
            .receive_with(
                before.account_id,
                Profile::Mainnet,
                [71; 32],
                Clock::Healthy(1790790400),
                &mut entropy,
                ordinary_publish,
            )
            .unwrap();
        assert_eq!(wallet.info().unwrap().sequence, before.sequence + 1);
        let current = fs::read(path.join("wallet.oliv")).unwrap();
        let header = Header::parse(&current, Profile::Mainnet, Kind::Snapshot).unwrap();
        assert_eq!(header.plaintext_schema, 2);
        drop(wallet);
        let mut reopened = Wallet::open(&path, Profile::Mainnet).unwrap();
        reopened.unlock(&phrase).unwrap();
        assert_eq!(
            reopened.info().unwrap().receive_next,
            before.receive_next + 1
        );
        assert_eq!(fs::read(path.join("wallet.oliv")).unwrap(), current);
    }

    #[test]
    fn words_wallet_sdk_scan_reopens_into_bounded_receive_sync() {
        use crate::runtime_clock::ClockMonitor;
        use std::time::{Duration, Instant};

        let scratch = ScratchDirectory::new("olivine-owner-unit");
        let path = scratch.path("words-wallet");
        let chain = mainnet_chain();
        let profile = chain.profile();
        let bytes = fixture_bytes(include_str!("../tests/fixtures/mainnet-970892.block.hex"));
        let header = chain.header(&chain.selected_tip().hash).unwrap();
        let block = Block::parse(&bytes, header, Default::default()).unwrap();
        let utc = u64::from(u32::from_le_bytes(header[68..72].try_into().unwrap())) + 60;
        let (mut wallet, _, _) = Wallet::create_with_policy(
            &path,
            profile,
            PASS,
            authority::Policy::Autonomous,
            false,
            &mut FixtureEntropy(1),
            Clock::Healthy(utc),
        )
        .unwrap();
        wallet.unlock(PASS).unwrap();
        let initial = &wallet.authority().unwrap().state;
        assert!(matches!(initial.seed, bip32::Seed::Words(_)));
        assert!(initial.change_watch_next.is_none());
        assert!(initial.scan.scan_tip.is_none());
        let account = initial.account;
        let request_key = [0x31; 32];
        let receive = wallet
            .receive(account, profile, request_key, Clock::Healthy(utc))
            .unwrap();
        let historical = wallet.scan_block(&chain, &block).unwrap();
        assert!(historical.scan_complete && historical.discovery_complete);
        assert_eq!(historical.scan_tip, Some(historical.selected_tip));
        assert_eq!(historical.confirmed_sat, Some(0));
        assert_eq!(historical.availability, ChainAvailability::Unavailable);
        assert!(
            wallet
                .authority()
                .unwrap()
                .state
                .change_watch_next
                .is_none()
        );
        drop(wallet);

        let mut wallet = Wallet::open(&path, profile).unwrap();
        wallet.unlock(PASS).unwrap();
        assert_eq!(wallet.scan_view().unwrap(), historical);
        assert!(
            wallet
                .authority()
                .unwrap()
                .state
                .change_watch_next
                .is_none()
        );
        assert_eq!(
            wallet
                .receive(account, profile, request_key, Clock::Healthy(utc))
                .unwrap(),
            receive
        );
        let monotonic = Instant::now();
        let timestamp = Some(Duration::from_secs(utc));
        let sample = ClockMonitor::start_at(utc, timestamp, monotonic)
            .unwrap()
            .sample_at(utc, timestamp, monotonic)
            .unwrap();
        let missing_scope_was_covered =
            freshness_context(&wallet.authority().unwrap().state, 0, None).change_covered;
        wallet.begin_receive_sync(&chain, &sample).unwrap();
        wallet.sync_reconcile(&chain, &sample).unwrap();
        let state = &wallet.authority().unwrap().state;
        assert!(
            state
                .change_watch_next
                .is_some_and(|end| end > state.change_next),
            "receive sync must establish a bounded change watch before accepting a fresh observation"
        );
        assert!(!missing_scope_was_covered);
        assert!(wallet.scan_view().unwrap().scan_tip.is_none());
        wallet.sync_scan_block(&chain, &block, &sample).unwrap();
        wallet.complete_sync(&chain, &sample, &sample).unwrap();
        let view = wallet.scan_view_at(&chain, Some(&sample), None).unwrap();
        assert_eq!(view.scan_tip, historical.scan_tip);
        assert_eq!(view.confirmed_sat, Some(0));
        assert_eq!(view.availability, ChainAvailability::Current);
        assert_eq!(view.blocker, Some(Blocker::InsufficientFunds));
    }

    #[test]
    fn checkpoint_scan_publication_is_atomic_idempotent_and_restarts_locked() {
        let scratch = ScratchDirectory::new("olivine-owner-unit");
        let path = scratch.path("scan");
        let chain = mainnet_chain();
        let bytes = fixture_bytes(include_str!("../tests/fixtures/mainnet-970892.block.hex"));
        let block = Block::parse(
            &bytes,
            chain.header(&chain.selected_tip().hash).unwrap(),
            Default::default(),
        )
        .unwrap();
        let mut entropy = FixtureEntropy(1);
        let mut wallet = Wallet::create_with(
            &path,
            Profile::Mainnet,
            PASS,
            &mut entropy,
            Clock::Healthy(100),
        )
        .unwrap();
        assert!(matches!(
            wallet.scan_block(&chain, &block),
            Err(Error::Locked)
        ));
        wallet.unlock(PASS).unwrap();
        let before = wallet.info().unwrap();
        let original = fs::read(path.join("wallet.oliv")).unwrap();
        assert!(matches!(
            wallet.scan_with(&chain, &block, &mut entropy, before_publication),
            Err(Error::Storage(_))
        ));
        assert_eq!(wallet.info().unwrap(), before);
        assert_eq!(fs::read(path.join("wallet.oliv")).unwrap(), original);
        assert!(matches!(
            wallet.scan_with(&chain, &block, &mut entropy, after_publication),
            Err(Error::DurabilityUncertain(_))
        ));
        assert!(wallet.is_locked() && wallet.durability_uncertain());
        let published = fs::read(path.join("wallet.oliv")).unwrap();
        assert_ne!(published, original);
        drop(wallet);
        let mut wallet = Wallet::open(&path, Profile::Mainnet).unwrap();
        assert!(wallet.is_locked());
        wallet.unlock(PASS).unwrap();
        let view = wallet.scan_view().unwrap();
        assert!(view.scan_complete && view.discovery_complete);
        assert_eq!(view.confirmed_sat, Some(0));
        assert_eq!(view.availability, ChainAvailability::Unavailable);
        assert_eq!(wallet.info().unwrap().sequence, before.sequence + 1);
        // Both real public entry points are now read-only, so no OS entropy is used.
        assert_eq!(wallet.scan_block(&chain, &block).unwrap(), view);
        assert_eq!(wallet.reconcile_chain(&chain).unwrap(), view);
        assert_eq!(fs::read(path.join("wallet.oliv")).unwrap(), published);
        let chipnet_context: Vec<[u8; 80]> =
            include_str!("../tests/fixtures/chipnet-325617-325627.headers.hex")
                .lines()
                .map(|line| fixture_bytes(line).try_into().unwrap())
                .collect();
        let wrong_chain = Chain::new(Profile::Chipnet, &chipnet_context).unwrap();
        assert!(matches!(
            wallet.scan_block(&wrong_chain, &block),
            Err(Error::ProfileMismatch)
        ));
        assert!(matches!(
            wallet.reconcile_chain(&wrong_chain),
            Err(Error::ProfileMismatch)
        ));
        assert_eq!(fs::read(path.join("wallet.oliv")).unwrap(), published);
    }

    #[test]
    fn owned_scan_rows_reopen_and_new_watch_resets_only_chain_derived_state() {
        let scratch = ScratchDirectory::new("olivine-owner-unit");
        let path = scratch.path("funded-fixture");
        let mut entropy = FixtureEntropy(1);
        let mut wallet = new_wallet(&path, &mut entropy);
        let first = receive(&mut wallet, 71, 100, &mut entropy);
        let mut candidate = wallet.authority().unwrap().state.clone();
        let point = candidate.scan.selected_tip;
        let outpoint = crate::transaction::Outpoint {
            txid: [85; 32],
            index: 0,
        };
        // Hypothetical funded publication candidate, not historical block ownership.
        candidate.scan.scan_tip = Some(point);
        candidate.scan.utxos.push(Utxo {
            outpoint,
            amount_sat: 5000,
            asset_kind: crate::transaction::AssetKind::PlainBch,
            script: first.script.to_vec(),
            chain: DerivationChain::Receive,
            child_index: 0,
            creation_point: point,
            coinbase: false,
        });
        candidate.scan.transaction_history.push(TransactionRecord {
            txid: outpoint.txid,
            chain_point: point,
            incoming_sat: 5000,
            outgoing_sat: 0,
            fee_sat: None,
        });
        candidate.scan.undo.push(wallet_scan::Undo {
            block: point,
            created_outpoints: vec![outpoint],
            spent_utxos: vec![],
            operation_observations: Vec::new(),
        });
        let expected_scan = candidate.scan.clone();
        let mut invalid = candidate.clone();
        invalid.scan.utxos[0].script[3] ^= 1;
        let previous = fs::read(path.join("wallet.oliv")).unwrap();
        assert!(matches!(
            wallet.commit_scan(invalid, &mut entropy, ordinary_publish),
            Err(Error::InvalidState)
        ));
        assert_eq!(fs::read(path.join("wallet.oliv")).unwrap(), previous);
        wallet
            .commit_scan(candidate, &mut entropy, ordinary_publish)
            .unwrap();
        drop(wallet);
        let mut wallet = Wallet::open(&path, Profile::Chipnet).unwrap();
        wallet.unlock(PASS).unwrap();
        assert_eq!(wallet.authority().unwrap().state.scan, expected_scan);
        assert_eq!(wallet.scan_view().unwrap().eligible_plain_sat, Some(5000));
        assert_eq!(wallet.scanned_utxos().unwrap().len(), 1);
        assert_eq!(wallet.scanned_transactions().unwrap().len(), 1);
        let published = fs::read(path.join("wallet.oliv")).unwrap();
        assert_eq!(receive(&mut wallet, 71, 100, &mut entropy), first);
        assert_eq!(wallet.authority().unwrap().state.scan, expected_scan);
        assert_eq!(fs::read(path.join("wallet.oliv")).unwrap(), published);
        let before = wallet.info().unwrap();
        receive(&mut wallet, 72, 101, &mut entropy);
        let after = wallet.info().unwrap();
        assert_eq!(after.receive_next, before.receive_next + 1);
        assert_eq!(after.sequence, before.sequence + 1);
        assert!(after.authority_history_complete && after.discovery_complete && !after.restricted);
        let state = &wallet.authority().unwrap().state;
        assert_eq!(state.allocations.len(), 2);
        assert_eq!(state.last_effect, 101);
        assert_eq!(state.restriction_revision, 0);
        assert_eq!(state.scan.selected_tip, point);
        assert!(
            state.scan.scan_tip.is_none()
                && state.scan.utxos.is_empty()
                && state.scan.transaction_history.is_empty()
                && state.scan.undo.is_empty()
        );
        assert_eq!(wallet.scan_view().unwrap().confirmed_sat, None);
        drop(wallet);
        let mut wallet = Wallet::open(&path, Profile::Chipnet).unwrap();
        wallet.unlock(PASS).unwrap();
        assert!(!wallet.info().unwrap().scan_complete);
        assert_eq!(wallet.info().unwrap().receive_next, 2);
    }

    #[test]
    fn owner_receive_replay_restart_and_authentication_fail_closed() {
        let scratch = ScratchDirectory::new("olivine-owner-unit");
        let path = scratch.path("live");
        let mut entropy = FixtureEntropy(1);
        let mut wallet = Wallet::create_with(
            &path,
            Profile::Chipnet,
            PASS,
            &mut entropy,
            Clock::Healthy(100),
        )
        .unwrap();
        assert!(wallet.is_locked());
        assert!(matches!(wallet.info(), Err(Error::Locked)));
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(path.join(OWNER_FILE))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(fs::read(path.join(OWNER_FILE)).unwrap().len(), 32);
        assert!(Wallet::open(&path, Profile::Chipnet).is_err());
        wallet.unlock(PASS).unwrap();
        let initial = wallet.info().unwrap();
        // ProtocolRecords v1 fixes a fresh account's restriction revision at 0.
        assert_eq!(wallet.authority().unwrap().state.restriction_revision, 0);
        assert_eq!(initial.sequence, 1);
        assert_eq!(initial.receive_next, 0);
        assert!(!initial.scan_complete);
        assert_eq!(initial.availability, ChainAvailability::Unavailable);
        assert_eq!(
            initial.birthday_height,
            Profile::Chipnet.checkpoint_height()
        );
        assert_eq!(initial.birthday_hash, Profile::Chipnet.checkpoint_hash());
        assert!(
            initial.discovery_complete && initial.authority_history_complete && !initial.restricted
        );
        let first = receive(&mut wallet, 71, 100, &mut entropy);
        let second = receive(&mut wallet, 72, 101, &mut entropy);
        assert_ne!(first.address, second.address);
        assert_ne!(first.allocation_id, second.allocation_id);
        assert!(first.address.starts_with("bchtest:"));
        assert_eq!(first.request_key, [71; 32]);
        assert_eq!(first.script[..3], [0x76, 0xa9, 0x14]);
        assert_eq!(wallet.info().unwrap().receive_next, 2);
        assert_eq!(wallet.info().unwrap().sequence, 3);
        let committed = fs::read(path.join("wallet.oliv")).unwrap();
        let replay = wallet
            .receive_with(
                initial.account_id,
                Profile::Chipnet,
                [71; 32],
                Clock::Unavailable,
                &mut NoEntropy,
                ordinary_publish,
            )
            .unwrap();
        assert_eq!(first, replay);
        assert_eq!(fs::read(path.join("wallet.oliv")).unwrap(), committed);
        assert!(matches!(
            wallet.receive_with(
                [99; 16],
                Profile::Chipnet,
                [71; 32],
                Clock::Healthy(101),
                &mut NoEntropy,
                ordinary_publish
            ),
            Err(Error::RequestConflict)
        ));
        assert!(matches!(
            wallet.receive_with(
                initial.account_id,
                Profile::Mainnet,
                [71; 32],
                Clock::Healthy(101),
                &mut NoEntropy,
                ordinary_publish
            ),
            Err(Error::RequestConflict)
        ));
        assert!(matches!(
            wallet.receive_with(
                initial.account_id,
                Profile::Chipnet,
                [73; 32],
                Clock::Unavailable,
                &mut NoEntropy,
                ordinary_publish
            ),
            Err(Error::ClockUnavailable)
        ));
        assert!(matches!(
            wallet.receive_with(
                initial.account_id,
                Profile::Chipnet,
                [73; 32],
                Clock::Healthy(100),
                &mut NoEntropy,
                ordinary_publish
            ),
            Err(Error::ClockBackwards)
        ));
        assert!(matches!(
            wallet.receive_with(
                [99; 16],
                Profile::Chipnet,
                [73; 32],
                Clock::Healthy(101),
                &mut NoEntropy,
                ordinary_publish
            ),
            Err(Error::AccountMismatch)
        ));
        assert!(matches!(
            wallet.receive_with(
                initial.account_id,
                Profile::Mainnet,
                [73; 32],
                Clock::Healthy(101),
                &mut NoEntropy,
                ordinary_publish
            ),
            Err(Error::ProfileMismatch)
        ));
        assert_eq!(fs::read(path.join("wallet.oliv")).unwrap(), committed);
        let mut stale_source = committed.clone();
        *stale_source.last_mut().unwrap() ^= 1;
        fs::write(path.join("wallet.oliv"), &stale_source).unwrap();
        assert!(matches!(
            wallet.receive_with(
                initial.account_id,
                Profile::Chipnet,
                [71; 32],
                Clock::Unavailable,
                &mut NoEntropy,
                ordinary_publish
            ),
            Err(Error::ExternalChange)
        ));
        fs::write(path.join("wallet.oliv"), &committed).unwrap();
        wallet.lock();
        assert!(matches!(
            wallet.receive_with(
                initial.account_id,
                Profile::Chipnet,
                [71; 32],
                Clock::Healthy(101),
                &mut NoEntropy,
                ordinary_publish
            ),
            Err(Error::Locked)
        ));
        drop(wallet);
        let mut reopened = Wallet::open(&path, Profile::Chipnet).unwrap();
        assert!(reopened.is_locked());
        assert!(matches!(
            reopened.unlock(b"wrong public fixture password"),
            Err(Error::Authentication)
        ));
        assert!(reopened.is_locked());
        assert_eq!(fs::read(path.join("wallet.oliv")).unwrap(), committed);
        reopened.unlock(PASS).unwrap();
        assert_eq!(reopened.info().unwrap().receive_next, 2);
        assert_eq!(
            reopened
                .receive_with(
                    initial.account_id,
                    Profile::Chipnet,
                    [71; 32],
                    Clock::Unavailable,
                    &mut NoEntropy,
                    ordinary_publish
                )
                .unwrap(),
            first
        );
        reopened.lock();
        let owner = fs::read(path.join(OWNER_FILE)).unwrap();
        fs::write(path.join(OWNER_FILE), [33; 32]).unwrap();
        assert!(matches!(reopened.unlock(PASS), Err(Error::OwnerMismatch)));
        assert!(reopened.is_locked());
        fs::write(path.join(OWNER_FILE), owner).unwrap();
        drop(reopened);
        let mut tampered = committed.clone();
        *tampered.last_mut().unwrap() ^= 1;
        fs::write(path.join("wallet.oliv"), &tampered).unwrap();
        let mut reopened = Wallet::open(&path, Profile::Chipnet).unwrap();
        assert!(matches!(reopened.unlock(PASS), Err(Error::Authentication)));
        assert!(reopened.is_locked());
        assert_eq!(fs::read(path.join("wallet.oliv")).unwrap(), tampered);
    }

    fn before_publication(
        _: &Directory,
        _: &[u8],
        _: bool,
    ) -> std::result::Result<(), PublishError> {
        Err(PublishError {
            error: io::Error::other("fixture before publication"),
            uncertain: false,
        })
    }
    fn after_publication(
        directory: &Directory,
        bytes: &[u8],
        create: bool,
    ) -> std::result::Result<(), PublishError> {
        directory.publish(bytes, create)?;
        // The disk helper separately injects the actual post-link/rename sync
        // failure. This private seam verifies the authority's response to it.
        Err(PublishError {
            error: io::Error::other("fixture publication uncertainty"),
            uncertain: true,
        })
    }

    #[test]
    fn rotation_publication_failures_preserve_old_key_or_require_new_key_after_reopen() {
        let scratch = ScratchDirectory::new("olivine-owner-unit");
        let path = scratch.path("rotation-faults");
        let mut entropy = FixtureEntropy(1);
        let mut wallet = new_wallet(&path, &mut entropy);
        let initial = wallet.info().unwrap();
        let original = fs::read(path.join("wallet.oliv")).unwrap();
        let bootstrap = fs::read(path.join(OWNER_FILE)).unwrap();
        assert!(matches!(
            wallet.rotate_with(
                ROTATED,
                Clock::Healthy(101),
                &mut entropy,
                before_publication
            ),
            Err(Error::Storage(_))
        ));
        assert_eq!(wallet.info().unwrap(), initial);
        assert_eq!(fs::read(path.join("wallet.oliv")).unwrap(), original);
        wallet.lock();
        assert!(matches!(wallet.unlock(ROTATED), Err(Error::Authentication)));
        assert!(wallet.is_locked());
        wallet.unlock(PASS).unwrap();
        assert_eq!(wallet.info().unwrap(), initial);

        assert!(matches!(
            wallet.rotate_with(
                ROTATED,
                Clock::Healthy(101),
                &mut entropy,
                after_publication
            ),
            Err(Error::DurabilityUncertain(_))
        ));
        assert!(wallet.is_locked() && wallet.durability_uncertain());
        let published = fs::read(path.join("wallet.oliv")).unwrap();
        assert_ne!(published, original);
        assert!(matches!(
            wallet.unlock(PASS),
            Err(Error::DurabilityUncertain(_))
        ));
        assert!(matches!(
            wallet.rotate_with(ROTATED, Clock::Healthy(102), &mut entropy, ordinary_publish),
            Err(Error::DurabilityUncertain(_))
        ));
        assert_eq!(fs::read(path.join("wallet.oliv")).unwrap(), published);
        drop(wallet);

        // This outcome is specific to the injected publisher that completed
        // replacement. An arbitrary uncertain error supplies no rollback claim.
        let mut reopened = Wallet::open(&path, Profile::Chipnet).unwrap();
        assert!(reopened.is_locked());
        assert!(matches!(reopened.unlock(PASS), Err(Error::Authentication)));
        assert!(reopened.is_locked());
        reopened.unlock(ROTATED).unwrap();
        let mut expected = initial;
        expected.sequence += 1;
        assert_eq!(reopened.info().unwrap(), expected);
        assert_eq!(reopened.effect_floor().unwrap(), 101);
        assert_eq!(fs::read(path.join("wallet.oliv")).unwrap(), published);
        assert_eq!(fs::read(path.join(OWNER_FILE)).unwrap(), bootstrap);
    }

    #[test]
    fn publication_failures_preserve_or_stop_authority_until_locked_reopen() {
        let scratch = ScratchDirectory::new("olivine-owner-unit");
        let path = scratch.path("live");
        let mut entropy = FixtureEntropy(1);
        let mut wallet = new_wallet(&path, &mut entropy);
        let initial = wallet.info().unwrap();
        let original = fs::read(path.join("wallet.oliv")).unwrap();
        assert!(matches!(
            wallet.receive_with(
                initial.account_id,
                Profile::Chipnet,
                [1; 32],
                Clock::Healthy(100),
                &mut NoEntropy,
                ordinary_publish
            ),
            Err(Error::Entropy(_))
        ));
        assert!(matches!(
            wallet.receive_with(
                initial.account_id,
                Profile::Chipnet,
                [1; 32],
                Clock::Healthy(100),
                &mut entropy,
                before_publication
            ),
            Err(Error::Storage(_))
        ));
        assert_eq!(wallet.info().unwrap(), initial);
        assert_eq!(fs::read(path.join("wallet.oliv")).unwrap(), original);
        let mut replaced = original.clone();
        *replaced.last_mut().unwrap() ^= 1;
        fs::write(path.join("wallet.oliv"), &replaced).unwrap();
        assert!(matches!(
            wallet.receive_with(
                initial.account_id,
                Profile::Chipnet,
                [1; 32],
                Clock::Healthy(100),
                &mut entropy,
                ordinary_publish
            ),
            Err(Error::ExternalChange)
        ));
        assert_eq!(wallet.info().unwrap(), initial);
        assert_eq!(fs::read(path.join("wallet.oliv")).unwrap(), replaced);
        fs::write(path.join("wallet.oliv"), &original).unwrap();
        assert!(matches!(
            wallet.receive_with(
                initial.account_id,
                Profile::Chipnet,
                [1; 32],
                Clock::Healthy(100),
                &mut entropy,
                after_publication
            ),
            Err(Error::DurabilityUncertain(_))
        ));
        assert!(wallet.is_locked() && wallet.durability_uncertain());
        let published = fs::read(path.join("wallet.oliv")).unwrap();
        assert_ne!(published, original);
        assert!(matches!(
            wallet.receive_with(
                initial.account_id,
                Profile::Chipnet,
                [2; 32],
                Clock::Healthy(101),
                &mut entropy,
                ordinary_publish
            ),
            Err(Error::DurabilityUncertain(_))
        ));
        assert!(matches!(
            wallet.unlock(PASS),
            Err(Error::DurabilityUncertain(_))
        ));
        assert!(matches!(
            wallet.rotate_with(ROTATED, Clock::Healthy(101), &mut entropy, ordinary_publish),
            Err(Error::DurabilityUncertain(_))
        ));
        assert!(matches!(
            wallet.export_with("package.oliv", RECOVERY, Clock::Healthy(101), &mut entropy),
            Err(Error::DurabilityUncertain(_))
        ));
        assert_eq!(fs::read(path.join("wallet.oliv")).unwrap(), published);
        drop(wallet);
        let mut reopened = Wallet::open(&path, Profile::Chipnet).unwrap();
        assert!(reopened.is_locked());
        reopened.unlock(PASS).unwrap();
        assert!(!reopened.durability_uncertain());
        assert_eq!(reopened.info().unwrap().sequence, 2);
        assert_eq!(reopened.info().unwrap().receive_next, 1);
        assert!(
            reopened
                .receive_with(
                    initial.account_id,
                    Profile::Chipnet,
                    [1; 32],
                    Clock::Unavailable,
                    &mut NoEntropy,
                    ordinary_publish
                )
                .is_ok()
        );
        assert_eq!(fs::read(path.join("wallet.oliv")).unwrap(), published);
    }

    #[test]
    fn rotation_and_package_recovery_keep_ranges_but_never_restore_authority() {
        let scratch = ScratchDirectory::new("olivine-owner-unit");
        let path = scratch.path("live");
        let recovered_path = scratch.path("recovered");
        let mut entropy = FixtureEntropy(1);
        let mut wallet = new_wallet(&path, &mut entropy);
        assert!(matches!(
            wallet.recovery_words(),
            Err(Error::UnsupportedData)
        ));
        receive(&mut wallet, 11, 100, &mut entropy);
        receive(&mut wallet, 12, 101, &mut entropy);
        let before = wallet.info().unwrap();
        let seed = Secret(
            wallet
                .authority()
                .unwrap()
                .state
                .seed
                .bytes()
                .try_into()
                .unwrap(),
        );
        let old_header = wallet.authority().unwrap().header.clone();
        wallet
            .rotate_with(ROTATED, Clock::Healthy(102), &mut entropy, ordinary_publish)
            .unwrap();
        let after = wallet.info().unwrap();
        assert_eq!(after.wallet_id, before.wallet_id);
        assert_eq!(after.account_id, before.account_id);
        assert_eq!(after.recovery_generation, before.recovery_generation);
        assert_eq!(after.receive_next, before.receive_next);
        assert_eq!(after.change_next, before.change_next);
        assert!(wallet.authority().unwrap().state.seed == bip32::Seed::Raw(seed.0));
        assert_eq!(after.sequence, before.sequence + 1);
        assert_ne!(wallet.authority().unwrap().header.salt, old_header.salt);
        assert_ne!(wallet.authority().unwrap().header.nonce, old_header.nonce);
        assert_eq!(wallet.authority().unwrap().header.plaintext_schema, 5);
        drop(wallet);
        let mut wallet = Wallet::open(&path, Profile::Chipnet).unwrap();
        assert!(matches!(wallet.unlock(PASS), Err(Error::Authentication)));
        wallet.unlock(ROTATED).unwrap();
        let source = fs::read(path.join("wallet.oliv")).unwrap();
        for name in [
            "../elsewhere",
            "wallet.oliv",
            "owner.bootstrap",
            "wallet.lock",
            ".hidden",
            "a/b",
        ] {
            assert!(matches!(
                wallet.export_with(name, RECOVERY, Clock::Healthy(103), &mut NoEntropy),
                Err(Error::InvalidFilename)
            ));
        }
        let receipt = wallet
            .export_with("recovery.oliv", RECOVERY, Clock::Healthy(103), &mut entropy)
            .unwrap();
        let package = fs::read(path.join("recovery.oliv")).unwrap();
        assert_eq!(
            Header::parse(&package, Profile::Chipnet, Kind::Recovery)
                .unwrap()
                .plaintext_schema,
            3
        );
        assert_eq!(receipt.source_sequence, after.sequence);
        assert_eq!(receipt.source_snapshot_hash, sha256(&source));
        assert_eq!(receipt.package_hash, sha256(&package));
        assert!(!receipt.authority_history_complete);
        assert_eq!(fs::read(path.join("wallet.oliv")).unwrap(), source);
        assert!(matches!(
            Wallet::recover_with(
                &recovered_path,
                Profile::Mainnet,
                &package,
                RECOVERY,
                PASS,
                &mut entropy,
                Clock::Healthy(104)
            ),
            Err(Error::InvalidFormat)
        ));
        assert!(matches!(
            Wallet::recover_with(
                &recovered_path,
                Profile::Chipnet,
                &source,
                RECOVERY,
                PASS,
                &mut entropy,
                Clock::Healthy(104)
            ),
            Err(Error::InvalidFormat)
        ));
        let mut recovered = Wallet::recover_with(
            &recovered_path,
            Profile::Chipnet,
            &package,
            RECOVERY,
            PASS,
            &mut entropy,
            Clock::Healthy(104),
        )
        .unwrap();
        assert!(recovered.is_locked());
        recovered.unlock(PASS).unwrap();
        assert_eq!(recovered.authority().unwrap().header.plaintext_schema, 2);
        let recovered_state = &recovered.authority().unwrap().state;
        assert_eq!(
            (
                recovered_state.default_policy,
                recovered_state.policy_revision
            ),
            (authority::Policy::ApprovalRequired, 2)
        );
        assert!(!recovered_state.authority.approval_at_creation);
        let info = recovered.info().unwrap();
        assert_eq!(info.wallet_id, after.wallet_id);
        assert_eq!(info.account_id, after.account_id);
        assert_ne!(info.recovery_generation, after.recovery_generation);
        assert_eq!(info.sequence, after.sequence + 1);
        assert_eq!(info.birthday_height, after.birthday_height);
        assert_eq!(info.birthday_hash, after.birthday_hash);
        assert_eq!(info.receive_next, after.receive_next);
        assert_eq!(info.change_next, after.change_next);
        assert!(info.restricted && info.discovery_complete && !info.authority_history_complete);
        assert!(recovered.authority().unwrap().state.seed == bip32::Seed::Raw(seed.0));
        assert!(recovered.authority().unwrap().state.allocations.is_empty());
        assert_ne!(
            fs::read(path.join(OWNER_FILE)).unwrap(),
            fs::read(recovered_path.join(OWNER_FILE)).unwrap()
        );
        assert!(matches!(
            recovered.receive_with(
                info.account_id,
                Profile::Chipnet,
                [11; 32],
                Clock::Healthy(105),
                &mut NoEntropy,
                ordinary_publish
            ),
            Err(Error::Restricted)
        ));
        let persisted = recovered.directory.snapshot().unwrap();
        drop(recovered);
        let mut reopened = Wallet::open(&recovered_path, Profile::Chipnet).unwrap();
        assert!(reopened.is_locked());
        assert_eq!(reopened.directory.snapshot().unwrap(), persisted);
        reopened.unlock(PASS).unwrap();
        // Hypothetical established recovery range; no claim of actual issued keys.
        let mut ranged = reopened.authority().unwrap().state.clone();
        ranged.receive_next = wallet_scan::MAX_WATCHES as u32 + 1;
        ranged.sequence += 1;
        let mut header = reopened.authority().unwrap().header.clone();
        header.sequence = ranged.sequence;
        header.nonce = reopened.next_nonce(&mut entropy).unwrap();
        reopened
            .commit(ranged, header, None, ordinary_publish)
            .unwrap();
        drop(reopened);
        let mut reopened = Wallet::open(&recovered_path, Profile::Chipnet).unwrap();
        reopened.unlock(PASS).unwrap();
        assert!(matches!(
            watch_scripts(&reopened.authority().unwrap().state),
            Err(Error::ResourceUnavailable)
        ));
        assert_eq!(
            reopened.info().unwrap().receive_next,
            wallet_scan::MAX_WATCHES as u32 + 1
        );
        assert!(reopened.info().unwrap().restricted);
        assert_eq!(reopened.scan_view().unwrap().confirmed_sat, None);
        reopened
            .export_with(
                "large-frontier.oliv",
                RECOVERY,
                Clock::Healthy(105),
                &mut entropy,
            )
            .unwrap();
    }

    #[test]
    fn invalid_initialization_inputs_do_not_create_a_directory() {
        let scratch = ScratchDirectory::new("olivine-owner-unit");
        let path = scratch.path("invalid");
        assert!(matches!(
            Wallet::create_with(
                &path,
                Profile::Chipnet,
                &[0; 15],
                &mut NoEntropy,
                Clock::Healthy(100)
            ),
            Err(Error::InvalidPassphrase)
        ));
        assert!(matches!(
            Wallet::create_with(
                &path,
                Profile::Chipnet,
                &[0; 1025],
                &mut NoEntropy,
                Clock::Healthy(100)
            ),
            Err(Error::InvalidPassphrase)
        ));
        assert!(matches!(
            Wallet::create_with(
                &path,
                Profile::Chipnet,
                PASS,
                &mut NoEntropy,
                Clock::Unavailable
            ),
            Err(Error::ClockUnavailable)
        ));
        assert!(matches!(
            Wallet::create_with(
                &path,
                Profile::Chipnet,
                PASS,
                &mut NoEntropy,
                Clock::Healthy(100)
            ),
            Err(Error::Entropy(_))
        ));
        assert!(!path.exists());
    }

    #[test]
    fn partial_final_nonce_does_not_publish_a_new_wallet() {
        struct PartialNonce(FixtureEntropy);
        impl Entropy for PartialNonce {
            fn fill(&mut self, out: &mut [u8]) -> io::Result<()> {
                if out.len() == 24 {
                    out[..8].fill(0xa7);
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                self.0.fill(out)
            }
        }

        let scratch = ScratchDirectory::new("olivine-owner-unit");
        let path = scratch.path("partial-nonce");
        assert!(matches!(
            Wallet::create_with(
                &path,
                Profile::Chipnet,
                PASS,
                &mut PartialNonce(FixtureEntropy(1)),
                Clock::Healthy(100)
            ),
            Err(Error::Entropy(error)) if error.kind() == io::ErrorKind::UnexpectedEof
        ));
        assert!(fs::read_dir(&scratch.0).unwrap().next().is_none());
    }

    fn exposed_authority_wallet(path: &Path, profile: Profile) -> (Wallet, Vec<u8>) {
        let (id, plaintext) = match profile {
            Profile::Mainnet => (
                "mainnet-snapshot",
                include_bytes!("../tests/fixtures/authority-mainnet-plaintext-v1.json").as_slice(),
            ),
            Profile::Chipnet => (
                "chipnet-snapshot",
                include_bytes!("../tests/fixtures/authority-chipnet-plaintext-v1.json").as_slice(),
            ),
        };
        let row = include_str!("../tests/fixtures/custody-envelope-v1.tsv")
            .lines()
            .find(|line| line.starts_with(&format!("{id}\t")))
            .unwrap();
        let columns: Vec<_> = row.split('\t').collect();
        let phrase = fixture_bytes(columns[3]);
        let mut header =
            Header::parse(&fixture_bytes(columns[11]), profile, Kind::Snapshot).unwrap();
        header.sequence = 9;
        header.plaintext_schema = 2;
        // This already-qualified encryption only wraps the independently fixed
        // logical-state oracle. Its known fixture salt/nonce differ from every
        // original envelope; it is not a new independent encryption vector.
        header.salt = [0xa5; 16];
        header.nonce = [0xa6; 24];
        header.nonce[0] = match profile {
            Profile::Mainnet => 1,
            Profile::Chipnet => 2,
        };
        let key = Key::derive(&phrase, &header.salt).unwrap();
        let bytes = key.seal(&header, plaintext).unwrap();
        let directory = Directory::create(path).unwrap();
        directory
            .write_new_checked(
                OWNER_FILE,
                &std::array::from_fn::<_, 32, _>(|i| 0x60 + i as u8),
            )
            .map_err(|error| error.error)
            .unwrap();
        directory
            .publish(&bytes, true)
            .map_err(|error| error.error)
            .unwrap();
        drop(directory);
        let mut wallet = Wallet::open(path, profile).unwrap();
        assert!(wallet.is_locked());
        wallet.unlock(&phrase).unwrap();
        (wallet, phrase)
    }

    fn assert_original_authority_present(actual: &AuthorityState, original: &AuthorityState) {
        assert_eq!(actual.integrations, original.integrations);
        assert_eq!(actual.grants, original.grants);
        for binding in &original.request_bindings {
            assert!(actual.request_bindings.contains(binding));
        }
        for operation in &original.operations {
            assert!(actual.operations.contains(operation));
        }
    }

    #[test]
    fn canonical_authority_owner_namespace_rotation_reopen_and_recovery() {
        for (name, profile) in [("mainnet", Profile::Mainnet), ("chipnet", Profile::Chipnet)] {
            let scratch = ScratchDirectory::new("olivine-owner-unit");
            let path = scratch.path(name);
            let (mut wallet, original_phrase) = exposed_authority_wallet(&path, profile);
            let state = &wallet.authority().unwrap().state;
            assert_eq!(
                (
                    state.authority.integrations.len(),
                    state.authority.grants.len(),
                    state.authority.request_bindings.len(),
                    state.authority.operations.len()
                ),
                (2, 2, 13, 7)
            );
            assert_eq!((state.receive_next, state.allocations.len()), (3, 3));
            let original = state.authority.clone();
            let account = state.account;
            let original_generation = state.generation;
            let before = fs::read(path.join("wallet.oliv")).unwrap();
            let owner = wallet
                .receive_with(
                    account,
                    profile,
                    std::array::from_fn(|i| 0x80 + i as u8),
                    Clock::Unavailable,
                    &mut NoEntropy,
                    ordinary_publish,
                )
                .unwrap();
            assert_eq!(owner.allocation_id, std::array::from_fn(|i| 0x60 + i as u8));
            assert_eq!(owner.operation_id, std::array::from_fn(|i| 0x70 + i as u8));
            assert!(matches!(
                wallet.receive_with(
                    account,
                    profile,
                    [0x95; 32],
                    Clock::Unavailable,
                    &mut NoEntropy,
                    ordinary_publish
                ),
                Err(Error::RetainedRefusal(RefusalCode::AllocationExhausted))
            ));
            assert_eq!(fs::read(path.join("wallet.oliv")).unwrap(), before);
            assert_eq!(wallet.info().unwrap().receive_next, 3);

            // 82 is independently bound only to the integration's child 2.
            // The owner's same bytes are a new namespace, never that address.
            let mut entropy = FixtureEntropy(0xc0);
            let new_owner = wallet
                .receive_with(
                    account,
                    profile,
                    [0x82; 32],
                    Clock::Healthy(1790790310),
                    &mut entropy,
                    ordinary_publish,
                )
                .unwrap();
            assert_eq!(wallet.info().unwrap().receive_next, 4);
            let state = &wallet.authority().unwrap().state;
            assert_eq!(
                state
                    .allocations
                    .iter()
                    .find(|a| a.id == new_owner.allocation_id)
                    .unwrap()
                    .index,
                3
            );
            assert_eq!(
                (
                    state.authority.request_bindings.len(),
                    state.authority.operations.len(),
                    state.allocations.len()
                ),
                (14, 8, 4)
            );
            assert_original_authority_present(&state.authority, &original);
            wallet
                .rotate_with(
                    ROTATED,
                    Clock::Healthy(1790790311),
                    &mut entropy,
                    ordinary_publish,
                )
                .unwrap();
            assert_original_authority_present(
                &wallet.authority().unwrap().state.authority,
                &original,
            );
            drop(wallet);

            let mut wallet = Wallet::open(&path, profile).unwrap();
            assert!(wallet.is_locked());
            assert!(matches!(
                wallet.unlock(&original_phrase),
                Err(Error::Authentication)
            ));
            wallet.unlock(ROTATED).unwrap();
            let before = fs::read(path.join("wallet.oliv")).unwrap();
            let replay = wallet
                .receive_with(
                    account,
                    profile,
                    [0x82; 32],
                    Clock::Unavailable,
                    &mut NoEntropy,
                    ordinary_publish,
                )
                .unwrap();
            assert_eq!(
                (replay.allocation_id, replay.operation_id),
                (new_owner.allocation_id, new_owner.operation_id)
            );
            assert_eq!(fs::read(path.join("wallet.oliv")).unwrap(), before);
            assert_eq!(wallet.info().unwrap().receive_next, 4);
            assert_original_authority_present(
                &wallet.authority().unwrap().state.authority,
                &original,
            );
            assert!(wallet.authority().unwrap().proof.is_none());

            let receipt = wallet
                .export_with(
                    "authority-recovery.oliv",
                    RECOVERY,
                    Clock::Healthy(1790790312),
                    &mut entropy,
                )
                .unwrap();
            assert!(!receipt.authority_history_complete);
            let package = fs::read(path.join("authority-recovery.oliv")).unwrap();
            assert_eq!(
                Header::parse(&package, profile, Kind::Recovery)
                    .unwrap()
                    .plaintext_schema,
                1
            );
            let recovered_path = scratch.path("recovered");
            let mut recovered = Wallet::recover_with(
                &recovered_path,
                profile,
                &package,
                RECOVERY,
                PASS,
                &mut entropy,
                Clock::Healthy(1790790313),
            )
            .unwrap();
            assert!(recovered.is_locked());
            recovered.unlock(PASS).unwrap();
            let state = &recovered.authority().unwrap().state;
            assert_eq!(state.authority, AuthorityState::default());
            assert_eq!(state.receive_next, 4);
            assert!(state.seed == bip32::Seed::Raw(std::array::from_fn(|i| i as u8)));
            assert_ne!(state.generation, original_generation);
            assert!(!state.authority_complete && state.restricted);
            assert!(recovered.authority().unwrap().proof.is_none());
            assert!(matches!(
                recovered.receive_with(
                    account,
                    profile,
                    [0x82; 32],
                    Clock::Healthy(1790790314),
                    &mut NoEntropy,
                    ordinary_publish
                ),
                Err(Error::Restricted)
            ));
        }
    }
}

//! Local backup handoff for independently paired owner and installation keys.

mod code_check;
#[cfg(target_os = "macos")]
pub(crate) mod enrollment;
mod funding;
pub(crate) mod hpke;
pub(crate) mod monitor;
#[cfg(target_os = "macos")]
mod monitor_backup;
pub(crate) mod monitor_publisher;
mod ordinary_pair;
pub(crate) mod ordinary_pair_delivery;
mod owner_location;
mod proof;
mod shared;
mod verified_pairing;

pub(crate) use code_check::RecoveryDelivery;
#[cfg(target_os = "macos")]
pub use code_check::configure_saved_pairing_https_stdin;
#[cfg(target_os = "macos")]
pub(crate) use code_check::{
    MonitorUpdate, RECOVERY_BACKUP_BUNDLE_LEN, authenticate_recovery_backup,
    parse_monitor_delivery, receive_monitor_https, receive_monitor_update_https,
    receive_recovery_backup_https, submit_monitor_proof_https, validate_monitor_delivery,
};
pub use code_check::{
    MonitorUpdateKind, publish_monitor_https, publish_monitor_update_https,
    publish_recovery_backup_https, receive_words_proof_https,
};
pub use code_check::{
    accept_https_recovery_code_check, accept_recovery_code_check,
    accept_sealed_recovery_code_check, configure_pairing_https_stdin,
    confirm_https_recovery_code_check, confirm_recovery_code_check,
    confirm_sealed_recovery_code_check, offer_https_recovery_code_check, offer_recovery_code_check,
    offer_sealed_recovery_code_check,
};
pub(crate) use funding::{
    FundingTarget, retain_funding_evidence, verify_funding_evidence,
    verify_retained_funding_evidence,
};
#[cfg(target_os = "macos")]
pub(crate) use monitor_backup::{delivered_monitor_seed, export_delivered_monitor_backup};
pub use owner_location::{owner_device_pairing, pair_on_owner_device};
pub(crate) use shared::issue_shared_for_source_via;
pub use verified_pairing::accept_owner_recipient;

use std::{
    fmt, fs,
    io::ErrorKind,
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
};

use crate::{
    cashaddr,
    contextual::Profile,
    hash::sha256,
    hmac::HmacSha256,
    json::{self, Limits, Value},
    local_client::{MAX_PACKAGE, read_recovery_package, read_regular_bounded},
    local_protocol::{Command, CorrelationId, Request, UnlockMaterial},
    runtime::EmbeddedClient,
    runtime_client::{OwnerContext, owner_request_via},
    secp256k1,
    wallet::{
        Entropy, OperationSelector, OsEntropy, ReadRequest, Secret, Wallet, saved_receive_words,
        verify_recovery_file,
    },
    wallet_disk::{open_private_root, publish_private_new, read_private_fixed, verify_directory},
    wallet_state,
};
use proof::{
    ACKNOWLEDGMENT_LEN, Acknowledgment, Binding, INVITATION_LEN, InvitationId,
    MAX_SIGNED_REQUEST_LEN, SIGNED_REQUEST_LEN, SignedRequest, VerifiedRequest, WORDS_PROOF_LEN,
    WORDS_REQUEST_LEN, WordsProof,
};

const KEY: &str = "signing.key";
const PEER: &str = "peer.key";
const REQUEST: &str = "request";
const WORDS_REQUEST: &str = "words-request";
const BACKUP: &str = "backup.oliv";
const SAVED: &str = "saved";
const ACK: &str = "acknowledgment.txt";
const ACK_DOCUMENT_LEN: usize = ACKNOWLEDGMENT_LEN * 2 + 1;

/// Maximum size of the local expected-binding JSON document.
pub const MAX_VERIFICATION_INPUT: usize = 1_024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Unavailable,
    InvitationMismatch,
    InstallationKeyUnavailable,
    PairingStorageUnavailable,
}

use Error::Unavailable;

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Unavailable => "backup handoff unavailable",
            Self::InvitationMismatch => "backup does not match this invitation",
            Self::InstallationKeyUnavailable => "installation key could not be read or verified",
            Self::PairingStorageUnavailable => "private owner pairing could not be saved",
        })
    }
}

impl std::error::Error for Error {}

type Result<T> = std::result::Result<T, Error>;

/// Exactly one previously retained receive operation, read from a pinned owner connection.
pub(crate) struct SourceReceive<'a> {
    pub directory: &'a Path,
    pub profile: Profile,
    pub wallet_id: [u8; 16],
    pub recovery_generation: [u8; 16],
    pub account_id: [u8; 16],
    pub operation_id: [u8; 16],
    pub child_index: u32,
}

impl SourceReceive<'_> {
    fn binding(&self, address_hash: [u8; 20], package_sha256: [u8; 32]) -> Binding {
        Binding {
            profile: self.profile,
            wallet_id: self.wallet_id,
            account_id: self.account_id,
            operation_id: self.operation_id,
            child_index: self.child_index,
            address_hash,
            package_sha256,
        }
    }
}

impl Binding {
    fn address(&self) -> String {
        cashaddr::encode(
            wallet_state::address_network(self.profile),
            &self.address_hash,
        )
    }
}

struct Identity {
    secret: Secret<32>,
    public: [u8; 33],
}

impl Identity {
    fn from_secret(secret: Secret<32>) -> Result<Self> {
        let public = secp256k1::public_key(secret.as_bytes()).map_err(|_| Unavailable)?;
        Ok(Self { secret, public })
    }

    fn load(directory: &Path) -> Result<Self> {
        Self::from_secret(Secret::from_bytes(
            read_private_fixed(directory, KEY).map_err(|_| Unavailable)?,
        ))
    }
}

fn pairing_keys(pairing: &Path) -> Result<(Identity, [u8; 33])> {
    let identity = Identity::load(pairing)?;
    let peer = read_private_fixed(pairing, PEER).map_err(|_| Unavailable)?;
    Ok((identity, peer))
}

fn random() -> Result<Secret<32>> {
    let mut bytes = Secret::from_bytes([0; 32]);
    OsEntropy
        .fill(bytes.as_mut_bytes())
        .map_err(|_| Unavailable)?;
    Ok(bytes)
}

fn establish(directory: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    publish_private_new(directory, name, bytes).map_err(|_| Unavailable)
}

fn retain<const N: usize>(directory: &Path, name: &str, bytes: &[u8; N]) -> Result<()> {
    match read_private_fixed::<N>(directory, name) {
        Ok(existing) if &existing == bytes => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => establish(directory, name, bytes),
        _ => Err(Unavailable),
    }
}

fn disjoint(left: &Path, right: &Path) -> Result<()> {
    let left = left.canonicalize().map_err(|_| Unavailable)?;
    let right = right.canonicalize().map_err(|_| Unavailable)?;
    if left.starts_with(&right) || right.starts_with(&left) {
        return Err(Unavailable);
    }
    Ok(())
}

fn destination(path: &Path) -> Result<PathBuf> {
    let leaf = path.file_name().ok_or(Unavailable)?;
    let parent = path.parent().ok_or(Unavailable)?;
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    Ok(parent.canonicalize().map_err(|_| Unavailable)?.join(leaf))
}

fn ensure_private_directory(path: &Path) -> Result<()> {
    match fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => fs::File::open(path.parent().ok_or(Unavailable)?)
            .and_then(|parent| parent.sync_all())
            .map_err(|_| Unavailable)?,
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
        Err(_) => return Err(Unavailable),
    }
    open_private_root(path).map_err(|_| Unavailable)?;
    Ok(())
}

fn read_owner_selected(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let parent = path.parent().ok_or(Unavailable)?;
    let (directory, owner) = open_private_root(parent).map_err(|_| Unavailable)?;
    let metadata = fs::symlink_metadata(path).map_err(|_| Unavailable)?;
    if !metadata.is_file() || metadata.uid() != owner || metadata.mode() & 0o022 != 0 {
        return Err(Unavailable);
    }
    let bytes = read_regular_bounded(path, limit).map_err(|_| Unavailable)?;
    verify_directory(parent, owner, &directory).map_err(|_| Unavailable)?;
    Ok(bytes)
}

/// Establish an identity in an existing owner-only directory. Share the
/// returned public key over an independently authenticated pairing channel.
pub fn create_identity(directory: &Path) -> Result<[u8; 33]> {
    match fs::symlink_metadata(directory.join(KEY)) {
        Ok(_) => Ok(Identity::load(directory)?.public),
        Err(error) if error.kind() == ErrorKind::NotFound => {
            let identity = Identity::from_secret(random()?)?;
            establish(directory, KEY, identity.secret.as_bytes())?;
            Ok(identity.public)
        }
        _ => Err(Unavailable),
    }
}

/// Pin a public key whose identity was authenticated separately from the
/// invitation and its files. An existing pairing cannot be overwritten.
pub fn pin_peer(directory: &Path, peer: [u8; 33]) -> Result<()> {
    secp256k1::validate_public_key(&peer).map_err(|_| Unavailable)?;
    if Identity::load(directory)?.public == peer {
        return Err(Unavailable);
    }
    retain(directory, PEER, &peer)
}

/// Create an owner-private pairing in the selected directory and export only
/// its public key. The source's key document must be trusted independently.
pub fn prepare_owner_pairing(directory: &Path, installation_key: &Path) -> Result<()> {
    let peer = read_installation_key(installation_key)?;
    prepare_pairing(directory, &peer).map_err(|_| Error::PairingStorageUnavailable)
}

fn read_installation_key(installation_key: &Path) -> Result<[u8; 33]> {
    read_installation_key_with_pin(installation_key, None)
}

fn read_installation_key_with_pin(
    installation_key: &Path,
    expected_digest: Option<&[u8; 32]>,
) -> Result<[u8; 33]> {
    let key_error = Error::InstallationKeyUnavailable;
    let document = read_regular_bounded(installation_key, 67).map_err(|_| key_error)?;
    if let Some(expected) = expected_digest
        && (document.len() != 67 || &sha256(&document) != expected)
    {
        return Err(key_error);
    }
    let text = std::str::from_utf8(&document).map_err(|_| key_error)?;
    let peer =
        wallet_state::unhex(text.strip_suffix('\n').unwrap_or(text)).map_err(|_| key_error)?;
    secp256k1::validate_public_key(&peer).map_err(|_| key_error)?;
    Ok(peer)
}

/// Establish the normal owner-device pairing using an authenticated card digest.
/// The same bounded read supplies both the digest and the key being pinned.
pub fn pair_on_owner_device_pinned(
    home: &Path,
    parent: Option<&Path>,
    installation_key: &Path,
    expected_digest: &[u8; 32],
) -> Result<()> {
    let source = read_installation_key_with_pin(installation_key, Some(expected_digest))?;
    owner_location::pair(home, parent, source).map_err(|_| Error::PairingStorageUnavailable)
}

/// Verify a ready pairing and its public documents against a pinned card.
pub fn owner_device_pairing_ready_pinned(
    home: &Path,
    installation_key: &Path,
    expected_digest: &[u8; 32],
) -> Result<()> {
    let source = read_installation_key_with_pin(installation_key, Some(expected_digest))?;
    owner_location::pairing_ready_for_source(home, source)
        .map_err(|_| Error::PairingStorageUnavailable)
}

fn prepare_pairing(directory: &Path, peer: &[u8; 33]) -> Result<()> {
    let directory = destination(directory)?;
    ensure_private_directory(&directory)?;
    match read_private_fixed::<33>(&directory, PEER) {
        Ok(existing) if &existing == peer => {}
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        _ => return Err(Unavailable),
    }
    let public = create_identity(&directory)?;
    pin_peer(&directory, *peer)?;
    let document = format!("{}\n", wallet_state::hex(&public));
    let document: &[u8; 67] = document
        .as_bytes()
        .try_into()
        .expect("fixed pairing key document");
    retain(&directory, "owner-public-key.txt", document)?;
    shared::prepare_recipient(&directory, peer)
}

fn field<'a>(value: &'a Value, name: &str) -> Result<&'a Value> {
    let Value::Object(fields) = value else {
        return Err(Unavailable);
    };
    fields
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value)
        .ok_or(Unavailable)
}

fn read_source_operation(
    source: &SourceReceive<'_>,
    embedded: Option<&EmbeddedClient>,
    read: ReadRequest,
) -> Result<Value> {
    let reply = owner_request_via(
        source.directory,
        source.profile,
        OwnerContext::Unlocked {
            wallet_id: source.wallet_id,
            recovery_generation: source.recovery_generation,
        },
        Request {
            id: CorrelationId::new("backup-handoff").map_err(|_| Unavailable)?,
            command: Command::Read(read),
        },
        embedded,
    )
    .map_err(|_| Unavailable)?;
    let reply = reply.into_public_json().map_err(|_| Unavailable)?;
    json::parse(&reply, Limits::WIRE).map_err(|_| Unavailable)
}

pub(crate) fn operation_address_from_reply(
    value: &Value,
    profile: Profile,
    account_id: [u8; 16],
    operation_id: [u8; 16],
) -> Result<[u8; 20]> {
    let operation = field(field(value, "data")?, "operation")?;
    let network = match profile {
        Profile::Mainnet => "1",
        Profile::Chipnet => "2",
    };
    if !matches!(field(operation, "network")?, Value::Number(value) if value == network) {
        return Err(Unavailable);
    }
    for (name, expected) in [
        ("operation_id", wallet_state::hex(&operation_id)),
        ("account_id", wallet_state::hex(&account_id)),
        ("kind", "receive".into()),
        ("state", "published".into()),
    ] {
        if field(operation, name)? != &Value::String(expected) {
            return Err(Unavailable);
        }
    }
    let Value::String(address) = field(operation, "address")? else {
        return Err(Unavailable);
    };
    cashaddr::decode(wallet_state::address_network(profile), address).map_err(|_| Unavailable)
}

fn operation_address(
    source: &SourceReceive<'_>,
    embedded: Option<&EmbeddedClient>,
) -> Result<[u8; 20]> {
    let reply = read_source_operation(
        source,
        embedded,
        ReadRequest::GetOperation {
            wallet_id: source.wallet_id,
            selector: OperationSelector::ById(source.operation_id),
        },
    )?;
    operation_address_from_reply(
        &reply,
        source.profile,
        source.account_id,
        source.operation_id,
    )
}

fn signed_request(directory: &Path) -> Result<SignedRequest> {
    match read_private_fixed::<MAX_SIGNED_REQUEST_LEN>(directory, REQUEST) {
        Ok(bytes) => SignedRequest::decode(&bytes),
        Err(error) if error.kind() == ErrorKind::InvalidData => {
            let bytes = read_private_fixed::<SIGNED_REQUEST_LEN>(directory, REQUEST)
                .map_err(|_| Unavailable)?;
            SignedRequest::decode(&bytes)
        }
        Err(_) => return Err(Unavailable),
    }
    .map_err(|_| Unavailable)
}

fn optional_signed_request(pairing: &Path) -> Result<Option<SignedRequest>> {
    match fs::symlink_metadata(pairing.join(REQUEST)) {
        Ok(_) => signed_request(pairing).map(Some),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(_) => Err(Unavailable),
    }
}

fn signed_words_request(directory: &Path) -> Result<Option<SignedRequest>> {
    match read_private_fixed::<WORDS_REQUEST_LEN>(directory, WORDS_REQUEST) {
        Ok(bytes) => SignedRequest::decode(&bytes)
            .map(Some)
            .map_err(|_| Unavailable),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(_) => Err(Unavailable),
    }
}

/// Issue the independently retained request for a words proof. The selected
/// raw receive child comes from the authenticated owner operation reply.
pub(crate) fn issue_words_for_source_via(
    pairing: &Path,
    source: SourceReceive<'_>,
    embedded: Option<&EmbeddedClient>,
) -> Result<([u8; 33], Vec<u8>)> {
    let (identity, owner) = pairing_keys(pairing)?;
    issue_words_for_recipient_via(pairing, source, &identity, &owner, embedded)
}

fn issue_words_for_recipient_via(
    pairing: &Path,
    source: SourceReceive<'_>,
    identity: &Identity,
    owner: &[u8; 33],
    embedded: Option<&EmbeddedClient>,
) -> Result<([u8; 33], Vec<u8>)> {
    let reply = read_source_operation(
        &source,
        embedded,
        ReadRequest::GetWordsReceiveOperation {
            wallet_id: source.wallet_id,
            operation_id: source.operation_id,
        },
    )?;
    if field(field(&reply, "data")?, "recovery_words_child_index")?
        != &Value::String(source.child_index.to_string())
    {
        return Err(Unavailable);
    }
    let binding = source.binding(
        operation_address_from_reply(
            &reply,
            source.profile,
            source.account_id,
            source.operation_id,
        )?,
        [0; 32],
    );
    let request = if let Some(request) = signed_words_request(pairing)? {
        if request
            .verify(&identity.public, owner)
            .map_err(|_| Unavailable)?
            .binding()
            != binding
        {
            return Err(Unavailable);
        }
        request
    } else {
        let invitation = InvitationId::new(*random()?.as_bytes()).map_err(|_| Unavailable)?;
        let request = SignedRequest::sign_words(
            invitation,
            binding,
            identity.secret.as_bytes(),
            &identity.public,
            owner,
        )
        .map_err(|_| Unavailable)?;
        establish(pairing, WORDS_REQUEST, &request.encode())?;
        request
    };
    Ok((request.invitation().encode(), request.encode()))
}

fn deliver(directory: &Path, request: &SignedRequest, bytes: &[u8]) -> Result<()> {
    let record = request.encode();
    if let Ok(record) = <&[u8; MAX_SIGNED_REQUEST_LEN]>::try_from(record.as_slice()) {
        retain(directory, REQUEST, record)?;
    } else {
        let record: &[u8; SIGNED_REQUEST_LEN] =
            record.as_slice().try_into().map_err(|_| Unavailable)?;
        retain(directory, REQUEST, record)?;
    }
    if let Err(error) = fs::symlink_metadata(directory.join(BACKUP)) {
        if error.kind() == ErrorKind::NotFound {
            return establish(directory, BACKUP, bytes);
        }
        return Err(Unavailable);
    }
    let existing = read_recovery_package(&directory.join(BACKUP)).map_err(|_| Unavailable)?;
    if existing != bytes {
        return Err(Unavailable);
    }
    Ok(())
}

/// Read the existing receive operation using the original owner's local
/// context, retain a single request and stage its already-encrypted copy.
/// Only the opaque invitation is returned. The outbox has private contents.
pub(crate) fn issue_for_source_via(
    pairing: &Path,
    source: SourceReceive<'_>,
    package: &Path,
    outbox: &Path,
    embedded: Option<&EmbeddedClient>,
) -> Result<[u8; 33]> {
    disjoint(pairing, outbox)?;
    disjoint(source.directory, outbox)?;
    let (identity, owner) = pairing_keys(pairing)?;
    match fs::symlink_metadata(pairing.join(shared::PENDING)) {
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        _ => return Err(Unavailable),
    }
    let backup = read_recovery_package(package).map_err(|_| Unavailable)?;
    let binding = source.binding(operation_address(&source, embedded)?, sha256(&backup));
    let request = if let Some(request) = optional_signed_request(pairing)? {
        let verified = request
            .verify(&identity.public, &owner)
            .map_err(|_| Unavailable)?;
        if verified.binding() != binding || verified.encapsulation().is_some() {
            return Err(Unavailable);
        }
        request
    } else {
        let invitation = InvitationId::new(*random()?.as_bytes()).map_err(|_| Unavailable)?;
        let request = SignedRequest::sign(
            invitation,
            binding,
            identity.secret.as_bytes(),
            &identity.public,
            &owner,
        )
        .map_err(|_| Unavailable)?;
        establish(pairing, REQUEST, &request.encode())?;
        request
    };
    deliver(outbox, &request, &backup)?;
    Ok(request.invitation().encode())
}

fn verified_package_hash(binding: Binding, file: &Path, code: &[u8]) -> Result<[u8; 32]> {
    let address = binding.address();
    verify_recovery_file(
        binding.profile,
        file,
        code,
        binding.wallet_id,
        binding.account_id,
        binding.child_index,
        &address,
    )
    .map_err(|_| Unavailable)
}

fn saved_marker(identity: &Identity, request: &SignedRequest) -> [u8; 32] {
    let mut mac = HmacSha256::new(identity.secret.as_bytes());
    mac.update(b"olivine/backup-handoff/owner-saved/v1\0");
    mac.update(&request.encode());
    mac.finalize()
}

/// Import two explicitly selected downloads from owner-private folders. The
/// independently selected invitation and pinned source authenticate both.
pub fn save_selected_for_owner(
    pairing: &Path,
    invitation: [u8; 33],
    request_file: &Path,
    backup_file: &Path,
    saved: &Path,
) -> Result<()> {
    save_for_owner(pairing, invitation, request_file, backup_file, saved, None)
}

/// Verify a shared-code backup and save its portable recovery code separately.
pub fn save_shared_for_owner(
    pairing: &Path,
    invitation: [u8; 33],
    request_file: &Path,
    backup_file: &Path,
    saved: &Path,
    code_directory: &Path,
) -> Result<()> {
    save_for_owner(
        pairing,
        invitation,
        request_file,
        backup_file,
        saved,
        Some(code_directory),
    )
}

fn save_for_owner(
    pairing: &Path,
    invitation: [u8; 33],
    request_file: &Path,
    backup_file: &Path,
    saved: &Path,
    code_directory: Option<&Path>,
) -> Result<()> {
    let invitation = InvitationId::decode(&invitation).map_err(|_| Unavailable)?;
    let request_file = destination(request_file)?;
    let backup_file = destination(backup_file)?;
    let saved = destination(saved)?;
    let pairing_root = pairing.canonicalize().map_err(|_| Unavailable)?;
    if saved.starts_with(&pairing_root)
        || pairing_root.starts_with(&saved)
        || [&request_file, &backup_file]
            .iter()
            .any(|file| file.starts_with(&saved) || file.starts_with(&pairing_root))
    {
        return Err(Unavailable);
    }
    let (identity, source) = pairing_keys(pairing)?;
    let request_bytes = read_owner_selected(&request_file, MAX_SIGNED_REQUEST_LEN)?;
    let request = SignedRequest::decode(&request_bytes).map_err(|_| Unavailable)?;
    if request.is_words_only() {
        return Err(Unavailable);
    }
    let verified = request
        .verify(&source, &identity.public)
        .map_err(|_| Unavailable)?;
    if request.invitation() != invitation {
        return Err(Error::InvitationMismatch);
    }
    let backup = read_owner_selected(&backup_file, MAX_PACKAGE)?;
    if sha256(&backup) != verified.binding().package_sha256 {
        return Err(Unavailable);
    }
    match (verified.encapsulation(), code_directory) {
        (None, None) => {}
        (Some(enc), Some(directory)) => {
            let directory = destination(directory)?;
            if [&pairing_root, &saved]
                .iter()
                .any(|root| root.starts_with(&directory) || directory.starts_with(root))
                || [request_file.as_path(), backup_file.as_path()]
                    .iter()
                    .any(|input| input.starts_with(&directory))
            {
                return Err(Unavailable);
            }
            let binding = verified.binding();
            let code = shared::receive_code(pairing, invitation, binding, &source, &identity, enc)?;
            if verified_package_hash(binding, &backup_file, code.as_bytes())?
                != binding.package_sha256
            {
                return Err(Unavailable);
            }
            ensure_private_directory(&directory)?;
            retain(&directory, "recovery-code.txt", code.as_bytes())?;
        }
        _ => return Err(Unavailable),
    }
    ensure_private_directory(&saved)?;
    deliver(&saved, &request, &backup)?;
    retain(&saved, SAVED, &saved_marker(&identity, &request))
}

fn authenticate_saved_request(
    pairing: &Path,
    saved: &Path,
    invitation: Option<[u8; 33]>,
    source_pin: Option<&[u8; 33]>,
) -> Result<(Identity, VerifiedRequest)> {
    let invitation = invitation
        .as_ref()
        .map(|bytes| InvitationId::decode(bytes).map_err(|_| Unavailable))
        .transpose()?;
    disjoint(pairing, saved)?;
    let (identity, source) = pairing_keys(pairing)?;
    if source_pin.is_some_and(|pin| pin != &source) {
        return Err(Unavailable);
    }
    let request = signed_request(saved)?;
    let verified = request
        .verify(&source, &identity.public)
        .map_err(|_| Unavailable)?;
    if invitation.is_some_and(|invitation| request.invitation() != invitation) {
        return Err(Error::InvitationMismatch);
    }
    let marker: [u8; 32] = read_private_fixed(saved, SAVED).map_err(|_| Unavailable)?;
    if marker != saved_marker(&identity, &request) {
        return Err(Unavailable);
    }
    Ok((identity, verified))
}

/// Authenticate the saved copy with its separately held recovery code, then
/// record a signed acknowledgment. This opens no wallet or network connection.
pub fn acknowledge_saved_backup(
    pairing: &Path,
    invitation: [u8; 33],
    saved: &Path,
    phrase: &[u8],
) -> Result<()> {
    let (identity, verified) = authenticate_saved_request(pairing, saved, Some(invitation), None)?;
    let binding = verified.binding();
    let digest = verified_package_hash(binding, &saved.join(BACKUP), phrase)?;
    if digest != binding.package_sha256 {
        return Err(Unavailable);
    }
    let acknowledgment = verified
        .sign_acknowledgment(identity.secret.as_bytes())
        .map_err(|_| Unavailable)?;
    let document = format!("{}\n", wallet_state::hex(&acknowledgment.encode()));
    let document: &[u8; ACK_DOCUMENT_LEN] = document
        .as_bytes()
        .try_into()
        .expect("fixed acknowledgment document");
    retain(saved, ACK, document)
}

pub(crate) struct SavedWords {
    owner: Identity,
    request: VerifiedRequest,
    seed: crate::bip32::Seed,
}

impl SavedWords {
    pub(crate) fn profile(&self) -> Profile {
        self.request.binding().profile
    }

    pub(crate) fn seed_for_restore(&self) -> crate::bip32::Seed {
        self.seed.clone()
    }

    pub(crate) fn prove(self, wallet: &Wallet, local_phrase: &[u8]) -> Result<String> {
        prove_restored_words(&self.request, &self.owner, wallet, local_phrase, &self.seed)
    }
}

impl Drop for SavedWords {
    fn drop(&mut self) {
        self.seed.clear();
    }
}

/// Read exactly the saved and paired package before any new wallet is created.
pub(crate) fn saved_words(
    pairing: &Path,
    invitation: [u8; 33],
    saved: &Path,
    phrase: &[u8],
) -> Result<SavedWords> {
    let (owner, request) = authenticate_saved_request(pairing, saved, Some(invitation), None)?;
    let seed = saved_package_seed(&saved.join(BACKUP), request.binding(), phrase, None)?;
    Ok(SavedWords {
        owner,
        request,
        seed,
    })
}

fn saved_package_seed(
    file: &Path,
    binding: Binding,
    phrase: &[u8],
    generation: Option<[u8; 16]>,
) -> Result<crate::bip32::Seed> {
    let package = read_owner_selected(file, MAX_PACKAGE)?;
    if sha256(&package) != binding.package_sha256 {
        return Err(Unavailable);
    }
    if let Some(expected) = generation {
        use crate::custody::{Header, Kind};
        let header =
            Header::parse(&package, binding.profile, Kind::Recovery).map_err(|_| Unavailable)?;
        if header.recovery_generation != expected {
            return Err(Unavailable);
        }
    }
    package_seed(&package, binding, phrase)
}

fn package_seed(package: &[u8], binding: Binding, phrase: &[u8]) -> Result<crate::bip32::Seed> {
    let address = binding.address();
    saved_receive_words(
        package,
        binding.profile,
        phrase,
        binding.wallet_id,
        binding.account_id,
        binding.child_index,
        &address,
    )
    .map_err(|_| Unavailable)
}

/// Owner-device variant using a separately held recovery-code file.
/// Its exact bytes are read in an authenticated private directory.
pub fn acknowledge_saved_backup_file(
    pairing: &Path,
    invitation: [u8; 33],
    saved: &Path,
    recovery_code_file: &Path,
) -> Result<()> {
    let file = destination(recovery_code_file)?;
    for root in [pairing, saved] {
        if file.starts_with(root.canonicalize().map_err(|_| Unavailable)?) {
            return Err(Unavailable);
        }
    }
    let code =
        UnlockMaterial::from_raw(read_owner_selected(&file, 1_024)?).map_err(|_| Unavailable)?;
    acknowledge_saved_backup(pairing, invitation, saved, code.as_bytes())
}

/// Authenticate the selected request and attest to the exact receive child
/// reproduced from the words in the owner's local restricted restore.
pub(crate) fn prove_recovery_words(
    pairing: &Path,
    invitation_hex: &str,
    request_hex: &str,
    wallet: &Wallet,
    local_phrase: &[u8],
    seed: &crate::bip32::Seed,
) -> Result<String> {
    let (identity, verified) =
        authenticate_words_request(pairing, invitation_hex, request_hex, None)?;
    prove_restored_words(&verified, &identity, wallet, local_phrase, seed)
}

fn authenticate_words_request(
    pairing: &Path,
    invitation_hex: &str,
    request_hex: &str,
    source_pin: Option<&[u8; 33]>,
) -> Result<(Identity, VerifiedRequest)> {
    let invitation =
        wallet_state::unhex::<INVITATION_LEN>(invitation_hex).map_err(|_| Unavailable)?;
    let invitation = InvitationId::decode(&invitation).map_err(|_| Unavailable)?;
    let request = match request_hex.len() / 2 {
        MAX_SIGNED_REQUEST_LEN => SignedRequest::decode(
            &wallet_state::unhex::<MAX_SIGNED_REQUEST_LEN>(request_hex).map_err(|_| Unavailable)?,
        ),
        SIGNED_REQUEST_LEN => SignedRequest::decode(
            &wallet_state::unhex::<SIGNED_REQUEST_LEN>(request_hex).map_err(|_| Unavailable)?,
        ),
        WORDS_REQUEST_LEN => SignedRequest::decode(
            &wallet_state::unhex::<WORDS_REQUEST_LEN>(request_hex).map_err(|_| Unavailable)?,
        ),
        _ => return Err(Unavailable),
    }
    .map_err(|_| Unavailable)?;
    let (identity, source) = pairing_keys(pairing)?;
    if source_pin.is_some_and(|pin| pin != &source) {
        return Err(Unavailable);
    }
    let verified = request
        .verify(&source, &identity.public)
        .map_err(|_| Unavailable)?;
    if request.invitation() != invitation {
        return Err(Error::InvitationMismatch);
    }
    Ok((identity, verified))
}

#[cfg(target_os = "macos")]
pub(crate) use owner_location::monitor_pins;

/// Open the exact selected owner-saved file for an independently enrolled monitor.
#[cfg(target_os = "macos")]
pub(crate) fn saved_monitor_seed(
    pairing: &Path,
    file: &Path,
    phrase: &[u8],
    offer: &monitor::Offer,
) -> Result<crate::bip32::Seed> {
    let file = destination(file)?;
    if file.file_name() != Some(std::ffi::OsStr::new(BACKUP)) {
        return Err(Unavailable);
    }
    let saved = file.parent().ok_or(Unavailable)?;
    // The device-specific saved marker attests to the earlier invitation check.
    // The file request has its own invitation, distinct from the words request.
    let (_, request) = authenticate_saved_request(pairing, saved, None, Some(&offer.source_pin))?;
    let binding = request.binding();
    if binding.package_sha256 == [0; 32]
        || binding != monitor_binding(offer, binding.package_sha256)
    {
        return Err(Unavailable);
    }
    saved_package_seed(&file, binding, phrase, Some(offer.generation))
}

fn monitor_binding(offer: &monitor::Offer, package_sha256: [u8; 32]) -> Binding {
    Binding {
        profile: offer.profile,
        wallet_id: offer.wallet_id,
        account_id: offer.account_id,
        operation_id: offer.operation_id,
        child_index: offer.child_index,
        address_hash: offer.address_hash,
        package_sha256,
    }
}

/// Compare two separately authenticated delivery records using only public pins.
pub(crate) fn match_monitor_request(
    bytes: &[u8],
    source: &[u8; 33],
    owner: &[u8; 33],
    offer: &monitor::Offer,
) -> Result<String> {
    let request = SignedRequest::decode(bytes).map_err(|_| Unavailable)?;
    let binding = request
        .verify(source, owner)
        .map_err(|_| Unavailable)?
        .binding();
    if !request.is_words_only() || binding != monitor_binding(offer, [0; 32]) {
        return Err(Unavailable);
    }
    Ok(wallet_state::hex(&request.invitation().encode()))
}

/// Sign the existing words proof for the exact monitored receive request after
/// the owner has reproduced it inside the separate local recovery vault.
#[cfg(target_os = "macos")]
pub(crate) fn prove_monitor_recovery(
    pairing: &Path,
    invitation: &str,
    request: &str,
    source_pin: &[u8; 33],
    expected: SourceReceive<'_>,
    address_hash: [u8; 20],
) -> Result<String> {
    let (identity, verified) =
        authenticate_words_request(pairing, invitation, request, Some(source_pin))?;
    if verified.binding() != expected.binding(address_hash, [0; 32]) {
        return Err(Unavailable);
    }
    let proof = verified
        .sign_words_proof(identity.secret.as_bytes())
        .map_err(|_| Unavailable)?;
    Ok(wallet_state::hex(&proof.encode()))
}

fn prove_restored_words(
    verified: &VerifiedRequest,
    identity: &Identity,
    wallet: &Wallet,
    local_phrase: &[u8],
    seed: &crate::bip32::Seed,
) -> Result<String> {
    let binding = verified.binding();
    wallet
        .verify_words_receive_address(
            local_phrase,
            binding.profile,
            binding.child_index,
            &binding.address_hash,
            seed,
        )
        .map_err(|_| Unavailable)?;
    let proof = verified
        .sign_words_proof(identity.secret.as_bytes())
        .map_err(|_| Unavailable)?;
    Ok(wallet_state::hex(&proof.encode()))
}

#[cfg(test)]
#[test]
fn configured_saved_backup_reconstructs_the_indexed_receive_proof() {
    use crate::{
        authority::Policy,
        bip32, bip39,
        custody::{Header, Key, Kind},
        test_fixture::ScratchDirectory,
    };

    let scratch = ScratchDirectory::new("olivine-saved-words");
    let source_pairing = scratch.path("source-pairing");
    let owner_pairing = scratch.path("owner-pairing");
    let received = scratch.path("received");
    let saved_path = scratch.path("saved-copy");
    for directory in [&source_pairing, &owner_pairing, &received] {
        ensure_private_directory(directory).unwrap();
    }
    let source = Identity::from_secret(Secret::from_bytes([7; 32])).unwrap();
    let owner = Identity::from_secret(Secret::from_bytes([8; 32])).unwrap();
    for (directory, local, peer) in [
        (&source_pairing, &source, &owner),
        (&owner_pairing, &owner, &source),
    ] {
        establish(directory, KEY, local.secret.as_bytes()).unwrap();
        establish(directory, PEER, &peer.public).unwrap();
    }

    // Independent Electron Cash vector using an NFKD passphrase and a mixed path.
    const ADDRESS: &str = "bitcoincash:qpjran3yzzg0cn7jgv3qf5zva9n3m06qfyu9k4x5ez";
    const CODE: &[u8] = b"public configured backup recovery code";
    const VAULT: &[u8] = b"public configured restored vault fixture";
    let profile = Profile::Mainnet;
    let entropy = bip39::Entropy::from_slice(&(0..24).collect::<Vec<u8>>()).unwrap();
    let seed = bip32::Seed::from_mnemonic(
        entropy,
        "Caf\u{e9} \u{212b} \u{d55c}\u{ae00}",
        Some("m/2'/7/1'".parse().unwrap()),
        false,
    );
    let recovery = wallet_state::Recovery {
        account: [2; 16],
        seed,
        receive_next: 6,
        receive_watch_next: None,
        change_next: 0,
        change_watch_next: None,
        default_policy: Policy::Autonomous,
        policy_revision: 1,
        frontiers_complete: true,
        source_sequence: 3,
        source_hash: [9; 32],
    };
    let header = Header {
        profile,
        wallet_id: [1; 16],
        recovery_generation: [3; 16],
        salt: [4; 16],
        nonce: [5; 24],
        sequence: recovery.source_sequence,
        kind: Kind::Recovery,
        plaintext_schema: recovery.recovery_schema(),
    };
    let package = Key::derive(CODE, &header.salt)
        .unwrap()
        .seal(&header, &recovery.encode(profile).unwrap())
        .unwrap();
    let binding = Binding {
        profile,
        wallet_id: header.wallet_id,
        account_id: recovery.account,
        operation_id: [4; 16],
        child_index: 5,
        address_hash: cashaddr::decode(cashaddr::Network::Mainnet, ADDRESS).unwrap(),
        package_sha256: sha256(&package),
    };
    let invitation = InvitationId::new([6; 32]).unwrap();
    let request = SignedRequest::sign(
        invitation,
        binding,
        source.secret.as_bytes(),
        &source.public,
        &owner.public,
    )
    .unwrap();
    establish(&source_pairing, REQUEST, &request.encode()).unwrap();
    deliver(&received, &request, &package).unwrap();
    save_selected_for_owner(
        &owner_pairing,
        invitation.encode(),
        &received.join(REQUEST),
        &received.join(BACKUP),
        &saved_path,
    )
    .unwrap();
    assert!(matches!(
        saved_words(&owner_pairing, invitation.encode(), &saved_path, VAULT),
        Err(Unavailable)
    ));

    let saved = saved_words(&owner_pairing, invitation.encode(), &saved_path, CODE).unwrap();
    let destination = scratch.path("restored");
    let (wallet, addresses) = Wallet::recover_mnemonic_after_validation(
        || Ok(destination.clone()),
        saved.profile(),
        saved.seed_for_restore(),
        VAULT,
        None,
    )
    .unwrap();
    assert_eq!(
        addresses,
        [
            "bitcoincash:qz8a6n67a70w7yrtyc68cf7gec675908cc292jap5e",
            "bitcoincash:qp0wgcwel8qee0dpy3qdka8t4r6f94slwsm8sqtf02"
        ]
    );
    drop(wallet);
    let mut wallet = Wallet::open(&destination, profile).unwrap();
    let proof = saved.prove(&wallet, VAULT).unwrap();
    assert!(wallet.is_locked());
    let expected = format!(
        r#"{{"network":"mainnet","wallet_id":"{}","account_id":"{}","operation_id":"{}","child_index":"5","address":"{ADDRESS}","proof":"{proof}"}}"#,
        wallet_state::hex(&binding.wallet_id),
        wallet_state::hex(&binding.account_id),
        wallet_state::hex(&binding.operation_id)
    );
    verify_words_proof(&source_pairing, expected.as_bytes()).unwrap();
    wallet.unlock(VAULT).unwrap();
    let info = wallet.info().unwrap();
    assert!(info.restricted && !info.authority_history_complete);
    assert_eq!((info.receive_next, info.change_next), (0, 0));
}

#[test]
fn words_proof_accepts_equivalent_legacy_and_configured_default_accounts() {
    use crate::{bip32, bip39, test_fixture::ScratchDirectory};

    const VAULT: &[u8] = b"public equivalent default account fixture";
    let scratch = ScratchDirectory::new("olivine-equivalent-words");
    let profile = Profile::Mainnet;
    let configured = bip32::Seed::Configured(Box::new(bip32::ConfiguredSeed {
        entropy: bip39::Entropy::from_slice(&[0; 32]).unwrap(),
        path: bip32::AccountPath::for_network(false),
        uses_passphrase: false,
        derived: bip39::seed(&[0; 32]),
    }));
    let (wallet, _) = Wallet::recover_mnemonic_after_validation(
        || Ok(scratch.path("restored")),
        profile,
        configured,
        VAULT,
        None,
    )
    .unwrap();
    let address = cashaddr::decode(
        cashaddr::Network::Mainnet,
        "bitcoincash:qrlx08e6d7t26h3sl0k7m0xpvnsgjj62cyuprdfldg",
    )
    .unwrap();
    wallet
        .verify_words_receive_address(VAULT, profile, 5, &address, &bip32::Seed::Words([0; 32]))
        .unwrap();
}

fn authenticate_request(pairing: &Path, request: SignedRequest) -> Result<VerifiedRequest> {
    let (identity, owner) = pairing_keys(pairing)?;
    request
        .verify(&identity.public, &owner)
        .map_err(|_| Unavailable)
}

fn authenticate_retained_request(pairing: &Path) -> Result<VerifiedRequest> {
    authenticate_request(pairing, signed_request(pairing)?)
}

fn verify_acknowledgment_document(
    request: &VerifiedRequest,
    bytes: &[u8; ACK_DOCUMENT_LEN],
) -> Result<()> {
    let hex = bytes.strip_suffix(b"\n").ok_or(Unavailable)?;
    let raw: [u8; ACKNOWLEDGMENT_LEN] =
        wallet_state::unhex(std::str::from_utf8(hex).map_err(|_| Unavailable)?)
            .map_err(|_| Unavailable)?;
    let acknowledgment = Acknowledgment::decode(&raw).map_err(|_| Unavailable)?;
    request
        .verify_acknowledgment(&acknowledgment)
        .map_err(|_| Unavailable)
}

/// Validate and retain the acknowledgment for the locally saved request.
pub fn accept_acknowledgment(pairing: &Path, acknowledgment: &Path) -> Result<()> {
    let request = authenticate_retained_request(pairing)?;
    let document =
        read_regular_bounded(acknowledgment, ACK_DOCUMENT_LEN).map_err(|_| Unavailable)?;
    let bytes: &[u8; ACK_DOCUMENT_LEN] = document.as_slice().try_into().map_err(|_| Unavailable)?;
    verify_acknowledgment_document(&request, bytes)?;
    retain(pairing, ACK, bytes)
}

/// Recheck the retained owner acknowledgment against a caller's expected
/// receive binding. This opens no wallet and leaves retained records intact.
pub fn verify_retained_acknowledgment(pairing: &Path, expected_json: &[u8]) -> Result<()> {
    let expected = verification_input(expected_json, 6)?;
    let Value::String(digest) = field(&expected, "backup_sha256")? else {
        return Err(Unavailable);
    };
    verify_expected_receive(&expected, verified_backup_binding(pairing, digest)?)
}

/// Check a returned words proof against the pinned owner, the retained
/// request and the caller's exact receive binding. No backup bytes are read.
pub fn verify_words_proof(pairing: &Path, expected_json: &[u8]) -> Result<()> {
    let expected = verification_input(expected_json, 7)?;
    let Value::String(proof) = field(&expected, "proof")? else {
        return Err(Unavailable);
    };
    let binding = verified_words_binding(pairing, proof)?;
    verify_expected_receive(&expected, binding)?;
    if field(&expected, "child_index")? != &Value::String(binding.child_index.to_string()) {
        return Err(Unavailable);
    }
    Ok(())
}

fn verified_backup_binding(pairing: &Path, digest: &str) -> Result<Binding> {
    let digest: [u8; 32] = wallet_state::unhex(digest).map_err(|_| Unavailable)?;
    let request = authenticate_retained_request(pairing)?;
    let bytes = read_private_fixed(pairing, ACK).map_err(|_| Unavailable)?;
    verify_acknowledgment_document(&request, &bytes)?;
    let binding = request.binding();
    if binding.package_sha256 != digest {
        return Err(Unavailable);
    }
    Ok(binding)
}

fn verified_words_binding(pairing: &Path, proof: &str) -> Result<Binding> {
    let bytes: [u8; WORDS_PROOF_LEN] = wallet_state::unhex(proof).map_err(|_| Unavailable)?;
    let proof = WordsProof::decode(&bytes).map_err(|_| Unavailable)?;
    let request = match signed_words_request(pairing)? {
        Some(request) if request.invitation() == proof.invitation() => request,
        _ => signed_request(pairing)?,
    };
    let request = authenticate_request(pairing, request)?;
    request
        .verify_words_proof(&proof)
        .map_err(|_| Unavailable)?;
    Ok(request.binding())
}

fn verification_input(input: &[u8], fields: usize) -> Result<Value> {
    if input.len() > MAX_VERIFICATION_INPUT {
        return Err(Unavailable);
    }
    let expected = json::parse(input, Limits::WIRE).map_err(|_| Unavailable)?;
    if !matches!(&expected, Value::Object(object) if object.len() == fields) {
        return Err(Unavailable);
    }
    Ok(expected)
}

fn verify_expected_receive(expected: &Value, binding: Binding) -> Result<()> {
    for (name, value) in [
        ("network", binding.profile.name().into()),
        ("wallet_id", wallet_state::hex(&binding.wallet_id)),
        ("account_id", wallet_state::hex(&binding.account_id)),
        ("operation_id", wallet_state::hex(&binding.operation_id)),
        ("address", binding.address()),
    ] {
        if field(expected, name)? != &Value::String(value) {
            return Err(Unavailable);
        }
    }
    Ok(())
}

//! One-shot pinned RPC and explicit fixed owner inspection; no wallet/header writer.
use crate::{
    contextual::Profile,
    local_client::{self, ClientError, IntegrationCredentials, OwnerBootstrapKey},
    local_protocol::{
        self as wire, AuthMessage, AuthRole, Frame, FramedStream, Hello, ReadStatus, Reply,
        Request, WireChallenge, WriteStatus,
    },
    runtime::EmbeddedClient,
    wallet_disk,
};
use std::{
    fs,
    os::unix::{
        fs::{FileTypeExt, MetadataExt, PermissionsExt},
        net::UnixStream,
    },
    path::Path,
    thread,
    time::{Duration, Instant},
};

pub use crate::{
    local_client::IntegrationCredentialFile,
    wallet_disk::credential_output::{CredentialName, CredentialOutput},
};

type Result<T> = std::result::Result<T, ClientError>;
const PAUSE: Duration = Duration::from_millis(1);
const DISCOVERY_REPLY_TIMEOUT: Duration = Duration::from_secs(30);
const BRIDGE_REPLY_TIMEOUT: Duration = Duration::from_secs(30);

/// Trusted public context, configured independently of the incoming challenge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnerContext {
    Locked,
    Unlocked {
        wallet_id: [u8; 16],
        recovery_generation: [u8; 16],
    },
}

#[derive(Clone, Copy)]
pub(crate) enum ConnectionTarget<'a> {
    Socket(&'a Path),
    Embedded(&'a EmbeddedClient),
}

impl<'a> ConnectionTarget<'a> {
    pub(crate) fn for_wallet(directory: &'a Path, embedded: Option<&'a EmbeddedClient>) -> Self {
        embedded.map_or(Self::Socket(directory), Self::Embedded)
    }

    fn connect(self, credentials: &Credentials) -> Result<FramedStream> {
        match self {
            Self::Socket(directory) => connect_checked(directory, credentials.endpoint()),
            Self::Embedded(client) => client.connect(credentials.role()).map_err(|_| ClientError),
        }
    }
}

pub fn owner_request(
    directory: &Path,
    profile: Profile,
    context: OwnerContext,
    request: Request,
) -> Result<Reply> {
    owner_request_via(directory, profile, context, request, None)
}

pub(crate) fn owner_request_via(
    directory: &Path,
    profile: Profile,
    context: OwnerContext,
    request: Request,
    embedded: Option<&EmbeddedClient>,
) -> Result<Reply> {
    if let OwnerContext::Unlocked {
        wallet_id,
        recovery_generation,
    } = context
    {
        wire::ExpectedServer::unlocked_owner(profile, wallet_id, recovery_generation)
            .map_err(|_| ClientError)?;
    }
    let key = local_client::read_owner_bootstrap(directory)?;
    exchange(
        ConnectionTarget::for_wallet(directory, embedded),
        profile,
        Credentials::Owner(key, context),
        request,
    )
}

/// Ask an explicitly pinned unlocked owner endpoint for one historical block.
/// A successful reply has been checked against the original selection and scope.
pub fn owner_recovery_discovery(
    directory: &Path,
    profile: Profile,
    wallet_id: [u8; 16],
    recovery_generation: [u8; 16],
    id: wire::CorrelationId,
    request: wire::RecoveryDiscoveryRequest,
) -> Result<Reply> {
    if request.wallet_id != wallet_id {
        return Err(ClientError);
    }
    let body = wire::encode_recovery_discovery_request(&id, &request).map_err(|_| ClientError)?;
    let reply = recovery_block_reply(
        directory,
        profile,
        wallet_id,
        recovery_generation,
        &id,
        body,
    )?;
    reply
        .validate_recovery_discovery(profile, &request)
        .map_err(|_| ClientError)?;
    Ok(reply)
}

/// Read selected block creations and spends through the pinned owner endpoint.
pub fn owner_recovery_coverage(
    directory: &Path,
    profile: Profile,
    wallet_id: [u8; 16],
    recovery_generation: [u8; 16],
    id: wire::CorrelationId,
    request: wire::RecoveryCoverageRequest,
) -> Result<Reply> {
    if request.selection.wallet_id != wallet_id {
        return Err(ClientError);
    }
    let body = wire::encode_recovery_coverage_request(&id, &request).map_err(|_| ClientError)?;
    let reply = recovery_block_reply(
        directory,
        profile,
        wallet_id,
        recovery_generation,
        &id,
        body,
    )?;
    reply
        .validate_recovery_coverage(profile, &request)
        .map_err(|_| ClientError)?;
    Ok(reply)
}

fn recovery_block_reply(
    directory: &Path,
    profile: Profile,
    wallet_id: [u8; 16],
    recovery_generation: [u8; 16],
    id: &wire::CorrelationId,
    body: wire::Frame,
) -> Result<Reply> {
    wire::ExpectedServer::unlocked_owner(profile, wallet_id, recovery_generation)
        .map_err(|_| ClientError)?;
    let credentials = Credentials::Owner(
        local_client::read_owner_bootstrap(directory)?,
        OwnerContext::Unlocked {
            wallet_id,
            recovery_generation,
        },
    );
    let (response, _) = exchange_frame(
        ConnectionTarget::Socket(directory),
        profile,
        credentials,
        body,
        Some(DISCOVERY_REPLY_TIMEOUT),
        None,
    )?;
    received_reply(&response, id, None, None)
}

/// Authenticate the selected owner-bootstrap key and inspect its current context.
/// This fixed read supplies no session or authority for a later request.
pub fn inspect_owner(directory: &Path, profile: Profile) -> Result<Reply> {
    inspect_owner_via(directory, profile, None)
}

pub(crate) fn inspect_owner_via(
    directory: &Path,
    profile: Profile,
    embedded: Option<&EmbeddedClient>,
) -> Result<Reply> {
    let key = local_client::read_owner_bootstrap(directory)?;
    exchange(
        ConnectionTarget::for_wallet(directory, embedded),
        profile,
        Credentials::Inspection(key),
        Request {
            id: wire::CorrelationId::new("inspect-owner").expect("fixed ASCII id"),
            command: wire::Command::GetOwnerStatus,
        },
    )
}

pub fn integration_request(
    directory: &Path,
    profile: Profile,
    wallet_id: [u8; 16],
    recovery_generation: [u8; 16],
    request: Request,
) -> Result<Reply> {
    wire::ExpectedServer::integration(profile, wallet_id, recovery_generation)
        .map_err(|_| ClientError)?;
    integration_with(
        directory,
        profile,
        wallet_id,
        recovery_generation,
        local_client::integration_credentials()?,
        request,
    )
}

// Same production path accepts an already parsed credential. Owning tests use
// exposed values here, never the parent process's configured environment.
fn integration_with(
    directory: &Path,
    profile: Profile,
    wallet_id: [u8; 16],
    recovery_generation: [u8; 16],
    credential: IntegrationCredentials,
    request: Request,
) -> Result<Reply> {
    wire::ExpectedServer::integration(profile, wallet_id, recovery_generation)
        .map_err(|_| ClientError)?;
    exchange(
        ConnectionTarget::Socket(directory),
        profile,
        Credentials::Integration(credential, wallet_id, recovery_generation),
        request,
    )
}

pub(crate) struct BridgeControl<'a> {
    pub(crate) stopped: &'a dyn Fn() -> bool,
    pub(crate) claim_application: &'a dyn Fn() -> bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum BridgeExchangeError {
    Unavailable,
    InvalidReply,
}

/// Constructed only after a complete, correlated integration exchange.
pub(crate) struct VerifiedIntegrationReply(Reply);

impl VerifiedIntegrationReply {
    pub(crate) fn reply(&self) -> &Reply {
        &self.0
    }

    pub(crate) fn into_reply(self) -> Reply {
        self.0
    }
}

pub(crate) fn bridge_integration_with(
    target: ConnectionTarget<'_>,
    profile: Profile,
    wallet_id: [u8; 16],
    recovery_generation: [u8; 16],
    credentials: impl FnOnce() -> Result<IntegrationCredentials>,
    request: Request,
    control: BridgeControl<'_>,
) -> std::result::Result<VerifiedIntegrationReply, BridgeExchangeError> {
    bridge_integration_frame(
        |credentials| target.connect(credentials),
        profile,
        (wallet_id, recovery_generation),
        credentials,
        request,
        control,
    )
}

pub(crate) fn bridge_integration_local(
    directory: &Path,
    profile: Profile,
    wallet: ([u8; 16], [u8; 16]),
    credentials: impl FnOnce() -> Result<IntegrationCredentials>,
    request: Request,
    control: BridgeControl<'_>,
    wake: impl FnOnce() -> bool,
) -> std::result::Result<VerifiedIntegrationReply, BridgeExchangeError> {
    let stopped = control.stopped;
    let connect = |credentials: &Credentials| {
        let target = ConnectionTarget::Socket(directory);
        match target.connect(credentials) {
            Err(_) if !stopped() && wake() && !stopped() => target.connect(credentials),
            result => result,
        }
    };
    bridge_integration_frame(connect, profile, wallet, credentials, request, control)
}

fn bridge_integration_frame(
    connect: impl FnOnce(&Credentials) -> Result<FramedStream>,
    profile: Profile,
    (wallet_id, recovery_generation): ([u8; 16], [u8; 16]),
    credentials: impl FnOnce() -> Result<IntegrationCredentials>,
    request: Request,
    control: BridgeControl<'_>,
) -> std::result::Result<VerifiedIntegrationReply, BridgeExchangeError> {
    use BridgeExchangeError::{InvalidReply, Unavailable};
    if (control.stopped)() {
        return Err(Unavailable);
    }
    wire::ExpectedServer::integration(profile, wallet_id, recovery_generation)
        .map_err(|_| Unavailable)?;
    let credential = credentials().map_err(|_| Unavailable)?;
    let id = request.id.clone();
    let body = wire::encode_request(&request, profile).map_err(|_| Unavailable)?;
    drop(request);
    let (response, _) = exchange_frame_with(
        connect,
        profile,
        Credentials::Integration(credential, wallet_id, recovery_generation),
        body,
        Some(BRIDGE_REPLY_TIMEOUT),
        Some(control),
    )
    .map_err(|_| Unavailable)?;
    decode_correlated_reply(&response, &id)
        .map(VerifiedIntegrationReply)
        .map_err(|_| InvalidReply)
}

enum Credentials {
    Owner(OwnerBootstrapKey, OwnerContext),
    Inspection(OwnerBootstrapKey),
    Integration(IntegrationCredentials, [u8; 16], [u8; 16]),
}
impl Credentials {
    fn role(&self) -> AuthRole {
        match self {
            Self::Owner(..) | Self::Inspection(..) => AuthRole::Owner,
            Self::Integration(..) => AuthRole::Integration,
        }
    }
    fn endpoint(&self) -> &'static str {
        match self {
            Self::Owner(..) | Self::Inspection(..) => "owner.sock",
            Self::Integration(..) => "agent.sock",
        }
    }
    fn hello(&self) -> Result<Hello> {
        match self {
            Self::Owner(k, _) | Self::Inspection(k) => k.hello(),
            Self::Integration(k, ..) => k.hello(),
        }
    }
    fn proof(
        &self,
        profile: Profile,
        hello: &Hello,
        challenge: &WireChallenge,
    ) -> Result<(Option<wire::AuthenticatedOwner>, [u8; 32])> {
        let proof = match self {
            Self::Inspection(key) => {
                let (owner, proof) = key.answer_owner_inspection(profile, hello, challenge)?;
                return Ok((Some(owner), proof));
            }
            Self::Owner(key, OwnerContext::Locked) => {
                key.answer_locked_owner(profile, hello, challenge)
            }
            Self::Owner(
                key,
                OwnerContext::Unlocked {
                    wallet_id,
                    recovery_generation,
                },
            ) => key.answer_unlocked_owner(
                profile,
                *wallet_id,
                *recovery_generation,
                hello,
                challenge,
            ),
            Self::Integration(key, w, r) => key.answer_server(profile, *w, *r, hello, challenge),
        }?;
        Ok((None, proof))
    }
}

fn exchange(
    target: ConnectionTarget<'_>,
    profile: Profile,
    credentials: Credentials,
    request: Request,
) -> Result<Reply> {
    // Inspection is deliberately unavailable to every other request, even to
    // private callers sharing this exchange owner.
    if matches!(&credentials, Credentials::Inspection(_))
        && (request.id.as_str() != "inspect-owner"
            || !matches!(&request.command, wire::Command::GetOwnerStatus))
    {
        return Err(ClientError);
    }
    let id = request.id.clone();
    let export_filename = match &request.command {
        wire::Command::ExportRecovery { filename, .. } => Some(filename.clone()),
        _ => None,
    };
    let rotation_status = if matches!(&request.command, wire::Command::RotatePassphrase { .. }) {
        let Credentials::Owner(
            _,
            OwnerContext::Unlocked {
                wallet_id,
                recovery_generation,
            },
        ) = &credentials
        else {
            return Err(ClientError);
        };
        Some(wire::OwnerStatus {
            process_state: wire::ProcessState::Unlocked,
            profile,
            wallet_id: Some(*wallet_id),
            recovery_generation: Some(*recovery_generation),
        })
    } else {
        None
    };
    let version_query = matches!(&request.command, wire::Command::GetRuntimeVersion);
    let body = wire::encode_request(&request, profile).map_err(|_| ClientError)?;
    drop(request);
    let (response, inspection) = exchange_frame(target, profile, credentials, body, None, None)?;
    if let Some(owner) = inspection {
        return received_inspection_reply(&response, &owner);
    }
    let reply = received_reply(
        &response,
        &id,
        export_filename.as_deref(),
        rotation_status.as_ref(),
    )?;
    if version_query && reply.error().is_none() {
        reply.runtime_version().map_err(|_| ClientError)?;
    }
    Ok(reply)
}

fn exchange_frame(
    target: ConnectionTarget<'_>,
    profile: Profile,
    credentials: Credentials,
    body: Frame,
    response_timeout: Option<Duration>,
    control: Option<BridgeControl<'_>>,
) -> Result<(Frame, Option<wire::AuthenticatedOwner>)> {
    exchange_frame_with(
        |credentials| target.connect(credentials),
        profile,
        credentials,
        body,
        response_timeout,
        control,
    )
}

fn exchange_frame_with(
    connect: impl FnOnce(&Credentials) -> Result<FramedStream>,
    profile: Profile,
    credentials: Credentials,
    body: Frame,
    response_timeout: Option<Duration>,
    control: Option<BridgeControl<'_>>,
) -> Result<(Frame, Option<wire::AuthenticatedOwner>)> {
    let stopped = || control.as_ref().is_some_and(|control| (control.stopped)());
    if stopped() {
        return Err(ClientError);
    }
    let hello = credentials.hello()?;
    let role = credentials.role();
    if stopped() {
        return Err(ClientError);
    }
    let mut stream = connect(&credentials)?;
    write(
        &mut stream,
        wire::encode_auth(&AuthMessage::Hello(hello.clone())).map_err(|_| ClientError)?,
        &stopped,
        || !stopped(),
    )?;
    let frame = read_with_stop(&mut stream, None, &stopped)?;
    let AuthMessage::Challenge(challenge) =
        wire::decode_auth(frame.as_bytes(), role).map_err(|_| ClientError)?
    else {
        return Err(ClientError);
    };
    let (inspection, proof) = credentials.proof(profile, &hello, &challenge)?;
    drop(credentials);
    write(
        &mut stream,
        wire::encode_auth(&AuthMessage::Authenticate(proof)).map_err(|_| ClientError)?,
        &stopped,
        || !stopped(),
    )?;
    let ready = read_with_stop(&mut stream, None, &stopped)?;
    if !matches!(
        wire::decode_auth(ready.as_bytes(), role),
        Ok(AuthMessage::Ready)
    ) {
        return Err(ClientError);
    }
    stream
        .switch_to_application_frames()
        .map_err(|_| ClientError)?;
    write(&mut stream, body, &stopped, || {
        control
            .as_ref()
            .is_none_or(|control| (control.claim_application)())
    })?;
    let deadline = match response_timeout {
        Some(timeout) => Some(Instant::now().checked_add(timeout).ok_or(ClientError)?),
        None => None,
    };
    Ok((read_with_stop(&mut stream, deadline, &stopped)?, inspection))
}

fn received_inspection_reply(response: &Frame, owner: &wire::AuthenticatedOwner) -> Result<Reply> {
    let reply = wire::decode_reply(response.as_bytes()).map_err(|_| ClientError)?;
    if reply.id().as_str() != "inspect-owner" || reply.error().is_some() {
        return Err(ClientError);
    }
    let status = reply.into_owner_status().map_err(|_| ClientError)?;
    let present = owner.wallet_id != [0; 16];
    if status.profile != owner.profile
        || status.wallet_id != present.then_some(owner.wallet_id)
        || status.recovery_generation != present.then_some(owner.recovery_generation)
    {
        return Err(ClientError);
    }
    // Reparse the same held public bytes after the consuming typed decoder.
    wire::decode_reply(response.as_bytes()).map_err(|_| ClientError)
}

fn received_reply(
    response: &Frame,
    id: &wire::CorrelationId,
    export_filename: Option<&str>,
    rotation_status: Option<&wire::OwnerStatus>,
) -> Result<Reply> {
    let reply = decode_correlated_reply(response, id)?;
    if let Some(expected) = rotation_status
        && reply.error().is_none()
    {
        let status = reply.into_owner_status().map_err(|_| ClientError)?;
        if status != *expected {
            return Err(ClientError);
        }
        return wire::decode_reply(response.as_bytes()).map_err(|_| ClientError);
    }
    if let Some(filename) = export_filename
        && reply.error().is_none()
    {
        let receipt = reply.into_recovery_receipt().map_err(|_| ClientError)?;
        if receipt.filename != filename {
            return Err(ClientError);
        }
        // The typed decoder consumes its public DATA. Reparse these same held
        // bytes to preserve the existing Reply API without retaining secrets.
        return wire::decode_reply(response.as_bytes()).map_err(|_| ClientError);
    }
    Ok(reply)
}

fn decode_correlated_reply(response: &Frame, id: &wire::CorrelationId) -> Result<Reply> {
    let reply = wire::decode_reply(response.as_bytes()).map_err(|_| ClientError)?;
    if reply.id() != id {
        return Err(ClientError);
    }
    Ok(reply)
}

fn connect_checked(directory: &Path, basename: &str) -> Result<FramedStream> {
    let (held, owner) = wallet_disk::open_private_root(directory).map_err(|_| ClientError)?;
    let path = directory.join(basename);
    let before = fs::symlink_metadata(&path).map_err(|_| ClientError)?;
    if !before.file_type().is_socket()
        || before.uid() != owner
        || before.permissions().mode() & 0o7777 != 0o600
    {
        return Err(ClientError);
    }
    wallet_disk::verify_directory(directory, owner, &held).map_err(|_| ClientError)?;
    // std connect/backlog may block. The framing deadline begins immediately
    // after connect and includes every subsequent setup/check/auth operation.
    #[cfg(target_os = "macos")]
    let socket = crate::macos_socket::with_address(
        &path,
        |parent| wallet_disk::verify_directory(parent, owner, &held),
        |address| UnixStream::connect(address),
    )
    .map_err(|_| ClientError)?;
    #[cfg(not(target_os = "macos"))]
    let socket = UnixStream::connect(&path).map_err(|_| ClientError)?;
    let stream = FramedStream::new(socket).map_err(|_| ClientError)?;
    wallet_disk::verify_directory(directory, owner, &held).map_err(|_| ClientError)?;
    let after = fs::symlink_metadata(&path).map_err(|_| ClientError)?;
    if (before.dev(), before.ino(), before.uid(), before.mode())
        != (after.dev(), after.ino(), after.uid(), after.mode())
    {
        return Err(ClientError);
    }
    Ok(stream)
}

fn write(
    stream: &mut FramedStream,
    frame: Frame,
    stopped: &dyn Fn() -> bool,
    claim_start: impl FnOnce() -> bool,
) -> Result<()> {
    if !claim_start() {
        return Err(ClientError);
    }
    let mut status = stream.start_write(frame).map_err(|_| ClientError)?;
    loop {
        match status {
            WriteStatus::Complete => return Ok(()),
            WriteStatus::Pending { .. } => {
                thread::sleep(PAUSE);
                if stopped() {
                    return Err(ClientError);
                }
                status = stream.poll_write().map_err(|_| ClientError)?;
            }
        }
    }
}
#[cfg(test)]
fn read(stream: &mut FramedStream, deadline: Option<Instant>) -> Result<Frame> {
    read_with_stop(stream, deadline, &|| false)
}

fn read_with_stop(
    stream: &mut FramedStream,
    deadline: Option<Instant>,
    stopped: &dyn Fn() -> bool,
) -> Result<Frame> {
    let unavailable = || stopped() || deadline.is_some_and(|deadline| Instant::now() >= deadline);
    loop {
        if unavailable() {
            return Err(ClientError);
        }
        match stream.poll_read().map_err(|_| ClientError)? {
            ReadStatus::Frame(frame) if !unavailable() => return Ok(frame),
            ReadStatus::Frame(_) | ReadStatus::Closed => return Err(ClientError),
            ReadStatus::Pending => thread::sleep(PAUSE),
        }
    }
}

#[cfg(test)]
mod conformance;

#[cfg(test)]
mod discovery_conformance;

#[cfg(test)]
mod passphrase_conformance;

#[cfg(test)]
mod export_conformance {
    use super::*;
    use crate::{
        json::{self, Limits},
        local_protocol::conformance::{array, field, text_field},
    };

    fn bytes(hex: &str) -> Vec<u8> {
        hex.as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    #[test]
    fn actual_reply_boundary_checks_typed_export_filename_and_preserves_safe_refusals() {
        let fixture = include_bytes!("../tests/fixtures/runtime-owner-export-replies-v1.json");
        assert_eq!(
            crate::hash::sha256(fixture).as_slice(),
            bytes("cbe022711a28aefd2390e9b0ecb3ab103a4e1fac4771abcc45413675e2711c24")
        );
        let data = json::parse(fixture, Limits::SNAPSHOT).unwrap();
        let rows = array(field(&data, "client_cases"));
        assert_eq!(rows.len(), 6);
        for row in rows {
            let frame = Frame::new(bytes(text_field(row, "reply_payload_hex"))).unwrap();
            let correlation = wire::CorrelationId::new(text_field(row, "correlation_id")).unwrap();
            let result = received_reply(
                &frame,
                &correlation,
                Some(text_field(row, "requested_filename")),
                None,
            );
            assert_eq!(
                result.is_ok(),
                text_field(row, "expected") == "ok",
                "{}",
                text_field(row, "id")
            );
        }
        let denied = Frame::new(b"{\"version\":1,\"id\":\"cli\",\"error\":{\"code\":\"unavailable\",\"message\":\"Unavailable.\",\"operation_id\":null}}".to_vec()).unwrap();
        let reply = received_reply(
            &denied,
            &wire::CorrelationId::new("cli").unwrap(),
            Some("backup.oliv"),
            None,
        )
        .unwrap();
        assert_eq!(reply.error().unwrap().code, wire::RefusalCode::Unavailable);
    }
}

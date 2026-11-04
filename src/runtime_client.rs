//! One-shot pinned RPC and explicit fixed owner inspection; no wallet/header writer.
use crate::{
    contextual::Profile,
    local_client::{self, ClientError, IntegrationCredentials, OwnerBootstrapKey},
    local_protocol::{
        self as wire, AuthMessage, AuthRole, Frame, FramedStream, Hello, ReadStatus, Reply,
        Request, WireChallenge, WriteStatus,
    },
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
    time::Duration,
};

pub use crate::wallet_disk::credential_output::{CredentialName, CredentialOutput};

type Result<T> = std::result::Result<T, ClientError>;
const PAUSE: Duration = Duration::from_millis(1);

/// Trusted public context, configured independently of the incoming challenge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnerContext {
    Locked,
    Unlocked {
        wallet_id: [u8; 16],
        recovery_generation: [u8; 16],
    },
}

pub fn owner_request(
    directory: &Path,
    profile: Profile,
    context: OwnerContext,
    request: Request,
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
        directory,
        profile,
        Credentials::Owner(key, context),
        request,
    )
}

/// Authenticate the selected owner-bootstrap key and inspect its current context.
/// This fixed read supplies no session or authority for a later request.
pub fn inspect_owner(directory: &Path, profile: Profile) -> Result<Reply> {
    let key = local_client::read_owner_bootstrap(directory)?;
    exchange(
        directory,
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
        directory,
        profile,
        Credentials::Integration(credential, wallet_id, recovery_generation),
        request,
    )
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
    directory: &Path,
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
    let body = wire::encode_request(&request, profile).map_err(|_| ClientError)?;
    drop(request);
    let hello = credentials.hello()?;
    let role = credentials.role();
    let mut stream = connect_checked(directory, credentials.endpoint())?;
    write(
        &mut stream,
        wire::encode_auth(&AuthMessage::Hello(hello.clone())).map_err(|_| ClientError)?,
    )?;
    let frame = read(&mut stream)?;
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
    )?;
    let ready = read(&mut stream)?;
    if !matches!(
        wire::decode_auth(ready.as_bytes(), role),
        Ok(AuthMessage::Ready)
    ) {
        return Err(ClientError);
    }
    stream
        .switch_to_application_frames()
        .map_err(|_| ClientError)?;
    write(&mut stream, body)?;
    let response = read(&mut stream)?;
    if let Some(owner) = inspection {
        return received_inspection_reply(&response, &owner);
    }
    received_reply(
        &response,
        &id,
        export_filename.as_deref(),
        rotation_status.as_ref(),
    )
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
    let reply = wire::decode_reply(response.as_bytes()).map_err(|_| ClientError)?;
    if reply.id() != id {
        return Err(ClientError);
    }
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

fn write(stream: &mut FramedStream, frame: Frame) -> Result<()> {
    let mut status = stream.start_write(frame).map_err(|_| ClientError)?;
    loop {
        match status {
            WriteStatus::Complete => return Ok(()),
            WriteStatus::Pending { .. } => {
                thread::sleep(PAUSE);
                status = stream.poll_write().map_err(|_| ClientError)?;
            }
        }
    }
}
fn read(stream: &mut FramedStream) -> Result<Frame> {
    loop {
        match stream.poll_read().map_err(|_| ClientError)? {
            ReadStatus::Frame(frame) => return Ok(frame),
            ReadStatus::Closed => return Err(ClientError),
            ReadStatus::Pending => thread::sleep(PAUSE),
        }
    }
}

#[cfg(test)]
mod conformance;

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

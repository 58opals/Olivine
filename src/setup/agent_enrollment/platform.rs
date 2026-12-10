//! Admission from a trusted platform broker over private process pipes.

use super::{NO_TRUST, Result, nonce, wire};
use crate::{hash::sha256, local_protocol::mcp::IntentOrigin};
use std::{
    io::{Read, Write},
    os::unix::net::UnixStream,
    path::Path,
    time::Duration,
};

pub(super) struct Scope {
    pub(super) owner: [u8; 32],
    pub(super) channel: [u8; 32],
    pub(super) platform_id: [u8; 32],
    pub(super) installation_id: [u8; 32],
    pub(super) access_signing: [u8; 33],
    pub(super) expires_at: Option<u64>,
}

impl Scope {
    #[cfg(target_os = "macos")]
    pub(super) fn installation_key(&self) -> [u8; 32] {
        let mut bytes = self.platform_id.to_vec();
        bytes.extend_from_slice(&self.installation_id);
        sha256(&bytes)
    }

    pub(super) fn authorize(
        &self,
        scope: [u8; 32],
        socket: &Path,
        action: &str,
        operation: Option<[u8; 16]>,
        activation: Option<[u8; 32]>,
        payload: Option<[u8; 32]>,
    ) -> Result<IntentOrigin> {
        let challenge = self.challenge(scope, nonce()?, action, operation, activation, payload);
        let response = exchange(socket, &challenge)?;
        self.verify(scope, action, challenge, &response, payload)
    }

    pub(super) fn challenge(
        &self,
        scope: [u8; 32],
        nonce: [u8; 32],
        action: &str,
        operation: Option<[u8; 16]>,
        activation: Option<[u8; 32]>,
        payload: Option<[u8; 32]>,
    ) -> Vec<u8> {
        let mut challenge = b"OLP2".to_vec();
        for field in [
            scope,
            nonce,
            self.owner,
            self.platform_id,
            self.installation_id,
            self.channel,
            sha256(action.as_bytes()),
            activation.unwrap_or_default(),
            payload.unwrap_or_default(),
        ] {
            challenge.extend_from_slice(&field);
        }
        challenge.extend_from_slice(&operation.unwrap_or_default());
        challenge
    }

    pub(super) fn verify(
        &self,
        scope: [u8; 32],
        action: &str,
        mut challenge: Vec<u8>,
        response: &[u8; 192],
        expected_payload: Option<[u8; 32]>,
    ) -> Result<IntentOrigin> {
        use super::take;
        let offset = challenge.len();
        challenge.extend_from_slice(response);
        let mut fields = wire::authenticate(&challenge, &self.access_signing)
            .map_err(|_| NO_TRUST)?
            .get(offset..)
            .ok_or(NO_TRUST)?;
        let caller = *take::<32>(&mut fields)?;
        let channel = *take::<32>(&mut fields)?;
        let intent = *take::<32>(&mut fields)?;
        let payload = *take(&mut fields)?;
        if [caller, channel, intent].contains(&[0; 32])
            || (!matches!(action, "agent-enrollment-mcp" | "agent-enrollment-review")
                && channel != self.channel)
            || payload != expected_payload.unwrap_or_default()
        {
            return Err(NO_TRUST);
        }
        Ok(IntentOrigin::new(scope, caller, channel, intent))
    }
}

pub(super) fn exchange<const N: usize>(socket: &Path, challenge: &[u8]) -> Result<[u8; N]> {
    let mut stream = UnixStream::connect(socket).map_err(|_| NO_TRUST)?;
    let timeout = Some(Duration::from_secs(2));
    stream.set_read_timeout(timeout).map_err(|_| NO_TRUST)?;
    stream.set_write_timeout(timeout).map_err(|_| NO_TRUST)?;
    stream.write_all(challenge).map_err(|_| NO_TRUST)?;
    let mut response = [0; N];
    stream.read_exact(&mut response).map_err(|_| NO_TRUST)?;
    Ok(response)
}

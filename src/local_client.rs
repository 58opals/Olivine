//! Fixed owner/integration client inputs and role-specific proof convenience.
//! No function opens a wallet snapshot, acquires its writer or connects a peer.
use crate::{
    contextual::Profile,
    local_protocol::{self, ExpectedServer, Hello, UnlockMaterial, WireChallenge},
    wallet::{CredentialKey, Secret},
    wallet_disk, wallet_state,
};
use std::{
    env,
    ffi::OsString,
    fmt,
    fs::File,
    io::{self, Read},
    os::{fd::AsFd, unix::fs::FileTypeExt},
    path::{Path, PathBuf},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientError;
impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("local client input or credential unavailable")
    }
}
impl std::error::Error for ClientError {}
type Result<T> = std::result::Result<T, ClientError>;

/// Role-specific owner material. It has no public key-byte getter or conversion
/// into integration configuration. Clearing has the existing software limits.
pub struct OwnerBootstrapKey(Secret<32>);
impl fmt::Debug for OwnerBootstrapKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OwnerBootstrapKey([REDACTED])")
    }
}
pub fn read_owner_bootstrap(state_directory: &Path) -> Result<OwnerBootstrapKey> {
    wallet_disk::read_owner_bootstrap(state_directory)
        .map(Secret::from_bytes)
        .map(OwnerBootstrapKey)
        .map_err(|_| ClientError)
}
impl OwnerBootstrapKey {
    pub fn hello(&self) -> Result<Hello> {
        hello([0; 16], 1)
    }
    pub fn answer_locked_owner(
        &self,
        profile: Profile,
        original_hello: &Hello,
        challenge: &WireChallenge,
    ) -> Result<[u8; 32]> {
        local_protocol::answer_challenge(
            self.0.as_bytes(),
            original_hello,
            &ExpectedServer::locked_owner(profile),
            challenge,
        )
        .map_err(|_| ClientError)
    }
    pub fn answer_unlocked_owner(
        &self,
        profile: Profile,
        wallet_id: [u8; 16],
        recovery_generation: [u8; 16],
        original_hello: &Hello,
        challenge: &WireChallenge,
    ) -> Result<[u8; 32]> {
        let expected = ExpectedServer::unlocked_owner(profile, wallet_id, recovery_generation)
            .map_err(|_| ClientError)?;
        local_protocol::answer_challenge(self.0.as_bytes(), original_hello, &expected, challenge)
            .map_err(|_| ClientError)
    }
    /// Only the fixed runtime status inspection may learn the reported owner
    /// identity here. The returned context and proof retain no bootstrap key.
    pub(crate) fn answer_owner_inspection(
        &self,
        profile: Profile,
        original_hello: &Hello,
        challenge: &WireChallenge,
    ) -> Result<(local_protocol::AuthenticatedOwner, [u8; 32])> {
        local_protocol::answer_owner_inspection(
            self.0.as_bytes(),
            profile,
            original_hello,
            challenge,
        )
        .map_err(|_| ClientError)
    }
}

/// An explicit raw credential file and its public integration binding.
pub struct IntegrationCredentialFile {
    path: PathBuf,
    name: wallet_disk::credential_output::CredentialName,
    integration_id: [u8; 16],
    generation: u64,
}
impl IntegrationCredentialFile {
    /// Construction validates configuration only. The admitted call reads the key.
    pub fn new(
        path: PathBuf,
        name: wallet_disk::credential_output::CredentialName,
        integration_id: [u8; 16],
        generation: u64,
    ) -> io::Result<Self> {
        if path.as_os_str().is_empty() || integration_id == [0; 16] || generation == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid integration credential file configuration",
            ));
        }
        Ok(Self {
            path,
            name,
            integration_id,
            generation,
        })
    }

    pub(crate) fn read(&self, state: &Path) -> Result<IntegrationCredentials> {
        let key = wallet_disk::credential_output::read_integration(state, &self.path, &self.name)
            .map_err(|_| ClientError)?;
        Ok(IntegrationCredentials {
            principal_id: self.integration_id,
            credential_generation: self.generation,
            key: CredentialKey::from_wire_bytes(key),
        })
    }
}

pub struct IntegrationCredentials {
    principal_id: [u8; 16],
    credential_generation: u64,
    key: CredentialKey,
}
impl fmt::Debug for IntegrationCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IntegrationCredentials([REDACTED])")
    }
}
/// Only these three configured integration values are read. There is no owner
/// credential, directory or arbitrary-key lookup fallback.
pub fn integration_credentials() -> Result<IntegrationCredentials> {
    IntegrationCredentials::from_values(
        env::var_os("OLIVINE_INTEGRATION_ID"),
        env::var_os("OLIVINE_CREDENTIAL_GENERATION"),
        env::var_os("OLIVINE_CREDENTIAL_KEY"),
    )
}
impl IntegrationCredentials {
    pub(crate) fn from_values(
        principal_id: Option<OsString>,
        credential_generation: Option<OsString>,
        key: Option<OsString>,
    ) -> Result<Self> {
        // Validate/clear the owned key representation even if another configured
        // value is unavailable; never retain it as an error or Debug payload.
        let key = configured_key(key.ok_or(ClientError)?)?;
        let id = principal_id
            .ok_or(ClientError)?
            .into_string()
            .map_err(|_| ClientError)?;
        let principal_id = wallet_state::unhex(&id).map_err(|_| ClientError)?;
        if principal_id == [0; 16] {
            return Err(ClientError);
        }
        let generation = credential_generation
            .ok_or(ClientError)?
            .into_string()
            .map_err(|_| ClientError)?;
        if !generation
            .as_bytes()
            .first()
            .is_some_and(|b| (b'1'..=b'9').contains(b))
            || !generation.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(ClientError);
        }
        let credential_generation = generation.parse().map_err(|_| ClientError)?;
        Ok(Self {
            principal_id,
            credential_generation,
            key,
        })
    }
    pub fn principal_id(&self) -> [u8; 16] {
        self.principal_id
    }
    pub fn credential_generation(&self) -> u64 {
        self.credential_generation
    }
    pub fn hello(&self) -> Result<Hello> {
        hello(self.principal_id, self.credential_generation)
    }
    pub fn answer_server(
        &self,
        profile: Profile,
        wallet_id: [u8; 16],
        recovery_generation: [u8; 16],
        original_hello: &Hello,
        challenge: &WireChallenge,
    ) -> Result<[u8; 32]> {
        if original_hello.principal_id != self.principal_id
            || original_hello.credential_generation != self.credential_generation
        {
            return Err(ClientError);
        }
        let expected = ExpectedServer::integration(profile, wallet_id, recovery_generation)
            .map_err(|_| ClientError)?;
        local_protocol::answer_challenge(self.key.as_bytes(), original_hello, &expected, challenge)
            .map_err(|_| ClientError)
    }
}
fn configured_key(value: OsString) -> Result<CredentialKey> {
    let mut bytes = value.into_encoded_bytes();
    let key = (|| {
        let text = std::str::from_utf8(&bytes).map_err(|_| ClientError)?;
        wallet_state::unhex(text).map_err(|_| ClientError)
    })();
    bytes.fill(0);
    key.map(CredentialKey::from_wire_bytes)
}
fn hello(principal_id: [u8; 16], credential_generation: u64) -> Result<Hello> {
    Ok(Hello {
        principal_id,
        credential_generation,
        client_nonce: crate::wallet::fresh_client_nonce().map_err(|_| ClientError)?,
    })
}

/// The owner CLI must be stdin's sole consumer. Waiting for pipe EOF happens in
/// that client, never while serialized authority ownership is held.
pub fn read_unlock_stdin() -> Result<UnlockMaterial> {
    read_unlock_file(stdin_file()?)
}

mod recovery_package;
pub use recovery_package::read_recovery_package;
pub(crate) use recovery_package::{MAX_PACKAGE, read_regular_bounded};

/// Restore input reads two length-prefixed fields through exact FIFO EOF.
/// The existing single-phrase input modes retain their raw-until-EOF format.
pub fn read_recovery_stdin() -> Result<(UnlockMaterial, UnlockMaterial)> {
    read_recovery_file(stdin_file()?)
}

pub(crate) struct ProtectedInput {
    bytes: Secret<3079>,
    fields: [std::ops::Range<usize>; 3],
}

impl ProtectedInput {
    pub(crate) fn fields(&self) -> [&[u8]; 3] {
        self.fields
            .clone()
            .map(|range| &self.bytes.as_bytes()[range])
    }
}

pub(crate) fn read_account_stdin() -> Result<ProtectedInput> {
    read_account_input(&mut fifo_file(stdin_file()?)?)
}

fn read_account_input(reader: &mut impl Read) -> Result<ProtectedInput> {
    // Each field is at most 1024 bytes, with a two-byte length. Reserve
    // one extra byte to distinguish exact EOF from an overlong message.
    let mut bytes = Secret::from_bytes([0; 3079]);
    let used = read_bounded_input(reader, bytes.as_mut_bytes())?;
    let input = &bytes.as_bytes()[..used];
    let mut offset = 0;
    let mut fields = [0..0, 0..0, 0..0];
    for field in &mut fields {
        let prefix: [u8; 2] = input
            .get(offset..offset + 2)
            .ok_or(ClientError)?
            .try_into()
            .map_err(|_| ClientError)?;
        let length = usize::from(u16::from_le_bytes(prefix));
        if length > 1024 {
            return Err(ClientError);
        }
        let start = offset + 2;
        offset = start + length;
        *field = start..offset;
    }
    if offset != used {
        return Err(ClientError);
    }
    Ok(ProtectedInput { bytes, fields })
}

fn stdin_file() -> Result<File> {
    let stdin = io::stdin();
    let descriptor = stdin
        .as_fd()
        .try_clone_to_owned()
        .map_err(|_| ClientError)?;
    Ok(File::from(descriptor))
}

fn fifo_file(file: File) -> Result<File> {
    if !file
        .metadata()
        .map_err(|_| ClientError)?
        .file_type()
        .is_fifo()
    {
        return Err(ClientError);
    }
    Ok(file)
}

pub(crate) fn read_unlock_file(file: File) -> Result<UnlockMaterial> {
    read_unlock_bytes(&mut fifo_file(file)?)
}

fn read_recovery_file(file: File) -> Result<(UnlockMaterial, UnlockMaterial)> {
    read_recovery_bytes(&mut fifo_file(file)?)
}

#[cfg(any(not(target_os = "macos"), test))]
pub(crate) fn read_terminal_passphrase(
    reader: &mut impl Read,
    canonical: bool,
) -> Result<UnlockMaterial> {
    let mut line = read_terminal_line(reader, canonical)?;
    UnlockMaterial::from_raw(std::mem::take(&mut line.0)).map_err(|_| ClientError)
}

#[cfg(any(not(target_os = "macos"), test))]
pub(crate) struct PrivateLine(Vec<u8>);

#[cfg(not(target_os = "macos"))]
impl PrivateLine {
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

#[cfg(any(not(target_os = "macos"), test))]
impl Drop for PrivateLine {
    fn drop(&mut self) {
        self.0.fill(0);
        std::hint::black_box(&mut self.0);
    }
}

#[cfg(any(not(target_os = "macos"), test))]
pub(crate) fn read_terminal_line(reader: &mut impl Read, canonical: bool) -> Result<PrivateLine> {
    if canonical {
        // Linux N_TTY returns at most one canonical line per read. A buffer
        // large enough for its full record also consumes an oversized line.
        let mut bytes = Secret::<4096>::from_bytes([0; 4096]);
        let used = read_retrying_interrupts(reader, bytes.as_mut_bytes())?;
        let phrase = bytes.as_bytes()[..used]
            .strip_suffix(b"\n")
            .ok_or(ClientError)?;
        if phrase.len() > 1024 {
            return Err(ClientError);
        }
        return Ok(PrivateLine(phrase.to_vec()));
    }

    // With canonical mode disabled, request only one byte at a time so a
    // pasted confirmation remains on the terminal for the second prompt.
    let mut bytes = Secret::<1024>::from_bytes([0; 1024]);
    let mut byte = Secret::<1>::from_bytes([0]);
    let mut used = 0;
    let mut overflow = false;
    loop {
        if read_retrying_interrupts(reader, byte.as_mut_bytes())? == 0 {
            return Err(ClientError);
        }
        match byte.as_bytes()[0] {
            b'\n' => {
                if overflow {
                    return Err(ClientError);
                }
                return Ok(PrivateLine(bytes.as_bytes()[..used].to_vec()));
            }
            b'\x04' => return Err(ClientError),
            _ if overflow => continue,
            b'\x08' | b'\x7f' => {
                let keep = terminal_erase_boundary(&bytes.as_bytes()[..used]);
                bytes.as_mut_bytes()[keep..used].fill(0);
                used = keep;
            }
            b'\x15' => {
                bytes.as_mut_bytes()[..used].fill(0);
                used = 0;
            }
            value => {
                if let Some(slot) = bytes.as_mut_bytes().get_mut(used) {
                    *slot = value;
                    used += 1;
                } else {
                    // Drain this line before returning the refusal. Editing
                    // cannot turn an overrun into an accepted passphrase.
                    overflow = true;
                }
            }
        }
    }
}

fn read_retrying_interrupts(reader: &mut impl Read, output: &mut [u8]) -> Result<usize> {
    loop {
        match reader.read(output) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => return result.map_err(|_| ClientError),
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn discard_terminal_input(reader: &mut impl Read) -> Result<()> {
    let mut bytes = Secret::<4096>::from_bytes([0; 4096]);
    while read_retrying_interrupts(reader, bytes.as_mut_bytes())? != 0 {}
    Ok(())
}

#[cfg(any(not(target_os = "macos"), test))]
fn terminal_erase_boundary(bytes: &[u8]) -> usize {
    let end = bytes.len();
    (end.saturating_sub(4)..end)
        .rev()
        .find(|&at| std::str::from_utf8(&bytes[at..]).is_ok_and(|text| text.chars().count() == 1))
        .unwrap_or_else(|| end.saturating_sub(1))
}

fn read_bounded_input(reader: &mut impl Read, buffer: &mut [u8]) -> Result<usize> {
    let mut used = 0;
    while used < buffer.len() {
        let count = read_retrying_interrupts(reader, &mut buffer[used..])?;
        if count == 0 {
            break;
        }
        used += count;
    }
    Ok(used)
}

fn read_unlock_bytes(reader: &mut impl Read) -> Result<UnlockMaterial> {
    let mut bytes = Secret::<1025>::from_bytes([0; 1025]);
    let used = read_bounded_input(reader, bytes.as_mut_bytes())?;
    UnlockMaterial::from_raw(bytes.as_bytes()[..used].to_vec()).map_err(|_| ClientError)
}

fn read_recovery_bytes(reader: &mut impl Read) -> Result<(UnlockMaterial, UnlockMaterial)> {
    let mut bytes = Secret::<2053>::from_bytes([0; 2053]);
    let used = read_bounded_input(reader, bytes.as_mut_bytes())?;
    let bytes = &bytes.as_bytes()[..used];
    let prefix = bytes.get(..2).ok_or(ClientError)?;
    let recovery_length = usize::from(u16::from_le_bytes([prefix[0], prefix[1]]));
    if !(16..=1024).contains(&recovery_length) {
        return Err(ClientError);
    }
    let recovery_end = 2 + recovery_length;
    let prefix = bytes
        .get(recovery_end..recovery_end + 2)
        .ok_or(ClientError)?;
    let new_length = usize::from(u16::from_le_bytes([prefix[0], prefix[1]]));
    let new_start = recovery_end + 2;
    if !(16..=1024).contains(&new_length) || new_start + new_length != bytes.len() {
        return Err(ClientError);
    }
    let recovery =
        UnlockMaterial::from_raw(bytes[2..recovery_end].to_vec()).map_err(|_| ClientError)?;
    let new = UnlockMaterial::from_raw(bytes[new_start..].to_vec()).map_err(|_| ClientError)?;
    Ok((recovery, new))
}

#[cfg(test)]
mod conformance;

#[cfg(test)]
mod recovery_conformance;

#[cfg(test)]
mod inspection_conformance;

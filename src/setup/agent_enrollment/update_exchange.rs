//! A protected installation's local handoff for signed update records.

use super::{
    Result, Trust, hex, nonce, now, take,
    update::{Binding, Proposal, SIGNED_PROPOSAL},
    wire,
};
use crate::file_metadata::same_read;
use std::{
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

pub(super) const EXCHANGE: &str = "owner-update";
pub(super) const EXCHANGE_ERROR: &str =
    "The protected owner update delivery or its enrolled identity could not be verified.";
const PINS: &str = "pins";
const PIN_BYTES: usize = 4 * 32 + 2 * 4;
const RESPONSE_LIMIT: usize = 2 * SIGNED_PROPOSAL + 2 * 244 + 64;

// Use a nonblocking, no-follow open for the owner's bounded response. The
// containing directory cannot be moved by that role under the installer tree.
#[cfg(target_os = "macos")]
const SAFE_OPEN: i32 = 0x0100 | 0x0004; // O_NOFOLLOW | O_NONBLOCK
#[cfg(target_os = "linux")]
const SAFE_OPEN: i32 = 0o400_000 | 0o4000; // O_NOFOLLOW | O_NONBLOCK

#[derive(PartialEq, Eq)]
pub(super) struct Pins {
    pub(super) scope: [u8; 32],
    pub(super) binding: Binding,
    pub(super) identity: [u8; 32],
    pub(super) owner: u32,
    pub(super) client: u32,
}

impl Pins {
    fn read(path: &Path, authority: u32) -> Result<Self> {
        let bytes = read_regular(&path.join(PINS), authority, &[0o444, 0o644], PIN_BYTES)?
            .ok_or(EXCHANGE_ERROR)?;
        let mut fields = bytes.as_slice();
        let scope = *take(&mut fields)?;
        let enrollment = *take(&mut fields)?;
        let digest = *take(&mut fields)?;
        let identity = *take(&mut fields)?;
        let owner = u32::from_be_bytes(*take(&mut fields)?);
        let client = u32::from_be_bytes(*take(&mut fields)?);
        if [scope, enrollment, digest, identity].contains(&[0; 32])
            || !fields.is_empty()
            || owner == 0
            || client == 0
            || owner == client
        {
            return Err(EXCHANGE_ERROR);
        }
        Ok(Self {
            scope,
            binding: Binding { enrollment, digest },
            identity,
            owner,
            client,
        })
    }

    pub(super) fn check(&self, trust: &Trust, binding: Binding) -> Result<()> {
        if trust.platform.is_none()
            || self.scope != trust.id
            || self.binding != binding
            || [self.owner, self.client].contains(&trust.uid)
        {
            return Err(EXCHANGE_ERROR);
        }
        Ok(())
    }
}

pub(super) struct Exchange {
    path: PathBuf,
    authority: u32,
    pub(super) pins: Pins,
}

impl Exchange {
    pub(super) fn open(path: PathBuf, authority: u32) -> Result<Self> {
        let pins = Pins::read(&path, authority)?;
        Ok(Self {
            path,
            authority,
            pins,
        })
    }

    pub(super) fn proposal(&self) -> Result<Option<Vec<u8>>> {
        if Pins::read(&self.path, self.authority)? != self.pins {
            return Err(EXCHANGE_ERROR);
        }
        read_regular(
            &self.path.join("proposal"),
            self.authority,
            &[0o444, 0o644],
            SIGNED_PROPOSAL,
        )
    }

    pub(super) fn outbox(&self) -> Result<PathBuf> {
        let path = self.path.join("return");
        let meta = fs::symlink_metadata(&path).map_err(|_| EXCHANGE_ERROR)?;
        if !meta.is_dir() || meta.uid() != self.pins.owner || meta.mode() & 0o7777 != 0o700 {
            return Err(EXCHANGE_ERROR);
        }
        check_no_acl(&path)?;
        Ok(path)
    }

    pub(super) fn response(&self, request: &Proposal<'_>) -> Result<(Vec<u8>, Vec<u8>)> {
        let path = self.outbox()?.join(hex(&request.request));
        let bytes = read_regular(&path, self.pins.owner, &[0o600], RESPONSE_LIMIT)?
            .ok_or("The protected installer is waiting for the owner's approval.")?;
        let mut lines = std::str::from_utf8(&bytes)
            .map_err(|_| EXCHANGE_ERROR)?
            .lines();
        let proposal = wire::parse_text(lines.next().ok_or(EXCHANGE_ERROR)?)?;
        let approval = wire::parse_text(lines.next().ok_or(EXCHANGE_ERROR)?)?;
        if lines.next().is_some()
            || proposal != request.signed
            || self.proposal()?.as_deref() != Some(request.signed)
        {
            return Err(EXCHANGE_ERROR);
        }
        Ok((proposal, approval))
    }

    // Called after the selector verifies the predecessor while holding its
    // administrator-owned update lock.
    pub(super) fn publish_proposal(&self, proposal: &Proposal<'_>) -> Result<()> {
        if Pins::read(&self.path, self.authority)? != self.pins {
            return Err(EXCHANGE_ERROR);
        }
        proposal.current(now()?)?;
        publish_regular(&self.path, "proposal", proposal.signed)
    }
}

pub(super) fn publish_regular(path: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    let temporary = path.join(format!(".record-{}", hex(&nonce()?)));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)
        .map_err(|_| EXCHANGE_ERROR)?;
    let published = file
        .write_all(bytes)
        .and_then(|()| file.set_permissions(fs::Permissions::from_mode(0o644)))
        .and_then(|()| file.sync_all())
        .and_then(|()| fs::rename(&temporary, path.join(name)))
        .and_then(|()| fs::File::open(path)?.sync_all());
    if published.is_err() {
        let _ = fs::remove_file(&temporary);
        return Err(EXCHANGE_ERROR);
    }
    Ok(())
}

pub(super) fn read_regular(
    path: &Path,
    owner: u32,
    modes: &[u32],
    limit: usize,
) -> Result<Option<Vec<u8>>> {
    let before = match fs::symlink_metadata(path) {
        Ok(before) => before,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(EXCHANGE_ERROR),
    };
    if !before.is_file()
        || before.uid() != owner
        || before.nlink() != 1
        || !modes.contains(&(before.mode() & 0o7777))
        || before.len() > limit as u64
    {
        return Err(EXCHANGE_ERROR);
    }
    check_no_acl(path)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(SAFE_OPEN)
        .open(path)
        .map_err(|_| EXCHANGE_ERROR)?;
    if !same_read(&before, &file.metadata().map_err(|_| EXCHANGE_ERROR)?) {
        return Err(EXCHANGE_ERROR);
    }
    let mut bytes = Vec::new();
    (&file)
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| EXCHANGE_ERROR)?;
    if bytes.len() as u64 != before.len()
        || !same_read(&before, &file.metadata().map_err(|_| EXCHANGE_ERROR)?)
        || !same_read(
            &before,
            &fs::symlink_metadata(path).map_err(|_| EXCHANGE_ERROR)?,
        )
    {
        return Err(EXCHANGE_ERROR);
    }
    Ok(Some(bytes))
}

fn check_no_acl(_path: &Path) -> Result<()> {
    #[cfg(target_os = "macos")]
    crate::macos_paths::check_no_acl(_path).map_err(|_| EXCHANGE_ERROR)?;
    Ok(())
}

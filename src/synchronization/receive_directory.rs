//! Detached acquisition from a local Chipnet snapshot. The engine admits the
//! returned headers and verifies each complete block on its selected chain.

use super::Error;
use crate::{
    block_download::{AcquireLimits, BlockPayload},
    chain::{MAX_BATCH, MAX_HEADERS},
    contextual::Profile,
    hash::sha256d,
    header_download::Request,
    peer::{AcquireError, check_deadline},
};
use std::{
    fs::{self, File, Metadata},
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    time::Instant,
};

const HEADER_BYTES: usize = 80;
const CHUNK_BYTES: usize = 64 * 1024;

pub(super) fn headers(
    directory: &Path,
    request: &Request,
    deadline: Instant,
) -> Result<Vec<[u8; HEADER_BYTES]>, Error> {
    let profile = request.profile();
    if profile != Profile::Chipnet {
        return Err(Error::ProfileMismatch);
    }
    let bytes = read_file(
        &directory.join("headers.bin"),
        MAX_HEADERS * HEADER_BYTES,
        deadline,
    )?;
    let (headers, remainder) = bytes.as_chunks::<HEADER_BYTES>();
    if !remainder.is_empty() {
        return Err(AcquireError::Protocol("partial header in directory snapshot").into());
    }
    let locators = request.locators();
    let mut parent = profile.checkpoint_hash();
    let mut start = locators.contains(&parent).then_some(0);
    for (index, header) in headers.iter().enumerate() {
        check_deadline(deadline)?;
        if header[4..36] != parent {
            return Err(AcquireError::Protocol("broken directory header linkage").into());
        }
        parent = sha256d(header);
        if locators.contains(&parent) {
            start = Some(index + 1);
        }
    }
    let start = start.ok_or(AcquireError::Protocol(
        "directory snapshot does not match a requested locator",
    ))?;
    if start == headers.len() && locators.first() != Some(&parent) {
        return Err(Error::PeerBehind);
    }
    let batch = &headers[start..headers.len().min(start + MAX_BATCH)];
    let mut result = Vec::new();
    result
        .try_reserve_exact(batch.len())
        .map_err(|_| AcquireError::ResourceLimit)?;
    result.extend_from_slice(batch);
    check_deadline(deadline)?;
    Ok(result)
}

pub(super) fn block(
    directory: &Path,
    profile: Profile,
    header: &[u8; HEADER_BYTES],
    deadline: Instant,
) -> Result<BlockPayload, Error> {
    if profile != Profile::Chipnet {
        return Err(Error::ProfileMismatch);
    }
    let mut displayed_hash = sha256d(header);
    displayed_hash.reverse();
    let path = directory.join(format!("{}.bin", crate::wallet_state::hex(&displayed_hash)));
    let bytes = read_file(&path, AcquireLimits::default().max_block_bytes, deadline)?;
    Ok(BlockPayload::from_bytes(bytes, header)?)
}

pub(super) fn read_file(
    path: &Path,
    limit: usize,
    deadline: Instant,
) -> Result<Vec<u8>, AcquireError> {
    check_deadline(deadline)?;
    let before = fs::symlink_metadata(path).map_err(AcquireError::Storage)?;
    if !before.is_file() {
        return Err(AcquireError::Protocol(
            "directory source entry is not a regular file",
        ));
    }
    let len = usize::try_from(before.len())
        .ok()
        .filter(|len| *len <= limit)
        .ok_or(AcquireError::ResourceLimit)?;
    // Nonblocking open prevents a replacement FIFO from stalling the worker
    // before the descriptor's type and inode can be checked.
    let nonblock = match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", _) => 0x0004,
        ("linux", "aarch64" | "x86_64") => 0x0800,
        _ => 0,
    };
    let mut file = File::options()
        .read(true)
        .custom_flags(nonblock)
        .open(path)
        .map_err(AcquireError::Storage)?;
    if !same_file(&before, &file.metadata().map_err(AcquireError::Storage)?) {
        return Err(AcquireError::Protocol(
            "directory source changed before read",
        ));
    }
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(len)
        .map_err(|_| AcquireError::ResourceLimit)?;
    bytes.resize(len, 0);
    for chunk in bytes.chunks_mut(CHUNK_BYTES) {
        check_deadline(deadline)?;
        file.read_exact(chunk).map_err(AcquireError::Storage)?;
    }
    check_deadline(deadline)?;
    if file.read(&mut [0]).map_err(AcquireError::Storage)? != 0
        || !same_file(&before, &file.metadata().map_err(AcquireError::Storage)?)
        || !same_file(
            &before,
            &fs::symlink_metadata(path).map_err(AcquireError::Storage)?,
        )
    {
        return Err(AcquireError::Protocol(
            "directory source changed during read",
        ));
    }
    check_deadline(deadline)?;
    Ok(bytes)
}

fn same_file(a: &Metadata, b: &Metadata) -> bool {
    b.is_file()
        && (
            a.dev(),
            a.ino(),
            a.len(),
            a.mtime(),
            a.mtime_nsec(),
            a.ctime(),
            a.ctime_nsec(),
        ) == (
            b.dev(),
            b.ino(),
            b.len(),
            b.mtime(),
            b.mtime_nsec(),
            b.ctime(),
            b.ctime_nsec(),
        )
}

//! Explicit short-lived recovery creator; ordinary RPC clients stay writer-free.
use super::*;
use std::{
    fs::{self, File, Metadata},
    io::Read,
    os::unix::fs::MetadataExt,
    path::Path,
};

const RECOVERED: &[u8] = b"{\"ok\":true,\"data\":{\"recovered\":true}}\n";
// Existing custody maximum: 64 MiB plaintext + 128-byte header + 16-byte tag.
const MAX_PACKAGE: usize = 67_109_008;

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid recovery package input")
}

fn same_file(left: &Metadata, right: &Metadata) -> bool {
    left.is_file()
        && right.is_file()
        && (left.dev(), left.ino(), left.uid(), left.mode())
            == (right.dev(), right.ino(), right.uid(), right.mode())
}

fn bounded(reader: impl Read, limit: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(invalid());
    }
    Ok(bytes)
}

fn package(path: &Path) -> io::Result<Vec<u8>> {
    let before = fs::symlink_metadata(path)?;
    if !before.is_file() || before.len() > MAX_PACKAGE as u64 {
        return Err(invalid());
    }
    let file = File::open(path)?;
    let held = file.metadata()?;
    if !same_file(&before, &held) || held.len() > MAX_PACKAGE as u64 {
        return Err(invalid());
    }
    let bytes = bounded(&file, MAX_PACKAGE)?;
    let after = fs::symlink_metadata(path)?;
    if !same_file(&held, &after) || after.len() > MAX_PACKAGE as u64 {
        return Err(invalid());
    }
    Ok(bytes)
}

fn finish(output: &mut impl Write, recovered: Result<(), local_client::ClientError>) -> ExitCode {
    if recovered.is_err() {
        return super::client_with(output, Err(local_client::ClientError));
    }
    if output.write_all(RECOVERED).is_ok() {
        ExitCode::SUCCESS
    } else {
        // The new store can already be complete. Never append, repeat or undo.
        ExitCode::FAILURE
    }
}

pub(super) fn run(profile: Profile, directory: &Path, path: &Path) -> ExitCode {
    let recovered = (|| {
        let (recovery, new) = local_client::read_recovery_stdin()?;
        let bytes = package(path).map_err(|_| local_client::ClientError)?;
        olivine::wallet::Wallet::recover(
            directory,
            profile,
            &bytes,
            recovery.as_bytes(),
            new.as_bytes(),
        )
        .map(drop)
        .map_err(|_| local_client::ClientError)
    })();
    // The effect scope owns every input and returned writer on every outcome.
    // Only a secret-free Result<()> reaches the first public output byte.
    finish(&mut io::stdout().lock(), recovered)
}

#[cfg(test)]
mod conformance;

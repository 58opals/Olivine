//! Explicit short-lived recovery creator; ordinary RPC clients stay writer-free.
use super::*;
use std::path::Path;

const RECOVERED: &[u8] = b"{\"ok\":true,\"data\":{\"recovered\":true}}\n";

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
        let bytes =
            local_client::read_recovery_package(path).map_err(|_| local_client::ClientError)?;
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

//! Explicit offline recovery commands; ordinary RPC clients stay writer-free.
use super::*;
use std::path::Path;

const RECOVERED: &[u8] = b"{\"ok\":true,\"data\":{\"recovered\":true}}\n";
pub(super) const VERIFY_HELP: &str = "\
Verify a saved encrypted recovery package offline.

Usage:
  olivine runtime verify-recovery --profile PROFILE --recovery-package PATH --wallet-id ID --account-id ID --child-index N --expected-address CASHADDR

Select mainnet or chipnet, the original wallet and account, and the exact issued receive child index and prefixed CashAddr.
Pass the recovery package passphrase as 16–1024 raw bytes through a protected FIFO on stdin, followed by EOF.
A match returns the verified file's SHA-256. The command creates no wallet and makes no connection.
";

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

pub(super) fn verify(
    profile: Profile,
    path: &Path,
    wallet_id: [u8; 16],
    account_id: [u8; 16],
    child_index: u32,
    expected_address: &str,
) -> ExitCode {
    let result = (|| {
        let phrase = local_client::read_unlock_stdin()?;
        olivine::wallet::verify_recovery_file(
            profile,
            path,
            phrase.as_bytes(),
            wallet_id,
            account_id,
            child_index,
            expected_address,
        )
        .map_err(|_| local_client::ClientError)
    })();
    // Only the public verification result survives protected input.
    let Ok(package_sha256) = result else {
        return super::client(Err(local_client::ClientError));
    };
    let receipt = format!(
        "{{\"ok\":true,\"data\":{{\"address_matches\":true,\"package_sha256\":\"{}\"}}}}\n",
        hex(&package_sha256)
    );
    if stdout(receipt.as_bytes()) {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod conformance;

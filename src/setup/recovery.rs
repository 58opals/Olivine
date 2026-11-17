//! Guided commands over authenticated export and offline, create-only restore.

use super::{
    Owner, Result,
    layout::{Layout, PrivateDirectory, checkpoint_context},
    output,
};
use crate::{
    chain_store::ChainStore,
    contextual::Profile,
    local_client,
    local_protocol::Command,
    wallet::{self, Wallet},
};
use std::{fs, io::ErrorKind, path::PathBuf};

pub(super) fn export(layout: &Layout, filename: String) -> Result<()> {
    let owner = Owner::unlocked(layout, layout.status()?)?;
    let material = local_client::read_unlock_stdin().map_err(|_| {
        "Provide a separate recovery package passphrase through a protected FIFO on stdin. Use 16–1024 bytes."
    })?;
    const UNCONFIRMED: &str = "Could not confirm recovery export. Check the wallet directory for the selected filename. Keep any existing package.";
    let reply = owner
        .call(Command::ExportRecovery {
            filename: filename.clone(),
            material,
        })
        .map_err(|_| UNCONFIRMED)?;
    let receipt = reply.into_recovery_receipt().map_err(|_| UNCONFIRMED)?;
    if receipt.filename != filename {
        return Err(
            "The export receipt did not match the requested filename. Keep the existing files.",
        );
    }
    output(
        format!(
            "Created wallet/{} inside the setup directory. Keep the encrypted package and its passphrase separately. The package retains known address ranges. Preserve the original wallet and its payment history.\n",
            receipt.filename
        )
        .as_bytes(),
    )
}

pub(super) fn restore(directory: PathBuf, profile: Profile, package: PathBuf) -> Result<()> {
    match fs::symlink_metadata(&directory) {
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        _ => {
            return Err(
                "Restore requires a new setup directory. Keep existing wallet files and choose a new path.",
            );
        }
    }
    let context = checkpoint_context(profile)?;
    let (recovery, new) = local_client::read_recovery_stdin().map_err(|_| {
        "Provide the recovery package passphrase and a new wallet passphrase through the protected restore input pipe. Each must contain 16–1024 bytes."
    })?;
    let bytes = local_client::read_recovery_package(&package).map_err(|_| {
        "Could not read the selected recovery package. Use the path to an intact regular package file."
    })?;

    let mut layout = None;
    let restored = Wallet::recover_after_authentication(
        || {
            let root = PrivateDirectory::create(directory)?;
            let created = Layout { root, profile };
            let path = created.wallet();
            layout = Some(created);
            Ok(path)
        },
        profile,
        &bytes,
        recovery.as_bytes(),
        new.as_bytes(),
    );
    drop((recovery, new, bytes));
    const PARTIAL: &str = "Restore could not complete. Preserve the input package and all existing files. Use a new destination after checking the failure.";
    restored.map(drop).map_err(|error| match error {
        wallet::Error::Authentication => "Could not authenticate the recovery package. Check its passphrase and integrity.",
        wallet::Error::InvalidFormat | wallet::Error::InvalidState | wallet::Error::ProfileMismatch => "The recovery package is invalid or belongs to another network. Check the file and profile.",
        _ => PARTIAL,
    })?;

    let layout = layout.ok_or(PARTIAL)?;
    layout.root.verify().map_err(|_| PARTIAL)?;
    PrivateDirectory::create(layout.root.child("clients")).map_err(|_| PARTIAL)?;
    ChainStore::create(&layout.headers(), profile, &context).map_err(|_| PARTIAL)?;
    layout.finish_initialization()?;

    output(b"Restored a locked, restricted wallet into the new setup. Run setup start on macOS, or setup serve for foreground operation. Unlock with the new passphrase and inspect recovery status. Preserve the original wallet for payment and authorization history.\n")
}

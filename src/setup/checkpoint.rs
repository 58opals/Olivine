//! Guided owner operations for retiring a writer and recovering its checkpoint.

use super::{
    Owner, Result,
    layout::{Layout, PrivateDirectory, checkpoint_context},
    output,
};
use crate::{
    chain_store::ChainStore,
    contextual::Profile,
    custody::{Header, Kind, MAX_CHECKPOINT_BYTES},
    local_client,
    local_protocol::{ActivateRecoveryRequest, Command, EnableRequest},
    wallet::{Error, Wallet},
    wallet_disk::Directory,
    wallet_state::{RestoreContext, hex, unhex},
};
use std::{
    ffi::OsString,
    fs,
    io::ErrorKind,
    path::{Component, Path, PathBuf},
};

const PARTIAL: &str = "Restore could not complete. Preserve the checkpoint and all existing files. Use a new destination after checking the failure.";
const SEAL_FAILED: &str = "Could not confirm checkpoint export. Preserve the source and output files. If retirement occurred, use setup resume-sealed-recovery. Keep all other wallet copies fenced.";

pub(super) fn startup_error(layout: &Layout) -> &'static str {
    // Only refine a failed startup. The checked envelope shape is a diagnostic,
    // not authenticated recovery evidence or permission to activate a restore.
    let sealed = Directory::open_existing(&layout.wallet())
        .and_then(|directory| directory.read("wallet.oliv", MAX_CHECKPOINT_BYTES))
        .is_ok_and(|bytes| Header::parse(&bytes, layout.profile, Kind::CheckpointStage).is_ok());
    if sealed {
        "This wallet source is retired for a final recovery checkpoint and cannot serve again. Keep its files. Restore a verified checkpoint copy with setup restore-checkpoint. If checkpoint export was interrupted, use setup resume-sealed-recovery first."
    } else {
        super::AUTHORITY_UNAVAILABLE
    }
}

pub(super) fn absolute_file(value: Option<OsString>) -> Result<PathBuf> {
    value
        .map(PathBuf::from)
        .filter(|path| {
            path.is_absolute()
                && path.file_name().is_some()
                && !path.components().any(|part| part == Component::ParentDir)
        })
        .ok_or("Use an absolute file path without parent traversal.")
}

pub(super) fn point(value: Option<OsString>) -> Result<[u8; 32]> {
    value
        .as_deref()
        .and_then(|value| value.to_str())
        .and_then(|value| unhex(value).ok())
        .filter(|point| *point != [0; 32])
        .ok_or("Enter the 64 lowercase hexadecimal digits printed for the recovery point.")
}

fn exported(point: [u8; 32]) -> Result<()> {
    output(format!(
        "Recovery point {}.\nThe source is retired. Keep an independent copy of the checkpoint and keep its recovery phrase separately. Record this point for restore.\n",
        hex(&point)
    ).as_bytes())
}

pub(super) fn seal(layout: &Layout, path: &Path) -> Result<()> {
    layout.check_existing()?;
    let context = checkpoint_context(layout.profile)?;
    let (vault, recovery) = local_client::read_recovery_stdin().map_err(|_| {
        "Provide the current vault phrase followed by a separate recovery phrase through the protected restore input pipe."
    })?;
    let chain = ChainStore::open(&layout.headers(), layout.profile, &context).map_err(|_| {
        "Cannot acquire the contextual store. Stop the authority and wait for its process to exit before sealing."
    })?;
    let point = Wallet::seal_checkpoint(
        layout.root.path(),
        &layout.wallet(),
        &chain,
        path,
        vault.as_bytes(),
        recovery.as_bytes(),
    )
    .map_err(|_| SEAL_FAILED)?;
    exported(point)
}

pub(super) fn resume(layout: &Layout, path: &Path) -> Result<()> {
    let recovery = local_client::read_unlock_stdin()
        .map_err(|_| "Provide the recovery phrase through a protected FIFO on stdin.")?;
    let point = Wallet::resume_checkpoint(
        layout.root.path(),
        &layout.wallet(),
        path,
        layout.profile,
        recovery.as_bytes(),
    )
    .map_err(|_| SEAL_FAILED)?;
    exported(point)
}

pub(super) fn restore(
    directory: PathBuf,
    profile: Profile,
    package: PathBuf,
    point: [u8; 32],
) -> Result<()> {
    if !fs::symlink_metadata(&directory).is_err_and(|error| error.kind() == ErrorKind::NotFound) {
        return Err(
            "Restore requires a new setup directory. Keep existing wallet files and choose a new path.",
        );
    }
    let context = checkpoint_context(profile)?;
    let (recovery, vault) = local_client::read_recovery_stdin().map_err(|_| {
        "Provide the recovery phrase followed by a new vault phrase through the protected restore input pipe."
    })?;
    let mut layout = None;
    Wallet::restore_checkpoint(
        || {
            let root = PrivateDirectory::create(directory)?;
            let created = Layout { root, profile };
            let paths = (created.wallet(), created.headers());
            layout = Some(created);
            Ok(paths)
        },
        profile,
        &context,
        &package,
        point,
        (recovery.as_bytes(), vault.as_bytes()),
    ).map(drop).map_err(|error| match error {
        Error::Authentication => "Could not authenticate the checkpoint. Check the recovery phrase and artifact integrity.",
        Error::StaleState => "This checkpoint does not match the selected recovery point.",
        Error::InvalidFormat | Error::InvalidState | Error::ProfileMismatch => {
            "The checkpoint is invalid, incomplete, or belongs to another network."
        }
        _ => PARTIAL,
    })?;
    let layout = layout.ok_or(PARTIAL)?;
    PrivateDirectory::create(layout.root.child("clients")).map_err(|_| PARTIAL)?;
    layout.finish_initialization()?;
    output(b"Restored a locked, restricted wallet. Run setup start on macOS, or setup serve for foreground operation. Unlock with the new vault phrase and inspect recovery status before activation.\n")
}

pub(super) fn activate(layout: &Layout, point: [u8; 32]) -> Result<()> {
    let owner = Owner::unlocked(layout, layout.status()?)?;
    let view = owner.recovery()?;
    let checkpoint = view
        .checkpoint
        .filter(|checkpoint| checkpoint.point == point)
        .ok_or("The authenticated wallet does not match that recovery point.")?;
    if !checkpoint.activated {
        let commitment = view
            .commitment()
            .map_err(|_| "Cannot verify the recovery state.")?;
        let reply = owner.call(Command::ActivateRecovery(ActivateRecoveryRequest {
            enable: EnableRequest {
                wallet_id: owner.wallet_id,
                expected_recovery_generation: owner.recovery_generation,
                request_key: RestoreContext::request_key_for(
                    &point,
                    &checkpoint.instance,
                    commitment,
                ),
                expected_state_commitment: commitment,
            },
            point,
            instance: checkpoint.instance,
            confirm_exclusive: true,
        }))?;
        let acknowledgment = reply.into_owner_acknowledged().map_err(|_| {
            "Could not confirm activation. Inspect recovery status before repeating the action."
        })?;
        if acknowledgment.target_id.is_some() {
            return Err("Unexpected recovery activation response. Inspect recovery status.");
        }
    }
    output(b"Recovery is active. Enroll fresh credentials with setup connect. Spending still requires current chain evidence, confirmed eligible funds, and resolution of any held payment liability.\n")
}

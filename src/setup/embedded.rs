//! A launcher-owned wallet authority with separate protected input.

use super::{
    Flags, Layout, Owner, PrivateDirectory, Result, authority_config, check_https_profile,
    checkpoint, first_run, parse_peer, shutdown, take_https_routes, unlock_with,
};
use crate::{
    chain_https::ChainSource, contextual::Profile, https::Endpoint, local_client::read_unlock_file,
    local_protocol::UnlockMaterial, runtime::EmbeddedRuntime,
};
use std::{
    fs::{self, File, Metadata},
    net::SocketAddr,
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};

const FIFO_ERROR: &str =
    "Use an owner-only unlock FIFO in an owner-private directory for the stdio launcher.";
const INPUT_ERROR: &str = "Supply the wallet passphrase through the private unlock FIFO, using 16–1024 raw bytes followed by EOF.";

#[derive(Clone)]
pub(super) struct Options {
    pub(super) unlock_fifo: PathBuf,
    pub(super) source: Source,
}

#[derive(Clone)]
pub(super) enum Source {
    Directory(PathBuf),
    Https(ChainSource, Option<Endpoint>),
    Peer(SocketAddr),
}

impl Options {
    pub(super) fn take(options: &mut Flags) -> Result<Option<Self>> {
        match Self::take_live(options)? {
            Some(source) => Ok(Some(source)),
            None => Self::take_directory(options),
        }
    }

    pub(super) fn take_peer(options: &mut Flags) -> Result<Option<Self>> {
        if !options.has("--stdio-unlock-fifo") {
            return Ok(None);
        }
        let Some(peer) = options.take("--peer") else {
            return Ok(None);
        };
        let fifo = options.take("--stdio-unlock-fifo");
        Ok(Some(Self {
            unlock_fifo: checkpoint::absolute_file(fifo)?,
            source: Source::Peer(parse_peer(&peer)?),
        }))
    }

    pub(super) fn take_live(options: &mut Flags) -> Result<Option<Self>> {
        match Self::take_peer(options)? {
            Some(peer) => Ok(Some(peer)),
            None => Self::take_https(options),
        }
    }

    fn take_directory(options: &mut Flags) -> Result<Option<Self>> {
        let fifo = options.take("--stdio-unlock-fifo");
        let directory = options.take("--receive-directory");
        match (fifo, directory) {
            (None, None) => Ok(None),
            (Some(fifo), Some(directory)) => Ok(Some(Self {
                unlock_fifo: checkpoint::absolute_file(Some(fifo))?,
                source: Source::Directory(checkpoint::absolute_file(Some(directory))?),
            })),
            _ => Err("Embedded stdio requires both --stdio-unlock-fifo and --receive-directory."),
        }
    }

    pub(super) fn take_https(options: &mut Flags) -> Result<Option<Self>> {
        if !options.has("--https-tip") {
            return Ok(None);
        }
        let fifo = options
            .take("--stdio-unlock-fifo")
            .ok_or("Embedded HTTPS requires --stdio-unlock-fifo.")?;
        let (source, broadcast) = take_https_routes(options)?;
        Ok(Some(Self {
            unlock_fifo: checkpoint::absolute_file(Some(fifo))?,
            source: Source::Https(source, broadcast),
        }))
    }

    pub(super) fn can_pay(&self) -> bool {
        matches!(self.source, Source::Peer(_) | Source::Https(_, Some(_)))
    }

    pub(super) fn is_receive_only_https(&self) -> bool {
        matches!(self.source, Source::Https(_, None))
    }

    pub(super) fn allows_public_receipt_fallback(&self, layout: &Layout) -> bool {
        matches!(self.source, Source::Peer(primary)
            if super::dedicated::discovered_mainnet_peer(layout).ok() == Some(primary))
    }

    pub(super) fn check_profile(&self, profile: Profile) -> Result<()> {
        match &self.source {
            Source::Https(_, broadcast) => check_https_profile(profile, broadcast.is_some()),
            Source::Directory(_) if profile != Profile::Chipnet => {
                Err("A local receive directory requires a Chipnet wallet.")
            }
            _ => Ok(()),
        }
    }

    pub(super) fn check(&self, profile: Profile) -> Result<()> {
        self.check_profile(profile)?;
        if matches!(&self.source, Source::Directory(path) if !path.is_dir()) {
            return Err("Select an existing local receive directory for the Chipnet stdio wallet.");
        }
        check_unlock_fifo(&self.unlock_fifo).map(|_| ())
    }

    pub(super) fn unlock_material(&self) -> Result<UnlockMaterial> {
        let (directory, before) = check_unlock_fifo(&self.unlock_fifo)?;
        let file = File::open(&self.unlock_fifo).map_err(|_| FIFO_ERROR)?;
        let opened = file.metadata().map_err(|_| FIFO_ERROR)?;
        let current = fs::symlink_metadata(&self.unlock_fifo).map_err(|_| FIFO_ERROR)?;
        for metadata in [&opened, &current] {
            if !valid_fifo(metadata, directory.owner())
                || metadata.dev() != before.dev()
                || metadata.ino() != before.ino()
            {
                return Err(FIFO_ERROR);
            }
        }
        directory.verify().map_err(|_| FIFO_ERROR)?;
        read_unlock_file(file).map_err(|_| INPUT_ERROR)
    }
}

pub(super) fn check_unlock_fifo(path: &Path) -> Result<(PrivateDirectory, Metadata)> {
    let parent = path.parent().ok_or(FIFO_ERROR)?;
    let directory = PrivateDirectory::open(parent.to_owned()).map_err(|_| FIFO_ERROR)?;
    let before = fs::symlink_metadata(path).map_err(|_| FIFO_ERROR)?;
    if !valid_fifo(&before, directory.owner()) {
        return Err(FIFO_ERROR);
    }
    directory.verify().map_err(|_| FIFO_ERROR)?;
    Ok((directory, before))
}

fn valid_fifo(metadata: &Metadata, owner: u32) -> bool {
    metadata.file_type().is_fifo()
        && metadata.uid() == owner
        && metadata.permissions().mode() & 0o7777 == 0o600
}

pub(super) fn with_authority<T>(
    layout: &mut Layout,
    options: &Options,
    action: impl FnOnce(&Layout) -> Result<T>,
) -> Result<T> {
    run_authority(layout, options, Purpose::Setup, action)
}

pub(super) fn with_monitoring_authority<T>(
    layout: &mut Layout,
    options: &Options,
    registered: bool,
    action: impl FnOnce(&Layout) -> Result<T>,
) -> Result<T> {
    let purpose = if registered {
        Purpose::Monitor
    } else {
        Purpose::Setup
    };
    run_authority(layout, options, purpose, action)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Purpose {
    Setup,
    Monitor,
    FundingView,
    Enrollment,
}

fn run_authority<T>(
    layout: &mut Layout,
    options: &Options,
    purpose: Purpose,
    action: impl FnOnce(&Layout) -> Result<T>,
) -> Result<T> {
    let funding_view = purpose == Purpose::FundingView;
    if funding_view && !options.can_pay() {
        return Err("The embedded funding check requires a payment-capable BCH route.");
    }
    if matches!(purpose, Purpose::Enrollment) {
        options.check_profile(layout.profile)?;
    } else {
        options.check(layout.profile)?;
    }
    layout.check_existing()?;
    let peer = match options.source {
        Source::Peer(peer) => peer,
        _ => first_run::OFFLINE,
    };
    let config = authority_config(layout, peer)?;
    let runtime = match &options.source {
        Source::Directory(path) => EmbeddedRuntime::start(config, Some(path.clone())),
        Source::Https(source, broadcast) => EmbeddedRuntime::start_https(
            config,
            source.clone(),
            broadcast.clone(),
            !funding_view && broadcast.is_some(),
        ),
        Source::Peer(_) => {
            let public_receipt_fallback =
                purpose != Purpose::Setup && options.allows_public_receipt_fallback(layout);
            EmbeddedRuntime::start_native(config, !funding_view, public_receipt_fallback)
        }
    }
    .map_err(|_| checkpoint::startup_error(layout))?;
    layout.embedded = Some(runtime.client().clone());
    let result = action(layout);
    let stopped = shutdown(layout);
    layout.embedded = None;
    let cleanup = stopped.and_then(|()| {
        runtime
            .finish()
            .map_err(|_| "The embedded authority could not finish shutdown cleanly.")
    });
    // Always retire the writer. Preserve the action's failure when cleanup
    // also fails, and report cleanup failures after successful actions.
    let value = result?;
    cleanup?;
    Ok(value)
}

pub(super) fn with_owner<T>(
    layout: &mut Layout,
    options: Option<&Options>,
    action: impl FnOnce(&Layout) -> Result<T>,
) -> Result<T> {
    run_owner(layout, options, Purpose::Setup, action)
}

pub(super) fn with_funding_owner<T>(
    layout: &mut Layout,
    options: Option<&Options>,
    action: impl FnOnce(&Layout) -> Result<T>,
) -> Result<T> {
    run_owner(layout, options, Purpose::FundingView, action)
}

pub(super) fn with_owner_unlock<T>(
    layout: &mut Layout,
    options: &Options,
    unlock: UnlockMaterial,
    action: impl FnOnce(&Layout) -> Result<T>,
) -> Result<T> {
    run_authority(layout, options, Purpose::Setup, |layout| {
        Owner::unlocked(layout, unlock_with(layout, unlock)?)?;
        action(layout)
    })
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn with_enrollment_owner<T>(
    layout: &mut Layout,
    peer: SocketAddr,
    unlock: UnlockMaterial,
    action: impl FnOnce(&Layout, Owner<'_>) -> Result<T>,
) -> Result<T> {
    let options = Options {
        unlock_fifo: PathBuf::new(),
        source: Source::Peer(peer),
    };
    run_authority(layout, &options, Purpose::Enrollment, |layout| {
        let owner = Owner::unlocked(layout, unlock_with(layout, unlock)?)?;
        action(layout, owner)
    })
}

fn run_owner<T>(
    layout: &mut Layout,
    options: Option<&Options>,
    purpose: Purpose,
    action: impl FnOnce(&Layout) -> Result<T>,
) -> Result<T> {
    let Some(options) = options else {
        return action(layout);
    };
    run_authority(layout, options, purpose, |layout| {
        Owner::unlocked(layout, unlock_with(layout, options.unlock_material()?)?)?;
        action(layout)
    })
}

//! A launcher-owned Chipnet authority with separate protected input.

use super::{
    Layout, Owner, PrivateDirectory, Result, authority_config, checkpoint, first_run, parse_peer,
    shutdown, take_https_routes, unlock_with,
};
use crate::{
    chain_https::ChainSource, contextual::Profile, https::Endpoint, local_client::read_unlock_file,
    local_protocol::UnlockMaterial, runtime::EmbeddedRuntime,
};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs::{self, File, Metadata},
    net::SocketAddr,
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::PathBuf,
};

const FIFO_ERROR: &str =
    "Use an owner-only unlock FIFO in an owner-private directory for the Chipnet stdio launcher.";
const INPUT_ERROR: &str = "Supply the wallet passphrase through the private unlock FIFO, using 16–1024 raw bytes followed by EOF.";

pub(super) struct Options {
    pub(super) unlock_fifo: PathBuf,
    pub(super) source: Source,
}

pub(super) enum Source {
    Directory(PathBuf),
    Https(ChainSource, Endpoint),
    Peer(SocketAddr),
}

impl Options {
    pub(super) fn take_peer(options: &mut BTreeMap<OsString, OsString>) -> Result<Option<Self>> {
        if !options.contains_key(std::ffi::OsStr::new("--stdio-unlock-fifo")) {
            return Ok(None);
        }
        let Some(peer) = options.remove(std::ffi::OsStr::new("--peer")) else {
            return Ok(None);
        };
        let fifo = options.remove(std::ffi::OsStr::new("--stdio-unlock-fifo"));
        Ok(Some(Self {
            unlock_fifo: checkpoint::absolute_file(fifo)?,
            source: Source::Peer(parse_peer(&peer)?),
        }))
    }

    pub(super) fn take_live(options: &mut BTreeMap<OsString, OsString>) -> Result<Option<Self>> {
        match Self::take_peer(options)? {
            Some(peer) => Ok(Some(peer)),
            None => Self::take_https(options),
        }
    }

    pub(super) fn take_directory(
        options: &mut BTreeMap<OsString, OsString>,
    ) -> Result<Option<Self>> {
        let fifo = options.remove(&OsString::from("--stdio-unlock-fifo"));
        let directory = options.remove(&OsString::from("--receive-directory"));
        match (fifo, directory) {
            (None, None) => Ok(None),
            (Some(fifo), Some(directory)) => Ok(Some(Self {
                unlock_fifo: checkpoint::absolute_file(Some(fifo))?,
                source: Source::Directory(checkpoint::absolute_file(Some(directory))?),
            })),
            _ => Err("Embedded stdio requires both --stdio-unlock-fifo and --receive-directory."),
        }
    }

    fn take_https(options: &mut BTreeMap<OsString, OsString>) -> Result<Option<Self>> {
        if !options.contains_key(&OsString::from("--https-tip")) {
            return Ok(None);
        }
        let fifo = options
            .remove(&OsString::from("--stdio-unlock-fifo"))
            .ok_or("Embedded HTTPS requires --stdio-unlock-fifo.")?;
        let (source, broadcast) = take_https_routes(options)?;
        let broadcast = broadcast.ok_or("Chipnet HTTPS requires --https-broadcast.")?;
        Ok(Some(Self {
            unlock_fifo: checkpoint::absolute_file(Some(fifo))?,
            source: Source::Https(source, broadcast),
        }))
    }

    pub(super) fn can_pay(&self) -> bool {
        !matches!(self.source, Source::Directory(_))
    }

    fn check_fifo(&self) -> Result<(PrivateDirectory, Metadata)> {
        let parent = self.unlock_fifo.parent().ok_or(FIFO_ERROR)?;
        let directory = PrivateDirectory::open(parent.to_owned()).map_err(|_| FIFO_ERROR)?;
        let before = fs::symlink_metadata(&self.unlock_fifo).map_err(|_| FIFO_ERROR)?;
        if !valid_fifo(&before, directory.owner()) {
            return Err(FIFO_ERROR);
        }
        directory.verify().map_err(|_| FIFO_ERROR)?;
        Ok((directory, before))
    }

    pub(super) fn check(&self, profile: Profile) -> Result<()> {
        if profile != Profile::Chipnet {
            return Err("Embedded stdio requires a Chipnet wallet.");
        }
        if matches!(&self.source, Source::Directory(path) if !path.is_dir()) {
            return Err("Select an existing local receive directory for the Chipnet stdio wallet.");
        }
        self.check_fifo().map(|_| ())
    }

    pub(super) fn unlock_material(&self) -> Result<UnlockMaterial> {
        let (directory, before) = self.check_fifo()?;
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
    options.check(layout.profile)?;
    layout.check_existing()?;
    let peer = match options.source {
        Source::Peer(peer) => peer,
        _ => first_run::OFFLINE,
    };
    let config = authority_config(layout, peer)?;
    let runtime = match &options.source {
        Source::Directory(path) => EmbeddedRuntime::start(config, Some(path.clone())),
        Source::Https(source, broadcast) => {
            EmbeddedRuntime::start_https(config, source.clone(), broadcast.clone())
        }
        Source::Peer(_) => EmbeddedRuntime::start(config, None),
    }
    .map_err(|_| checkpoint::startup_error(layout))?;
    layout.embedded = Some(runtime.client().clone());
    let result = action(layout);
    let stopped = shutdown(layout);
    layout.embedded = None;
    stopped?;
    runtime
        .finish()
        .map_err(|_| "The embedded authority could not finish shutdown cleanly.")?;
    result
}

pub(super) fn with_owner<T>(
    layout: &mut Layout,
    options: Option<&Options>,
    action: impl FnOnce(&Layout) -> Result<T>,
) -> Result<T> {
    let Some(options) = options else {
        return action(layout);
    };
    with_authority(layout, options, |layout| {
        Owner::unlocked(layout, unlock_with(layout, options.unlock_material()?)?)?;
        action(layout)
    })
}

//! Guided exchange of one ordinary owner wallet before funding.

use super::{Flags, Layout, Result, USAGE, checkpoint, layout::PrivateDirectory, output, recovery};
use crate::{
    backup_handoff::ordinary_pair_delivery::{self as delivery, RunnerDelivery},
    cashaddr, local_client,
    wallet::{Wallet, system_clock},
    wallet_state::{address_network, unhex},
};
use std::{ffi::OsString, fs, io, path::PathBuf};

const PAIRING: &str = "Could not verify the pairing. Keep the original wallet and private records. Resume the same offer before funding.";
const VAULT: &str = "Provide the vault passphrase through protected FIFO stdin.";

pub(super) struct Accept {
    pub(super) pairing: PathBuf,
    pub(super) inbox: PathBuf,
    pub(super) expected: String,
    pub(super) acknowledgments: PathBuf,
}

pub(super) enum Action {
    Offer {
        directory: OsString,
        pairing: PathBuf,
        card: PathBuf,
        outbox: PathBuf,
        operation: [u8; 16],
        receive_end: u32,
        change_end: u32,
    },
    Accept(OsString, Accept),
    Verify {
        pairing: PathBuf,
        outbox: PathBuf,
        acknowledgment: PathBuf,
    },
}

impl Action {
    pub(super) fn parse(action: &str, mut flags: Flags) -> Result<Self> {
        let path = |flags: &mut Flags, name| checkpoint::absolute_file(flags.take(name));
        let pairing = path(&mut flags, "--pairing-directory")?;
        let action = match action {
            "pair-wallet-offer" => Self::Offer {
                directory: flags.required("--directory")?,
                pairing,
                card: path(&mut flags, "--owner-code-key")?,
                outbox: path(&mut flags, "--outbox")?,
                operation: flags
                    .take("--operation-id")
                    .and_then(|text| unhex(text.to_str()?).ok())
                    .ok_or(USAGE)?,
                receive_end: bound(&mut flags, "--receive-end")?,
                change_end: bound(&mut flags, "--change-end")?,
            },
            "pair-wallet-accept" => Self::Accept(
                flags.required("--directory")?,
                Accept {
                    pairing,
                    inbox: path(&mut flags, "--inbox")?,
                    expected: flags
                        .required("--expected-first-receive")?
                        .into_string()
                        .map_err(|_| USAGE)?,
                    acknowledgments: path(&mut flags, "--ack-directory")?,
                },
            ),
            "pair-wallet-verify" => Self::Verify {
                pairing,
                outbox: path(&mut flags, "--outbox")?,
                acknowledgment: path(&mut flags, "--acknowledgment")?,
            },
            _ => return Err(USAGE),
        };
        if !flags.is_empty() {
            return Err(USAGE);
        }
        Ok(action)
    }

    pub(super) fn run(self) -> Result<()> {
        match self {
            Self::Offer {
                directory,
                pairing,
                card,
                outbox,
                operation,
                receive_end,
                change_end,
            } => {
                let layout = Layout::open(super::setup_path(&directory)?)?;
                layout.check_existing()?;
                let vault = local_client::read_unlock_stdin().map_err(|_| VAULT)?;
                let directory = layout.wallet();
                let mut wallet = Wallet::open(&directory, layout.profile).map_err(|_| PAIRING)?;
                wallet.unlock(vault.as_bytes()).map_err(|_| PAIRING)?;
                delivery::export_offer(
                    &mut wallet,
                    RunnerDelivery {
                        wallet_directory: &directory,
                        pairing: &pairing,
                        recipient_card: &card,
                        outbox: &outbox,
                        operation_id: operation,
                        receive_end,
                        change_end,
                    },
                    system_clock(),
                )
                .map_err(|_| PAIRING)?;
                output(b"Created a private pairing offer. Wait for the owner's verified acknowledgment before funding.\n")
            }
            Self::Accept(directory, options) => {
                let vault = local_client::read_unlock_stdin().map_err(|_| VAULT)?;
                accept(super::setup_path(&directory)?, &options, vault.as_bytes())?;
                output(
                    b"Opened the paired owner wallet and saved its authenticated acknowledgment.\n",
                )
            }
            Self::Verify {
                pairing,
                outbox,
                acknowledgment,
            } => {
                let source = delivery::accept_acknowledgment(&pairing, &outbox, &acknowledgment)
                    .map_err(|_| PAIRING)?;
                let address =
                    cashaddr::encode(address_network(source.profile), &source.address_hash);
                output(
                    format!(
                        "Verified the paired wallet's first receive request on {}.\n{address}\n",
                        source.profile.name()
                    )
                    .as_bytes(),
                )
            }
        }
    }
}

fn bound(flags: &mut Flags, name: &str) -> Result<u32> {
    flags
        .required(name)?
        .to_str()
        .and_then(|value| {
            let bound = value.parse::<u32>().ok()?;
            (bound.to_string() == value).then_some(bound)
        })
        .ok_or(USAGE)
}

pub(super) fn accept(directory: PathBuf, options: &Accept, vault: &[u8]) -> Result<Layout> {
    let offer = delivery::inspect_offer(&options.pairing, &options.inbox, &options.expected)
        .map_err(|_| "Could not authenticate the pairing or match its first receive address.")?;
    let profile = offer.source().profile;
    match fs::symlink_metadata(&directory) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let context = super::checkpoint_context(profile)?;
            let mut layout = None;
            let path = directory.join("wallet");
            let wallet = offer
                .import(
                    &path,
                    || {
                        let root = PrivateDirectory::create(directory.clone())?;
                        let setup = Layout::new(root, profile);
                        let wallet = setup.wallet();
                        layout = Some(setup);
                        Ok(wallet)
                    },
                    vault,
                )
                .map_err(|_| PAIRING)?;
            drop(wallet);
            recovery::finish_restore(layout, profile, &context)?;
        }
        Ok(_) => {}
        Err(_) => return Err(PAIRING),
    }
    let layout = Layout::open(directory)?;
    if layout.profile != profile {
        return Err(PAIRING);
    }
    layout.check_existing()?;
    let path = layout.wallet();
    let mut wallet = Wallet::open(&path, profile).map_err(|_| PAIRING)?;
    wallet.unlock(vault).map_err(|_| PAIRING)?;
    offer
        .acknowledge(&wallet, &path, &options.acknowledgments)
        .map_err(|_| PAIRING)?;
    drop(wallet);
    Ok(layout)
}

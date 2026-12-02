//! Private CLI export of public monitoring artifacts from an installation.

use super::{Flags, Layout, Result, USAGE, checkpoint, connection, output, setup_path};
use crate::{
    backup_handoff::{monitor, monitor_publisher},
    local_client,
    runtime_client::CredentialName,
    wallet::{Wallet, monitor::ReviewPreference, system_clock},
    wallet_state::unhex,
};
use std::{ffi::OsString, path::PathBuf};

#[cfg(target_os = "macos")]
pub(super) use monitor::Offer;

const OFFER: &str = "Could not authenticate the HD account or save the monitor offer. Check the original receive operation, range, pairing and private outbox.";
const RECEIPT: &str = "Could not authenticate an admitted payment from the paired installation or save its receipt. Check the original offer, payment operation and private outbox.";
const VAULT: &str = "Provide the vault passphrase through protected FIFO stdin.";

pub(super) struct Delivery {
    directory: OsString,
    client: String,
    action: DeliveryAction,
}

enum DeliveryAction {
    Enable {
        pairing: PathBuf,
        offer: PathBuf,
    },
    Review {
        connection: [u8; 32],
        preference: Option<ReviewPreference>,
    },
}

impl Delivery {
    pub(super) fn parse(command: &str, mut flags: Flags) -> Result<Self> {
        let directory = flags.required("--directory")?;
        let client = flags
            .required("--client")?
            .into_string()
            .map_err(|_| USAGE)?;
        CredentialName::new(client.clone()).map_err(|_| USAGE)?;
        let action = if command == "enable-monitor-delivery" {
            DeliveryAction::Enable {
                pairing: checkpoint::absolute_file(flags.take("--pairing-directory"))?,
                offer: checkpoint::absolute_file(flags.take("--offer"))?,
            }
        } else {
            let connection = unhex(
                flags
                    .required("--expected-connection")?
                    .to_str()
                    .ok_or(USAGE)?,
            )
            .map_err(|_| USAGE)?;
            let preference = match flags.required("--review-preference")?.to_str() {
                Some("ask") => Some(ReviewPreference::Ask),
                Some("default") => Some(ReviewPreference::Default),
                Some("unavailable") => None,
                _ => return Err(USAGE),
            };
            DeliveryAction::Review {
                connection,
                preference,
            }
        };
        if !flags.is_empty() {
            return Err(USAGE);
        }
        Ok(Self {
            directory,
            client,
            action,
        })
    }

    pub(super) fn run(self) -> Result<()> {
        let layout = Layout::open(setup_path(&self.directory)?)?;
        layout.check_existing()?;
        let (client, pin) = connection::monitor_connection(&layout, &self.client)?
            .ok_or("The selected installation client is not enrolled.")?;
        match self.action {
            DeliveryAction::Enable { pairing, offer } => {
                monitor_publisher::enroll(
                    &layout.wallet(),
                    layout.profile,
                    &pairing,
                    &offer,
                    &self.client,
                    client,
                    pin,
                )
                .map_err(
                    |_| "Could not enable updates for the retained monitor enrollment and client.",
                )?;
                output(b"Enabled automatic monitor updates for the paired owner device.\n")
            }
            DeliveryAction::Review {
                connection,
                preference,
            } => {
                if connection != pin {
                    return Err("The supplied connection does not match the enrolled client.");
                }
                monitor_publisher::set_review(&layout.wallet(), pin, preference)
                    .map_err(|_| "Could not save the review preference for the enabled monitor.")?;
                output(b"Saved the reported host review preference.\n")
            }
        }
    }
}

pub(super) struct Action {
    directory: OsString,
    pairing: PathBuf,
    outbox: PathBuf,
    operation_id: [u8; 16],
    purpose: Purpose,
}

enum Purpose {
    Offer {
        installation: String,
        client: Option<String>,
        review: Option<ReviewPreference>,
        bounds: (u32, u32),
    },
    Receipt {
        offer: PathBuf,
    },
}

impl Action {
    pub(super) fn parse(action: &str, mut flags: Flags) -> Result<Self> {
        let directory = flags.required("--directory")?;
        let pairing = checkpoint::absolute_file(flags.take("--pairing-directory"))?;
        let outbox = checkpoint::absolute_file(flags.take("--outbox"))?;
        let operation_id =
            unhex(flags.required("--operation-id")?.to_str().ok_or(USAGE)?).map_err(|_| USAGE)?;
        let purpose = if action == "monitor-offer" {
            let installation = flags
                .required("--installation")?
                .into_string()
                .map_err(|_| USAGE)?;
            if !monitor::valid_installation(&installation) {
                return Err(USAGE);
            }
            let client = flags
                .take("--client")
                .map(|name| -> Result<_> {
                    let name = name.into_string().map_err(|_| USAGE)?;
                    CredentialName::new(name.clone()).map_err(|_| USAGE)?;
                    Ok(name)
                })
                .transpose()?;
            let review = match flags.take("--review-preference") {
                None => None,
                Some(value) => {
                    if client.is_none() {
                        return Err("--review-preference requires an explicit --client.");
                    }
                    Some(match value.to_str() {
                        Some("ask") => ReviewPreference::Ask,
                        Some("default") => ReviewPreference::Default,
                        _ => return Err(USAGE),
                    })
                }
            };
            Purpose::Offer {
                installation,
                client,
                review,
                bounds: (
                    bound(&mut flags, "--receive-end")?,
                    bound(&mut flags, "--change-end")?,
                ),
            }
        } else {
            Purpose::Receipt {
                offer: checkpoint::absolute_file(flags.take("--offer"))?,
            }
        };
        if !flags.is_empty() || operation_id == [0; 16] {
            return Err(USAGE);
        }
        Ok(Self {
            directory,
            pairing,
            outbox,
            operation_id,
            purpose,
        })
    }

    pub(super) fn run(self) -> Result<()> {
        let layout = Layout::open(setup_path(&self.directory)?)?;
        layout.check_existing()?;
        let wallet = layout.wallet();
        let outbox = self.outbox.canonicalize().map_err(|_| OFFER)?;
        if outbox.starts_with(layout.root.path()) || layout.root.path().starts_with(&outbox) {
            return Err("Select a private outbox outside the wallet setup.");
        }
        let vault = local_client::read_unlock_stdin().map_err(|_| VAULT)?;
        match self.purpose {
            Purpose::Offer {
                installation,
                client,
                review,
                bounds,
            } => {
                let require_client = client.is_some();
                let client = client.unwrap_or_else(connection::default_client);
                let source = connection::monitor_client(&layout, &client)?;
                if require_client && source.is_none() {
                    return Err("The selected installation client is not enrolled.");
                }
                let client = source.as_ref().map(|_| client.as_str());
                let mut account = Wallet::monitor_account(
                    &wallet,
                    layout.profile,
                    vault.as_bytes(),
                    self.operation_id,
                    bounds,
                    source,
                    system_clock(),
                )
                .map_err(|_| OFFER)?;
                if let Some(review) = review {
                    // The trusted installation supplies the authenticated chat preference.
                    // The wallet supplies the client's own recorded grant and policy.
                    account.permissions.as_mut().ok_or(OFFER)?.review = Some(review);
                }
                monitor::export(
                    &self.pairing,
                    &self.outbox,
                    layout.profile,
                    &installation,
                    client,
                    bounds,
                    &account,
                )
                .map_err(|_| OFFER)?;
                output(b"Saved the private monitor offer. Verify it on the owner device using the authenticated installation key and original receive address.\n")
            }
            Purpose::Receipt { offer } => {
                let offer =
                    monitor::Offer::for_source(&self.pairing, &offer).map_err(|_| RECEIPT)?;
                if offer.profile != layout.profile {
                    return Err(RECEIPT);
                }
                let payment = Wallet::monitor_payment(
                    &wallet,
                    layout.profile,
                    vault.as_bytes(),
                    (offer.wallet_id, offer.account_id, offer.generation),
                    offer.principal().map_err(|_| RECEIPT)?,
                    self.operation_id,
                )
                .map_err(|_| RECEIPT)?;
                monitor::export_receipt(
                    &self.pairing,
                    &self.outbox,
                    &offer,
                    self.operation_id,
                    &payment,
                )
                .map_err(|_| RECEIPT)?;
                output(b"Saved the private payment receipt for this monitor offer.\n")
            }
        }
    }
}

pub(super) fn bound(flags: &mut Flags, flag: &str) -> Result<u32> {
    flags
        .required(flag)?
        .to_str()
        .and_then(|value| {
            let number = value.parse::<u32>().ok()?;
            (number != 0 && value == number.to_string()).then_some(number)
        })
        .ok_or(USAGE)
}

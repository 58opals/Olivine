//! Enrollment and activation for a wallet delegated to one trusted local login.

mod activation;
mod birth;
#[cfg(target_os = "macos")]
pub(in crate::setup) mod onboarding;
mod owner;
#[cfg(target_os = "macos")]
mod qualification;
mod records;
mod writer;

use super::{BAD_RECORD, Reservation, STORAGE, nonce, now, read, retain, sha256, take};
use crate::{
    authority::Policy,
    bip32::AccountPath,
    contextual::Profile,
    local_client,
    setup::{
        Flags, PrivateDirectory, Result, USAGE, first_run, lifecycle, output, parse_peer, payment,
        setup_path,
    },
    wallet_state::unhex,
};
use activation::activate;
use owner::{Create, PRIVATE_INPUT, VAULT, Vault, owner_directory, password_input};
use std::{
    fs,
    path::{Path, PathBuf},
};
use writer::{ACTIVE, Active, WRITER_MARKER};
pub(in crate::setup) use writer::{launcher, serve};

const CLIENT: &str = "mcp";
const DENIED: &str =
    "The local enrollment, installed executable or active grant could not be verified.";

pub(in crate::setup) enum Action {
    Create(Create),
    Words,
    Recovery,
    Verify,
    Activate(bool),
    Revoke,
    Stop,
    Upgrade { from: [u8; 32], to: [u8; 32] },
    Payment([u8; 16]),
    Decide(payment::Decision, [u8; 16], [u8; 32], [u8; 32]),
    Wake([u8; 32]),
    Writer([u8; 32]),
}

impl Action {
    pub(in crate::setup) fn parse(action: &str, flags: &mut Flags) -> Result<Option<Self>> {
        let action = match action {
            "local-enrollment-create" => {
                let profile = match flags.required("--profile")?.to_str() {
                    Some("mainnet") => Profile::Mainnet,
                    Some("chipnet") => Profile::Chipnet,
                    _ => return Err(USAGE),
                };
                let peer = flags
                    .parse_optional("--peer", |value| parse_peer(&value))?
                    .unwrap_or(first_run::OFFLINE);
                let path = flags
                    .parse_optional("--account-path", |value| {
                        value
                            .to_str()
                            .and_then(|path| path.parse().ok())
                            .ok_or(USAGE)
                    })?
                    .unwrap_or_else(|| AccountPath::for_network(profile == Profile::Chipnet));
                if !path.isolates_account() {
                    return Err("Choose an account path with a hardened final component.");
                }
                let policy = match flags.required("--review")?.to_str() {
                    Some("owner") => Policy::ApprovalRequired,
                    Some("full-delegation") => Policy::Autonomous,
                    _ => return Err(USAGE),
                };
                let expires = flags.parse_optional("--expires-at", |value| {
                    value
                        .to_str()
                        .and_then(|time| time.parse().ok())
                        .filter(|time| (1..=253_402_300_799).contains(time))
                        .ok_or(USAGE)
                })?;
                Self::Create(Create {
                    hosted: false,
                    public_mainnet: false,
                    profile,
                    peer,
                    path,
                    policy,
                    expires,
                    executable: digest(flags, "--executable-sha256")?,
                })
            }
            "local-enrollment-words" => Self::Words,
            "local-enrollment-recovery" => Self::Recovery,
            "local-enrollment-verify" => Self::Verify,
            "local-enrollment-activate" => {
                Self::Activate(match flags.take("--acknowledge-local-spending") {
                    None => false,
                    Some(value) if value == "yes" => true,
                    Some(_) => return Err(USAGE),
                })
            }
            "local-enrollment-revoke" => Self::Revoke,
            "local-enrollment-stop" => Self::Stop,
            "local-enrollment-upgrade" => Self::Upgrade {
                from: digest(flags, "--previous-sha256")?,
                to: digest(flags, "--executable-sha256")?,
            },
            "local-enrollment-payment" => {
                Self::Payment(payment::operation_id(flags.required("--operation-id")?)?)
            }
            "local-enrollment-approve" | "local-enrollment-reject" => Self::Decide(
                if action.ends_with("approve") {
                    payment::Decision::Approve
                } else {
                    payment::Decision::Reject
                },
                payment::operation_id(flags.required("--operation-id")?)?,
                payment::preview_digest(flags.required("--preview-digest")?)?,
                payment::request_key(flags.required("--request-key")?)?,
            ),
            "__local-enrollment-wake" => Self::Wake(digest(flags, "--expected-connection")?),
            "__local-enrollment-writer" => Self::Writer(digest(flags, "--expected-connection")?),
            _ => return Ok(None),
        };
        Ok(Some(action))
    }

    pub(in crate::setup) fn run(self, path: PathBuf) -> Result<()> {
        let path = setup_path(path.as_os_str())?;
        match self {
            Self::Wake(pin) => {
                let mut active = Active::open(path, pin)?;
                active.root.lock_wait().map_err(|_| STORAGE)?;
                active.check_current()?;
                active.wake()?;
                output(&[lifecycle::START_READY])
            }
            Self::Writer(pin) => Active::open(path, pin)?.run_writer(),
            Self::Create(settings) => owner::create(path, settings),
            Self::Recovery => {
                let directory = PrivateDirectory::open(path).map_err(|_| STORAGE)?;
                let vault = Vault::read_encrypted(&directory, password_input()?.as_bytes())?;
                vault.recovery_copy()
            }
            Self::Words | Self::Activate(_) => {
                let (root, owner) = lock_owner(path)?;
                let vault = Vault::read(&root, &owner, password_input()?.as_bytes())?;
                if let Self::Activate(consent) = self {
                    output(activate(root, &owner, &vault, consent)?)
                } else {
                    owner::reveal_words(&vault)
                }
            }
            Self::Verify => {
                let (root, owner) = lock_owner(path)?;
                let input = local_client::read_account_stdin().map_err(|_| PRIVATE_INPUT)?;
                let [phrase, words, passphrase] = input.fields();
                let vault = Vault::read(&root, &owner, phrase)?;
                owner::verify(&owner, &vault, words, passphrase)?;
                output(b"Offline recovery verified.\n")
            }
            action => {
                let mut active = Active::load(path)?;
                active.root.lock()?;
                let owner = owner_directory(&active.root, false)?;
                let vault = Vault::read(&active.root, &owner, password_input()?.as_bytes())?;
                if vault.config.encode() != active.config.encode() {
                    return Err(DENIED);
                }
                if let Self::Upgrade { from, to } = action {
                    active.upgrade(from, to)?;
                    return output(b"Local executable upgrade approved.\n");
                }
                active.check_current()?;
                match action {
                    Self::Stop => active.stop(),
                    Self::Revoke => active.revoke(),
                    Self::Payment(id) => {
                        active.wake()?;
                        payment::show(&active.layout, id)
                    }
                    Self::Decide(decision, id, preview, key) => {
                        active.wake()?;
                        payment::decide(&active.layout, decision, id, preview, key)
                    }
                    _ => unreachable!(),
                }
            }
        }
    }
}

fn digest(flags: &mut Flags, flag: &str) -> Result<[u8; 32]> {
    flags
        .required(flag)?
        .to_str()
        .and_then(|value| unhex(value).ok())
        .filter(|digest| *digest != [0; 32])
        .ok_or(USAGE)
}

pub(in crate::setup) fn is_enrollment(path: &Path) -> bool {
    fs::symlink_metadata(path.join(ACTIVE)).is_ok()
        || fs::symlink_metadata(path.join("o").join(VAULT)).is_ok()
}

pub(in crate::setup) fn is_writer(root: &PrivateDirectory) -> Result<bool> {
    root.present(WRITER_MARKER).map_err(|_| STORAGE)
}

fn lock_owner(path: PathBuf) -> Result<(PrivateDirectory, PrivateDirectory)> {
    let mut root = PrivateDirectory::open(path).map_err(|_| STORAGE)?;
    root.lock()?;
    let owner = owner_directory(&root, false)?;
    Ok((root, owner))
}

#[cfg(test)]
#[path = "local/tests.rs"]
mod tests;

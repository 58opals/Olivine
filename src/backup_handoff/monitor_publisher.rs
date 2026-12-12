//! Opt-in publication of committed wallet observations from the issuer.

use super::{
    Result, Unavailable,
    code_check::{MonitorStage, MonitorUpdateSender},
};
use crate::{
    contextual::{Clock, Profile},
    hash::sha256,
    wallet::{
        Wallet,
        monitor::{Client, ReviewPreference},
    },
    wallet_disk::{
        PrivateStateFile, publish_private_new, read_private_bounded, read_private_fixed,
    },
};
use std::{
    io::ErrorKind,
    path::{Path, PathBuf},
    sync::Arc,
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const REGISTRATION: &str = "monitor-delivery";
const ORIGINAL_OFFER: &str = "monitor-delivery.offer";
const REVIEW: &str = "monitor-review";
const MAX_PATH: usize = 4096;
const REGISTRATION_PREFIX: usize = 169;
const CHECK_INTERVAL: Duration = Duration::from_secs(2);

#[cfg(target_os = "macos")]
type LocalPublication = Box<dyn FnMut(&Wallet, Clock) + Send>;

struct Registration {
    pairing: PathBuf,
    client: Client,
    connection: [u8; 32],
    offer_digest: [u8; 32],
}

impl Registration {
    fn load(directory: &Path) -> Result<Self> {
        let bytes = read_private_bounded(directory, REGISTRATION, REGISTRATION_PREFIX + MAX_PATH)
            .map_err(|_| Unavailable)?;
        let (fields, path) = bytes
            .split_first_chunk::<REGISTRATION_PREFIX>()
            .ok_or(Unavailable)?;
        if fields[0] != 1 {
            return Err(Unavailable);
        }
        let pairing = PathBuf::from(std::str::from_utf8(path).map_err(|_| Unavailable)?);
        if !pairing.is_absolute() {
            return Err(Unavailable);
        }
        Ok(Self {
            pairing,
            client: Client {
                wallet_id: fields[1..17].try_into().unwrap(),
                account_id: fields[17..33].try_into().unwrap(),
                generation: fields[33..49].try_into().unwrap(),
                principal: fields[49..65].try_into().unwrap(),
                credential_generation: u64::from_be_bytes(fields[65..73].try_into().unwrap()),
                enrollment_key: fields[73..105].try_into().unwrap(),
            },
            connection: fields[105..137].try_into().unwrap(),
            offer_digest: fields[137..169].try_into().unwrap(),
        })
    }

    fn encode(&self) -> Result<Vec<u8>> {
        let path = self.pairing.to_str().ok_or(Unavailable)?;
        if path.len() > MAX_PATH {
            return Err(Unavailable);
        }
        let mut bytes = vec![1];
        bytes.extend(self.client.wallet_id);
        bytes.extend(self.client.account_id);
        bytes.extend(self.client.generation);
        bytes.extend(self.client.principal);
        bytes.extend(self.client.credential_generation.to_be_bytes());
        bytes.extend(self.client.enrollment_key);
        bytes.extend(self.connection);
        bytes.extend(self.offer_digest);
        bytes.extend(path.as_bytes());
        Ok(bytes)
    }

    fn sender(&self, directory: &Path) -> Result<MonitorUpdateSender> {
        let sender = MonitorUpdateSender::open(&self.pairing, &directory.join(ORIGINAL_OFFER))?;
        if sha256(sender.offer().bytes()) != self.offer_digest {
            return Err(Unavailable);
        }
        Ok(sender)
    }
}

fn retain(directory: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    if publish_private_new(directory, name, bytes).is_err()
        && !read_private_bounded(directory, name, bytes.len())
            .is_ok_and(|existing| existing == bytes)
    {
        return Err(Unavailable);
    }
    Ok(())
}

pub(crate) fn enroll(
    directory: &Path,
    profile: Profile,
    pairing: &Path,
    original_offer: &Path,
    name: &str,
    client: Client,
    connection: [u8; 32],
) -> Result<()> {
    let pairing = pairing.canonicalize().map_err(|_| Unavailable)?;
    let sender = MonitorUpdateSender::open(&pairing, original_offer)?;
    let offer = sender.offer();
    if offer.profile != profile
        || offer.client.as_deref() != Some(name)
        || (
            offer.wallet_id,
            offer.account_id,
            offer.generation,
            offer.principal()?,
        ) != (
            client.wallet_id,
            client.account_id,
            client.generation,
            client.principal,
        )
    {
        return Err(Unavailable);
    }
    let registration = Registration {
        pairing,
        client,
        connection,
        offer_digest: sha256(offer.bytes()),
    };
    let bytes = registration.encode()?;
    retain(directory, ORIGINAL_OFFER, offer.bytes())?;
    retain(directory, REGISTRATION, &bytes)
}

pub(crate) fn set_review(
    directory: &Path,
    connection: [u8; 32],
    preference: Option<ReviewPreference>,
) -> Result<()> {
    if Registration::load(directory)?.connection != connection {
        return Err(Unavailable);
    }
    PrivateStateFile::open(&directory.join(REVIEW))
        .and_then(|mut file| file.publish(&[preference.map_or(0, |mode| mode as u8)]))
        .map_err(|_| Unavailable)
}

fn review(directory: &Path, initial: Option<ReviewPreference>) -> Result<Option<ReviewPreference>> {
    match read_private_fixed::<1>(directory, REVIEW) {
        Ok([0]) => Ok(None),
        Ok([mode]) => ReviewPreference::from_byte(mode)
            .map(Some)
            .ok_or(Unavailable),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(initial),
        Err(_) => Err(Unavailable),
    }
}

pub(crate) struct Publisher {
    directory: PathBuf,
    #[cfg(target_os = "macos")]
    local: Option<LocalPublication>,
    enrollment: Option<(Registration, Arc<MonitorUpdateSender>)>,
    worker: Option<JoinHandle<()>>,
    next_check: Instant,
    finish_by: Option<Instant>,
}

impl Publisher {
    pub(crate) fn new(directory: PathBuf) -> Self {
        Self {
            directory,
            #[cfg(target_os = "macos")]
            local: None,
            enrollment: None,
            worker: None,
            next_check: Instant::now(),
            finish_by: None,
        }
    }

    pub(crate) fn due(&self) -> bool {
        Instant::now() >= self.next_check
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn set_local(&mut self, publish: impl FnMut(&Wallet, Clock) + Send + 'static) {
        self.local = Some(Box::new(publish));
    }

    pub(crate) fn ready_to_exit(&self) -> bool {
        self.finish_by.is_none_or(|deadline| {
            Instant::now() >= deadline
                || self
                    .worker
                    .as_ref()
                    .is_none_or(|worker| worker.is_finished())
        })
    }

    /// Wallet state is read only on its owning authority. HTTPS is isolated
    /// from wallet effects, and its acknowledgment changes only the outbox.
    pub(crate) fn poll(&mut self, wallet: &Wallet, clock: Clock, after_revocation: bool) {
        self.next_check = Instant::now() + CHECK_INTERVAL;
        #[cfg(target_os = "macos")]
        if let Some(publish) = &mut self.local {
            publish(wallet, clock);
            return;
        }
        let sending = self
            .worker
            .as_ref()
            .is_some_and(|worker| !worker.is_finished());
        if sending && !after_revocation {
            return;
        }
        if !sending {
            self.worker = None;
        }

        if self.enrollment.is_none()
            && let Ok(registration) = Registration::load(&self.directory)
            && let Ok(sender) = registration.sender(&self.directory)
        {
            self.enrollment = Some((registration, Arc::new(sender)));
        }
        let Some((registration, sender)) = &self.enrollment else {
            return;
        };

        if after_revocation || !sender.has_pending() {
            self.stage(wallet, clock, registration, sender, !after_revocation);
        }
        if sender.has_pending() {
            if self
                .worker
                .as_ref()
                .is_none_or(|worker| worker.is_finished())
            {
                let sender = Arc::clone(sender);
                self.worker = thread::Builder::new()
                    .name("monitor-delivery".into())
                    .spawn(move || {
                        if matches!(sender.drain_one(), Ok(true)) {
                            let _ = sender.drain_one();
                        }
                    })
                    .ok();
            }
            // Socket-free owner revocation can immediately close its temporary
            // authority. Give its report a bounded chance to finish on exit.
            if after_revocation {
                self.finish_by = Some(Instant::now() + CHECK_INTERVAL);
            }
        }
    }

    fn stage(
        &self,
        wallet: &Wallet,
        clock: Clock,
        registration: &Registration,
        sender: &MonitorUpdateSender,
        include_payment: bool,
    ) {
        let Ok((permissions, payment)) =
            wallet.monitor_observations(&registration.client, clock, include_payment, |id, _| {
                sender.payment_seen(id)
            })
        else {
            return;
        };

        if let Some(mut permissions) = permissions {
            let initial = sender.offer().permissions.and_then(|report| report.review);
            permissions.review = review(&self.directory, initial).ok().flatten();
            if !include_payment {
                let _ = sender.note_revocation(permissions);
                return;
            }
            if !matches!(
                sender.stage_permissions(permissions),
                Ok(MonitorStage::AlreadyObserved)
            ) {
                return;
            }
        }
        if let Some((id, payment)) = payment {
            let _ = sender.stage_receipt(id, &payment);
        }
    }
}

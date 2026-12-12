//! Selected writer authentication, startup, and registration connections.

use super::{
    BAD_RECORD, CLIENT, DENIED, STORAGE, read,
    records::{Build, Configuration, Version, bind_directory, executable, image_digest, mac, part},
    sha256, take,
};
use crate::{
    local_protocol::{Command, UnlockMaterial, mcp},
    setup::{
        Layout, Owner, PrivateDirectory, Result, authority_config, connection, first_run,
        lifecycle, output, shutdown,
    },
    wallet::{LocalReceive, Secret, Wallet},
    wallet_state::hex,
};
use std::{
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

pub(super) const WRITER: &str = "r";
pub(super) const WRITER_MARKER: &str = "local-writer";
pub(super) const UNLOCK: &str = "writer-unlock";
pub(super) const ACTIVE: &str = "local-enrollment";
pub(super) const BUILD: &str = "local-build";
const MAX_BUILD: usize = 112;
const MAX_RECORD: usize = 512;
const REGISTERED: &str = "host-registration";
#[cfg(target_os = "macos")]
const MONITORED: &str = "monitor-installed";

pub(super) fn saved_secret(directory: &PrivateDirectory, name: &str) -> Result<Secret<32>> {
    directory
        .read(name)
        .map_err(|_| STORAGE)?
        .filter(|key| *key != [0; 32])
        .map(Secret::from_bytes)
        .ok_or(STORAGE)
}

pub(super) fn writer_marker(config: &Configuration) -> [u8; 32] {
    sha256(&config.encode())
}

pub(super) fn writer_layout(root: &PrivateDirectory, config: &Configuration) -> Result<Layout> {
    let layout = Layout::open_with_local_writer(root.child(WRITER))?;
    layout.check_existing()?;
    if layout.profile != config.profile
        || layout.root.owner() != root.owner()
        || layout.root.read(WRITER_MARKER).map_err(|_| STORAGE)? != Some(writer_marker(config))
    {
        return Err(DENIED);
    }
    Ok(layout)
}

pub(super) fn check_wallet_marker(wallet: &PrivateDirectory, config: &Configuration) -> Result<()> {
    if wallet
        .read(crate::runtime::LOCAL_MARKER)
        .map_err(|_| STORAGE)?
        != Some(writer_marker(config))
    {
        return Err(DENIED);
    }
    Ok(())
}

fn image_identity(path: &Path) -> Result<[u64; 5]> {
    let metadata = fs::symlink_metadata(path).map_err(|_| DENIED)?;
    if !metadata.is_file() {
        return Err(DENIED);
    }
    Ok([
        metadata.dev(),
        metadata.ino(),
        metadata.len(),
        metadata.mtime().cast_unsigned(),
        metadata.mtime_nsec().cast_unsigned(),
    ])
}

pub(super) struct Active {
    pub(super) root: PrivateDirectory,
    pub(super) config: Configuration,
    pub(super) layout: Layout,
    binding: connection::Binding,
    reserved: LocalReceive,
    recovery_proof: Option<[u8; 32]>,
    pub(super) pin: [u8; 32],
    record: Vec<u8>,
}

struct Completion {
    config: Configuration,
    writer_directory: [u8; 32],
    wallet_directory: [u8; 32],
    binding: connection::Binding,
    reserved: LocalReceive,
    recovery_proof: Option<[u8; 32]>,
    record: Vec<u8>,
}

impl Completion {
    fn read(root: &PrivateDirectory) -> Result<Self> {
        let record = read(root, ACTIVE, MAX_RECORD)?.ok_or(DENIED)?;
        let mut bytes = record.as_slice();
        let config = Configuration::decode(part(&mut bytes)?)?;
        config.check_location(root)?;
        let writer_directory = *take(&mut bytes)?;
        let wallet_directory = *take(&mut bytes)?;
        let id = *take(&mut bytes)?;
        let generation = u64::from_le_bytes(*take(&mut bytes)?);
        let reserved = LocalReceive {
            operation: *take(&mut bytes)?,
            request: *take(&mut bytes)?,
            hash: *take(&mut bytes)?,
        };
        let recovery_proof = if config.public_mainnet() {
            Some(*take(&mut bytes)?)
        } else {
            None
        };
        let tag = *take::<32>(&mut bytes)?;
        if id == [0; 16]
            || generation != 1
            || reserved.operation == [0; 16]
            || reserved.request != config.first_receive_request()
            || recovery_proof == Some([0; 32])
            || tag == [0; 32]
            || !bytes.is_empty()
        {
            return Err(BAD_RECORD);
        }
        Ok(Self {
            config,
            writer_directory,
            wallet_directory,
            binding: connection::Binding { id, generation },
            reserved,
            recovery_proof,
            record,
        })
    }
}

pub(super) fn recovery_fingerprint(owner: &PrivateDirectory) -> Result<[u8; 32]> {
    let proof = owner
        .read::<32>(super::owner::PROOF)
        .map_err(|_| STORAGE)?
        .ok_or(DENIED)?;
    let consent = owner
        .read::<32>(super::activation::CONSENT)
        .map_err(|_| STORAGE)?
        .ok_or(DENIED)?;
    let mut hash = crate::hash::Sha256::new();
    hash.update(b"olivine/local-funding/recovery/v1\0");
    hash.update(&proof);
    hash.update(&consent);
    Ok(hash.finalize())
}

fn verify_completion(record: &[u8], unlock: &Secret<32>) -> Result<()> {
    let (body, tag) = record.split_at(record.len() - 32);
    if mac(unlock.as_bytes(), b"owner-complete", body) != tag {
        return Err(DENIED);
    }
    Ok(())
}

fn registration_tag(unlock: &Secret<32>, pin: &[u8; 32]) -> [u8; 32] {
    mac(unlock.as_bytes(), b"host-registration", pin)
}

#[cfg(target_os = "macos")]
fn monitor_client(
    config: &Configuration,
    binding: connection::Binding,
) -> crate::wallet::monitor::Client {
    let [wallet_id, generation, account_id] = config.ids;
    crate::wallet::monitor::Client {
        wallet_id,
        account_id,
        generation,
        principal: binding.id,
        credential_generation: binding.generation,
        enrollment_key: config.request,
    }
}

#[cfg(target_os = "macos")]
fn monitor_signing(unlock: &Secret<32>, pin: &[u8; 32]) -> Secret<32> {
    Secret::from_bytes(mac(unlock.as_bytes(), b"monitor-signing", pin))
}

#[cfg(target_os = "macos")]
pub(super) fn check_monitor_without_writer(
    root: &PrivateDirectory,
    owner: &PrivateDirectory,
    vault: &super::Vault,
    offer: &crate::backup_handoff::monitor::Offer,
) -> Result<()> {
    let completion = Completion::read(root)?;
    if completion.config.encode() != vault.config.encode()
        || completion.reserved.operation != offer.operation_id
        || completion.reserved.hash != offer.address_hash
        || offer.client.as_deref() != Some(CLIENT)
        || offer
            .permissions
            .is_none_or(|report| report.policy != completion.config.policy)
    {
        return Err(DENIED);
    }
    if let Some(expected) = completion.recovery_proof
        && recovery_fingerprint(owner)? != expected
    {
        return Err(DENIED);
    }
    let unlock = super::activation::retained_writer_unlock(
        owner,
        vault,
        completion.writer_directory,
        completion.wallet_directory,
    )?;
    verify_completion(&completion.record, &unlock)?;
    let pin = sha256(&completion.record);
    let signer =
        crate::backup_handoff::monitor::LocalMonitorSigner::new(monitor_signing(&unlock, &pin))
            .map_err(|_| DENIED)?;
    if root.read(REGISTERED).map_err(|_| STORAGE)? != Some(registration_tag(&unlock, &pin))
        || !signer.matches(
            offer,
            &monitor_client(&completion.config, completion.binding),
        )
        || root.present(WRITER).map_err(|_| STORAGE)?
    {
        return Err(DENIED);
    }
    Ok(())
}

impl Active {
    pub(super) fn open(path: PathBuf, expected: [u8; 32]) -> Result<Self> {
        let active = Self::load(path)?;
        if expected != active.pin {
            return Err(DENIED);
        }
        active.require_registration()?;
        Ok(active)
    }

    pub(super) fn load(path: PathBuf) -> Result<Self> {
        let root = PrivateDirectory::open(path).map_err(|_| STORAGE)?;
        let Completion {
            config,
            writer_directory,
            wallet_directory,
            binding,
            reserved,
            recovery_proof,
            record,
        } = Completion::read(&root)?;
        let layout = writer_layout(&root, &config)?;
        let wallet = PrivateDirectory::open(layout.wallet()).map_err(|_| STORAGE)?;
        check_wallet_marker(&wallet, &config)?;
        if writer_directory != bind_directory(&layout.root)?
            || wallet_directory != bind_directory(&wallet)?
        {
            return Err(DENIED);
        }
        let pin = sha256(&record);
        Ok(Self {
            root,
            config,
            layout,
            binding,
            reserved,
            recovery_proof,
            pin,
            record,
        })
    }

    fn unlock(&self) -> Result<Secret<32>> {
        let unlock = saved_secret(&self.layout.root, UNLOCK)?;
        verify_completion(&self.record, &unlock)?;
        if let Some(expected) = self.recovery_proof
            && recovery_fingerprint(&super::owner_directory(&self.root, false)?)? != expected
        {
            return Err(DENIED);
        }
        Ok(unlock)
    }

    #[cfg(target_os = "macos")]
    pub(super) fn funding_journal(&self) -> Result<super::qualification::Journal> {
        if !self.config.public_mainnet() {
            return Err(DENIED);
        }
        let unlock = self.unlock()?;
        self.require_registration()?;
        let directory =
            PrivateDirectory::open_or_create(self.root.child("funding")).map_err(|_| STORAGE)?;
        if directory.owner() != self.root.owner() {
            return Err(DENIED);
        }
        Ok(super::qualification::Journal::new(
            directory.path().to_owned(),
            &unlock,
            self.pin,
        ))
    }

    #[cfg(target_os = "macos")]
    pub(super) fn reserved_receive(&self) -> LocalReceive {
        self.reserved
    }

    #[cfg(target_os = "macos")]
    pub(super) fn matches_funding_monitor(
        &self,
        offer: &crate::backup_handoff::monitor::Offer,
    ) -> bool {
        use crate::{backup_handoff::monitor::LocalMonitorSigner, wallet::monitor::GrantStatus};

        self.config.public_mainnet()
            && offer.is_local()
            && offer.profile == self.config.profile
            && offer.birth.is_some()
            && offer.operation_id == self.reserved.operation
            && offer.child_index == 0
            && offer.address_hash == self.reserved.hash
            && offer.client.as_deref() == Some(CLIENT)
            && offer.permissions.is_some_and(|report| {
                report.policy == self.config.policy
                    && report.status == GrantStatus::Active
                    && report.capabilities == connection::Scope::Payments.capabilities()
            })
            && self
                .unlock()
                .and_then(|unlock| {
                    LocalMonitorSigner::new(monitor_signing(&unlock, &self.pin)).map_err(|_| DENIED)
                })
                .is_ok_and(|signer| {
                    signer.matches(offer, &monitor_client(&self.config, self.binding))
                })
    }

    fn registration_tag(&self) -> Result<[u8; 32]> {
        Ok(registration_tag(&self.unlock()?, &self.pin))
    }

    fn require_registration(&self) -> Result<()> {
        if self.config.hosted
            && self.root.read(REGISTERED).map_err(|_| STORAGE)? != Some(self.registration_tag()?)
        {
            return Err("Finish registering this local wallet in the app.");
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    pub(super) fn record_registration(&self) -> Result<()> {
        if !self.config.hosted {
            return Err(DENIED);
        }
        super::retain(&self.root, REGISTERED, &self.registration_tag()?)
    }

    #[cfg(target_os = "macos")]
    pub(super) fn registration_ready(&self) -> Result<bool> {
        match self.root.read(REGISTERED).map_err(|_| STORAGE)? {
            None => Ok(false),
            Some(tag) if tag == self.registration_tag()? => Ok(true),
            Some(_) => Err(DENIED),
        }
    }

    #[cfg(target_os = "macos")]
    pub(super) fn monitor_installed(&self) -> Result<bool> {
        let Some(tag) = self.root.read(MONITORED).map_err(|_| STORAGE)? else {
            return Ok(false);
        };
        if tag != mac(self.unlock()?.as_bytes(), b"monitor-installed", &self.pin) {
            return Err(DENIED);
        }
        Ok(true)
    }

    #[cfg(target_os = "macos")]
    pub(super) fn install_monitor(&self, catalog: &PrivateDirectory) -> Result<()> {
        self.require_registration()?;
        if self.monitor_installed()? {
            return Ok(());
        }
        let offer = self.monitor_offer()?;
        if offer
            .permissions
            .is_none_or(|report| report.status != crate::wallet::monitor::GrantStatus::Active)
        {
            return Err(DENIED);
        }
        crate::setup::everyday::install_local_monitor(catalog, offer)?;
        super::retain(
            &self.root,
            MONITORED,
            &mac(self.unlock()?.as_bytes(), b"monitor-installed", &self.pin),
        )
    }

    #[cfg(target_os = "macos")]
    pub(super) fn monitor_offer(&self) -> Result<crate::backup_handoff::monitor::Offer> {
        use crate::{
            backup_handoff::monitor::local_offer,
            wallet::{monitor::GrantStatus, system_clock},
            wallet_scan::RECOVERY_BRANCH_LIMIT,
        };

        self.require_registration()?;
        let unlock = self.unlock()?;
        let account = Wallet::monitor_account(
            &self.layout.wallet(),
            self.config.profile,
            unlock.as_bytes(),
            self.reserved.operation,
            (RECOVERY_BRANCH_LIMIT, RECOVERY_BRANCH_LIMIT),
            Some(monitor_client(&self.config, self.binding)),
            system_clock(),
        )
        .map_err(|_| DENIED)?;
        if [account.wallet_id, account.generation, account.account_id] != self.config.ids
            || account.birth.is_some() != self.config.public_mainnet()
            || account.child_index != 0
            || account.address_hash != self.reserved.hash
            || !self
                .config
                .matches_account(account.path.clone(), account.key)
            || account.permissions.is_none_or(|report| {
                report.policy != self.config.policy
                    || (report.status == GrantStatus::Active
                        && report.capabilities != connection::Scope::Payments.capabilities())
            })
        {
            return Err(DENIED);
        }
        // The watch-only record is verifiable without the writer or owner vault.
        // Its signing key is scoped to the authenticated enrollment and this role.
        local_offer(
            monitor_signing(&unlock, &self.pin),
            self.config.profile,
            CLIENT,
            &account,
            self.binding.generation,
        )
        .map_err(|_| DENIED)
    }

    #[cfg(target_os = "macos")]
    fn monitor_publisher(
        &self,
        unlock: &Secret<32>,
    ) -> Result<impl FnMut(&Wallet, crate::contextual::Clock) + Send + use<>> {
        let catalog = self.root.path().parent().ok_or(STORAGE)?;
        let key = crate::backup_handoff::monitor::LocalMonitorSigner::new(monitor_signing(
            unlock, &self.pin,
        ))
        .map_err(|_| DENIED)?;
        Ok(crate::setup::everyday::local_monitor_publisher(
            catalog.to_owned(),
            self.config.profile,
            monitor_client(&self.config, self.binding),
            self.reserved,
            key,
        ))
    }

    fn read_build(&self) -> Result<Vec<u8>> {
        read(&self.layout.root, BUILD, MAX_BUILD)?.ok_or(DENIED)
    }

    fn selected_build(&self, record: &[u8], key: &[u8; 32]) -> Result<Build> {
        let build = Build::decode(record)?;
        if build.version < self.config.version
            || (build.version == self.config.version
                && (build.digest != self.config.executable || build.predecessor.is_some()))
            || build.record(key, &self.pin) != record
        {
            return Err(DENIED);
        }
        Ok(build)
    }

    pub(super) fn check_current(&self) -> Result<()> {
        let current = Self::load(self.root.path().to_owned())?;
        if self.pin != current.pin || current.read_build()? != self.read_build()? {
            return Err(DENIED);
        }
        let build = self.selected_build(&self.read_build()?, self.unlock()?.as_bytes())?;
        if build.version != Version::current()? || build.digest != image_digest()? {
            return Err(DENIED);
        }
        Ok(())
    }

    fn owner(&self) -> Result<Owner<'_>> {
        self.owner_for_version(env!("CARGO_PKG_VERSION"))
    }

    fn owner_for_version(&self, version: &str) -> Result<Owner<'_>> {
        let owner = Owner::unlocked(&self.layout, self.layout.status()?)?;
        if [
            owner.wallet_id,
            owner.recovery_generation,
            owner.recovery()?.account_id,
        ] != self.config.ids
            || owner.account(self.config.ids[2])?.policy != self.config.policy
            || owner
                .call(Command::GetRuntimeVersion)?
                .runtime_version()
                .ok()
                != Some(version)
        {
            return Err(DENIED);
        }
        Ok(owner)
    }

    pub(super) fn wake(&self) -> Result<()> {
        self.require_registration()?;
        self.config.check_time()?;
        if self.layout.require_idle_writers().is_ok() {
            if !self.layout.endpoints_absent() {
                Wallet::recover_local_endpoints(&self.layout.wallet(), self.config.profile)
                    .map_err(|_| DENIED)?;
            }
            lifecycle::local_writer(self.root.path(), self.pin)?;
        }
        let owner = self.owner()?;
        if owner
            .call(Command::GetClockStatus)?
            .into_clock_accepted()
            .ok()
            != Some(true)
        {
            return Err(
                "The local writer could not accept the clock. Check system time before reconnecting.",
            );
        }
        self.require_active_grant(&owner)
    }

    fn require_active_grant(&self, owner: &Owner<'_>) -> Result<()> {
        let grant = self.binding.grant(owner)?;
        if grant.status != crate::local_protocol::SetupGrantStatus::Active
            || grant.capabilities.len() != 5
            || !["read", "receive", "prepare", "submit", "cancel"]
                .iter()
                .all(|name| grant.capabilities.iter().any(|enabled| enabled == name))
        {
            return Err(DENIED);
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    pub(super) fn check_hosted_grant(&self) -> Result<()> {
        self.config.check_time()?;
        let unlock = self.unlock()?;
        if self.layout.require_idle_writers().is_err() {
            let selected = self.selected_build(&self.read_build()?, unlock.as_bytes())?;
            return self.require_active_grant(&self.owner_for_version(&selected.version.name())?);
        }
        let client = self.layout.client(CLIENT, false)?.ok_or(DENIED)?;
        let credential = saved_secret(&client, connection::KEY)?;
        let wallet =
            Wallet::open(&self.layout.wallet(), self.config.profile).map_err(|_| DENIED)?;
        wallet
            .check_locked_local_grant(
                unlock.as_bytes(),
                self.config.enrollment(),
                self.binding.id,
                self.binding.generation,
                &credential,
                (self.config.ids, self.config.policy),
            )
            .map_err(|_| DENIED)
    }

    #[cfg(target_os = "macos")]
    pub(super) fn funding_at(
        &self,
        point: crate::wallet_scan::ChainPoint,
    ) -> Result<Option<String>> {
        use crate::{setup::receipt_client::ready_funding_address, wallet::ReadRequest};

        self.config.check_time()?;
        let client = self.layout.client(CLIENT, false)?.ok_or(DENIED)?;
        let credential = connection::credential_file(&client, self.binding)?;
        let [wallet, _, account] = self.config.ids;
        let funding = connection::read_local(
            &self.layout,
            self.config.ids,
            &credential,
            ReadRequest::FirstFundingAddress {
                wallet_id: wallet,
                account_id: account,
            },
            &|| self.check_current().is_ok(),
        )?
        .into_data()
        .map_err(|_| DENIED)?;
        ready_funding_address(&funding, self.reserved, point)
    }

    pub(super) fn run_writer(&self) -> Result<()> {
        if self.config.public_mainnet() && !cfg!(target_os = "macos") {
            return Err(DENIED);
        }
        self.check_current()?;
        self.config.check_time()?;
        let unlock = self.unlock()?;
        let material = UnlockMaterial::from_raw(unlock.as_bytes().to_vec()).map_err(|_| DENIED)?;
        let client = self.layout.client(CLIENT, false)?.ok_or(DENIED)?;
        let credential = saved_secret(&client, connection::KEY)?;
        let config = authority_config(&self.layout, self.config.peer)?;
        #[cfg(target_os = "macos")]
        let mut qualification = self
            .config
            .public_mainnet()
            .then(|| super::qualification::Writer::new(self.funding_journal()?))
            .transpose()?;
        #[cfg(target_os = "macos")]
        let disclosure = qualification
            .as_ref()
            .map(super::qualification::Writer::disclosure);
        let runtime = crate::runtime::Runtime::open_local(config, &material, |wallet| {
            let verified = self.config.check_wallet(wallet).is_ok()
                && wallet
                    .check_local_grant(
                        self.config.enrollment(),
                        self.binding.id,
                        self.binding.generation,
                        &credential,
                    )
                    .is_ok()
                && wallet
                    .configure_local_receive(self.reserved, self.binding.id)
                    .is_ok();
            #[cfg(target_os = "macos")]
            if verified && self.config.hosted {
                let Some(catalog) = self.root.path().parent() else {
                    return false;
                };
                let not_retired = crate::setup::everyday::local_receive_gate(
                    catalog.to_owned(),
                    self.config.profile,
                    self.config.ids,
                    self.reserved.operation,
                    self.binding.id,
                );
                wallet.set_receive_publication(not_retired);
                if let Some(disclosure) = disclosure {
                    wallet.require_local_funding(move |point| disclosure.allows(point));
                }
            }
            verified
        })
        .map_err(|_| DENIED)?;
        #[cfg(target_os = "macos")]
        let runtime = if self.config.hosted {
            runtime.with_local_monitor(self.monitor_publisher(&unlock)?)
        } else {
            runtime
        };
        #[cfg(target_os = "macos")]
        let runtime = if let Some(mut qualification) = qualification.take() {
            let enrollment = self.config.enrollment();
            let binding = self.binding;
            let root = self.root.path().to_owned();
            let proof = self.recovery_proof.ok_or(DENIED)?;
            runtime.with_local_mainnet_route(
                crate::setup::peer_discovery::select_local_route,
                move |wallet, observation| {
                    let verified = observation.filter(|_| {
                        wallet
                            .check_local_grant(
                                enrollment,
                                binding.id,
                                binding.generation,
                                &credential,
                            )
                            .is_ok()
                            && PrivateDirectory::open(root.clone())
                                .ok()
                                .and_then(|root| super::owner_directory(&root, false).ok())
                                .and_then(|owner| recovery_fingerprint(&owner).ok())
                                == Some(proof)
                    });
                    qualification.observe(verified);
                },
            )
        } else {
            runtime
        };
        output(&[lifecycle::START_READY])?;
        runtime.run().map_err(|_| DENIED)
    }

    pub(super) fn stop(&self) -> Result<()> {
        if self.layout.require_idle_writers().is_ok() {
            return Ok(());
        }
        self.owner()?;
        shutdown(&self.layout)
    }

    pub(super) fn revoke(&self) -> Result<()> {
        self.revoke_grant()?;
        output(b"Local grant revoked.\n")
    }

    pub(super) fn revoke_grant(&self) -> Result<()> {
        let request = crate::wallet::Revocation {
            wallet_id: self.config.ids[0],
            request_key: self.config.request,
            integration_id: self.binding.id,
        };
        if self.layout.require_idle_writers().is_ok() {
            let unlock = self.unlock()?;
            let mut wallet =
                Wallet::open(&self.layout.wallet(), self.config.profile).map_err(|_| DENIED)?;
            wallet.unlock(unlock.as_bytes()).map_err(|_| DENIED)?;
            self.config.check_wallet(&wallet)?;
            let session = wallet.local_owner_session().map_err(|_| DENIED)?;
            wallet
                .revoke_integration(&session, request, None)
                .map_err(|_| DENIED)?;
            #[cfg(target_os = "macos")]
            if self.config.hosted
                && let Ok(mut publish) = self.monitor_publisher(&unlock)
            {
                publish(&wallet, crate::wallet::system_clock());
            }
        } else {
            let reply = self.owner()?.call(Command::RevokeIntegration(request))?;
            if reply.into_acknowledged().map_err(|_| DENIED)?.target_id != self.binding.id {
                return Err(DENIED);
            }
        }
        Ok(())
    }

    pub(super) fn upgrade(&self, from: [u8; 32], to: [u8; 32]) -> Result<()> {
        let unlock = self.unlock()?;
        if to != image_digest()? {
            return Err(DENIED);
        }
        let updated = Build {
            version: Version::current()?,
            digest: to,
            predecessor: Some(from),
        };
        let previous = self.selected_build(&self.read_build()?, unlock.as_bytes())?;
        let Some(updated) = updated.replacement(previous)? else {
            return self.layout.root.sync().map_err(|_| STORAGE);
        };
        let _idle = self.layout.hold_idle_writers()?;
        self.layout
            .root
            .replace(BUILD, &updated.record(unlock.as_bytes(), &self.pin))
            .map_err(|_| STORAGE)
    }

    #[cfg(target_os = "macos")]
    pub(super) fn update(&self) -> Result<Option<(Build, Build)>> {
        let selected = self.selected_build(&self.read_build()?, self.unlock()?.as_bytes())?;
        let version = Version::current()?;
        let digest = image_digest()?;
        if (version, digest) == (selected.version, selected.digest) {
            return Ok(None);
        }
        let offered = Build {
            version,
            digest,
            predecessor: Some(selected.digest),
        };
        Ok(offered.replacement(selected)?.map(|next| (selected, next)))
    }

    #[cfg(target_os = "macos")]
    pub(super) fn approve_hosted_update(&self, from: [u8; 32], to: [u8; 32]) -> Result<()> {
        if !self.config.hosted {
            return Err(DENIED);
        }
        if let Some((selected, offered)) = self.update()? {
            if selected.digest != from || offered.digest != to {
                return Err(DENIED);
            }
            if self.layout.require_idle_writers().is_err() {
                // Long paths are shortened only inside a dedicated process
                // with a checked working directory. This app session already
                // holds the checked catalog as its working directory.
                self.owner_for_version(&selected.version.name())?;
                shutdown(&self.layout)?;
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                while self.layout.require_idle_writers().is_err() {
                    if std::time::Instant::now() >= deadline {
                        return Err("The previous writer is still closing. Retry the upgrade.");
                    }
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
            }
        }
        self.upgrade(from, to)
    }

    pub(super) fn entry(&self) -> Result<connection::HostEntry> {
        let expected = hex(&self.pin);
        let directory = self.root.path().to_str().ok_or(STORAGE)?;
        Ok(connection::HostEntry {
            command: executable()?
                .into_os_string()
                .into_string()
                .map_err(|_| STORAGE)?,
            args: [
                "setup",
                "mcp",
                "--directory",
                directory,
                "--client",
                CLIENT,
                "--expected-connection",
                &expected,
            ]
            .map(str::to_owned)
            .to_vec(),
        })
    }
}

pub(in crate::setup) fn launcher(path: PathBuf, name: &str) -> Result<()> {
    let active = Active::load(path)?;
    if name != CLIENT {
        return Err(DENIED);
    }
    active.require_registration()?;
    first_run::emit(active.entry()?.into_value())
}

pub(in crate::setup) fn serve(path: PathBuf, name: &str, pin: Option<[u8; 32]>) -> Result<()> {
    let active = Active::open(path, pin.ok_or(DENIED)?)?;
    if name != CLIENT {
        return Err(DENIED);
    }
    #[cfg(target_os = "macos")]
    if active.config.hosted {
        active
            .root
            .use_as_working_directory()
            .map_err(|_| STORAGE)?;
    }
    let executable = executable()?;
    let identity = image_identity(&executable)?;
    lifecycle::wake_local(active.root.path(), active.pin)?;
    let expected_build = active.read_build()?;
    let root = active.root.path().to_owned();
    let wake_root = root.clone();
    let pin = active.pin;
    connection::serve_local_mcp(
        &active.layout,
        CLIENT,
        active.config.ids,
        active.binding,
        mcp::LocalConnection {
            scope: pin,
            check: Box::new(move || {
                image_identity(&executable) == Ok(identity)
                    && Active::open(root.clone(), pin)
                        .and_then(|active| active.read_build())
                        .is_ok_and(|record| record == expected_build)
            }),
            wake: Box::new(move || lifecycle::wake_local(&wake_root, pin).is_ok()),
        },
    )
}

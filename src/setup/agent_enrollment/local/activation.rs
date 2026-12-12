//! Resumable initialization and publication of a delegated writer.

use super::{
    BAD_RECORD, CLIENT, DENIED, STORAGE, nonce, now,
    owner::{PROOF, UNVERIFIED, Vault},
    read,
    records::{Build, Version, append_part, bind_directory, image_digest, mac},
    retain, sha256, take,
    writer::{
        ACTIVE, Active, BUILD, UNLOCK, WRITER, WRITER_MARKER, check_wallet_marker, saved_secret,
        writer_layout, writer_marker,
    },
};
use crate::{
    setup::{Layout, PrivateDirectory, Result, connection},
    wallet::{LocalReceive, LocalWalletCreation, Secret, Wallet},
};
use std::{fs, io, os::unix::fs::MetadataExt};

pub(super) const CONSENT: &str = "delegation-consent";
const INITIAL_WALLET_LEAVES: &[&str] = &[
    "wallet.lock",
    "owner.bootstrap",
    "wallet.oliv",
    crate::runtime::LOCAL_MARKER,
];
const WRITER_RESERVATION: &str = "writer-reservation";
const RESERVED_WRITER_UNLOCK: &[u8] = b"reserved-writer-unlock";
const CONSENT_REQUIRED: &str = "Confirm that all clients with access to this registration can spend eligible current and future deposits. This delegates the full account balance to the trusted local login.";

fn retain_secret(directory: &PrivateDirectory, name: &str) -> Result<Secret<32>> {
    if !directory.present(name).map_err(|_| STORAGE)? {
        let key = Secret::from_bytes(nonce()?);
        retain(directory, name, key.as_bytes())?;
    }
    saved_secret(directory, name)
}

// One authenticated creation record precedes the first writer file. It
// commits each directory identity before that directory receives authority.
#[derive(Clone, Copy)]
pub(super) struct WriterReservation {
    created_at: u64,
    nonce: [u8; 32],
    writer: [u8; 32],
    wallet: [u8; 32],
}

impl WriterReservation {
    const SIZE: usize = 144;

    fn record(self, vault: &Vault) -> Vec<u8> {
        let mut bytes = b"OLIVWR1\0".to_vec();
        bytes.extend(self.created_at.to_le_bytes());
        bytes.extend(self.nonce);
        bytes.extend(self.writer);
        bytes.extend(self.wallet);
        let tag = vault.writer_reservation_tag(&bytes);
        bytes.extend(tag);
        bytes
    }

    fn read(owner: &PrivateDirectory, vault: &Vault) -> Result<Option<Self>> {
        let Some(record) = read(owner, WRITER_RESERVATION, Self::SIZE)? else {
            return Ok(None);
        };
        let mut bytes = record.strip_prefix(b"OLIVWR1\0").ok_or(BAD_RECORD)?;
        let reservation = Self {
            created_at: u64::from_le_bytes(*take(&mut bytes)?),
            nonce: *take(&mut bytes)?,
            writer: *take(&mut bytes)?,
            wallet: *take(&mut bytes)?,
        };
        if reservation.created_at == 0
            || reservation.created_at > now()?
            || reservation.nonce == [0; 32]
            || (reservation.writer == [0; 32] && reservation.wallet != [0; 32])
            || reservation.record(vault) != record
        {
            return Err(BAD_RECORD);
        }
        Ok(Some(reservation))
    }

    pub(super) fn start(owner: &PrivateDirectory, vault: &Vault) -> Result<Self> {
        let reservation = Self {
            created_at: now()?,
            nonce: nonce()?,
            writer: [0; 32],
            wallet: [0; 32],
        };
        retain(owner, WRITER_RESERVATION, &reservation.record(vault))?;
        Ok(reservation)
    }

    fn bind(
        &mut self,
        owner: &PrivateDirectory,
        vault: &Vault,
        root: &PrivateDirectory,
    ) -> Result<(PrivateDirectory, PrivateDirectory)> {
        let open = |parent: &PrivateDirectory, name, binding: [u8; 32]| {
            let path = parent.child(name);
            let directory = if binding == [0; 32] {
                match PrivateDirectory::create(path.clone()) {
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                        let directory = PrivateDirectory::open(path).map_err(|_| STORAGE)?;
                        check_creation_leaves(&directory, &[])?;
                        directory
                    }
                    result => result.map_err(|_| STORAGE)?,
                }
            } else {
                let directory = PrivateDirectory::open(path).map_err(|_| STORAGE)?;
                if bind_directory(&directory)? != binding {
                    return Err(DENIED);
                }
                directory
            };
            if directory.owner() != parent.owner() {
                return Err(DENIED);
            }
            Ok(directory)
        };
        let writer = open(root, WRITER, self.writer)?;
        if self.writer == [0; 32] {
            self.writer = bind_directory(&writer)?;
            owner
                .replace(WRITER_RESERVATION, &self.record(vault))
                .map_err(|_| STORAGE)?;
        }
        let wallet = open(&writer, "wallet", self.wallet)?;
        if self.wallet == [0; 32] {
            self.wallet = bind_directory(&wallet)?;
            owner
                .replace(WRITER_RESERVATION, &self.record(vault))
                .map_err(|_| STORAGE)?;
        }
        Ok((writer, wallet))
    }
}

#[cfg(target_os = "macos")]
pub(super) fn retained_writer_unlock(
    owner: &PrivateDirectory,
    vault: &Vault,
    writer: [u8; 32],
    wallet: [u8; 32],
) -> Result<Secret<32>> {
    let reservation = WriterReservation::read(owner, vault)?.ok_or(DENIED)?;
    if (reservation.writer, reservation.wallet) != (writer, wallet)
        || writer == [0; 32]
        || wallet == [0; 32]
        || owner.read(PROOF).map_err(|_| STORAGE)? != Some(vault.attestation(b"offline-recovery"))
        || owner.read(CONSENT).map_err(|_| STORAGE)?
            != Some(vault.attestation(b"full-local-delegation"))
    {
        return Err(DENIED);
    }
    Ok(vault.writer_material(RESERVED_WRITER_UNLOCK, &reservation.record(vault)))
}

// Empty files left by an interrupted ownership probe carry no authority.
// A nonempty temporary wallet publication requires explicit inspection.
fn check_creation_leaves(directory: &PrivateDirectory, allowed: &[&str]) -> Result<()> {
    directory.verify().map_err(|_| STORAGE)?;
    for entry in fs::read_dir(directory.path()).map_err(|_| STORAGE)? {
        let entry = entry.map_err(|_| STORAGE)?;
        let name = entry.file_name();
        if allowed.iter().any(|allowed| name == *allowed) {
            continue;
        }
        let meta = fs::symlink_metadata(entry.path()).map_err(|_| STORAGE)?;
        let empty_probe = name
            .to_str()
            .and_then(|name| name.strip_prefix(".wallet-tmp-"))
            .and_then(|suffix| suffix.split_once('-'))
            .is_some_and(|(pid, serial)| {
                pid.parse::<u32>().is_ok() && serial.parse::<u64>().is_ok()
            })
            && meta.is_file()
            && meta.len() == 0
            && meta.nlink() == 1
            && meta.uid() == directory.owner()
            && meta.mode() & 0o7777 == 0o600;
        if !empty_probe {
            return Err(
                "The reserved writer contains an unexpected file. Preserve the directory and inspect the enrollment.",
            );
        }
    }
    directory.verify().map_err(|_| STORAGE)
}

fn check_staged_writers(root: &PrivateDirectory) -> Result<()> {
    for entry in fs::read_dir(root.path()).map_err(|_| STORAGE)? {
        let entry = entry.map_err(|_| STORAGE)?;
        if entry.file_name().as_encoded_bytes().starts_with(b".local-") {
            return Err(
                "A prior writer staging directory needs inspection. Preserve it and the owner vault.",
            );
        }
    }
    Ok(())
}

pub(super) struct PreparedWriter {
    pub(super) layout: Layout,
    pub(super) unlock: Secret<32>,
    credential: Option<Secret<32>>,
}

pub(super) fn make_writer(
    root: &PrivateDirectory,
    owner: &PrivateDirectory,
    vault: &Vault,
) -> Result<PreparedWriter> {
    let config = &vault.config;
    let mut reservation = match WriterReservation::read(owner, vault)? {
        Some(reservation) => reservation,
        None if root.present(WRITER).map_err(|_| STORAGE)? => {
            // A previously completed writer layout can retain its original
            // random keys. Partial, unreserved directories cannot be adopted.
            let layout = writer_layout(root, config)?;
            let unlock = saved_secret(&layout.root, UNLOCK)?;
            return Ok(PreparedWriter {
                layout,
                unlock,
                credential: None,
            });
        }
        None => WriterReservation::start(owner, vault)?,
    };
    let (writer, wallet) = reservation.bind(owner, vault, root)?;
    check_creation_leaves(&wallet, INITIAL_WALLET_LEAVES)?;

    let sealed_reservation = reservation.record(vault);
    let material = |purpose| vault.writer_material(purpose, &sealed_reservation);
    let unlock = material(RESERVED_WRITER_UNLOCK);
    let credential = material(b"reserved-integration-credential");
    if !writer
        .present(crate::setup::layout::PROFILE)
        .map_err(|_| STORAGE)?
    {
        if writer.present(UNLOCK).map_err(|_| STORAGE)?
            || writer.present(BUILD).map_err(|_| STORAGE)?
        {
            return Err(DENIED);
        }
        let layout = Layout::new(writer, config.profile);
        let clients =
            PrivateDirectory::open_or_create(layout.root.child("clients")).map_err(|_| STORAGE)?;
        if clients.owner() != layout.root.owner() {
            return Err(DENIED);
        }
        check_creation_leaves(&clients, &[])?;
        let context = crate::setup::checkpoint_context(config.profile)?;
        let mut headers = if layout.root.present("headers.dat").map_err(|_| STORAGE)? {
            crate::chain_store::ChainStore::open(&layout.headers(), config.profile, &context)
                .map_err(|_| STORAGE)?
        } else {
            crate::chain_store::ChainStore::create(&layout.headers(), config.profile, &context)
                .map_err(|_| STORAGE)?
        };
        let first = if let Some(birth) = &vault.birth {
            birth.install(&mut headers)?;
            Some(birth.point())
        } else {
            None
        };
        if config.public_mainnet() != first.is_some() {
            return Err(DENIED);
        }
        drop(headers);
        layout
            .root
            .complete_reserved(WRITER_MARKER, &writer_marker(config))
            .map_err(|_| STORAGE)?;
        wallet
            .complete_reserved(crate::runtime::LOCAL_MARKER, &writer_marker(config))
            .map_err(|_| STORAGE)?;
        let account = vault.delegate_account()?;
        let bootstrap = material(b"reserved-owner-bootstrap");
        let salt = material(b"reserved-snapshot-salt");
        let nonce = material(b"reserved-initial-snapshot-nonce");
        Wallet::create_local_delegated(
            wallet.path(),
            config.profile,
            unlock.as_bytes(),
            account,
            config.ids,
            config.policy,
            LocalWalletCreation {
                created_at: reservation.created_at,
                first,
                owner: &bootstrap,
                salt: *salt.as_bytes().first_chunk().expect("fixed salt length"),
                nonce: *nonce.as_bytes().first_chunk().expect("fixed nonce length"),
            },
        )
        .map_err(|_| STORAGE)?;
        layout.finish_initialization()?;
    }
    let layout = writer_layout(root, config)?;
    if bind_directory(&layout.root)? != reservation.writer
        || bind_directory(&wallet)? != reservation.wallet
    {
        return Err(DENIED);
    }
    check_wallet_marker(&wallet, config)?;
    Ok(PreparedWriter {
        layout,
        unlock,
        credential: Some(credential),
    })
}

pub(super) fn activate(
    root: PrivateDirectory,
    owner: &PrivateDirectory,
    vault: &Vault,
    consent: bool,
) -> Result<&'static [u8]> {
    let config = &vault.config;
    check_staged_writers(&root)?;
    if root.present(ACTIVE).map_err(|_| STORAGE)? {
        let active = Active::load(root.path().to_owned())?;
        if active.config.encode() != config.encode() {
            return Err(DENIED);
        }
        active.check_current()?;
        return Ok(b"Local enrollment is already complete.\n");
    }
    config.check_time()?;
    if config.executable != image_digest()? || config.version != Version::current()? {
        return Err(DENIED);
    }
    if owner.read(PROOF).map_err(|_| STORAGE)? != Some(vault.attestation(b"offline-recovery")) {
        return Err(UNVERIFIED);
    }
    let consent_record = vault.attestation(b"full-local-delegation");
    match owner.read(CONSENT).map_err(|_| STORAGE)? {
        Some(record) if record == consent_record => {}
        None if consent => retain(owner, CONSENT, &consent_record)?,
        None => return Err(CONSENT_REQUIRED),
        Some(_) => return Err(BAD_RECORD),
    }

    let PreparedWriter {
        layout,
        unlock,
        credential: expected_credential,
    } = make_writer(&root, owner, vault)?;
    let open = || {
        let mut wallet = Wallet::open(&layout.wallet(), config.profile).map_err(|_| DENIED)?;
        wallet
            .unlock_delegated_enrollment(
                unlock.as_bytes(),
                config.ids,
                config.policy,
                |path, key| config.matches_account(path, key),
            )
            .map_err(|_| DENIED)?;
        Ok(wallet)
    };
    let mut writer = open()?;
    let client = layout.client(CLIENT, true)?.ok_or(STORAGE)?;
    let reserved_writer = expected_credential.is_some();
    let credential = if let Some(credential) = expected_credential {
        client
            .complete_reserved(connection::KEY, credential.as_bytes())
            .map_err(|_| STORAGE)?;
        credential
    } else {
        retain_secret(&client, connection::KEY)?
    };
    let grant = writer
        .enroll_local_integration(config.enrollment(), &credential)
        .map_err(|_| DENIED)?;
    let request = config.first_receive_request();
    let receive = writer
        .reserve_local_receive(
            config.enrollment(),
            grant.integration_id,
            &credential,
            request,
        )
        .map_err(|_| DENIED)?;
    drop(writer);
    let reserved = LocalReceive {
        operation: receive.operation_id,
        request,
        hash: vault.first_receive_hash(),
    };
    // Reopen the committed snapshot under a fresh writer lease before
    // publishing the owner completion record used by the stdio launcher.
    let mut wallet = open()?;
    wallet
        .check_local_grant(
            config.enrollment(),
            grant.integration_id,
            grant.credential_generation,
            &credential,
        )
        .map_err(|_| DENIED)?;
    wallet
        .configure_local_receive(reserved, grant.integration_id)
        .map_err(|_| DENIED)?;
    config.check_time()?;
    let wallet_dir = PrivateDirectory::open(layout.wallet()).map_err(|_| STORAGE)?;
    if reserved_writer {
        check_creation_leaves(&wallet_dir, INITIAL_WALLET_LEAVES)?;
        // Only a fully reopened and checked writer gets its unattended key.
        layout
            .root
            .complete_reserved(UNLOCK, unlock.as_bytes())
            .map_err(|_| STORAGE)?;
    }
    let binding = connection::Binding {
        id: grant.integration_id,
        generation: grant.credential_generation,
    };
    let mut record = Vec::new();
    append_part(&mut record, &config.encode());
    record.extend(bind_directory(&layout.root)?);
    record.extend(bind_directory(&wallet_dir)?);
    record.extend(binding.id);
    record.extend(binding.generation.to_le_bytes());
    record.extend(reserved.operation);
    record.extend(reserved.request);
    record.extend(reserved.hash);
    if config.public_mainnet() {
        record.extend(super::writer::recovery_fingerprint(owner)?);
    }
    record.extend(mac(unlock.as_bytes(), b"owner-complete", &record));
    let build = Build {
        version: config.version,
        digest: config.executable,
        predecessor: None,
    };
    retain(
        &layout.root,
        BUILD,
        &build.record(unlock.as_bytes(), &sha256(&record)),
    )?;
    retain(&root, ACTIVE, &record)?;
    Ok(b"Local enrollment complete. Use setup launcher for the pinned local registration.\n")
}

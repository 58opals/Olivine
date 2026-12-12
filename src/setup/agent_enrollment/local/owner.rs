//! Owner vault, independent recovery proof and protected input and output.

use super::{
    BAD_RECORD, DENIED, Reservation, STORAGE,
    birth::{self, Birth},
    nonce, read,
    records::{
        Configuration, Version, append_part, bind_directory, executable, image_digest, mac, part,
    },
    retain, sha256, take,
    writer::WRITER,
};
use crate::{
    authority::Policy,
    bip32::{AccountPath, DelegatedAccount, Seed},
    bip39,
    contextual::Profile,
    custody::{Header, Key, Kind},
    local_client,
    local_protocol::UnlockMaterial,
    setup::{PrivateDirectory, Result, output, owner_browser::http::ProtectedBytes},
    wallet::Secret,
};
use std::{
    fs, io,
    net::SocketAddr,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::{Path, PathBuf},
};

pub(super) const VAULT: &str = "vault";
pub(super) const PROOF: &str = "offline-proof";
pub(super) const PRIVATE_INPUT: &str = "Use the owner command with protected input through a pipe.";
pub(super) const UNVERIFIED: &str =
    "Verify a separate offline copy of the recovery words before activating this wallet.";
const MAX_VAULT: usize = 8192;
const MAX_VAULT_RECORD: usize = MAX_VAULT + birth::MAX_BYTES + 4;
const OWNER_PASSWORD: &str = "The local owner vault could not be opened.";

pub(in crate::setup) struct Create {
    pub(super) hosted: bool,
    pub(super) public_mainnet: bool,
    pub(super) profile: Profile,
    pub(super) peer: SocketAddr,
    pub(super) path: AccountPath,
    pub(super) policy: Policy,
    pub(super) expires: Option<u64>,
    pub(super) executable: [u8; 32],
}

pub(super) fn password_input() -> Result<UnlockMaterial> {
    local_client::read_unlock_stdin().map_err(|_| PRIVATE_INPUT)
}

pub(super) fn owner_directory(root: &PrivateDirectory, create: bool) -> Result<PrivateDirectory> {
    let path = root.child("o");
    let owner = if create {
        PrivateDirectory::open_or_create(path)
    } else {
        PrivateDirectory::open(path)
    }
    .map_err(|_| STORAGE)?;
    if owner.owner() != root.owner() {
        return Err(STORAGE);
    }
    Ok(owner)
}

pub(super) struct Vault {
    pub(super) config: Configuration,
    pub(super) birth: Option<Birth>,
    reservation: Reservation,
    seed: Seed,
    entropy: Secret<32>,
    seed_passphrase: ProtectedBytes,
    encrypted_hash: [u8; 32],
}

impl Vault {
    #[cfg(target_os = "macos")]
    pub(super) fn configuration(
        root: &PrivateDirectory,
        owner: &PrivateDirectory,
    ) -> Result<Configuration> {
        let bytes = read(owner, VAULT, MAX_VAULT_RECORD)?.ok_or(OWNER_PASSWORD)?;
        let (config, _, _, _) = vault_envelope(&bytes)?;
        config.check_location(root)?;
        Ok(config)
    }

    pub(super) fn read(
        root: &PrivateDirectory,
        owner: &PrivateDirectory,
        phrase: &[u8],
    ) -> Result<Self> {
        let vault = Self::read_encrypted(owner, phrase)?;
        vault.config.check_location(root)?;
        Ok(vault)
    }

    pub(super) fn read_encrypted(owner: &PrivateDirectory, phrase: &[u8]) -> Result<Self> {
        let bytes = read(owner, VAULT, MAX_VAULT_RECORD)?.ok_or(OWNER_PASSWORD)?;
        let (config, birth, header, input) = vault_envelope(&bytes)?;
        let data = ProtectedBytes(
            Key::derive(phrase, &header.salt)
                .and_then(|key| key.open(&header, input))
                .map_err(|_| OWNER_PASSWORD)?,
        );
        let mut plain = data.0.as_slice();
        let entropy = Secret::from_bytes(*take(&mut plain)?);
        if *take::<32>(&mut plain)? != sha256(&config.encode()) {
            return Err(OWNER_PASSWORD);
        }
        let path = std::str::from_utf8(part(&mut plain)?)
            .ok()
            .and_then(|path| path.parse().ok())
            .ok_or(OWNER_PASSWORD)?;
        let mut seed = seed(entropy.as_bytes(), Some(path), config.profile, plain)?;
        let reservation = Reservation::derive(config.profile, config.ids, &seed)
            .and_then(|reservation| {
                (sha256(&reservation.encode()) == config.reservation)
                    .then_some(reservation)
                    .ok_or(OWNER_PASSWORD)
            })
            .inspect_err(|_| seed.clear())?;
        Ok(Self {
            config,
            birth,
            reservation,
            seed,
            entropy,
            seed_passphrase: ProtectedBytes(plain.to_vec()),
            encrypted_hash: sha256(&bytes),
        })
    }

    pub(super) fn first_receive_hash(&self) -> [u8; 20] {
        self.reservation.receive
    }

    #[cfg(target_os = "macos")]
    pub(super) fn matches_monitor_account(
        &self,
        offer: &crate::backup_handoff::monitor::Offer,
    ) -> bool {
        self.config.hosted
            && self.config.profile == offer.profile
            && self.config.ids == [offer.wallet_id, offer.generation, offer.account_id]
            && offer.child_index == 0
            && self.reservation.receive == offer.address_hash
            && self.reservation.path == offer.path
            && self.birth.as_ref().map(Birth::point) == offer.birth
            && (self.reservation.public, self.reservation.chain_code)
                == offer.public_account_parts()
    }

    #[cfg(target_os = "macos")]
    pub(super) fn backup(&self) -> Result<crate::wallet::MnemonicBackup> {
        Ok(crate::wallet::MnemonicBackup {
            words: self.seed.mnemonic().ok_or(OWNER_PASSWORD)?,
            path: self.reservation.path.clone(),
            uses_passphrase: !self.seed_passphrase.0.is_empty(),
        })
    }

    #[cfg(target_os = "macos")]
    pub(super) fn into_recovery_seed(mut self) -> Result<Seed> {
        if matches!(self.seed, Seed::Configured(_)) {
            return Ok(std::mem::replace(&mut self.seed, Seed::Words([0; 32])));
        }
        let entropy =
            bip39::Entropy::from_slice(self.entropy.as_bytes()).map_err(|_| OWNER_PASSWORD)?;
        Ok(Seed::configured_mnemonic(
            entropy,
            "",
            self.reservation.path.clone(),
        ))
    }

    pub(super) fn delegate_account(&self) -> Result<DelegatedAccount> {
        self.seed
            .delegate(self.config.profile == Profile::Chipnet)
            .map_err(|_| BAD_RECORD)
    }

    pub(super) fn writer_reservation_tag(&self, record: &[u8]) -> [u8; 32] {
        mac(
            self.entropy.as_bytes(),
            b"writer-reservation",
            &[self.encrypted_hash.as_slice(), record].concat(),
        )
    }

    pub(super) fn writer_material(&self, purpose: &[u8], reservation: &[u8]) -> Secret<32> {
        Secret::from_bytes(mac(self.entropy.as_bytes(), purpose, reservation))
    }

    pub(super) fn attestation(&self, purpose: &[u8]) -> [u8; 32] {
        mac(self.entropy.as_bytes(), purpose, &self.encrypted_hash)
    }

    pub(super) fn recovery_copy(&self) -> Result<()> {
        if !owner_output_is_pipe()? {
            return Err("Use an owner-operated pipe for the private recovery copy.");
        }
        let words = self.seed.mnemonic().ok_or(OWNER_PASSWORD)?;
        let path = self.reservation.path.to_string();
        let mut bytes = ProtectedBytes(Vec::with_capacity(MAX_VAULT));
        for part in [
            self.config.profile.name().as_bytes(),
            path.as_bytes(),
            words.as_bytes(),
            self.seed_passphrase.0.as_slice(),
        ] {
            append_part(&mut bytes.0, part);
        }
        output(&bytes.0)
    }
}

fn vault_envelope(mut bytes: &[u8]) -> Result<(Configuration, Option<Birth>, Header, &[u8])> {
    let full_length = bytes.len();
    let config = Configuration::decode(part(&mut bytes)?)?;
    let birth = if let Some(digest) = config.mainnet_birth {
        let size = u32::from_le_bytes(*take(&mut bytes)?) as usize;
        let (history, rest) = bytes.split_at_checked(size).ok_or(BAD_RECORD)?;
        bytes = rest;
        if full_length - size - 4 > MAX_VAULT {
            return Err(BAD_RECORD);
        }
        Some(Birth::decode(history, digest)?)
    } else {
        if full_length > MAX_VAULT {
            return Err(BAD_RECORD);
        }
        None
    };
    let header =
        Header::parse(bytes, config.profile, Kind::LocalOwnerVault).map_err(|_| OWNER_PASSWORD)?;
    if header.wallet_id != config.ids[0]
        || header.recovery_generation != config.ids[1]
        || header.sequence != 1
    {
        return Err(OWNER_PASSWORD);
    }
    Ok((config, birth, header, bytes))
}

impl Drop for Vault {
    fn drop(&mut self) {
        self.seed.clear();
    }
}

fn seed(
    entropy: &[u8; 32],
    path: Option<AccountPath>,
    profile: Profile,
    passphrase: &[u8],
) -> Result<Seed> {
    Ok(Seed::from_mnemonic(
        bip39::Entropy::from_slice(entropy).map_err(|_| BAD_RECORD)?,
        std::str::from_utf8(passphrase).map_err(|_| PRIVATE_INPUT)?,
        path,
        profile == Profile::Chipnet,
    ))
}

pub(super) fn verify(
    owner: &PrivateDirectory,
    vault: &Vault,
    words: &[u8],
    passphrase: &[u8],
) -> Result<()> {
    let entropy = Secret::from_bytes(bip39::parse(words).map_err(|_| UNVERIFIED)?);
    let mut recovered = seed(
        entropy.as_bytes(),
        Some(vault.reservation.path.clone()),
        vault.config.profile,
        passphrase,
    )?;
    let reservation = Reservation::derive(vault.config.profile, vault.config.ids, &recovered);
    recovered.clear();
    if reservation? != vault.reservation {
        return Err(UNVERIFIED);
    }
    retain(owner, PROOF, &vault.attestation(b"offline-recovery"))?;
    Ok(())
}

pub(super) fn create(path: PathBuf, settings: Create) -> Result<()> {
    check_creation(&path, &settings)?;
    let input = local_client::read_account_stdin().map_err(|_| PRIVATE_INPUT)?;
    save_vault(path, settings, input.fields())?;
    output(b"Local owner vault saved. Make an offline recovery copy, then verify it.\n")
}

pub(super) fn check_creation(path: &Path, settings: &Create) -> Result<()> {
    crate::setup::layout::check_socket_path(&path.join(WRITER))?;
    if settings.executable != image_digest()? {
        return Err(DENIED);
    }
    Ok(())
}

pub(super) fn save_vault(path: PathBuf, settings: Create, inputs: [&[u8]; 3]) -> Result<()> {
    save_vault_after_birth(path, settings, inputs, || {
        #[cfg(target_os = "macos")]
        return Birth::capture();
        #[cfg(not(target_os = "macos"))]
        Err(DENIED)
    })
}

pub(super) fn save_vault_after_birth(
    path: PathBuf,
    settings: Create,
    [phrase, confirmation, seed_passphrase]: [&[u8]; 3],
    verified_birth: impl FnOnce() -> Result<Birth>,
) -> Result<()> {
    if !(16..=1024).contains(&phrase.len()) || phrase != confirmation {
        return Err(PRIVATE_INPUT);
    }
    check_create_destination(&path)?;
    let birth = if settings.public_mainnet {
        if !settings.hosted
            || settings.profile != Profile::Mainnet
            || settings.peer != crate::setup::first_run::OFFLINE
        {
            return Err(DENIED);
        }
        Some(verified_birth()?)
    } else {
        None
    };
    let mut root = PrivateDirectory::open_or_create(path).map_err(|_| STORAGE)?;
    root.lock()?;
    check_create_destination(root.path())?;
    let owner = owner_directory(&root, true)?;
    let identities = nonce()?;
    let ids = [
        *identities.first_chunk().expect("fixed length"),
        *identities.last_chunk().expect("fixed length"),
        *nonce()?.first_chunk().expect("fixed length"),
    ];
    let entropy = Secret::from_bytes(nonce()?);
    let mut seed = seed(
        entropy.as_bytes(),
        Some(settings.path.clone()),
        settings.profile,
        seed_passphrase,
    )?;
    let reservation = Reservation::derive(settings.profile, ids, &seed);
    seed.clear();
    let config = Configuration {
        hosted: settings.hosted,
        mainnet_birth: birth.as_ref().map(|birth| sha256(birth.bytes())),
        profile: settings.profile,
        policy: settings.policy,
        expires: settings.expires,
        peer: settings.peer,
        ids,
        installation: bind_directory(&root)?,
        executable_path: sha256(executable()?.as_os_str().as_encoded_bytes()),
        executable: settings.executable,
        request: nonce()?,
        reservation: sha256(&reservation?.encode()),
        version: Version::current()?,
    };
    config.check_time()?;
    let config = config.encode();
    let mut plain = ProtectedBytes(Vec::with_capacity(MAX_VAULT));
    plain.0.extend_from_slice(entropy.as_bytes());
    plain.0.extend_from_slice(&sha256(&config));
    append_part(&mut plain.0, settings.path.to_string().as_bytes());
    plain.0.extend_from_slice(seed_passphrase);
    let header = Header {
        profile: settings.profile,
        wallet_id: ids[0],
        recovery_generation: ids[1],
        salt: *nonce()?.first_chunk().expect("fixed length"),
        nonce: *nonce()?.first_chunk().expect("fixed length"),
        sequence: 1,
        kind: Kind::LocalOwnerVault,
        plaintext_schema: 1,
    };
    let sealed = Key::derive(phrase, &header.salt)
        .and_then(|key| key.seal(&header, &plain.0))
        .map_err(|_| OWNER_PASSWORD)?;
    let mut record = Vec::new();
    append_part(&mut record, &config);
    if let Some(birth) = birth {
        let bytes = birth.bytes();
        record.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        record.extend_from_slice(bytes);
    }
    record.extend_from_slice(&sealed);
    retain(&owner, VAULT, &record)?;
    root.sync().map_err(|_| STORAGE)
}

// The checked private-directory opener briefly creates an ownership probe.
// Inspect an existing destination with read-only operations before using it.
pub(super) fn check_create_destination(path: &Path) -> Result<()> {
    fn private(path: &Path) -> Result<bool> {
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.is_dir() && meta.mode() & 0o7777 == 0o700 => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            _ => Err(STORAGE),
        }
    }
    if !private(path)? {
        return Ok(());
    }
    if fs::read_dir(path)
        .map_err(|_| STORAGE)?
        .any(|entry| entry.is_err() || entry.is_ok_and(|entry| entry.file_name() != "o"))
    {
        return Err(STORAGE);
    }
    let owner = path.join("o");
    if private(&owner)? && fs::read_dir(&owner).map_err(|_| STORAGE)?.next().is_some() {
        return Err(
            "This directory has existing owner records. Preserve them and use the original enrollment.",
        );
    }
    Ok(())
}

pub(super) fn reveal_words(vault: &Vault) -> Result<()> {
    let stdout = io::stdout();
    if !owner_output_is_pipe()? && !std::io::IsTerminal::is_terminal(&stdout) {
        return Err("Use a private terminal or an owner-operated recovery pipe.");
    }
    let words = vault.seed.mnemonic().ok_or(OWNER_PASSWORD)?;
    use std::io::Write;
    let mut out = stdout.lock();
    out.write_all(words.as_bytes())
        .and_then(|()| out.write_all(b"\n"))
        .and_then(|()| out.flush())
        .map_err(|_| PRIVATE_INPUT)
}

fn owner_output_is_pipe() -> Result<bool> {
    use std::os::fd::AsFd;
    let fd = io::stdout()
        .as_fd()
        .try_clone_to_owned()
        .map_err(|_| PRIVATE_INPUT)?;
    let metadata = fs::File::from(fd).metadata().map_err(|_| PRIVATE_INPUT)?;
    Ok(metadata.file_type().is_fifo())
}

#[cfg(test)]
pub(super) fn construction_vault(root: &PrivateDirectory) -> Vault {
    let entropy = Secret::from_bytes([7; 32]);
    let profile = Profile::Chipnet;
    let seed = seed(entropy.as_bytes(), None, profile, b"").unwrap();
    let ids = [[1; 16], [2; 16], [3; 16]];
    let reservation = Reservation::derive(profile, ids, &seed).unwrap();
    Vault {
        config: Configuration {
            hosted: false,
            mainnet_birth: None,
            profile,
            policy: Policy::ApprovalRequired,
            expires: None,
            peer: crate::setup::first_run::OFFLINE,
            ids,
            installation: bind_directory(root).unwrap(),
            executable_path: sha256(executable().unwrap().as_os_str().as_encoded_bytes()),
            executable: image_digest().unwrap(),
            request: [4; 32],
            reservation: sha256(&reservation.encode()),
            version: Version::current().unwrap(),
        },
        birth: None,
        reservation,
        seed,
        entropy,
        seed_passphrase: ProtectedBytes(Vec::new()),
        encrypted_hash: [5; 32],
    }
}

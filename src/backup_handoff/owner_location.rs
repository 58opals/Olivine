//! Owner-device pairing selection for the native handoff application.

use super::proof::{RECIPIENT_CARD_LEN, RecipientCard};
use super::{
    Error, Identity, KEY, PEER, Result, Unavailable, ensure_private_directory, hpke,
    prepare_pairing, read_installation_key, retain, shared,
};
#[cfg(target_os = "macos")]
use crate::macos_paths::{check_no_acl, effective_uid};
use crate::{
    macos_paths::MacLocations,
    secp256k1,
    wallet::Secret,
    wallet_disk::{open_private_root, read_private_fixed, verify_directory},
    wallet_state::{hex, unhex},
};
use std::{
    ffi::OsStr,
    fs,
    io::ErrorKind,
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::{Component, Path, PathBuf},
};

const PAIRING: &str = "Olivine Pairing";
const PUBLIC_DOCUMENTS: &str = "Public Pairing Documents";
const SIGNING_DOCUMENT: &str = "owner-public-key.txt";
const RECIPIENT_DOCUMENT: &str = "owner-code-key.txt";
const CHOICE: &str = "pairing-location";
const READY: &str = "pairing-ready";
const STATE: &str = "Owner Handoff State";
const MAX_PATH: usize = 4096;
const CHOICE_LEN: usize = 36 + MAX_PATH;
const RECIPIENT_DOCUMENT_LEN: usize = RECIPIENT_CARD_LEN * 2 + 1;

struct Paths {
    locations: MacLocations,
    state: PathBuf,
}

impl Paths {
    fn new(home: &Path) -> Result<Self> {
        path_bytes(home)?;
        let locations = MacLocations::for_home(home).map_err(|_| Unavailable)?;
        path_bytes(&locations.support)?;
        let state = locations.private_location(STATE).map_err(|_| Unavailable)?;
        Ok(Self { locations, state })
    }

    fn app(&self) -> &Path {
        &self.locations.support
    }

    fn state(&self) -> &Path {
        &self.state
    }

    fn default_pairing(&self) -> Result<PathBuf> {
        let legacy = self.app().join(PAIRING);
        let private = self.locations.private_root().join(PAIRING);
        match (metadata(&legacy)?.is_some(), metadata(&private)?.is_some()) {
            (true, true) => Err(Unavailable),
            (true, false) => Ok(legacy),
            (false, _) => Ok(private),
        }
    }

    fn is_default_pairing(&self, pairing: &Path) -> bool {
        pairing == self.app().join(PAIRING)
            || pairing == self.locations.private_root().join(PAIRING)
    }

    fn prepare_parents(&self, pairing: &Path) -> Result<()> {
        let private = self.locations.private_root();
        if self.state().starts_with(&private) || pairing.starts_with(&private) {
            self.locations.ensure_private_root()
        } else {
            self.locations.ensure_support()
        }
        .map_err(|_| Unavailable)
    }

    fn historical_pairing(&self, default: &Path) -> Result<Option<PathBuf>> {
        let mut selected = None;
        for path in [
            default.to_owned(),
            self.locations.home.join(PAIRING),
            self.app().with_file_name("Olivine Backup Handoff"),
        ] {
            if metadata(&path)?.is_none() {
                continue;
            }
            if real_directory(&path)? != path {
                return Err(Unavailable);
            }
            if fs::read_dir(&path)
                .map_err(|_| Unavailable)?
                .next()
                .is_none()
            {
                continue;
            }
            let identity = Identity::load(&path)?;
            let Some(peer) = optional_private(&path, PEER)? else {
                if path == default && key_only(&path)? {
                    continue;
                }
                return Err(Unavailable);
            };
            if peer == identity.public || secp256k1::validate_public_key(&peer).is_err() {
                return Err(Unavailable);
            }
            if selected.replace(path).is_some() {
                return Err(Unavailable);
            }
        }
        Ok(selected)
    }
}

#[cfg(target_os = "macos")]
pub(super) fn state_directory(home: &Path) -> Result<PathBuf> {
    Ok(Paths::new(home)?.state)
}

fn metadata(path: &Path) -> Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(_) => Err(Unavailable),
    }
}

fn path_bytes(path: &Path) -> Result<&[u8]> {
    let bytes = path.as_os_str().as_bytes();
    if !path.is_absolute()
        || bytes.len() > MAX_PATH
        || bytes.iter().any(|byte| byte.is_ascii_control())
        || path
            .components()
            .any(|component| component == Component::ParentDir)
    {
        return Err(Unavailable);
    }
    Ok(bytes)
}

fn real_directory(path: &Path) -> Result<PathBuf> {
    path_bytes(path)?;
    let before = fs::symlink_metadata(path).map_err(|_| Unavailable)?;
    let canonical = path.canonicalize().map_err(|_| Unavailable)?;
    let after = fs::symlink_metadata(&canonical).map_err(|_| Unavailable)?;
    if !before.is_dir()
        || !after.is_dir()
        || (before.dev(), before.ino()) != (after.dev(), after.ino())
    {
        return Err(Unavailable);
    }
    path_bytes(&canonical)?;
    Ok(canonical)
}

struct Choice {
    pairing: PathBuf,
    source: [u8; 33],
}

impl Choice {
    fn encode(&self) -> Result<[u8; CHOICE_LEN]> {
        let path = path_bytes(&self.pairing)?;
        let mut bytes = [0; CHOICE_LEN];
        bytes[0] = 1;
        bytes[1..34].copy_from_slice(&self.source);
        let length = u16::try_from(path.len()).map_err(|_| Unavailable)?;
        bytes[34..36].copy_from_slice(&length.to_be_bytes());
        bytes[36..36 + path.len()].copy_from_slice(path);
        Ok(bytes)
    }

    fn decode(bytes: &[u8; CHOICE_LEN]) -> Result<Self> {
        let length = usize::from(u16::from_be_bytes([bytes[34], bytes[35]]));
        if bytes[0] != 1
            || !(1..=MAX_PATH).contains(&length)
            || bytes[36 + length..].iter().any(|byte| *byte != 0)
        {
            return Err(Unavailable);
        }
        let pairing = PathBuf::from(OsStr::from_bytes(&bytes[36..36 + length]));
        path_bytes(&pairing)?;
        let source = bytes[1..34].try_into().expect("fixed source key");
        secp256k1::validate_public_key(&source).map_err(|_| Unavailable)?;
        Ok(Self { pairing, source })
    }
}

fn pairing_directory(path: &Path) -> Result<(fs::File, u32)> {
    if real_directory(path)? != path {
        return Err(Unavailable);
    }
    open_private_root(path).map_err(|_| Unavailable)
}

fn key_only(pairing: &Path) -> Result<bool> {
    let mut entries = fs::read_dir(pairing).map_err(|_| Unavailable)?;
    let first = entries.next().transpose().map_err(|_| Unavailable)?;
    Ok(first.is_some_and(|entry| entry.file_name() == KEY) && entries.next().is_none())
}

fn reserved_key(pairing: &Path) -> Result<Option<[u8; 33]>> {
    if metadata(pairing)?.is_none() || !key_only(pairing)? {
        return Ok(None);
    }
    let (held, owner) = pairing_directory(pairing)?;
    let identity = Identity::load(pairing)?;
    verify_directory(pairing, owner, &held).map_err(|_| Unavailable)?;
    Ok(Some(identity.public))
}

#[cfg(target_os = "macos")]
fn stable_directory(path: &Path, held: &fs::File, before: &fs::Metadata) -> Result<()> {
    fn identity(node: &fs::Metadata) -> (u64, u64, u32, u32, i64, i64) {
        (
            node.dev(),
            node.ino(),
            node.uid(),
            node.mode(),
            node.ctime(),
            node.ctime_nsec(),
        )
    }
    if !before.is_dir()
        || identity(before) != identity(&held.metadata().map_err(|_| Unavailable)?)
        || identity(before) != identity(&fs::symlink_metadata(path).map_err(|_| Unavailable)?)
        || real_directory(path)? != path
    {
        return Err(Unavailable);
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn tighten_empty_pairing(path: &Path, before: &fs::Metadata, owner: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    if path.file_name() != Some(OsStr::new(PAIRING))
        || before.uid() != owner
        || before.mode() & 0o7777 != 0o755
    {
        return Err(Unavailable);
    }
    let parent = path.parent().ok_or(Unavailable)?;
    let parent_before = fs::symlink_metadata(parent).map_err(|_| Unavailable)?;
    if !parent_before.is_dir() || parent_before.uid() != owner || parent_before.mode() & 0o022 != 0
    {
        return Err(Unavailable);
    }
    let parent_handle = fs::File::open(parent).map_err(|_| Unavailable)?;
    let held = fs::File::open(path).map_err(|_| Unavailable)?;
    stable_directory(parent, &parent_handle, &parent_before)?;
    stable_directory(path, &held, before)?;
    check_no_acl(parent).map_err(|_| Unavailable)?;
    check_no_acl(path).map_err(|_| Unavailable)?;
    if fs::read_dir(path)
        .map_err(|_| Unavailable)?
        .next()
        .is_some()
    {
        return Err(Unavailable);
    }
    stable_directory(parent, &parent_handle, &parent_before)?;
    stable_directory(path, &held, before)?;
    held.set_permissions(fs::Permissions::from_mode(0o700))
        .map_err(|_| Unavailable)?;
    verify_directory(path, owner, &held).map_err(|_| Unavailable)?;
    let after = held.metadata().map_err(|_| Unavailable)?;
    check_no_acl(parent).map_err(|_| Unavailable)?;
    check_no_acl(path).map_err(|_| Unavailable)?;
    if fs::read_dir(path)
        .map_err(|_| Unavailable)?
        .next()
        .is_some()
    {
        return Err(Unavailable);
    }
    stable_directory(parent, &parent_handle, &parent_before)?;
    stable_directory(path, &held, &after)?;
    held.sync_all().map_err(|_| Unavailable)
}

fn check_empty_pairing(path: &Path, before: &fs::Metadata) -> Result<()> {
    let mode = before.mode() & 0o7777;
    if !before.is_dir()
        || !(mode == 0o700 || cfg!(target_os = "macos") && mode == 0o755)
        || real_directory(path)? != path
        || fs::read_dir(path)
            .map_err(|_| Unavailable)?
            .next()
            .is_some()
    {
        return Err(Unavailable);
    }
    #[cfg(target_os = "macos")]
    if mode == 0o755 {
        tighten_empty_pairing(path, before, effective_uid().map_err(|_| Unavailable)?)?;
    }
    Ok(())
}

fn optional_private<const N: usize>(directory: &Path, name: &str) -> Result<Option<[u8; N]>> {
    match read_private_fixed(directory, name) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(_) => Err(Unavailable),
    }
}

struct Selection {
    choice: Choice,
    ready: Option<[u8; 65]>,
}

fn recorded(paths: &Paths) -> Result<Option<Selection>> {
    let state = paths.state();
    if metadata(state)?.is_none() {
        return Ok(None);
    }
    let (held, owner) = pairing_directory(state)?;
    let ready = optional_private(state, READY)?;
    let Some(bytes) = optional_private(state, CHOICE)? else {
        return if ready.is_none() {
            Ok(None)
        } else {
            Err(Unavailable)
        };
    };
    let choice = Choice::decode(&bytes)?;
    verify_directory(state, owner, &held).map_err(|_| Unavailable)?;
    Ok(Some(Selection { choice, ready }))
}

struct Documents {
    keys: [u8; 65],
    signing: [u8; 67],
    recipient: [u8; RECIPIENT_DOCUMENT_LEN],
}

fn documents(choice: &Choice) -> Result<Documents> {
    let pairing = &choice.pairing;
    let (owner, peer) = super::pairing_keys(pairing)?;
    let signing = read_private_fixed::<67>(pairing, SIGNING_DOCUMENT).map_err(|_| Unavailable)?;
    if peer != choice.source
        || peer == owner.public
        || &signing[..66] != hex(&owner.public).as_bytes()
        || signing[66] != b'\n'
    {
        return Err(Unavailable);
    }
    let recipient: [u8; RECIPIENT_DOCUMENT_LEN] =
        read_private_fixed(pairing, RECIPIENT_DOCUMENT).map_err(|_| Unavailable)?;
    let secret = Secret::from_bytes(
        read_private_fixed(pairing, shared::OWNER_SECRET).map_err(|_| Unavailable)?,
    );
    let dh = hpke::public_key(secret.as_bytes());
    let raw: [u8; RECIPIENT_CARD_LEN] = unhex(
        std::str::from_utf8(recipient.strip_suffix(b"\n").ok_or(Unavailable)?)
            .map_err(|_| Unavailable)?,
    )
    .map_err(|_| Unavailable)?;
    if RecipientCard::decode(&raw)
        .and_then(|card| card.verify(&peer, &owner.public))
        .map_err(|_| Unavailable)?
        != dh
    {
        return Err(Unavailable);
    }
    let mut keys = [0; 65];
    keys[..33].copy_from_slice(&owner.public);
    keys[33..].copy_from_slice(&dh);
    Ok(Documents {
        keys,
        signing,
        recipient,
    })
}

fn check_partial(choice: &Choice) -> Result<()> {
    let pairing = &choice.pairing;
    if let Some(parent) = pairing.parent()
        && real_directory(parent)? != parent
    {
        return Err(Unavailable);
    }
    if metadata(pairing)?.is_none() {
        return Ok(());
    }
    let (held, owner) = pairing_directory(pairing)?;
    let has_key = metadata(&pairing.join(KEY))?.is_some();
    let peer = optional_private::<33>(pairing, PEER)?;
    let signing = metadata(&pairing.join(SIGNING_DOCUMENT))?.is_some();
    let recipient = metadata(&pairing.join(RECIPIENT_DOCUMENT))?.is_some();
    let dh = metadata(&pairing.join(shared::OWNER_SECRET))?.is_some();
    let has_public = metadata(&pairing.join(PUBLIC_DOCUMENTS))?.is_some();
    if (!has_key && (peer.is_some() || signing || recipient || dh || has_public))
        || peer.is_some_and(|peer| peer != choice.source)
        || (peer.is_none() && (signing || recipient || dh || has_public))
        || ((recipient || has_public) && !dh)
    {
        return Err(Unavailable);
    }
    verify_directory(pairing, owner, &held).map_err(|_| Unavailable)
}

pub(super) fn pair(home: &Path, parent: Option<&Path>, source: [u8; 33]) -> Result<()> {
    let paths = Paths::new(home)?;
    let requested = parent
        .map(real_directory)
        .transpose()?
        .map(|parent| parent.join(PAIRING));
    pair_at(&paths, requested, source, None)
}

/// A pending enrollment has only the default owner signing key until approval.
#[cfg(any(test, target_os = "macos"))]
pub(super) fn enrollment_key(home: &Path) -> Result<Option<[u8; 33]>> {
    let paths = Paths::new(home)?;
    if recorded(&paths)?.is_some() {
        return Ok(None);
    }
    let pairing = paths.default_pairing()?;
    if paths.historical_pairing(&pairing)?.is_some() {
        return Ok(None);
    }
    if let Some(key) = reserved_key(&pairing)? {
        return Ok(Some(key));
    }
    if let Some(before) = metadata(&pairing)? {
        check_empty_pairing(&pairing, &before)?;
    }
    paths.prepare_parents(&pairing)?;
    ensure_private_directory(&pairing)?;
    Ok(Some(super::create_identity(&pairing)?))
}

/// Complete only the default pairing bound to the displayed enrollment key.
#[cfg(any(test, target_os = "macos"))]
pub(super) fn pair_enrollment(home: &Path, owner: [u8; 33], source: [u8; 33]) -> Result<()> {
    if owner == source {
        return Err(Unavailable);
    }
    secp256k1::validate_public_key(&source).map_err(|_| Unavailable)?;
    let paths = Paths::new(home)?;
    pair_at(&paths, None, source, Some(owner))
}

fn pair_at(
    paths: &Paths,
    requested: Option<PathBuf>,
    source: [u8; 33],
    enrollment_owner: Option<[u8; 33]>,
) -> Result<()> {
    let selection = if let Some(selection) = recorded(paths)? {
        let choice = &selection.choice;
        if choice.source != source
            || requested.is_some_and(|path| path != choice.pairing)
            || enrollment_owner.is_some() && !paths.is_default_pairing(&choice.pairing)
        {
            return Err(Unavailable);
        }
        selection
    } else {
        let default = paths.default_pairing()?;
        let previous = paths.historical_pairing(&default)?;
        if enrollment_owner.is_some() && previous.is_some() {
            return Err(Unavailable);
        }
        if previous
            .as_ref()
            .zip(requested.as_ref())
            .is_some_and(|(a, b)| a != b)
        {
            return Err(Unavailable);
        }
        let pairing = previous
            .clone()
            .or(requested)
            .unwrap_or_else(|| default.clone());
        let state = paths.state();
        if pairing.starts_with(state) || state.starts_with(&pairing) {
            return Err(Unavailable);
        }
        let reserved = if pairing == default {
            reserved_key(&pairing)?
        } else {
            None
        };
        if enrollment_owner.is_some_and(|expected| reserved != Some(expected)) {
            return Err(Unavailable);
        }
        if previous.is_none()
            && reserved.is_none()
            && let Some(before) = metadata(&pairing)?
        {
            check_empty_pairing(&pairing, &before)?;
        }
        paths.prepare_parents(&pairing)?;
        let choice = Choice { pairing, source };
        check_partial(&choice)?;
        ensure_private_directory(state)?;
        retain(state, CHOICE, &choice.encode()?)?;
        Selection {
            choice,
            ready: None,
        }
    };
    let Selection { choice, ready } = selection;
    let pairing = &choice.pairing;
    if let Some(owner) = enrollment_owner
        && Identity::load(pairing)?.public != owner
    {
        return Err(Unavailable);
    }
    if ready.is_none() {
        check_partial(&choice)?;
        ensure_private_directory(&choice.pairing)?;
    }
    let (held, owner) = pairing_directory(pairing)?;
    if ready.is_none() {
        prepare_pairing(pairing, &choice.source)?;
    }
    let material = documents(&choice)?;
    if ready.is_some_and(|keys| keys != material.keys)
        || enrollment_owner.is_some_and(|owner| material.keys[..33] != owner)
    {
        return Err(Unavailable);
    }
    verify_directory(pairing, owner, &held).map_err(|_| Unavailable)?;
    retain(paths.state(), READY, &material.keys)?;
    let public = choice.pairing.join(PUBLIC_DOCUMENTS);
    ensure_private_directory(&public)?;
    retain(&public, SIGNING_DOCUMENT, &material.signing)?;
    retain(&public, RECIPIENT_DOCUMENT, &material.recipient)?;
    verify_directory(pairing, owner, &held).map_err(|_| Unavailable)
}

fn verified_saved_pairing(home: &Path) -> Result<Choice> {
    let paths = Paths::new(home)?;
    let Some(Selection {
        choice,
        ready: Some(keys),
    }) = recorded(&paths)?
    else {
        return Err(Unavailable);
    };
    let (held, owner) = pairing_directory(&choice.pairing)?;
    let docs = documents(&choice)?;
    let public = choice.pairing.join(PUBLIC_DOCUMENTS);
    let (public_held, public_owner) = pairing_directory(&public)?;
    if docs.keys != keys
        || optional_private(&public, SIGNING_DOCUMENT)? != Some(docs.signing)
        || optional_private(&public, RECIPIENT_DOCUMENT)? != Some(docs.recipient)
        || fs::read_dir(&public).map_err(|_| Unavailable)?.count() != 2
    {
        return Err(Unavailable);
    }
    verify_directory(&public, public_owner, &public_held).map_err(|_| Unavailable)?;
    verify_directory(&choice.pairing, owner, &held).map_err(|_| Unavailable)?;
    Ok(choice)
}

pub(super) fn pairing_ready_for_source(home: &Path, source: [u8; 33]) -> Result<()> {
    (verified_saved_pairing(home)?.source == source)
        .then_some(())
        .ok_or(Unavailable)
}

#[cfg(target_os = "macos")]
pub(super) fn verified_saved_pairing_path(home: &Path) -> Result<PathBuf> {
    Ok(verified_saved_pairing(home)?.pairing)
}

/// Pair at the chosen parent only on first use and retain the exact location.
/// Only the two public documents are copied to its public-documents child.
pub fn pair_on_owner_device(
    home: &Path,
    parent: Option<&Path>,
    installation_key: &Path,
) -> Result<()> {
    let source = read_installation_key(installation_key)?;
    pair(home, parent, source).map_err(|_| Error::PairingStorageUnavailable)
}

/// Find the pinned pairing location, including a resumable pending selection.
/// A sole historical pairing remains discoverable before it has a locator.
pub fn owner_device_pairing(home: &Path) -> Result<Option<PathBuf>> {
    (|| {
        let paths = Paths::new(home)?;
        if let Some(Selection { choice, ready }) = recorded(&paths)? {
            if let Some(keys) = ready {
                let (held, owner) = pairing_directory(&choice.pairing)?;
                if documents(&choice)?.keys != keys {
                    return Err(Unavailable);
                }
                verify_directory(&choice.pairing, owner, &held).map_err(|_| Unavailable)?;
            } else {
                check_partial(&choice)?;
            }
            return Ok(Some(choice.pairing));
        }
        paths.historical_pairing(&paths.default_pairing()?)
    })()
    .map_err(|_| Error::PairingStorageUnavailable)
}

/// Read the completed pairing's public pins without opening either owner secret.
#[cfg(target_os = "macos")]
pub(crate) struct MonitorPins {
    pub(crate) pairing: PathBuf,
    pub(crate) source: [u8; 33],
    pub(crate) owner: [u8; 33],
}

#[cfg(target_os = "macos")]
pub(crate) fn monitor_pins(home: &Path) -> Result<Option<MonitorPins>> {
    let paths = Paths::new(home)?;
    let Some(Selection {
        choice,
        ready: Some(keys),
    }) = recorded(&paths)?
    else {
        return Ok(None);
    };
    let (held, owner) = pairing_directory(&choice.pairing)?;
    let source = read_private_fixed(&choice.pairing, PEER).map_err(|_| Unavailable)?;
    let owner_pin: [u8; 33] = keys[..33].try_into().unwrap();
    if source != choice.source
        || owner_pin == source
        || secp256k1::validate_public_key(&owner_pin).is_err()
    {
        return Err(Unavailable);
    }
    verify_directory(&choice.pairing, owner, &held).map_err(|_| Unavailable)?;
    Ok(Some(MonitorPins {
        pairing: choice.pairing,
        source,
        owner: owner_pin,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    struct Home(PathBuf);

    impl Home {
        fn new() -> Self {
            let nonce = super::super::random().unwrap();
            let home = std::env::temp_dir()
                .canonicalize()
                .unwrap()
                .join(format!("olivine-owner-location-{}", hex(nonce.as_bytes())));
            ensure_private_directory(&home).unwrap();
            let support = home.join("Library/Application Support");
            fs::create_dir_all(&support).unwrap();
            fs::set_permissions(&support, fs::Permissions::from_mode(0o755)).unwrap();
            Self(home)
        }

        fn installation_key(&self, seed: u8) -> (PathBuf, [u8; 33]) {
            let key = secp256k1::public_key(&[seed; 32]).unwrap();
            let path = self.0.join(format!("installation-{seed}.txt"));
            fs::write(&path, format!("{}\n", hex(&key))).unwrap();
            (path, key)
        }
    }

    impl Drop for Home {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    fn create_0755_directory(path: &Path) {
        fs::create_dir(path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn published(pairing: &Path) -> Vec<Vec<u8>> {
        let public = pairing.join(PUBLIC_DOCUMENTS);
        assert_eq!(fs::metadata(&public).unwrap().mode() & 0o7777, 0o700);
        assert_eq!(fs::read_dir(&public).unwrap().count(), 2);
        [SIGNING_DOCUMENT, RECIPIENT_DOCUMENT]
            .map(|name| {
                let bytes = fs::read(public.join(name)).unwrap();
                assert_eq!(bytes, fs::read(pairing.join(name)).unwrap());
                bytes
            })
            .into()
    }

    #[test]
    fn enrollment_retains_the_exact_default_key_across_initial_pairing_and_retry() {
        for interrupted in [false, true] {
            let home = Home::new();
            let paths = Paths::new(&home.0).unwrap();
            let (_, source) = home.installation_key(1);
            let (_, wrong) = home.installation_key(2);
            assert!(pair_enrollment(&home.0, wrong, source).is_err());
            assert!(!paths.app().exists());

            let pairing = paths.app().join("Private").join(PAIRING);
            assert_eq!(paths.default_pairing().unwrap(), pairing);
            assert_eq!(paths.state(), paths.app().join("Private").join(STATE));
            let owner = enrollment_key(&home.0).unwrap().unwrap();
            assert!(key_only(&pairing).unwrap());
            assert_eq!(enrollment_key(&home.0).unwrap(), Some(owner));
            assert_eq!(owner_device_pairing(&home.0).unwrap(), None);
            assert!(pair_enrollment(&home.0, wrong, source).is_err());
            assert!(!paths.state().exists());

            if interrupted {
                let state = paths.state();
                ensure_private_directory(state).unwrap();
                let choice = Choice {
                    pairing: pairing.clone(),
                    source,
                };
                retain(state, CHOICE, &choice.encode().unwrap()).unwrap();
                assert_eq!(enrollment_key(&home.0).unwrap(), None);
            }
            pair_enrollment(&home.0, owner, source).unwrap();
            pairing_ready_for_source(&home.0, source).unwrap();
            let initial = published(&pairing);
            assert_eq!(Identity::load(&pairing).unwrap().public, owner);
            assert_eq!(enrollment_key(&home.0).unwrap(), None);
            assert!(pair_enrollment(&home.0, wrong, source).is_err());
            assert!(pair_enrollment(&home.0, owner, wrong).is_err());
            pair_enrollment(&home.0, owner, source).unwrap();
            assert_eq!(published(&pairing), initial);
        }
    }

    #[test]
    fn existing_default_pairing_reopens_and_refuses_switch_or_missing_private_key() {
        let home = Home::new();
        let paths = Paths::new(&home.0).unwrap();
        create_0755_directory(paths.app());
        let pairing = paths.app().join(PAIRING);
        #[cfg(target_os = "macos")]
        create_0755_directory(&pairing);
        #[cfg(not(target_os = "macos"))]
        ensure_private_directory(&pairing).unwrap();
        let before = fs::metadata(&pairing).unwrap();
        assert_eq!(owner_device_pairing(&home.0).unwrap(), None);
        let (key, source) = home.installation_key(1);
        assert!(pairing_ready_for_source(&home.0, source).is_err());
        pair_on_owner_device(&home.0, None, &key).unwrap();
        assert_eq!(fs::metadata(paths.app()).unwrap().mode() & 0o7777, 0o755);
        let after = fs::metadata(&pairing).unwrap();
        assert_eq!(after.mode() & 0o7777, 0o700);
        assert_eq!((before.dev(), before.ino()), (after.dev(), after.ino()));
        let initial = published(&pairing);
        pairing_ready_for_source(&home.0, source).unwrap();
        let (wrong, wrong_source) = home.installation_key(2);
        assert!(pair_on_owner_device(&home.0, None, &wrong).is_err());
        assert!(pairing_ready_for_source(&home.0, wrong_source).is_err());
        assert!(pair_on_owner_device(&home.0, Some(&home.0), &key).is_err());
        assert!(!home.0.join(PAIRING).exists());
        assert_eq!(
            owner_device_pairing(&home.0).unwrap(),
            Some(pairing.clone())
        );
        pair_on_owner_device(&home.0, None, &key).unwrap();
        assert_eq!(published(&pairing), initial);
        let extra = pairing.join(PUBLIC_DOCUMENTS).join("stray.txt");
        fs::write(&extra, b"unrelated").unwrap();
        assert!(pairing_ready_for_source(&home.0, source).is_err());
        fs::remove_file(&extra).unwrap();
        fs::set_permissions(&pairing, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(pair_on_owner_device(&home.0, None, &key).is_err());
        assert_eq!(fs::metadata(&pairing).unwrap().mode() & 0o7777, 0o755);
        fs::set_permissions(&pairing, fs::Permissions::from_mode(0o700)).unwrap();

        fs::remove_file(pairing.join(shared::OWNER_SECRET)).unwrap();
        assert!(owner_device_pairing(&home.0).is_err());
        assert!(pair_on_owner_device(&home.0, None, &key).is_err());
        assert!(!pairing.join(shared::OWNER_SECRET).exists());
        assert_eq!(published(&pairing), initial);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn refuses_shared_nonempty_symlink_and_wrong_owner_pairing_folders() {
        use std::{os::unix::fs::symlink, process::Command};

        let home = Home::new();
        let paths = Paths::new(&home.0).unwrap();
        let (key, _) = home.installation_key(5);
        let parent = home.0.join("Chosen Folder");
        fs::create_dir(&parent).unwrap();
        let pairing = parent.join(PAIRING);
        create_0755_directory(&pairing);
        let before = fs::metadata(&pairing).unwrap();
        let attempt = || {
            assert!(pair_on_owner_device(&home.0, Some(&parent), &key).is_err());
            assert!(!paths.app().exists());
            assert!(!pairing.join(KEY).exists());
        };
        let mode = || fs::metadata(&pairing).unwrap().mode() & 0o7777;
        let chmod = |path: &Path, args: &[&str]| {
            assert!(
                Command::new("/bin/chmod")
                    .args(args)
                    .arg(path)
                    .status()
                    .unwrap()
                    .success()
            );
        };

        assert!(tighten_empty_pairing(&pairing, &before, before.uid().wrapping_add(1)).is_err());
        assert_eq!(mode(), 0o755);
        fs::write(pairing.join("keep.txt"), b"preserve me").unwrap();
        attempt();
        assert_eq!(mode(), 0o755);
        assert_eq!(fs::read(pairing.join("keep.txt")).unwrap(), b"preserve me");
        fs::remove_file(pairing.join("keep.txt")).unwrap();

        chmod(&pairing, &["0775"]);
        attempt();
        assert_eq!(mode(), 0o775);
        chmod(&pairing, &["0755"]);
        for shared in [&pairing, &parent] {
            chmod(shared, &["+a", "everyone allow list,search"]);
            attempt();
            assert_eq!(mode(), 0o755);
            assert!(check_no_acl(shared).is_err());
            chmod(shared, &["-N"]);
        }

        let unrelated = parent.join("unrelated");
        fs::rename(&pairing, &unrelated).unwrap();
        symlink(&unrelated, &pairing).unwrap();
        attempt();
        assert!(fs::symlink_metadata(&pairing).unwrap().is_symlink());
        assert_eq!(mode(), 0o755);
        assert_eq!(fs::read_dir(unrelated).unwrap().count(), 0);
    }

    #[test]
    fn pending_custom_choice_reopens_before_creating_pairing_material() {
        let home = Home::new();
        let paths = Paths::new(&home.0).unwrap();
        let (key, source) = home.installation_key(3);
        let parent = home.0.join("Chosen Folder");
        fs::create_dir(&parent).unwrap();
        let pairing = parent.join(PAIRING);
        ensure_private_directory(&pairing).unwrap();
        fs::write(pairing.join("other.txt"), b"leave it here").unwrap();
        assert!(pair_on_owner_device(&home.0, Some(&parent), &key).is_err());
        assert!(!paths.state().exists());
        assert_eq!(
            fs::read(pairing.join("other.txt")).unwrap(),
            b"leave it here"
        );
        fs::remove_dir_all(&pairing).unwrap();

        // The choice was saved immediately before the first pairing write.
        paths.prepare_parents(&pairing).unwrap();
        ensure_private_directory(paths.state()).unwrap();
        let pending = Choice {
            pairing: pairing.clone(),
            source,
        };
        retain(paths.state(), CHOICE, &pending.encode().unwrap()).unwrap();
        assert_eq!(enrollment_key(&home.0).unwrap(), None);
        assert_eq!(
            owner_device_pairing(&home.0).unwrap(),
            Some(pairing.clone())
        );
        assert!(pair_on_owner_device(&home.0, Some(&home.0), &key).is_err());
        assert!(!pairing.exists());
        pair_on_owner_device(&home.0, None, &key).unwrap();
        let initial = published(&pairing);
        pair_on_owner_device(&home.0, Some(&parent), &key).unwrap();
        assert_eq!(
            owner_device_pairing(&home.0).unwrap(),
            Some(pairing.clone())
        );
        assert_eq!(published(&pairing), initial);
        assert!(!paths.default_pairing().unwrap().exists());
    }

    #[test]
    fn reserved_legacy_key_and_saved_state_stay_with_the_original_pairing() {
        let home = Home::new();
        let paths = Paths::new(&home.0).unwrap();
        let pairing = paths.app().join(PAIRING);
        let state = paths.app().join(STATE);
        let private = paths.app().join("Private");
        create_0755_directory(paths.app());
        ensure_private_directory(&pairing).unwrap();
        ensure_private_directory(&state).unwrap();
        let owner = super::super::create_identity(&pairing).unwrap();
        let (key, source) = home.installation_key(6);
        assert_eq!(enrollment_key(&home.0).unwrap(), Some(owner));
        assert!(!private.exists());

        ensure_private_directory(&private).unwrap();
        ensure_private_directory(&private.join("wallets")).unwrap();
        pair_enrollment(&home.0, owner, source).unwrap();
        pairing_ready_for_source(&home.0, source).unwrap();
        assert_eq!(
            owner_device_pairing(&home.0).unwrap(),
            Some(pairing.clone())
        );
        assert!(state.join(CHOICE).is_file() && state.join(READY).is_file());
        assert!(!private.join(STATE).exists());
        assert!(!private.join(PAIRING).exists());

        let alternate = private.join(PAIRING);
        ensure_private_directory(&alternate).unwrap();
        let alternate_owner = super::super::create_identity(&alternate).unwrap();
        assert_ne!(alternate_owner, owner);
        pair_on_owner_device(&home.0, None, &key).unwrap();
        pair_enrollment(&home.0, owner, source).unwrap();
        assert_eq!(
            owner_device_pairing(&home.0).unwrap(),
            Some(pairing.clone())
        );
        assert_eq!(Identity::load(&pairing).unwrap().public, owner);
        assert!(key_only(&alternate).unwrap());
    }

    #[test]
    fn two_unbound_default_pairings_are_refused_in_place() {
        let home = Home::new();
        let paths = Paths::new(&home.0).unwrap();
        let legacy = paths.app().join(PAIRING);
        let private = paths.app().join("Private").join(PAIRING);
        paths.locations.ensure_private_root().unwrap();
        for directory in [&legacy, &private] {
            ensure_private_directory(directory).unwrap();
            super::super::create_identity(directory).unwrap();
        }
        let (key, _) = home.installation_key(7);
        assert!(enrollment_key(&home.0).is_err());
        assert!(owner_device_pairing(&home.0).is_err());
        assert!(pair_on_owner_device(&home.0, None, &key).is_err());
        assert!(!paths.state().exists());
        assert!(key_only(&legacy).unwrap());
        assert!(key_only(&private).unwrap());
    }

    #[test]
    fn a_sole_previous_pairing_is_adopted_with_the_same_keys() {
        let home = Home::new();
        let (key, source) = home.installation_key(4);
        let prior = home
            .0
            .join("Library/Application Support/Olivine Backup Handoff");
        prepare_pairing(&prior, &source).unwrap();
        assert_eq!(enrollment_key(&home.0).unwrap(), None);
        assert_eq!(owner_device_pairing(&home.0).unwrap(), Some(prior.clone()));
        pair_on_owner_device(&home.0, None, &key).unwrap();
        assert_eq!(owner_device_pairing(&home.0).unwrap(), Some(prior.clone()));
        published(&prior);
        assert!(!home.0.join(PAIRING).exists());
    }
}

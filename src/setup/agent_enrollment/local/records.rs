//! Configuration and build selection shared by activation and the writer.

use super::{BAD_RECORD, DENIED, Reservation, STORAGE, now, sha256, take};
use crate::{
    authority::Policy,
    bip32::AccountPath,
    contextual::Profile,
    hmac::HmacSha256,
    setup::{PrivateDirectory, Result, connection, first_run},
    wallet::{Enrollment, Wallet},
};
use std::{env, fs, net::SocketAddr, os::unix::fs::MetadataExt, path::PathBuf};

const MAGIC: &[u8; 8] = b"OLIVLOC1";
const HOSTED_MAGIC: &[u8; 8] = b"OLIVLOC2";
const PUBLIC_MAINNET_MAGIC: &[u8; 8] = b"OLIVLOC3";

pub(super) fn executable() -> Result<PathBuf> {
    env::current_exe()
        .and_then(fs::canonicalize)
        .map_err(|_| DENIED)
}

pub(super) fn image_digest() -> Result<[u8; 32]> {
    #[cfg(target_os = "linux")]
    let path = PathBuf::from("/proc/self/exe");
    #[cfg(target_os = "macos")]
    let path = executable()?;
    super::super::runner::executable_digest(&path).map_err(|_| DENIED)
}

pub(super) fn bind_directory(directory: &PrivateDirectory) -> Result<[u8; 32]> {
    directory.verify().map_err(|_| STORAGE)?;
    let metadata = fs::symlink_metadata(directory.path()).map_err(|_| STORAGE)?;
    directory.verify().map_err(|_| STORAGE)?;
    let mut hash = crate::hash::Sha256::new();
    hash.update(b"olivine/local-storage/v1\0");
    hash.update(&metadata.dev().to_le_bytes());
    hash.update(&metadata.ino().to_le_bytes());
    hash.update(&metadata.uid().to_le_bytes());
    hash.update(directory.path().as_os_str().as_encoded_bytes());
    Ok(hash.finalize())
}

pub(super) fn mac(key: &[u8; 32], purpose: &[u8], bytes: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new(key);
    mac.update(b"olivine/local-enrollment/v1\0");
    mac.update(purpose);
    mac.update(bytes);
    mac.finalize()
}

pub(super) struct Configuration {
    pub(super) hosted: bool,
    pub(super) mainnet_birth: Option<[u8; 32]>,
    pub(super) profile: Profile,
    pub(super) policy: Policy,
    pub(super) expires: Option<u64>,
    pub(super) peer: SocketAddr,
    pub(super) ids: [[u8; 16]; 3],
    pub(super) installation: [u8; 32],
    pub(super) executable_path: [u8; 32],
    pub(super) executable: [u8; 32],
    pub(super) request: [u8; 32],
    pub(super) reservation: [u8; 32],
    pub(super) version: Version,
}

impl Configuration {
    pub(super) fn public_mainnet(&self) -> bool {
        self.mainnet_birth.is_some()
    }

    pub(super) fn encode(&self) -> Vec<u8> {
        let mut bytes = match (self.hosted, self.public_mainnet()) {
            (true, true) => PUBLIC_MAINNET_MAGIC,
            (true, false) => HOSTED_MAGIC,
            (false, _) => MAGIC,
        }
        .to_vec();
        bytes.push(match self.profile {
            Profile::Mainnet => 1,
            Profile::Chipnet => 2,
        });
        bytes.push(match self.policy {
            Policy::ApprovalRequired => 1,
            Policy::Autonomous => 2,
        });
        bytes.extend_from_slice(&self.expires.unwrap_or(0).to_le_bytes());
        for id in &self.ids {
            bytes.extend_from_slice(id);
        }
        for scope in [
            self.installation,
            self.executable_path,
            self.executable,
            self.request,
            self.reservation,
        ] {
            bytes.extend_from_slice(&scope);
        }
        bytes.extend(self.version.encode());
        if let Some(birth) = self.mainnet_birth {
            bytes.extend(birth);
        }
        bytes.extend_from_slice(self.peer.to_string().as_bytes());
        bytes
    }

    pub(super) fn decode(bytes: &[u8]) -> Result<Self> {
        let (hosted, public_mainnet, mut input) = if let Some(input) = bytes.strip_prefix(MAGIC) {
            (false, false, input)
        } else if let Some(input) = bytes.strip_prefix(HOSTED_MAGIC) {
            (true, false, input)
        } else {
            (
                true,
                true,
                bytes.strip_prefix(PUBLIC_MAINNET_MAGIC).ok_or(BAD_RECORD)?,
            )
        };
        let profile = match *take::<1>(&mut input)? {
            [1] => Profile::Mainnet,
            [2] => Profile::Chipnet,
            _ => return Err(BAD_RECORD),
        };
        let policy = match *take::<1>(&mut input)? {
            [1] => Policy::ApprovalRequired,
            [2] => Policy::Autonomous,
            _ => return Err(BAD_RECORD),
        };
        let expires = u64::from_le_bytes(*take(&mut input)?);
        let ids = [*take(&mut input)?, *take(&mut input)?, *take(&mut input)?];
        let config = Self {
            hosted,
            profile,
            policy,
            expires: (expires != 0).then_some(expires),
            ids,
            installation: *take(&mut input)?,
            executable_path: *take(&mut input)?,
            executable: *take(&mut input)?,
            request: *take(&mut input)?,
            reservation: *take(&mut input)?,
            version: Version::decode(&mut input)?,
            mainnet_birth: if public_mainnet {
                Some(*take(&mut input)?)
            } else {
                None
            },
            peer: std::str::from_utf8(input)
                .ok()
                .and_then(|peer| peer.parse().ok())
                .ok_or(BAD_RECORD)?,
        };
        if ids.contains(&[0; 16])
            || ids[0] == ids[1]
            || ids[0] == ids[2]
            || ids[1] == ids[2]
            || [
                config.installation,
                config.executable_path,
                config.executable,
                config.request,
                config.reservation,
            ]
            .contains(&[0; 32])
            || expires > 253_402_300_799
            || (public_mainnet
                && (profile != Profile::Mainnet
                    || config.peer != first_run::OFFLINE
                    || config.mainnet_birth == Some([0; 32])))
            || (config.peer.port() == 0 && config.peer != first_run::OFFLINE)
            || config.peer.ip().is_unspecified()
            || config.peer.ip().is_multicast()
            || config.encode() != bytes
        {
            return Err(BAD_RECORD);
        }
        Ok(config)
    }

    pub(super) fn check_location(&self, root: &PrivateDirectory) -> Result<()> {
        if self.installation != bind_directory(root)?
            || self.executable_path != sha256(executable()?.as_os_str().as_encoded_bytes())
        {
            return Err(DENIED);
        }
        Ok(())
    }

    pub(super) fn first_receive_request(&self) -> [u8; 32] {
        mac(&self.request, b"first-receive", &self.reservation)
    }

    pub(super) fn enrollment(&self) -> Enrollment {
        Enrollment {
            wallet_id: self.ids[0],
            account_id: self.ids[2],
            profile: self.profile,
            request_key: self.request,
            capabilities: connection::Scope::Payments.capabilities(),
            expires_at: self.expires,
        }
    }

    pub(super) fn check_time(&self) -> Result<()> {
        let now = now()?;
        if self.expires.is_some_and(|expires| now >= expires) {
            Err(DENIED)
        } else {
            Ok(())
        }
    }

    pub(super) fn check_wallet(&self, wallet: &Wallet) -> Result<()> {
        let (path, key) = wallet
            .delegated_public_account(self.ids, self.policy)
            .map_err(|_| DENIED)?;
        if !self.matches_account(path, key) {
            return Err(DENIED);
        }
        Ok(())
    }

    pub(super) fn matches_account(&self, path: AccountPath, key: crate::bip32::PublicKey) -> bool {
        Reservation::from_public(self.ids, path, key)
            .is_ok_and(|reservation| sha256(&reservation.encode()) == self.reservation)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Version(pub(super) [u32; 4]);

impl Version {
    #[cfg(target_os = "macos")]
    pub(super) fn name(self) -> String {
        let [major, minor, patch, rank] = self.0;
        if rank == u32::MAX {
            format!("{major}.{minor}.{patch}")
        } else {
            format!("{major}.{minor}.{patch}-rc.{rank}")
        }
    }

    pub(super) fn current() -> Result<Self> {
        let version = env!("CARGO_PKG_VERSION");
        let (release, rank) = if let Some((release, rc)) = version.split_once("-rc.") {
            let rank: u32 = rc.parse().map_err(|_| DENIED)?;
            if rank == 0 || rank == u32::MAX {
                return Err(DENIED);
            }
            (release, rank)
        } else {
            (version, u32::MAX)
        };
        let mut components = release.split('.');
        let mut next = || {
            components
                .next()
                .and_then(|part| part.parse::<u32>().ok())
                .ok_or(DENIED)
        };
        let version = Self([next()?, next()?, next()?, rank]);
        if components.next().is_some() {
            return Err(DENIED);
        }
        Ok(version)
    }

    pub(super) fn encode(self) -> Vec<u8> {
        self.0.into_iter().flat_map(u32::to_le_bytes).collect()
    }

    pub(super) fn decode(bytes: &mut &[u8]) -> Result<Self> {
        let mut version = [0; 4];
        for component in &mut version {
            *component = u32::from_le_bytes(*take(bytes)?);
        }
        if version[3] == 0 {
            return Err(BAD_RECORD);
        }
        Ok(Self(version))
    }
}

pub(super) fn part<'a>(bytes: &mut &'a [u8]) -> Result<&'a [u8]> {
    let size = usize::from(u16::from_le_bytes(*take(bytes)?));
    let (part, rest) = bytes.split_at_checked(size).ok_or(BAD_RECORD)?;
    *bytes = rest;
    Ok(part)
}

pub(super) fn append_part(output: &mut Vec<u8>, part: &[u8]) {
    let size = u16::try_from(part.len()).expect("bounded enrollment field");
    output.extend_from_slice(&size.to_le_bytes());
    output.extend_from_slice(part);
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Build {
    pub(super) version: Version,
    pub(super) digest: [u8; 32],
    pub(super) predecessor: Option<[u8; 32]>,
}

impl Build {
    pub(super) fn record(self, key: &[u8; 32], pin: &[u8; 32]) -> Vec<u8> {
        let mut bytes = self.version.encode();
        bytes.extend(self.digest);
        if let Some(predecessor) = self.predecessor {
            bytes.extend(predecessor);
        }
        let tag = mac(key, b"selected-build", &[pin.as_slice(), &bytes].concat());
        bytes.extend(tag);
        bytes
    }

    pub(super) fn decode(mut bytes: &[u8]) -> Result<Self> {
        let version = Version::decode(&mut bytes)?;
        let digest = *take(&mut bytes)?;
        let predecessor = match bytes.len() {
            32 => None,
            64 => Some(*take(&mut bytes)?),
            _ => return Err(BAD_RECORD),
        };
        let _: &[u8; 32] = take(&mut bytes)?;
        if digest == [0; 32] || predecessor.is_some_and(|id| id == [0; 32] || id == digest) {
            return Err(BAD_RECORD);
        }
        Ok(Self {
            version,
            digest,
            predecessor,
        })
    }

    pub(super) fn replacement(self, selected: Self) -> Result<Option<Self>> {
        if selected == self {
            return Ok(None);
        }
        if self.predecessor != Some(selected.digest)
            || self.digest == selected.digest
            || self.version <= selected.version
        {
            return Err(DENIED);
        }
        Ok(Some(self))
    }
}

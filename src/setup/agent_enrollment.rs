//! A dedicated account exchange over an owner-controlled transport.

pub(super) mod local;
#[cfg(target_os = "macos")]
pub(super) mod owner;
mod platform;
mod runner;
pub(super) mod selector;
#[cfg(test)]
mod tests;
mod update;
mod update_exchange;
mod wire;

#[cfg(target_os = "macos")]
use super::owner_browser::http::ProtectedBytes;
use super::{Result, layout::PrivateDirectory};
use crate::{
    backup_handoff::hpke,
    bip32::{AccountPath, PublicKey, Seed},
    cashaddr,
    contextual::Profile,
    hash::sha256,
    json::{self, Limits, Value},
    runtime_client::CredentialName,
    secp256k1,
    wallet::{Secret, fresh_client_nonce},
    wallet_disk::{read_private_bounded, read_private_fixed, verify_private_published},
    wallet_state::{hex, unhex},
};
#[cfg(target_os = "macos")]
use std::path::Path;
use std::{io, net::SocketAddr, time::SystemTime};

pub(super) use runner::run;

#[cfg(target_os = "macos")]
pub(super) fn read_public_record(text: &str) -> Result<Vec<u8>> {
    wire::parse_text(text)
}

const BAD_RECORD: &str =
    "The enrollment record does not match the trusted installation and request.";
const NO_TRUST: &str = "Olivine could not verify this installation, private chat or client isolation. Use a trusted isolated installation.";
const STORAGE: &str =
    "The private enrollment records are unavailable. Keep them and retry the same request.";
const SCOPE: &str = "scope.json";
const MAX_SCOPE: usize = 4_096;
const PROOF_DOMAIN: &[u8] = b"olivine/account-recovery-verification/v1\0";

fn nonce() -> Result<[u8; 32]> {
    fresh_client_nonce().map_err(|_| STORAGE)
}

fn now() -> Result<u64> {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| "Check the system clock before continuing enrollment.")
}

fn decode_hex(text: &str) -> Result<Vec<u8>> {
    let (pairs, tail) = text.as_bytes().as_chunks::<2>();
    if !tail.is_empty() {
        return Err(BAD_RECORD);
    }
    pairs
        .iter()
        .map(|pair| {
            std::str::from_utf8(pair)
                .ok()
                .and_then(|pair| unhex::<1>(pair).ok())
                .map(|byte| byte[0])
                .ok_or(BAD_RECORD)
        })
        .collect()
}

fn read(directory: &PrivateDirectory, name: &str, maximum: usize) -> Result<Option<Vec<u8>>> {
    directory.verify().map_err(|_| STORAGE)?;
    match read_private_bounded(directory.path(), name, maximum) {
        Ok(record) => Ok(Some(record)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(STORAGE),
    }
}

fn retain(directory: &PrivateDirectory, name: &str, bytes: &[u8]) -> Result<()> {
    directory.verify().map_err(|_| STORAGE)?;
    if directory.publish(name, bytes).is_ok() {
        return Ok(());
    }
    verify_private_published(directory.path(), name, bytes.len(), |retained| {
        if bytes == retained {
            Ok(())
        } else {
            Err(io::ErrorKind::InvalidData.into())
        }
    })
    .ok()
    .filter(|&published| published)
    .map(|_| ())
    .ok_or(STORAGE)
}

fn replace(directory: &PrivateDirectory, name: &str, bytes: &[u8]) -> Result<()> {
    directory.replace(name, bytes).map_err(|_| STORAGE)
}

fn field<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    let Value::Object(fields) = value else {
        return None;
    };
    fields
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value)
}

fn string_field<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    let Some(Value::String(text)) = field(value, key) else {
        return None;
    };
    Some(text)
}

struct Trust {
    id: [u8; 32],
    mac_signing: [u8; 33],
    mac_recipient: [u8; 32],
    runner_signing: [u8; 33],
    runner_recipient: [u8; 32],
    review_signing: Option<[u8; 33]>,
    launcher: [u8; 32],
    client: String,
    installation: String,
    profile: Profile,
    uid: u32,
    runner_peer: SocketAddr,
    mac_peer: SocketAddr,
    platform: Option<platform::Scope>,
}

impl Trust {
    fn read(directory: &PrivateDirectory) -> Result<Self> {
        let bytes = read(directory, SCOPE, MAX_SCOPE)?.ok_or(NO_TRUST)?;
        Self::parse(&bytes)
    }

    fn parse(bytes: &[u8]) -> Result<Self> {
        let value = json::parse(bytes, Limits::WIRE).map_err(|_| NO_TRUST)?;
        let text = |name| string_field(&value, name).ok_or(NO_TRUST);
        let fixed32 = |name| unhex::<32>(text(name)?).map_err(|_| NO_TRUST);
        let pinned = |name| {
            let key = unhex::<33>(text(name)?).map_err(|_| NO_TRUST)?;
            secp256k1::validate_public_key(&key).map_err(|_| NO_TRUST)?;
            Ok(key)
        };
        let peer = |name| -> Result<SocketAddr> {
            let address: SocketAddr = text(name)?.parse().map_err(|_| NO_TRUST)?;
            if address.port() == 0 || address.ip().is_unspecified() || address.ip().is_multicast() {
                return Err(NO_TRUST);
            }
            Ok(address)
        };
        let profile = match text("network")? {
            "mainnet" => Profile::Mainnet,
            "chipnet" => Profile::Chipnet,
            _ => return Err(NO_TRUST),
        };
        let mac_signing = pinned("mac_signing")?;
        let runner_signing = pinned("runner_signing")?;
        let mac_recipient = fixed32("mac_recipient")?;
        let runner_recipient = fixed32("runner_recipient")?;
        let launcher = fixed32("launcher_sha256")?;
        let review_signing = field(&value, "review_signing")
            .map(|_| pinned("review_signing"))
            .transpose()?;
        let client = text("client")?;
        let installation = text("installation")?;
        let uid = text("isolated_uid")?.parse::<u32>().map_err(|_| NO_TRUST)?;
        let runner_peer = peer("runner_peer")?;
        let mac_peer = peer("mac_peer")?;
        let owner = fixed32("owner")?;
        let channel = fixed32("chat")?;
        let installation_id = fixed32("installation_id")?;
        let platform = match text("schema")? {
            "1" if ["platform_id", "access_signing", "grant_expires_at"]
                .iter()
                .all(|name| field(&value, name).is_none()) =>
            {
                None
            }
            "2" => {
                let platform_id = fixed32("platform_id")?;
                let access_signing = pinned("access_signing")?;
                let expires_at = field(&value, "grant_expires_at")
                    .map(|_| {
                        text("grant_expires_at")?
                            .parse::<u64>()
                            .ok()
                            .filter(|time| (1..=253_402_300_799).contains(time))
                            .ok_or(NO_TRUST)
                    })
                    .transpose()?;
                if platform_id == [0; 32]
                    || [Some(mac_signing), Some(runner_signing), review_signing]
                        .contains(&Some(access_signing))
                {
                    return Err(NO_TRUST);
                }
                Some(platform::Scope {
                    owner,
                    channel,
                    platform_id,
                    installation_id,
                    access_signing,
                    expires_at,
                })
            }
            _ => return Err(NO_TRUST),
        };
        if text("isolation")? != "dedicated-uid"
            || [owner, channel, installation_id, launcher].contains(&[0; 32])
            || uid == 0
            || mac_signing == runner_signing
            || mac_recipient == runner_recipient
            || runner_peer == mac_peer
            || review_signing.is_some_and(|key| key == mac_signing || key == runner_signing)
            || [mac_recipient, runner_recipient]
                .iter()
                .any(|key| crate::https::x25519::shared_secret(&[42; 32], key).is_none())
            || !crate::backup_handoff::monitor::valid_installation(installation)
            || CredentialName::new(client.into()).is_err()
        {
            return Err(NO_TRUST);
        }
        Ok(Self {
            id: sha256(bytes),
            mac_signing,
            mac_recipient,
            runner_signing,
            runner_recipient,
            review_signing,
            launcher,
            client: client.into(),
            installation: installation.into(),
            profile,
            uid,
            runner_peer,
            mac_peer,
            platform,
        })
    }

    fn keys(&self, directory: &PrivateDirectory, mac: bool) -> Result<(Secret<32>, Secret<32>)> {
        let load = |file| {
            read_private_fixed::<32>(directory.path(), file)
                .map(Secret::from_bytes)
                .map_err(|_| NO_TRUST)
        };
        let signing = load("local-signing.key")?;
        let recipient = load("local-recipient.key")?;
        let (expected_signing, expected_recipient) = if mac {
            (self.mac_signing, self.mac_recipient)
        } else {
            (self.runner_signing, self.runner_recipient)
        };
        if secp256k1::public_key(signing.as_bytes()).ok() != Some(expected_signing)
            || hpke::public_key(recipient.as_bytes()) != expected_recipient
        {
            return Err(NO_TRUST);
        }
        Ok((signing, recipient))
    }
}

#[derive(Clone, PartialEq, Eq)]
struct Reservation {
    ids: [[u8; 16]; 3],
    path: AccountPath,
    public: [u8; 33],
    chain_code: [u8; 32],
    receive: [u8; 20],
    change: [u8; 20],
}

impl Reservation {
    fn derive(profile: Profile, ids: [[u8; 16]; 3], seed: &Seed) -> Result<Self> {
        let (path, account) = seed
            .public_account(profile == Profile::Chipnet)
            .map_err(|_| BAD_RECORD)?;
        Self::from_public(ids, path, account)
    }

    fn from_public(ids: [[u8; 16]; 3], path: AccountPath, account: PublicKey) -> Result<Self> {
        if !path.isolates_account()
            || ids.contains(&[0; 16])
            || ids[0] == ids[1]
            || ids[0] == ids[2]
            || ids[1] == ids[2]
        {
            return Err("Choose a dedicated account path with a hardened final component.");
        }
        let address = |branch| {
            account
                .child(branch)
                .and_then(|branch| branch.child(0))
                .map(|child| cashaddr::hash160(&child.public_key()))
                .map_err(|_| BAD_RECORD)
        };
        Ok(Self {
            ids,
            path,
            public: account.public_key(),
            chain_code: account.chain_code(),
            receive: address(0)?,
            change: address(1)?,
        })
    }

    fn encode(&self) -> Vec<u8> {
        let path = self.path.to_string();
        let mut bytes = Vec::with_capacity(153 + path.len());
        for id in self.ids {
            bytes.extend_from_slice(&id);
        }
        bytes.extend_from_slice(&self.public);
        bytes.extend_from_slice(&self.chain_code);
        bytes.extend_from_slice(&self.receive);
        bytes.extend_from_slice(&self.change);
        bytes.extend_from_slice(path.as_bytes());
        bytes
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() <= 153 || bytes.len() > 3_300 {
            return Err(BAD_RECORD);
        }
        let path_text = std::str::from_utf8(&bytes[153..]).map_err(|_| BAD_RECORD)?;
        let path: AccountPath = path_text.parse().map_err(|_| BAD_RECORD)?;
        if !path.isolates_account() || path.to_string() != path_text {
            return Err(BAD_RECORD);
        }
        let ids = [0, 16, 32].map(|offset| {
            bytes[offset..offset + 16]
                .try_into()
                .expect("identity length")
        });
        let public = bytes[48..81].try_into().expect("public key length");
        let chain_code = bytes[81..113].try_into().expect("chain code length");
        PublicKey::new(public, chain_code).map_err(|_| BAD_RECORD)?;
        Ok(Self {
            ids,
            path,
            public,
            chain_code,
            receive: bytes[113..133].try_into().expect("receive hash length"),
            change: bytes[133..153].try_into().expect("change hash length"),
        })
    }

    fn proof(&self, request: [u8; 32], backup: [u8; 32]) -> [u8; 32] {
        let mut hash = crate::hash::Sha256::new();
        for bytes in [PROOF_DOMAIN, &request, &backup, &self.encode()] {
            hash.update(bytes);
        }
        hash.finalize()
    }
}

#[cfg(target_os = "macos")]
fn trusted_directory(root: &Path, id: [u8; 32]) -> Result<PrivateDirectory> {
    let directory = PrivateDirectory::open(root.join(hex(&id))).map_err(|_| NO_TRUST)?;
    if Trust::read(&directory)?.id != id {
        return Err(NO_TRUST);
    }
    Ok(directory)
}

fn take<'a, const N: usize>(bytes: &mut &'a [u8]) -> Result<&'a [u8; N]> {
    let (part, rest) = bytes.split_first_chunk::<N>().ok_or(BAD_RECORD)?;
    *bytes = rest;
    Ok(part)
}

//! Owner-approved first-use pairing, based on a separately trusted introduction.

use super::{Result, Unavailable, owner_location, read_owner_selected, retain};
use crate::{
    hash::{Sha256, sha256},
    schnorr, secp256k1,
    wallet_disk::{read_private_fixed, verify_private_published},
};
use std::{
    io::{self, ErrorKind},
    path::{Path, PathBuf},
};

const INTRODUCER: &str = "pairing-introducer";
const PUBLIC_KEY: &str = "enrollment-public-key.txt";
const CONFIRMED: &str = "enrollment-confirmed";
const COMPLETED: &str = "enrollment-completed";
const DOMAIN: &[u8] = b"olivine/native-owner-enrollment/v1\0";
const BODY: usize = 139;
const LENGTH: usize = BODY + 64;

pub(crate) struct Introduction {
    bytes: [u8; LENGTH],
    pub(crate) id: [u8; 32],
    pub(crate) owner: [u8; 32],
    pub(crate) request: [u8; 32],
    pub(crate) runner: [u8; 33],
    pub(crate) mac: [u8; 33],
    expires: u64,
}

impl Introduction {
    fn verify(
        bytes: [u8; LENGTH],
        introducer: &[u8; 33],
        expected_owner: &[u8; 32],
    ) -> Result<Self> {
        let mut digest = Sha256::new();
        digest.update(DOMAIN);
        digest.update(&bytes[..BODY]);
        let signature = bytes[BODY..].try_into().expect("fixed signature");
        schnorr::verify(introducer, &digest.finalize(), signature).map_err(|_| Unavailable)?;
        let owner = bytes[1..33].try_into().expect("fixed owner");
        let request = bytes[33..65].try_into().expect("fixed request");
        let runner = bytes[65..98].try_into().expect("fixed runner key");
        let mac = bytes[98..131].try_into().expect("fixed Mac key");
        let expires = u64::from_be_bytes(bytes[131..BODY].try_into().expect("fixed expiry"));
        if bytes[0] != 1
            || &owner != expected_owner
            || request == [0; 32]
            || runner == mac
            || &runner == introducer
            || &mac == introducer
            || expires == 0
        {
            return Err(Unavailable);
        }
        secp256k1::validate_public_key(&runner).map_err(|_| Unavailable)?;
        secp256k1::validate_public_key(&mac).map_err(|_| Unavailable)?;
        Ok(Self {
            id: sha256(&bytes),
            bytes,
            owner,
            request,
            runner,
            mac,
            expires,
        })
    }

    fn matches(&self, mac: &[u8; 33], now: Option<u64>) -> bool {
        self.mac == *mac && now.is_some_and(|now| now < self.expires)
    }
}

struct Enrollment {
    state: PathBuf,
    introducer: [u8; 33],
    owner: [u8; 32],
}

impl Enrollment {
    fn open(home: &Path) -> Result<Option<Self>> {
        let state = home.join("Library/Application Support/Olivine/Owner Handoff State");
        match read_private_fixed::<65>(&state, INTRODUCER) {
            Ok(binding) => {
                let introducer = binding[..33].try_into().expect("fixed introducer key");
                let owner = binding[33..].try_into().expect("fixed owner binding");
                secp256k1::validate_public_key(&introducer).map_err(|_| Unavailable)?;
                if owner == [0; 32] {
                    return Err(Unavailable);
                }
                Ok(Some(Self {
                    state,
                    introducer,
                    owner,
                }))
            }
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(_) => Err(Unavailable),
        }
    }

    fn confirmed(&self) -> Result<Option<Introduction>> {
        let mut result = None;
        verify_private_published(&self.state, CONFIRMED, LENGTH, |bytes| {
            let invalid = |_| io::Error::from(ErrorKind::InvalidData);
            let wire = bytes.try_into().map_err(|_| ErrorKind::InvalidData)?;
            result =
                Some(Introduction::verify(wire, &self.introducer, &self.owner).map_err(invalid)?);
            Ok(())
        })
        .map_err(|_| Unavailable)?;
        Ok(result)
    }

    fn pending(&self, home: &Path, file: &Path, now: Option<u64>) -> Result<Option<Introduction>> {
        let Some(mac) = owner_location::enrollment_key(home)? else {
            return Ok(None);
        };
        let document = format!("{}\n", crate::wallet_state::hex(&mac));
        retain::<67>(
            &self.state,
            PUBLIC_KEY,
            document.as_bytes().try_into().expect("fixed public key"),
        )?;
        // This is a delivery location. Only the independently pinned introducer
        // may authorize an assertion, and it must address the Mac's reserved key.
        let introduction = read_owner_selected(file, LENGTH)
            .and_then(|bytes| bytes.try_into().map_err(|_| Unavailable))
            .and_then(|bytes| Introduction::verify(bytes, &self.introducer, &self.owner))
            .ok()
            .filter(|introduction| introduction.matches(&mac, now));
        Ok(introduction)
    }

    fn completed(&self) -> Result<Option<[u8; 32]>> {
        match read_private_fixed::<32>(&self.state, COMPLETED) {
            Ok(id) => Ok(Some(id)),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(_) => Err(Unavailable),
        }
    }

    fn finish(&self, home: &Path, approved: &Introduction) -> Result<()> {
        match self.completed()? {
            Some(id) if id == approved.id => Ok(()),
            None => {
                owner_location::pair_enrollment(home, approved.mac, approved.runner)?;
                retain(&self.state, COMPLETED, &approved.id)
            }
            _ => Err(Unavailable),
        }
    }
}

pub(crate) fn pending(home: &Path, file: &Path, now: Option<u64>) -> Result<Option<Introduction>> {
    let Some(enrollment) = Enrollment::open(home)? else {
        return Ok(None);
    };
    if enrollment.completed()?.is_some() {
        return Ok(None);
    }
    if let Some(approved) = enrollment.confirmed()? {
        enrollment.finish(home, &approved)?;
        return Ok(None);
    }
    enrollment.pending(home, file, now)
}

pub(crate) fn confirm(home: &Path, file: &Path, id: [u8; 32], now: Option<u64>) -> Result<()> {
    let enrollment = Enrollment::open(home)?.ok_or(Unavailable)?;
    let approved = if let Some(approved) = enrollment.confirmed()? {
        approved
    } else {
        let pending = enrollment.pending(home, file, now)?.ok_or(Unavailable)?;
        if pending.id != id {
            return Err(Unavailable);
        }
        // Commit the exact introduction before creating any peer pin. A lost
        // reply or an interrupted pairing resumes this approval only.
        retain(&enrollment.state, CONFIRMED, &pending.bytes)?;
        pending
    };
    if approved.id != id {
        return Err(Unavailable);
    }
    enrollment.finish(home, &approved)?;
    let pins = owner_location::monitor_pins(home)?.ok_or(Unavailable)?;
    (pins.owner == approved.mac && pins.source == approved.runner)
        .then_some(())
        .ok_or(Unavailable)
}

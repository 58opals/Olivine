//! Explicit owner use of a sealed backup delivered for a monitor.

use super::{
    Binding, Identity, Result, SAVED, SignedRequest, Unavailable, authenticate_recovery_backup,
    deliver, destination, ensure_private_directory, monitor::Offer, package_seed, pairing_keys,
    retain, saved_marker, shared,
};
use crate::{bip32::Seed, wallet::Secret};
use std::path::Path;

struct RecoveryBackup<'a> {
    owner: Identity,
    request: SignedRequest,
    package: &'a [u8],
    binding: Binding,
    code: Secret<64>,
}

impl<'a> RecoveryBackup<'a> {
    fn open(pairing: &Path, bundle: &'a [u8], words_request: &[u8], offer: &Offer) -> Result<Self> {
        let (owner, source) = pairing_keys(pairing)?;
        let (request, package) =
            authenticate_recovery_backup(bundle, words_request, offer, &source, &owner.public)?;
        let request = SignedRequest::decode(request).map_err(|_| Unavailable)?;
        let verified = request
            .verify(&source, &owner.public)
            .map_err(|_| Unavailable)?;
        let binding = verified.binding();
        let enc = verified.encapsulation().ok_or(Unavailable)?;
        let code =
            shared::receive_code(pairing, request.invitation(), binding, &source, &owner, enc)?;
        Ok(Self {
            owner,
            request,
            package,
            binding,
            code,
        })
    }

    fn seed(&self) -> Result<Seed> {
        package_seed(self.package, self.binding, self.code.as_bytes())
    }
}

/// Open the existing seed package and check that it reproduces the signed receive.
pub(crate) fn delivered_monitor_seed(
    pairing: &Path,
    bundle: &[u8],
    words_request: &[u8],
    offer: &Offer,
) -> Result<Seed> {
    RecoveryBackup::open(pairing, bundle, words_request, offer)?.seed()
}

/// Keep a portable encrypted package and its code in separate private destinations.
pub(crate) fn export_delivered_monitor_backup(
    pairing: &Path,
    bundle: &[u8],
    words_request: &[u8],
    offer: &Offer,
    saved: &Path,
    code_dir: &Path,
) -> Result<()> {
    let pairing_root = pairing.canonicalize().map_err(|_| Unavailable)?;
    let saved = destination(saved)?;
    let code_dir = destination(code_dir)?;
    if saved.starts_with(&pairing_root)
        || pairing_root.starts_with(&saved)
        || [&pairing_root, &saved]
            .iter()
            .any(|root| root.starts_with(&code_dir) || code_dir.starts_with(root))
    {
        return Err(Unavailable);
    }
    let backup = RecoveryBackup::open(pairing, bundle, words_request, offer)?;
    let mut seed = backup.seed()?;
    let matched = offer.matches_recovery_seed(&seed);
    seed.clear();
    if !matched {
        return Err(Unavailable);
    }
    ensure_private_directory(&code_dir)?;
    retain(&code_dir, "recovery-code.txt", backup.code.as_bytes())?;
    ensure_private_directory(&saved)?;
    deliver(&saved, &backup.request, backup.package)?;
    retain(&saved, SAVED, &saved_marker(&backup.owner, &backup.request))
}

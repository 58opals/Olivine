//! Verify the protected installation's current selection for an existing enrollment.

use super::{NO_TRUST, Result, Trust, nonce, platform, sha256, take, wire};
use std::path::Path;

const SELECTION: &[u8; 4] = b"OLU1";
const APPROVAL: &[u8; 4] = b"OLUA";
const RESPONSE: usize = 240;
const PROPOSAL: &[u8; 4] = b"OLUP";
pub(super) const SIGNED_PROPOSAL: usize = 4 + 3 * 32 + 2 * (8 + 32) + 2 * 8 + 32 + 64;
pub(super) const COMMIT: usize = SIGNED_PROPOSAL + 64;
pub(super) const INVALID_PROPOSAL: &str =
    "This executable proposal is not valid for the original shared enrollment.";
pub(super) const EXPIRED_PROPOSAL: &str =
    "The executable proposal has expired. Ask the protected installer for a fresh proposal.";
const MAX_REVIEW_AGE: u64 = 86_400;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Binding {
    pub(super) enrollment: [u8; 32],
    pub(super) digest: [u8; 32],
}

pub(super) struct Proposal<'a> {
    pub(super) signed: &'a [u8],
    pub(super) approved: &'a [u8],
    pub(super) request: [u8; 32],
    pub(super) transition: Transition,
    pub(super) issued: u64,
    pub(super) expires: u64,
}

impl<'a> Proposal<'a> {
    #[cfg(target_os = "macos")]
    pub(super) fn enrollment(signed: &[u8]) -> Result<[u8; 32]> {
        if signed.len() != SIGNED_PROPOSAL || !signed.starts_with(PROPOSAL) {
            return Err(INVALID_PROPOSAL);
        }
        Ok(signed[4..36].try_into().expect("fixed proposal length"))
    }

    pub(super) fn verify(record: &'a [u8], trust: &Trust, binding: Binding) -> Result<Self> {
        if !matches!(record.len(), SIGNED_PROPOSAL | COMMIT) {
            return Err(INVALID_PROPOSAL);
        }
        let (signed, approved) = record.split_at(SIGNED_PROPOSAL);
        let installer = &trust
            .platform
            .as_ref()
            .ok_or(INVALID_PROPOSAL)?
            .access_signing;
        let body = wire::authenticate(signed, installer).map_err(|_| INVALID_PROPOSAL)?;
        let mut fields = body.strip_prefix(PROPOSAL).ok_or(INVALID_PROPOSAL)?;
        if *take(&mut fields)? != binding.enrollment
            || *take(&mut fields)? != trust.id
            || *take(&mut fields)? != binding.digest
        {
            return Err(INVALID_PROPOSAL);
        }
        let transition =
            Transition::take(&mut fields, trust.launcher).map_err(|_| INVALID_PROPOSAL)?;
        let issued = u64::from_be_bytes(*take(&mut fields)?);
        let expires = u64::from_be_bytes(*take(&mut fields)?);
        if !(1..=MAX_REVIEW_AGE).contains(&expires.saturating_sub(issued))
            || *take::<32>(&mut fields)? == [0; 32]
            || !fields.is_empty()
        {
            return Err(INVALID_PROPOSAL);
        }
        let proposal = Self {
            signed,
            approved,
            request: sha256(body),
            transition,
            issued,
            expires,
        };
        if !approved.is_empty() {
            proposal.verify_approval(&proposal.approval_record(), trust)?;
        }
        Ok(proposal)
    }

    pub(super) fn current(&self, time: u64) -> Result<()> {
        if (self.issued..self.expires).contains(&time) {
            Ok(())
        } else {
            Err(EXPIRED_PROPOSAL)
        }
    }

    pub(super) fn message(&self) -> Vec<u8> {
        let mut selection = Vec::new();
        self.transition.append(&mut selection);
        selection.extend_from_slice(&self.request);
        approval(&self.signed[36..100], &selection)
    }

    pub(super) fn approval_record(&self) -> Vec<u8> {
        let mut bytes = self.message();
        bytes.extend_from_slice(self.approved);
        bytes
    }

    pub(super) fn verify_approval(&self, bytes: &[u8], trust: &Trust) -> Result<[u8; 64]> {
        let body = wire::authenticate(bytes, &trust.mac_signing).map_err(|_| INVALID_PROPOSAL)?;
        if body != self.message() {
            return Err(INVALID_PROPOSAL);
        }
        bytes[body.len()..].try_into().map_err(|_| INVALID_PROPOSAL)
    }
}

pub(super) struct Transition {
    pub(super) previous: u64,
    pub(super) old: [u8; 32],
    pub(super) revision: u64,
    pub(super) new: [u8; 32],
}

impl Transition {
    pub(super) fn take(fields: &mut &[u8], initial: [u8; 32]) -> Result<Self> {
        let transition = Self {
            previous: u64::from_be_bytes(*take(fields)?),
            old: *take(fields)?,
            revision: u64::from_be_bytes(*take(fields)?),
            new: *take(fields)?,
        };
        if transition.previous.checked_add(1) != Some(transition.revision)
            || (transition.previous == 0) != (transition.old == initial)
            || transition.old == [0; 32]
            || transition.new == initial
            || transition.new == [0; 32]
            || transition.old == transition.new
        {
            return Err(NO_TRUST);
        }
        Ok(transition)
    }

    pub(super) fn append(&self, bytes: &mut Vec<u8>) {
        bytes.extend_from_slice(&self.previous.to_be_bytes());
        bytes.extend_from_slice(&self.old);
        bytes.extend_from_slice(&self.revision.to_be_bytes());
        bytes.extend_from_slice(&self.new);
    }
}

pub(super) fn approval(scope_binding: &[u8], selection: &[u8]) -> Vec<u8> {
    let mut bytes = APPROVAL.to_vec();
    bytes.extend_from_slice(scope_binding);
    bytes.extend_from_slice(selection);
    bytes
}

pub(super) fn require_current(
    trust: &Trust,
    socket: &Path,
    binding: [u8; 32],
    executable: [u8; 32],
) -> Result<()> {
    let installer = &trust.platform.as_ref().ok_or(NO_TRUST)?.access_signing;
    let challenge = challenge(trust.id, binding, executable, nonce()?);
    let response: [u8; RESPONSE] = platform::exchange(socket, &challenge)?;
    verify(
        &challenge,
        &response,
        trust.launcher,
        &trust.mac_signing,
        installer,
    )
}

pub(super) fn challenge(
    scope: [u8; 32],
    binding: [u8; 32],
    executable: [u8; 32],
    fresh: [u8; 32],
) -> Vec<u8> {
    let mut bytes = SELECTION.to_vec();
    for field in [fresh, scope, binding, executable] {
        bytes.extend_from_slice(&field);
    }
    bytes
}

pub(super) fn verify(
    challenge: &[u8],
    response: &[u8; RESPONSE],
    initial: [u8; 32],
    owner: &[u8; 33],
    installer: &[u8; 33],
) -> Result<()> {
    let mut transcript = challenge.to_vec();
    transcript.extend_from_slice(response);
    let selection = wire::authenticate(&transcript, installer)
        .map_err(|_| NO_TRUST)?
        .get(challenge.len()..)
        .ok_or(NO_TRUST)?;
    let mut fields = selection;
    let Transition { new, .. } = Transition::take(&mut fields, initial)?;
    let request = *take::<32>(&mut fields)?;
    if Some(new.as_slice()) != challenge.get(100..132) || request == [0; 32] {
        return Err(NO_TRUST);
    }
    // The owner confirms the intent once. Only the installer countersigns
    // the same committed selection for each fresh process challenge.
    let approval = approval(challenge.get(36..100).ok_or(NO_TRUST)?, selection);
    wire::authenticate(&approval, owner).map_err(|_| NO_TRUST)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secp256k1::public_key;

    const OWNER: [u8; 32] = [11; 32];
    const INSTALLER: [u8; 32] = [12; 32];

    fn answer(
        challenge: &[u8],
        parent: (u64, u8),
        active: (u64, u8),
        request: u8,
        owner: &[u8; 32],
        installer: &[u8; 32],
    ) -> [u8; RESPONSE] {
        let mut approval = b"OLUA".to_vec();
        approval.extend_from_slice(&[21; 32]); // Original scope
        approval.extend_from_slice(&[22; 32]); // Signed initial binding
        for (revision, digest) in [parent, active] {
            approval.extend_from_slice(&revision.to_be_bytes());
            approval.extend_from_slice(&[digest; 32]);
        }
        approval.extend_from_slice(&[request; 32]);
        let approved = wire::signed(approval, owner).unwrap();
        let mut selection = challenge.to_vec();
        selection.extend_from_slice(&approved[68..]);
        wire::signed(selection, installer).unwrap()[132..]
            .try_into()
            .unwrap()
    }

    #[test]
    fn live_selection_needs_both_roles_and_the_current_request_for_each_revision() {
        let public_owner = public_key(&OWNER).unwrap();
        let public_installer = public_key(&INSTALLER).unwrap();
        let check = |challenge: &[u8], response: &[u8; RESPONSE]| {
            verify(
                challenge,
                response,
                [1; 32],
                &public_owner,
                &public_installer,
            )
            .is_ok()
        };
        let first = challenge([21; 32], [22; 32], [2; 32], [31; 32]);
        let approved = answer(&first, (0, 1), (1, 2), 41, &OWNER, &INSTALLER);
        assert!(check(&first, &approved));
        let restarted = challenge([21; 32], [22; 32], [2; 32], [32; 32]);
        assert!(!check(&restarted, &approved));
        assert!(check(
            &restarted,
            &answer(&restarted, (0, 1), (1, 2), 41, &OWNER, &INSTALLER)
        ));
        let advanced = challenge([21; 32], [22; 32], [3; 32], [33; 32]);
        assert!(check(
            &advanced,
            &answer(&advanced, (1, 2), (2, 3), 42, &OWNER, &INSTALLER)
        ));
        for (request, parent, active, intent, owner, installer) in [
            (&advanced, (0, 1), (1, 2), 41, &OWNER, &INSTALLER), // Retired selection
            (&first, (0, 7), (1, 2), 41, &OWNER, &INSTALLER),    // Wrong original digest
            (&advanced, (1, 2), (1, 3), 42, &OWNER, &INSTALLER), // Same revision
            (&advanced, (1, 2), (3, 3), 42, &OWNER, &INSTALLER), // Missing predecessor
            (&advanced, (2, 2), (1, 3), 42, &OWNER, &INSTALLER), // Regressed revision
            (&advanced, (1, 2), (2, 3), 0, &OWNER, &INSTALLER),  // No approval request
            (&advanced, (1, 2), (2, 3), 42, &INSTALLER, &INSTALLER),
            (&advanced, (1, 2), (2, 3), 42, &OWNER, &OWNER),
        ] {
            assert!(!check(
                request,
                &answer(request, parent, active, intent, owner, installer)
            ));
        }
        for foreign in [
            challenge([24; 32], [22; 32], [2; 32], [31; 32]),
            challenge([21; 32], [24; 32], [2; 32], [31; 32]),
        ] {
            assert!(!check(
                &foreign,
                &answer(&foreign, (0, 1), (1, 2), 41, &OWNER, &INSTALLER)
            ));
        }
    }
}

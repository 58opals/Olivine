//! Pinned client context and explicit owner-only identity inspection.
//!
//! Callers supply trusted configuration and retain their original hello.
//! This helper creates no session, one-use state, IO deadline, nonce-freshness
//! witness or descriptor authorization, and retains no credential key.

use std::fmt;

use super::{AuthRole, Hello, WireChallenge};
use crate::{
    contextual::Profile,
    wallet::{Challenge, Error},
};

type Result<T> = std::result::Result<T, Error>;

/// Complete trusted identity pins, never inferred from an incoming challenge.
/// The only unvalidated identity is the fixed zero pair for locked owners.
#[derive(Clone, Copy)]
pub struct ExpectedServer {
    role: AuthRole,
    profile: Profile,
    wallet_id: [u8; 16],
    recovery_generation: [u8; 16],
}
impl ExpectedServer {
    pub fn locked_owner(profile: Profile) -> Self {
        Self {
            role: AuthRole::Owner,
            profile,
            wallet_id: [0; 16],
            recovery_generation: [0; 16],
        }
    }

    pub fn unlocked_owner(
        profile: Profile,
        wallet_id: [u8; 16],
        recovery_generation: [u8; 16],
    ) -> Result<Self> {
        Self::pinned(AuthRole::Owner, profile, wallet_id, recovery_generation)
    }

    pub fn integration(
        profile: Profile,
        wallet_id: [u8; 16],
        recovery_generation: [u8; 16],
    ) -> Result<Self> {
        Self::pinned(
            AuthRole::Integration,
            profile,
            wallet_id,
            recovery_generation,
        )
    }

    fn pinned(
        role: AuthRole,
        profile: Profile,
        wallet_id: [u8; 16],
        recovery_generation: [u8; 16],
    ) -> Result<Self> {
        if wallet_id == [0; 16] || recovery_generation == [0; 16] {
            return Err(Error::AuthorityUnavailable);
        }
        Ok(Self {
            role,
            profile,
            wallet_id,
            recovery_generation,
        })
    }
}
impl fmt::Debug for ExpectedServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ExpectedServer(..)")
    }
}

/// Verifies the trusted expected context and server-labelled MAC before
/// producing the client-labelled MAC with the existing transcript kernel.
pub fn answer_challenge(
    key: &[u8; 32],
    original_hello: &Hello,
    expected: &ExpectedServer,
    challenge: &WireChallenge,
) -> Result<[u8; 32]> {
    let hello_valid = match expected.role {
        AuthRole::Owner => {
            original_hello.principal_id == [0; 16] && original_hello.credential_generation == 1
        }
        AuthRole::Integration => {
            original_hello.principal_id != [0; 16] && original_hello.credential_generation != 0
        }
    };
    if !hello_valid
        || challenge.role != expected.role
        || challenge.profile != expected.profile
        || challenge.wallet_id != expected.wallet_id
        || challenge.recovery_generation != expected.recovery_generation
        || challenge.credential_generation != original_hello.credential_generation
        || challenge.client_nonce != original_hello.client_nonce
    {
        return Err(Error::AuthorityUnavailable);
    }
    client_proof(key, original_hello, challenge)
}

/// The selected owner key holder's authenticated reported identity, not a
/// session, readiness assertion or latest-ever/antirollback witness.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AuthenticatedOwner {
    pub(crate) profile: Profile,
    pub(crate) wallet_id: [u8; 16],
    pub(crate) recovery_generation: [u8; 16],
}

/// The fixed owner-inspection exchange alone may learn an identity without
/// prior pins. No context or client proof leaves this boundary before the
/// selected owner-bootstrap key verifies the server-labelled MAC.
pub(crate) fn answer_owner_inspection(
    key: &[u8; 32],
    profile: Profile,
    original_hello: &Hello,
    challenge: &WireChallenge,
) -> Result<(AuthenticatedOwner, [u8; 32])> {
    if original_hello.principal_id != [0; 16]
        || original_hello.credential_generation != 1
        || challenge.role != AuthRole::Owner
        || challenge.profile != profile
        || challenge.credential_generation != 1
        || challenge.client_nonce != original_hello.client_nonce
        || (challenge.wallet_id == [0; 16]) != (challenge.recovery_generation == [0; 16])
    {
        return Err(Error::AuthorityUnavailable);
    }
    let proof = client_proof(key, original_hello, challenge)?;
    Ok((
        AuthenticatedOwner {
            profile: challenge.profile,
            wallet_id: challenge.wallet_id,
            recovery_generation: challenge.recovery_generation,
        },
        proof,
    ))
}

fn client_proof(
    key: &[u8; 32],
    original_hello: &Hello,
    challenge: &WireChallenge,
) -> Result<[u8; 32]> {
    // The wire intentionally omits principal_id. Use the original client-owned
    // hello; never take it from server metadata or repack the MAC transcript.
    Challenge {
        role: challenge.role,
        profile: challenge.profile,
        wallet_id: challenge.wallet_id,
        recovery_generation: challenge.recovery_generation,
        principal_id: original_hello.principal_id,
        credential_generation: challenge.credential_generation,
        runtime_epoch: challenge.runtime_epoch,
        client_nonce: challenge.client_nonce,
        server_nonce: challenge.server_nonce,
        server_proof: challenge.server_proof,
    }
    .client_proof_after_server_check(key)
}

#[cfg(test)]
mod conformance;

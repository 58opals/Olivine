//! Read-only projections from the installation's authenticated wallet snapshot.

use super::{DerivationChain, Error, OperationDetail, Result, State, Wallet, authority, bip32};
use crate::{
    contextual::{Clock, Profile},
    wallet_scan::{ChainPoint, RECOVERY_BRANCH_LIMIT, ScanStart},
};
use std::path::Path;

#[cfg(test)]
mod conformance;

pub(crate) struct Client {
    pub(crate) wallet_id: [u8; 16],
    pub(crate) account_id: [u8; 16],
    pub(crate) generation: [u8; 16],
    pub(crate) principal: [u8; 16],
    pub(crate) credential_generation: u64,
    pub(crate) enrollment_key: [u8; 32],
}

impl Client {
    fn authenticated_principal(&self, state: &State) -> Result<[u8; 16]> {
        if (self.wallet_id, self.account_id, self.generation)
            != (state.wallet_id, state.account, state.generation)
            || !state
                .authority
                .find_binding(
                    &[0; 16],
                    authority::EffectTag::EnrollIntegration,
                    &self.enrollment_key,
                )
                .is_some_and(|binding| {
                    matches!(
                        binding.result,
                        authority::BindingResult::CredentialIssued {
                            integration_id,
                            delivery_consumed: true,
                            ..
                        } if integration_id == self.principal
                    )
                })
        {
            return Err(Error::AccountMismatch);
        }
        Ok(self.principal)
    }

    fn report(&self, state: &State, clock: Clock) -> Option<Permissions> {
        let reported_at = super::effect_time(clock, state.last_effect).ok()?;
        let grant = state.authority.grants.iter().find(|grant| {
            grant.integration_id == self.principal
                && grant.account_id == state.account
                && grant.recovery_generation == state.generation
                && grant.network == state.profile
        });
        let (status, capabilities) = match grant {
            Some(grant) if grant.revoked => (GrantStatus::Revoked, 0),
            Some(grant)
                if grant.expired
                    || grant
                        .expires_at
                        .is_some_and(|expires| reported_at >= expires) =>
            {
                (GrantStatus::Expired, 0)
            }
            Some(grant)
                if state.discovery_complete
                    && super::auth::current_integration_grant(
                        state,
                        self.principal,
                        self.credential_generation,
                        0,
                    )
                    .is_ok() =>
            {
                (GrantStatus::Active, grant.capabilities)
            }
            _ => (GrantStatus::Unavailable, 0),
        };
        Some(Permissions {
            reported_at,
            policy: state.default_policy,
            status,
            capabilities,
            review: None,
        })
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Permissions {
    pub(crate) reported_at: u64,
    pub(crate) policy: authority::Policy,
    pub(crate) status: GrantStatus,
    pub(crate) capabilities: u32,
    pub(crate) review: Option<ReviewPreference>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum ReviewPreference {
    Ask = 1,
    Default = 2,
}

impl ReviewPreference {
    pub(crate) const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Self::Ask),
            2 => Some(Self::Default),
            _ => None,
        }
    }

    #[cfg(target_os = "macos")]
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Ask => "ask",
            Self::Default => "default",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum GrantStatus {
    Active = 1,
    Revoked = 2,
    Expired = 3,
    Unavailable = 4,
}

impl GrantStatus {
    pub(crate) fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Self::Active),
            2 => Some(Self::Revoked),
            3 => Some(Self::Expired),
            4 => Some(Self::Unavailable),
            _ => None,
        }
    }

    #[cfg(target_os = "macos")]
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Revoked => "revoked",
            Self::Expired => "expired",
            Self::Unavailable => "unavailable",
        }
    }
}

pub(crate) struct Account {
    pub(crate) wallet_id: [u8; 16],
    pub(crate) account_id: [u8; 16],
    pub(crate) generation: [u8; 16],
    pub(crate) operation_id: [u8; 16],
    pub(crate) child_index: u32,
    pub(crate) address_hash: [u8; 20],
    pub(crate) path: bip32::AccountPath,
    pub(crate) key: bip32::PublicKey,
    pub(crate) history_start: Option<u32>,
    pub(crate) birth: Option<ChainPoint>,
    pub(crate) principal: Option<[u8; 16]>,
    pub(crate) permissions: Option<Permissions>,
}

pub(crate) struct Payment {
    pub(crate) txid: [u8; 32],
    pub(crate) recipient: String,
    pub(crate) amount_sat: u64,
    pub(crate) fee_sat: u64,
}

type Observations = (Option<Permissions>, Option<([u8; 16], Payment)>);

fn admitted_payment<'a>(
    state: &State,
    principal: [u8; 16],
    operation: &'a authority::Operation,
) -> Option<(&'a authority::PaymentPreview, &'a authority::SignedEvidence)> {
    if operation.account_id != state.account
        || operation.origin_recovery_generation != state.generation
        || operation.origin_principal_id != principal
    {
        return None;
    }
    let OperationDetail::Payment(payment) = &operation.detail else {
        return None;
    };
    // Confirmations remain a chain observation by the monitor. The
    // installation attests only its own previously admitted payment.
    if payment.attempts.is_empty() {
        return None;
    }
    Some((payment.preview.as_deref()?, payment.signed.as_ref()?))
}

impl Payment {
    fn from_admitted(
        preview: &authority::PaymentPreview,
        signed: &authority::SignedEvidence,
    ) -> Self {
        Self {
            txid: signed.txid,
            recipient: preview.recipient.clone(),
            amount_sat: preview.amount_sat,
            fee_sat: preview.fee_sat,
        }
    }
}

impl Wallet {
    pub(crate) fn monitor_account(
        path: &Path,
        profile: Profile,
        vault: &[u8],
        operation_id: [u8; 16],
        bounds: (u32, u32),
        client: Option<Client>,
        clock: Clock,
    ) -> Result<Account> {
        let state = Self::authenticate_owner_state(path, profile, vault)?;
        let (receive_end, change_end) = bounds;
        if state.restricted
            || !state.authority_complete
            || receive_end < state.receive_next
            || change_end < state.change_next
            || receive_end > RECOVERY_BRANCH_LIMIT
            || change_end > RECOVERY_BRANCH_LIMIT
        {
            return Err(Error::InvalidArguments);
        }
        let first = state
            .allocations
            .iter()
            .filter(|allocation| allocation.chain == DerivationChain::Receive)
            .min_by_key(|allocation| allocation.index)
            .ok_or(Error::AuthorityUnavailable)?;
        if !state.authority.find_operation(&operation_id).is_some_and(|op| {
            op.account_id == state.account
                && matches!(op.detail, OperationDetail::Receive { allocation_id, .. } if allocation_id == first.id)
        }) {
            return Err(Error::AuthorityUnavailable);
        }
        let (path, key) = state
            .seed
            .public_account(profile == Profile::Chipnet)
            .map_err(|_| Error::Derivation)?;
        let principal = client
            .as_ref()
            .map(|client| client.authenticated_principal(&state))
            .transpose()?;
        let permissions = client.and_then(|client| client.report(&state, clock));
        let history_start = match state.scan.start {
            ScanStart::Checkpoint => Some(profile.checkpoint_height()),
            ScanStart::Bound { first, .. } => Some(first.height),
            ScanStart::Pending => None,
        };
        let birth = match state.scan.start {
            ScanStart::Bound { original, .. } => Some(original),
            _ => None,
        };
        Ok(Account {
            wallet_id: state.wallet_id,
            account_id: state.account,
            generation: state.generation,
            operation_id,
            child_index: first.index,
            address_hash: first.script[3..23].try_into().expect("fixed P2PKH script"),
            path,
            key,
            history_start,
            birth,
            principal,
            permissions,
        })
    }

    pub(crate) fn monitor_payment(
        path: &Path,
        profile: Profile,
        vault: &[u8],
        identity: ([u8; 16], [u8; 16], [u8; 16]),
        principal: [u8; 16],
        operation_id: [u8; 16],
    ) -> Result<Payment> {
        let state = Self::authenticate_owner_state(path, profile, vault)?;
        if (state.wallet_id, state.account, state.generation) != identity || principal == [0; 16] {
            return Err(Error::AccountMismatch);
        }
        let (preview, signed) = state
            .authority
            .find_operation(&operation_id)
            .and_then(|operation| admitted_payment(&state, principal, operation))
            .ok_or(Error::AuthorityUnavailable)?;
        Ok(Payment::from_admitted(preview, signed))
    }

    /// Project the exact named enrollment while its authority is unlocked.
    /// Include the oldest unpublished admitted payment only when requested.
    pub(crate) fn monitor_observations(
        &self,
        client: &Client,
        clock: Clock,
        include_payment: bool,
        mut seen_payment: impl FnMut([u8; 16], [u8; 32]) -> bool,
    ) -> Result<Observations> {
        let state = &self.authority()?.state;
        if state.restricted || !state.authority_complete {
            return Err(Error::AuthorityUnavailable);
        }
        let principal = client.authenticated_principal(state)?;
        super::auth::runtime_commitment(self)?;
        let payment = if include_payment {
            state
                .authority
                .operations
                .iter()
                .filter(|operation| {
                    operation.origin_credential_generation == client.credential_generation
                })
                .find_map(|operation| {
                    let (preview, signed) = admitted_payment(state, principal, operation)?;
                    let id = operation.operation_id;
                    (!seen_payment(id, signed.txid))
                        .then(|| (id, Payment::from_admitted(preview, signed)))
                })
        } else {
            None
        };
        Ok((client.report(state, clock), payment))
    }
}

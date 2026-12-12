//! Owner credential lifecycle and explicit serialized expiry maintenance.
use super::*;
use crate::{
    authority::{Grant, Integration, IntegrationStatus, MacKey},
    runtime_clock::ClockMonitor,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Enrollment {
    pub wallet_id: [u8; 16],
    pub account_id: [u8; 16],
    pub profile: Profile,
    pub request_key: [u8; 32],
    pub capabilities: u32,
    pub expires_at: Option<u64>,
}

fn enrollment_payload(command: Enrollment) -> Vec<u8> {
    let mut payload = authority::account_payload(&command.account_id, command.profile).to_vec();
    payload.extend_from_slice(&command.capabilities.to_le_bytes());
    payload.push(u8::from(command.expires_at.is_some()));
    payload.extend_from_slice(&command.expires_at.unwrap_or(0).to_le_bytes());
    payload
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rotation {
    pub wallet_id: [u8; 16],
    pub request_key: [u8; 32],
    pub integration_id: [u8; 16],
    pub expected_credential_generation: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Revocation {
    pub wallet_id: [u8; 16],
    pub request_key: [u8; 32],
    pub integration_id: [u8; 16],
}

/// First delivery only. The caller must protect these bytes; safe Rust cleanup
/// does not guarantee erasure of compiler/register/allocator copies.
pub struct CredentialKey([u8; 32]);
impl CredentialKey {
    pub(crate) fn from_wire_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}
impl Drop for CredentialKey {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}
impl fmt::Debug for CredentialKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CredentialKey([REDACTED])")
    }
}

#[derive(Debug)]
pub struct CredentialIssue {
    pub integration_id: [u8; 16],
    pub grant_id: [u8; 16],
    pub credential_generation: u64,
    pub credential_key: Option<CredentialKey>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Acknowledged {
    pub target_id: [u8; 16],
    pub resulting_revision: u64,
}

/// Owner command receipt whose target may be the wallet rather than an integration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnerAcknowledged {
    pub target_id: Option<[u8; 16]>,
    pub resulting_revision: u64,
}
impl From<Acknowledged> for OwnerAcknowledged {
    fn from(value: Acknowledged) -> Self {
        Self {
            target_id: Some(value.target_id),
            resulting_revision: value.resulting_revision,
        }
    }
}

fn owner_receipt(result: BindingResult) -> Result<OwnerAcknowledged> {
    match result {
        BindingResult::Acknowledged {
            target_id,
            resulting_revision: Some(resulting_revision),
        } if resulting_revision != 0 => Ok(OwnerAcknowledged {
            target_id,
            resulting_revision,
        }),
        _ => Err(Error::InvalidState),
    }
}

fn replay(
    state: &State,
    tag: EffectTag,
    key: &[u8; 32],
    payload: &[u8],
) -> Result<Option<BindingResult>> {
    let Some(binding) = state.authority.find_binding(&[0; 16], tag, key) else {
        return Ok(None);
    };
    if binding.canonical_payload != payload {
        return Err(Error::RequestConflict);
    }
    match binding.result {
        BindingResult::Refused { code } => Err(Error::RetainedRefusal(code)),
        _ => Ok(Some(binding.result.clone())),
    }
}

fn issue_receipt(result: BindingResult) -> Result<CredentialIssue> {
    match result {
        BindingResult::CredentialIssued {
            integration_id,
            grant_id,
            credential_generation,
            delivery_consumed: true,
        } => Ok(CredentialIssue {
            integration_id,
            grant_id,
            credential_generation,
            credential_key: None,
        }),
        _ => Err(Error::InvalidState),
    }
}

fn append_binding(
    authority: &mut AuthorityState,
    wallet_id: &[u8; 16],
    tag: EffectTag,
    key: [u8; 32],
    payload: Vec<u8>,
    result: BindingResult,
) -> Result<()> {
    let digest = authority::binding_digest(wallet_id, &[0; 16], tag, &key, 1, &payload)
        .map_err(|_| Error::InvalidArguments)?;
    authority.request_bindings.push(RequestBinding {
        principal_id: [0; 16],
        effect_tag: tag,
        request_key: key,
        request_format: authority::REQUEST_FORMAT,
        canonical_payload: payload,
        payload_digest: digest,
        result,
    });
    Ok(())
}

fn revoke_grant(grant: &mut Grant, integration: &mut Integration) -> Result<u64> {
    if !grant.revoked {
        grant.revision = grant
            .revision
            .checked_add(1)
            .ok_or(Error::AuthorityUnavailable)?;
        grant.revoked = true;
    }
    integration.status = IntegrationStatus::Retired;
    integration.mac_key = None;
    Ok(grant.revision)
}

fn checkpoint_key(
    used: &mut std::collections::BTreeSet<(EffectTag, [u8; 32])>,
    point: &[u8; 32],
    tag: EffectTag,
    target: &[u8; 16],
) -> Result<[u8; 32]> {
    let mut digest = crate::hash::Sha256::new();
    digest.update(b"olivine/checkpoint-retirement/v1\0");
    digest.update(point);
    digest.update(&(tag as u16).to_le_bytes());
    digest.update(target);
    let key = digest.finalize();
    if !used.insert((tag, key)) {
        return Err(Error::RequestConflict);
    }
    Ok(key)
}

/// Apply the authorization cuts that a complete restored checkpoint requires.
/// The caller owns its fresh candidate, sequence, and checked publication.
pub(super) fn retire_for_checkpoint(state: &mut State, point: [u8; 32]) -> Result<()> {
    let harden_policy = state.default_policy == authority::Policy::Autonomous;
    let required = state
        .authority
        .grants
        .iter()
        .filter(|grant| !grant.revoked)
        .count()
        + usize::from(harden_policy);
    if state.authority.request_bindings.len() + required > crate::json::Limits::SNAPSHOT.array {
        return Err(Error::ResourceUnavailable);
    }
    let mut used = state
        .authority
        .request_bindings
        .iter()
        .filter(|binding| binding.principal_id == [0; 16])
        .map(|binding| (binding.effect_tag, binding.request_key))
        .collect();
    let tag = EffectTag::RevokeIntegration;
    let mut revocations = Vec::with_capacity(required);
    {
        let mut integrations: std::collections::BTreeMap<_, _> = state
            .authority
            .integrations
            .iter_mut()
            .map(|row| (row.integration_id, row))
            .collect();
        for grant in state.authority.grants.iter_mut().filter(|row| !row.revoked) {
            let id = grant.integration_id;
            let integration = integrations.get_mut(&id).ok_or(Error::InvalidState)?;
            let key = checkpoint_key(&mut used, &point, tag, &id)?;
            let revision = revoke_grant(grant, integration)?;
            revocations.push((id, key, revision));
        }
    }
    for (id, request_key, revision) in revocations {
        append_binding(
            &mut state.authority,
            &state.wallet_id,
            tag,
            request_key,
            id.to_vec(),
            BindingResult::Acknowledged {
                target_id: Some(id),
                resulting_revision: Some(revision),
            },
        )?;
    }
    if harden_policy {
        let tag = EffectTag::SetPaymentPolicy;
        let request_key = checkpoint_key(&mut used, &point, tag, &[0; 16])?;
        let mut payload = state.policy_revision.to_le_bytes().to_vec();
        payload.push(1); // approvalRequired
        state.policy_revision = state
            .policy_revision
            .checked_add(1)
            .ok_or(Error::SequenceExhausted)?;
        state.default_policy = authority::Policy::ApprovalRequired;
        append_binding(
            &mut state.authority,
            &state.wallet_id,
            tag,
            request_key,
            payload,
            BindingResult::Acknowledged {
                target_id: None,
                resulting_revision: Some(state.policy_revision),
            },
        )?;
    }
    payments::invalidate_authority(state)?;
    if !state.payment_publication_fits() {
        return Err(Error::ResourceUnavailable);
    }
    Ok(())
}

fn accept_enable(
    state: &mut State,
    sequence: u64,
    activation: Option<crate::wallet_state::RestoreActivation>,
) -> Result<BindingResult> {
    if state.restricted {
        state.restriction_revision = state
            .restriction_revision
            .checked_add(1)
            .ok_or(Error::SequenceExhausted)?;
        state.restricted = false;
    }
    if let Some(activation) = activation {
        state
            .restore
            .as_mut()
            .ok_or(Error::InvalidState)?
            .activation = Some(activation);
    }
    Ok(BindingResult::Acknowledged {
        target_id: None,
        resulting_revision: Some(sequence),
    })
}

pub(super) fn checkpoint_activation_candidate(
    state: &State,
    request_key: [u8; 32],
) -> Result<State> {
    if !state.restricted
        || !state.authority_complete
        || !state.discovery_complete
        || state
            .restore
            .is_none_or(|restore| restore.activation.is_some())
    {
        return Err(Error::InvalidState);
    }
    let tag = EffectTag::EnableWallet;
    if state
        .authority
        .find_binding(&[0; 16], tag, &request_key)
        .is_some()
    {
        return Err(Error::RequestConflict);
    }
    let commitment = reads::recovery_commitment(state)?;
    let mut payload = state.generation.to_vec();
    payload.extend_from_slice(&commitment);
    let mut candidate = state.clone();
    candidate.sequence = candidate
        .sequence
        .checked_add(1)
        .ok_or(Error::SequenceExhausted)?;
    let sequence = candidate.sequence;
    let result = accept_enable(
        &mut candidate,
        sequence,
        Some(crate::wallet_state::RestoreActivation {
            request_key,
            commitment,
            base_commitment: reads::recovery_base_commitment(state)?,
        }),
    )?;
    append_binding(
        &mut candidate.authority,
        &state.wallet_id,
        tag,
        request_key,
        payload,
        result,
    )?;
    Ok(candidate)
}

fn same_key(left: &[u8; 32], right: &[u8; 32]) -> bool {
    left.iter()
        .zip(right)
        .fold(0, |diff, (a, b)| diff | (a ^ b))
        == 0
}

impl Wallet {
    pub(super) fn enable_command_with(
        &mut self,
        owner: &OwnerSession,
        command: &crate::local_protocol::NormalizedEffect,
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
        publish: Publisher,
    ) -> Result<OwnerAcknowledged> {
        self.enable_with(owner, command, None, sample, entropy, publish)
    }

    pub(super) fn activate_restore_with(
        &mut self,
        owner: &OwnerSession,
        command: &crate::local_protocol::NormalizedEffect,
        recovery: ([u8; 32], [u8; 16]),
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
        publish: Publisher,
    ) -> Result<OwnerAcknowledged> {
        self.enable_with(owner, command, Some(recovery), sample, entropy, publish)
    }

    fn enable_with(
        &mut self,
        owner: &OwnerSession,
        command: &crate::local_protocol::NormalizedEffect,
        recovery: Option<([u8; 32], [u8; 16])>,
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
        publish: Publisher,
    ) -> Result<OwnerAcknowledged> {
        auth::validate_owner(self, owner)?;
        self.current_bytes()?;
        let tag = EffectTag::try_from(command.effect_tag()).map_err(|_| Error::InvalidArguments)?;
        if tag != EffectTag::EnableWallet {
            return Err(Error::InvalidArguments);
        }
        let authority::Payload::Enable {
            expected_recovery_generation,
            expected_state_commitment,
        } = authority::parse_payload(tag, command.payload())
            .map_err(|_| Error::InvalidArguments)?
        else {
            return Err(Error::InvalidArguments);
        };
        let state = self.lifecycle_wallet(&command.wallet_id())?;
        let retained = || replay(state, tag, &command.request_key(), command.payload());
        match (state.restore, recovery) {
            (Some(restore), Some((point, instance)))
                if restore.point == point && restore.instance == instance =>
            {
                if let Some(activation) = restore.activation {
                    if activation.request_key != command.request_key()
                        || activation.commitment != expected_state_commitment
                        || expected_recovery_generation != state.generation
                    {
                        return Err(Error::StaleState);
                    }
                    return owner_receipt(retained()?.ok_or(Error::InvalidState)?);
                }
                if retained()?.is_some() {
                    // A historical Enable with the same key cannot authorize
                    // this restore instance.
                    return Err(Error::RequestConflict);
                }
            }
            (_, Some(_)) => return Err(Error::StaleState),
            (Some(restore), None)
                if restore
                    .activation
                    .is_none_or(|activation| activation.request_key == command.request_key()) =>
            {
                // This receipt belongs to the dedicated, instance-scoped
                // activation route even after the restore becomes active.
                return Err(Error::Restricted);
            }
            (_, None) => {
                if let Some(result) = retained()? {
                    return owner_receipt(result);
                }
            }
        }
        if expected_recovery_generation != state.generation {
            return Err(Error::StaleState);
        }
        // This command alone may inspect an intact restricted wallet. It does
        // not relax new_authority_time for any later grant or payment effect.
        let now = effect_time(
            sample.map_or(Clock::Unavailable, |sample| Clock::Healthy(sample.utc())),
            state.last_effect,
        )?;
        let sequence = state
            .sequence
            .checked_add(1)
            .ok_or(Error::SequenceExhausted)?;
        let mut candidate = self.enable_base(now)?;
        let stale = expected_state_commitment != reads::recovery_commitment(&candidate)?
            || !candidate.authority_complete
            || !candidate.discovery_complete;
        if recovery.is_some() && stale {
            return Err(Error::StaleState);
        }
        let result = if stale {
            BindingResult::Refused {
                code: RefusalCode::StaleState,
            }
        } else {
            let activation = if recovery.is_some() {
                Some(crate::wallet_state::RestoreActivation {
                    request_key: command.request_key(),
                    commitment: expected_state_commitment,
                    base_commitment: reads::recovery_base_commitment(&candidate)?,
                })
            } else {
                None
            };
            accept_enable(&mut candidate, sequence, activation)?
        };
        append_binding(
            &mut candidate.authority,
            &state.wallet_id,
            tag,
            command.request_key(),
            command.payload().to_vec(),
            result.clone(),
        )?;
        self.commit_payment_candidate(candidate, Some(now), entropy, publish)?;
        auth::validate_owner(self, owner)?;
        if stale {
            return Err(Error::RetainedRefusal(RefusalCode::StaleState));
        }
        owner_receipt(result)
    }

    pub(super) fn policy_command_with(
        &mut self,
        owner: &OwnerSession,
        command: &crate::local_protocol::NormalizedEffect,
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
        publish: Publisher,
    ) -> Result<OwnerAcknowledged> {
        auth::validate_owner(self, owner)?;
        self.current_bytes()?;
        let tag = EffectTag::try_from(command.effect_tag()).map_err(|_| Error::InvalidArguments)?;
        if tag != EffectTag::SetPaymentPolicy {
            return Err(Error::InvalidArguments);
        }
        let authority::Payload::Policy {
            expected_policy_revision,
            policy,
            client,
        } = authority::parse_payload(tag, command.payload())
            .map_err(|_| Error::InvalidArguments)?
        else {
            return Err(Error::InvalidArguments);
        };
        let state = self.lifecycle_wallet(&command.wallet_id())?;
        if let Some(result) = replay(state, tag, &command.request_key(), command.payload())? {
            return owner_receipt(result);
        }
        let accepted = sample
            .filter(|sample| sample.utc() >= state.last_effect)
            .map(Sample::utc);
        let mut stale = expected_policy_revision != state.policy_revision;
        if let Some((integration_id, generation)) = client.filter(|_| !stale) {
            stale = if state.default_policy == authority::Policy::ApprovalRequired {
                let now = Self::new_authority_time(state, sample)?;
                !sole_payment_client(state, integration_id, generation, now)
            } else {
                true
            };
        }
        let mut candidate = state.clone();
        let result = if stale {
            BindingResult::Refused {
                code: RefusalCode::StaleState,
            }
        } else {
            if policy != state.default_policy {
                if policy == authority::Policy::Autonomous && client.is_none() {
                    Self::new_authority_time(state, sample)?;
                }
                candidate.policy_revision = state
                    .policy_revision
                    .checked_add(1)
                    .ok_or(Error::SequenceExhausted)?;
                candidate.default_policy = policy;
                payments::invalidate_authority(&mut candidate)?;
            }
            BindingResult::Acknowledged {
                target_id: None,
                resulting_revision: Some(candidate.policy_revision),
            }
        };
        append_binding(
            &mut candidate.authority,
            &state.wallet_id,
            tag,
            command.request_key(),
            command.payload().to_vec(),
            result.clone(),
        )?;
        self.commit_payment_candidate(candidate, accepted, entropy, publish)?;
        auth::validate_owner(self, owner)?;
        if stale {
            return Err(Error::RetainedRefusal(RefusalCode::StaleState));
        }
        owner_receipt(result)
    }

    pub fn enroll_integration(
        &mut self,
        owner: &auth::OwnerSession,
        command: Enrollment,
        clock: &mut ClockMonitor,
    ) -> Result<CredentialIssue> {
        auth::validate_owner(self, owner)?;
        let sample = clock.sample(self.effect_floor()?);
        let issue = self.enroll_integration_with(
            owner,
            command,
            sample.as_ref().ok(),
            &mut OsEntropy,
            ordinary_publish,
        )?;
        self.disclose_issue(owner, issue, clock)
    }

    pub fn rotate_integration(
        &mut self,
        owner: &auth::OwnerSession,
        command: Rotation,
        clock: &mut ClockMonitor,
    ) -> Result<CredentialIssue> {
        auth::validate_owner(self, owner)?;
        let sample = clock.sample(self.effect_floor()?);
        let issue = self.rotate_integration_with(
            owner,
            command,
            sample.as_ref().ok(),
            &mut OsEntropy,
            ordinary_publish,
        )?;
        self.disclose_issue(owner, issue, clock)
    }

    pub fn revoke_integration(
        &mut self,
        owner: &auth::OwnerSession,
        command: Revocation,
        clock: Option<&mut ClockMonitor>,
    ) -> Result<Acknowledged> {
        auth::validate_owner(self, owner)?;
        let sample = if let Some(clock) = clock {
            clock.sample(self.effect_floor()?).ok()
        } else {
            None
        };
        self.revoke_integration_with(
            owner,
            command,
            sample.as_ref(),
            &mut OsEntropy,
            ordinary_publish,
        )
    }

    fn disclose_issue(
        &mut self,
        owner: &auth::OwnerSession,
        issue: CredentialIssue,
        clock: &mut ClockMonitor,
    ) -> Result<CredentialIssue> {
        if issue.credential_key.is_none() {
            return self.final_issue(owner, issue, None);
        }
        // Publication consumes delivery first. If this independent second
        // barrier fails, the owned key is dropped and same-key replay has none.
        auth::validate_owner(self, owner)?;
        let floor = self
            .effect_floor()
            .map_err(|_| Error::AuthorityUnavailable)?;
        let sample = clock
            .sample(floor)
            .map_err(|_| Error::AuthorityUnavailable)?;
        self.maintain_expiry_with(&sample, &mut OsEntropy, ordinary_publish)?;
        self.final_issue(owner, issue, Some(&sample))
    }

    pub(super) fn final_issue(
        &self,
        owner: &auth::OwnerSession,
        issue: CredentialIssue,
        sample: Option<&Sample>,
    ) -> Result<CredentialIssue> {
        auth::validate_owner(self, owner)?;
        self.current_issue_time(&issue, sample)?;
        Ok(issue)
    }

    pub(super) fn current_issue_time(
        &self,
        issue: &CredentialIssue,
        sample: Option<&Sample>,
    ) -> Result<()> {
        if let Some(key) = &issue.credential_key {
            let state = &self.authority()?.state;
            let now = sample
                .filter(|sample| sample.utc() >= state.last_effect)
                .ok_or(Error::AuthorityUnavailable)?
                .utc();
            let integration = state
                .authority
                .find_integration(&issue.integration_id)
                .ok_or(Error::AuthorityUnavailable)?;
            let grant = state
                .authority
                .grants
                .iter()
                .find(|row| row.grant_id == issue.grant_id)
                .ok_or(Error::AuthorityUnavailable)?;
            if state.restricted
                || !state.authority_complete
                || !state.discovery_complete
                || issue.grant_id != issue.integration_id
                || integration.credential_generation != issue.credential_generation
                || integration.status != IntegrationStatus::Active
                || !integration
                    .mac_key
                    .as_ref()
                    .is_some_and(|current| same_key(current.as_bytes(), key.as_bytes()))
                || grant.expired
                || grant.revoked
                || grant.expires_at.is_some_and(|expiry| expiry <= now)
            {
                return Err(Error::AuthorityUnavailable);
            }
        }
        Ok(())
    }

    fn lifecycle_wallet(&self, wallet_id: &[u8; 16]) -> Result<&State> {
        let state = &self.authority()?.state;
        if *wallet_id != state.wallet_id {
            return Err(Error::AuthorityUnavailable);
        }
        Ok(state)
    }

    fn new_authority_time(state: &State, sample: Option<&Sample>) -> Result<u64> {
        if state.restricted || !state.authority_complete || !state.discovery_complete {
            return Err(Error::AuthorityUnavailable);
        }
        effect_time(
            sample.map_or(Clock::Unavailable, |sample| Clock::Healthy(sample.utc())),
            state.last_effect,
        )
    }

    fn credential_key(&self, entropy: &mut dyn Entropy) -> Result<Secret<32>> {
        let key = random::<32>(entropy)?;
        let state = &self.authority()?.state;
        let owner = bootstrap(&self.directory)?;
        if same_key(&key.0, &[0; 32])
            || <&[u8; 32]>::try_from(state.seed.bytes())
                .is_ok_and(|material| same_key(&key.0, material))
            || same_key(&key.0, &owner.0)
            || state.authority.integrations.iter().any(|integration| {
                integration
                    .mac_key
                    .as_ref()
                    .is_some_and(|current| same_key(&key.0, current.as_bytes()))
            })
        {
            return Err(Error::InvalidRandomIdentity);
        }
        Ok(key)
    }

    pub(super) fn enroll_integration_with(
        &mut self,
        owner: &auth::OwnerSession,
        command: Enrollment,
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
        publish: Publisher,
    ) -> Result<CredentialIssue> {
        self.enroll_with_key(owner, command, sample, entropy, publish, None)
    }

    /// Local enrollment retains its credential before issuing the grant.
    /// Reopening the same intent can therefore recover a lost issue reply.
    pub(crate) fn enroll_local_integration(
        &mut self,
        command: Enrollment,
        key: &Secret<32>,
    ) -> Result<CredentialIssue> {
        if !matches!(self.authority()?.state.seed, bip32::Seed::Delegated(_)) {
            return Err(Error::InvalidState);
        }
        let owner = self.local_owner_session()?;
        let floor = self.effect_floor()?;
        let sample = ClockMonitor::new(floor)
            .and_then(|mut clock| clock.sample(floor))
            .map_err(|_| Error::StaleState)?;
        let issue = self.enroll_with_key(
            &owner,
            command,
            Some(&sample),
            &mut OsEntropy,
            ordinary_publish,
            Some(key),
        )?;
        self.check_local_grant(
            command,
            issue.integration_id,
            issue.credential_generation,
            key,
        )?;
        Ok(issue)
    }

    pub(crate) fn check_local_grant(
        &self,
        command: Enrollment,
        id: [u8; 16],
        generation: u64,
        key: &Secret<32>,
    ) -> Result<()> {
        self.current_bytes()?;
        let state = self.lifecycle_wallet(&command.wallet_id)?;
        Self::check_local_grant_state(state, command, id, generation, key)
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn check_locked_local_grant(
        &self,
        phrase: &[u8],
        command: Enrollment,
        id: [u8; 16],
        generation: u64,
        key: &Secret<32>,
        expected: ([[u8; 16]; 3], authority::Policy),
    ) -> Result<()> {
        // Inspect only. Opening a registration sheet must not normalize
        // preparations, advance a cursor, or start a wallet writer.
        let (state, _, _) = self.authenticate_locked_snapshot(phrase)?;
        Self::delegated_account(&state, expected.0, expected.1)?;
        Self::check_local_grant_state(&state, command, id, generation, key)
    }

    fn check_local_grant_state(
        state: &State,
        command: Enrollment,
        id: [u8; 16],
        generation: u64,
        key: &Secret<32>,
    ) -> Result<()> {
        let now = effect_time(system_clock(), state.last_effect)?;
        let issued = replay(
            state,
            EffectTag::EnrollIntegration,
            &command.request_key,
            &enrollment_payload(command),
        )?
        .ok_or(Error::AuthorityUnavailable)?;
        let issue = issue_receipt(issued)?;
        if issue.integration_id != id
            || issue.grant_id != id
            || issue.credential_generation != generation
        {
            return Err(Error::AuthorityUnavailable);
        }
        let grant = state
            .authority
            .grants
            .iter()
            .find(|grant| grant.grant_id == id);
        let credential = state
            .authority
            .integrations
            .iter()
            .find(|row| row.integration_id == id);
        if !grant.is_some_and(|grant| {
            grant.integration_id == id
                && grant.account_id == command.account_id
                && grant.network == command.profile
                && grant.recovery_generation == state.generation
                && grant.capabilities == command.capabilities
                && grant.expires_at == command.expires_at
                && grant.expires_at.is_none_or(|expiry| expiry > now)
                && !grant.revoked
                && !grant.expired
        }) || !credential.is_some_and(|row| {
            row.credential_generation == generation
                && row.recovery_generation == state.generation
                && row.status == IntegrationStatus::Active
                && row
                    .mac_key
                    .as_ref()
                    .is_some_and(|mac| mac.as_bytes() == key.as_bytes())
        }) {
            return Err(Error::AuthorityUnavailable);
        }
        Ok(())
    }

    fn enroll_with_key(
        &mut self,
        owner: &auth::OwnerSession,
        command: Enrollment,
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
        publish: Publisher,
        retained_key: Option<&Secret<32>>,
    ) -> Result<CredentialIssue> {
        auth::validate_owner(self, owner)?;
        let state = self.lifecycle_wallet(&command.wallet_id)?;
        if command.capabilities & !63 != 0 || command.account_id == [0; 16] {
            return Err(Error::InvalidArguments);
        }
        let payload = enrollment_payload(command);
        if let Some(result) = replay(
            state,
            EffectTag::EnrollIntegration,
            &command.request_key,
            &payload,
        )? {
            return issue_receipt(result);
        }
        if command.account_id != state.account || command.profile != state.profile {
            return Err(Error::InvalidArguments);
        }
        let now = Self::new_authority_time(state, sample)?;
        if command.expires_at.is_some_and(|expiry| expiry <= now) {
            return Err(Error::InvalidArguments);
        }
        let integration_id = identity(entropy, |id| retained_identity_in_use(state, id))?;
        let key = match retained_key {
            Some(key) if *key.as_bytes() != [0; 32] => Secret::from_bytes(*key.as_bytes()),
            Some(_) => return Err(Error::InvalidArguments),
            None => self.credential_key(entropy)?,
        };
        let mut authority = state.authority.clone();
        authority.integrations.push(Integration {
            integration_id,
            credential_generation: 1,
            mac_key: Some(MacKey::new(key.0)),
            status: IntegrationStatus::Active,
            recovery_generation: state.generation,
        });
        authority.grants.push(Grant {
            grant_id: integration_id,
            integration_id,
            account_id: state.account,
            network: state.profile,
            capabilities: command.capabilities,
            expires_at: command.expires_at,
            expired: false,
            revoked: false,
            revision: 1,
            policy_revision_at_issue: state.policy_revision,
            recovery_generation: state.generation,
        });
        append_binding(
            &mut authority,
            &state.wallet_id,
            EffectTag::EnrollIntegration,
            command.request_key,
            payload,
            BindingResult::CredentialIssued {
                integration_id,
                grant_id: integration_id,
                credential_generation: 1,
                delivery_consumed: true,
            },
        )?;
        self.commit_authority_candidate(authority, Some(now), entropy, publish)?;
        Ok(CredentialIssue {
            integration_id,
            grant_id: integration_id,
            credential_generation: 1,
            credential_key: retained_key.is_none().then(|| CredentialKey(key.0)),
        })
    }

    pub(super) fn rotate_integration_with(
        &mut self,
        owner: &auth::OwnerSession,
        command: Rotation,
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
        publish: Publisher,
    ) -> Result<CredentialIssue> {
        auth::validate_owner(self, owner)?;
        let state = self.lifecycle_wallet(&command.wallet_id)?;
        if command.integration_id == [0; 16] || command.expected_credential_generation == 0 {
            return Err(Error::InvalidArguments);
        }
        let mut payload = command.integration_id.to_vec();
        payload.extend_from_slice(&command.expected_credential_generation.to_le_bytes());
        if let Some(result) = replay(
            state,
            EffectTag::RotateIntegration,
            &command.request_key,
            &payload,
        )? {
            return issue_receipt(result);
        }
        if let Some(sample) = sample {
            self.maintain_expiry_with(sample, entropy, publish)?;
        }
        let state = self.lifecycle_wallet(&command.wallet_id)?;
        let now = Self::new_authority_time(state, sample)?;
        let index = state
            .authority
            .integrations
            .iter()
            .position(|row| row.integration_id == command.integration_id)
            .ok_or(Error::AuthorityUnavailable)?;
        let integration = &state.authority.integrations[index];
        let grant = state
            .authority
            .grants
            .iter()
            .find(|row| row.grant_id == command.integration_id)
            .ok_or(Error::InvalidState)?;
        if integration.status != IntegrationStatus::Active
            || integration.credential_generation != command.expected_credential_generation
            || grant.expired
            || grant.revoked
            || grant.expires_at.is_some_and(|expiry| expiry <= now)
        {
            return Err(Error::AuthorityUnavailable);
        }
        let generation = integration
            .credential_generation
            .checked_add(1)
            .ok_or(Error::AuthorityUnavailable)?;
        let key = self.credential_key(entropy)?;
        let mut authority = state.authority.clone();
        authority.integrations[index].credential_generation = generation;
        authority.integrations[index].mac_key = Some(MacKey::new(key.0));
        append_binding(
            &mut authority,
            &state.wallet_id,
            EffectTag::RotateIntegration,
            command.request_key,
            payload,
            BindingResult::CredentialIssued {
                integration_id: command.integration_id,
                grant_id: command.integration_id,
                credential_generation: generation,
                delivery_consumed: true,
            },
        )?;
        self.commit_authority_candidate(authority, Some(now), entropy, publish)?;
        Ok(CredentialIssue {
            integration_id: command.integration_id,
            grant_id: command.integration_id,
            credential_generation: generation,
            credential_key: Some(CredentialKey(key.0)),
        })
    }

    pub(super) fn revoke_integration_with(
        &mut self,
        owner: &auth::OwnerSession,
        command: Revocation,
        sample: Option<&Sample>,
        entropy: &mut dyn Entropy,
        publish: Publisher,
    ) -> Result<Acknowledged> {
        auth::validate_owner(self, owner)?;
        let state = self.lifecycle_wallet(&command.wallet_id)?;
        if command.integration_id == [0; 16] {
            return Err(Error::InvalidArguments);
        }
        let payload = command.integration_id.to_vec();
        if let Some(result) = replay(
            state,
            EffectTag::RevokeIntegration,
            &command.request_key,
            &payload,
        )? {
            return match result {
                BindingResult::Acknowledged {
                    target_id: Some(target_id),
                    resulting_revision: Some(resulting_revision),
                } => Ok(Acknowledged {
                    target_id,
                    resulting_revision,
                }),
                _ => Err(Error::InvalidState),
            };
        }
        let mut authority = state.authority.clone();
        let grant = authority
            .grants
            .iter_mut()
            .find(|row| row.grant_id == command.integration_id)
            .ok_or(Error::AuthorityUnavailable)?;
        let integration = authority
            .integrations
            .iter_mut()
            .find(|row| row.integration_id == command.integration_id)
            .ok_or(Error::InvalidState)?;
        let revision = revoke_grant(grant, integration)?;
        append_binding(
            &mut authority,
            &state.wallet_id,
            EffectTag::RevokeIntegration,
            command.request_key,
            payload,
            BindingResult::Acknowledged {
                target_id: Some(command.integration_id),
                resulting_revision: Some(revision),
            },
        )?;
        let accepted = sample
            .filter(|sample| sample.utc() >= state.last_effect)
            .map(Sample::utc);
        self.commit_authority_candidate(authority, accepted, entropy, publish)?;
        auth::validate_owner(self, owner)?;
        Ok(Acknowledged {
            target_id: command.integration_id,
            resulting_revision: revision,
        })
    }

    pub fn expire_integrations(&mut self, clock: &mut ClockMonitor) -> Result<()> {
        let sample = clock
            .sample(self.effect_floor()?)
            .map_err(|_| Error::ClockUnavailable)?;
        self.maintain_expiry_with(&sample, &mut OsEntropy, ordinary_publish)
    }

    pub(super) fn maintain_expiry_with(
        &mut self,
        sample: &Sample,
        entropy: &mut dyn Entropy,
        publish: Publisher,
    ) -> Result<()> {
        let floor = self.effect_floor()?;
        let now = effect_time(Clock::Healthy(sample.utc()), floor)?;
        let mut authority = self.authority()?.state.authority.clone();
        let mut changed = false;
        for grant in &mut authority.grants {
            if !grant.expired && grant.expires_at.is_some_and(|expiry| expiry <= now) {
                grant.revision = grant
                    .revision
                    .checked_add(1)
                    .ok_or(Error::AuthorityUnavailable)?;
                grant.expired = true;
                let integration = authority
                    .integrations
                    .iter_mut()
                    .find(|row| row.integration_id == grant.integration_id)
                    .ok_or(Error::InvalidState)?;
                integration.status = IntegrationStatus::Retired;
                integration.mac_key = None;
                changed = true;
            }
        }
        if changed {
            self.commit_authority_candidate(authority, Some(now), entropy, publish)?;
        }
        self.maintain_preparation_with(Some(sample), entropy, publish)
    }
}

fn sole_payment_client(state: &State, integration_id: [u8; 16], generation: u64, now: u64) -> bool {
    const PAYMENT: u32 = 8 | 16;
    let Ok(selected) = auth::current_integration_grant(state, integration_id, generation, PAYMENT)
    else {
        return false;
    };
    selected.expires_at.is_none_or(|expiry| expiry > now)
        && !state.authority.grants.iter().any(|grant| {
            grant.integration_id != integration_id
                && grant.capabilities & PAYMENT == PAYMENT
                && !grant.revoked
                && !grant.expired
                && grant.expires_at.is_none_or(|expiry| expiry > now)
        })
}

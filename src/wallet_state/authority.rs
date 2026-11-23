//! Closed JSON codec and snapshot-context validation for canonical records.
use super::*;
use crate::authority::{
    AttemptKind, BindingResult, BlockerCode, ClosureReason, Grant, Integration, IntegrationStatus,
    MacKey, Operation, OperationDetail, Payload, PaymentState, Policy, PublicErrorCode,
    RequestBinding, SyncState, binding_digest, parse_payload,
};

fn optional_id(value: Option<[u8; 16]>) -> Value {
    value.map(|id| hx(&id)).unwrap_or(Value::Null)
}
fn optional_uint(value: Option<u64>) -> Value {
    value.map(uint).unwrap_or(Value::Null)
}
fn optional_point(value: Option<ChainPoint>) -> Value {
    value.map(chain_point).unwrap_or(Value::Null)
}
pub(super) fn encode_integrations(state: &AuthorityState) -> Value {
    let mut rows: Vec<_> = state.integrations.iter().collect();
    rows.sort_by_key(|row| row.integration_id);
    array(rows.into_iter().map(|row| {
        obj([
            ("integration_id", hx(&row.integration_id)),
            ("credential_generation", uint(row.credential_generation)),
            (
                "mac_key",
                row.mac_key
                    .as_ref()
                    .map(|key| hx(key.as_bytes()))
                    .unwrap_or(Value::Null),
            ),
            ("status", string(row.status.as_str())),
            ("recovery_generation", hx(&row.recovery_generation)),
        ])
    }))
}
pub(super) fn encode_grants(state: &AuthorityState) -> Value {
    let mut rows: Vec<_> = state.grants.iter().collect();
    rows.sort_by_key(|row| row.grant_id);
    array(rows.into_iter().map(|row| {
        obj([
            ("grant_id", hx(&row.grant_id)),
            ("integration_id", hx(&row.integration_id)),
            ("account_id", hx(&row.account_id)),
            ("network", Value::Number(network(row.network).to_string())),
            ("capabilities", uint(row.capabilities)),
            ("expires_at", optional_uint(row.expires_at)),
            ("expired", Value::Bool(row.expired)),
            ("revoked", Value::Bool(row.revoked)),
            ("revision", uint(row.revision)),
            (
                "policy_revision_at_issue",
                uint(row.policy_revision_at_issue),
            ),
            ("recovery_generation", hx(&row.recovery_generation)),
        ])
    }))
}
fn encode_result(result: &BindingResult) -> Value {
    match result {
        BindingResult::Operation { operation_id } => obj([
            ("kind", string("operation")),
            ("operation_id", hx(operation_id)),
        ]),
        BindingResult::OwnerRelay {
            operation_id,
            attempt_id,
        } => obj([
            ("kind", string("ownerRelay")),
            ("operation_id", hx(operation_id)),
            ("attempt_id", hx(attempt_id)),
        ]),
        BindingResult::CredentialIssued {
            integration_id,
            grant_id,
            credential_generation,
            delivery_consumed,
        } => obj([
            ("kind", string("credentialIssued")),
            ("integration_id", hx(integration_id)),
            ("grant_id", hx(grant_id)),
            ("credential_generation", uint(*credential_generation)),
            ("delivery_consumed", Value::Bool(*delivery_consumed)),
        ]),
        BindingResult::Acknowledged {
            target_id,
            resulting_revision,
        } => obj([
            ("kind", string("acknowledged")),
            ("target_id", optional_id(*target_id)),
            ("resulting_revision", optional_uint(*resulting_revision)),
        ]),
        BindingResult::Refused { code } => {
            obj([("kind", string("refused")), ("code", string(code.as_str()))])
        }
    }
}
pub(super) fn encode_bindings(state: &AuthorityState) -> Value {
    let mut rows: Vec<_> = state.request_bindings.iter().collect();
    rows.sort_by_key(|row| row.namespace());
    array(rows.into_iter().map(|row| {
        obj([
            ("principal_id", hx(&row.principal_id)),
            ("effect_tag", uint(row.effect_tag.as_u16() as u64)),
            ("request_key", hx(&row.request_key)),
            ("request_format", uint(row.request_format as u64)),
            ("canonical_payload_hex", hx(&row.canonical_payload)),
            ("payload_digest", hx(&row.payload_digest)),
            ("result", encode_result(&row.result)),
        ])
    }))
}
pub(super) fn encode_operations(state: &AuthorityState) -> Value {
    let mut rows: Vec<_> = state.operations.iter().collect();
    rows.sort_by_key(|row| row.operation_id);
    array(rows.into_iter().map(|row| {
        let detail = match &row.detail {
            OperationDetail::Receive {
                allocation_id,
                published_at_utc,
            } => obj([
                ("state", string("published")),
                ("allocation_id", hx(allocation_id)),
                ("published_at_utc", uint(*published_at_utc)),
            ]),
            OperationDetail::Synchronize {
                state,
                requested_from,
                target_tip,
                completed_tip,
                blocker,
            } => obj([
                ("state", string(state.as_str())),
                ("requested_from", optional_point(*requested_from)),
                ("target_tip", optional_point(*target_tip)),
                ("completed_tip", optional_point(*completed_tip)),
                (
                    "blocker",
                    blocker
                        .map(|code| string(code.as_str()))
                        .unwrap_or(Value::Null),
                ),
            ]),
            OperationDetail::Payment(payment) => super::payment::encode_detail(payment),
        };
        obj([
            ("operation_id", hx(&row.operation_id)),
            ("kind", string(row.detail.kind())),
            ("origin_principal_id", hx(&row.origin_principal_id)),
            ("origin_grant_id", optional_id(row.origin_grant_id)),
            (
                "origin_credential_generation",
                uint(row.origin_credential_generation),
            ),
            (
                "origin_recovery_generation",
                hx(&row.origin_recovery_generation),
            ),
            ("account_id", hx(&row.account_id)),
            ("request_binding_digest", hx(&row.request_binding_digest)),
            ("detail", detail),
        ])
    }))
}

fn decode_optional_id<const N: usize>(value: Value) -> Result<Option<[u8; N]>> {
    match value {
        Value::Null => Ok(None),
        Value::String(text) => unhex(&text).map(Some),
        _ => Err(()),
    }
}
fn decode_optional_uint(value: Value) -> Result<Option<u64>> {
    if value == Value::Null {
        Ok(None)
    } else {
        decode_uint(value).map(Some)
    }
}
fn decode_optional_point(value: Value) -> Result<Option<ChainPoint>> {
    if value == Value::Null {
        Ok(None)
    } else {
        decode_point(value).map(Some)
    }
}
fn decode_network(value: Value) -> Result<Profile> {
    match value {
        Value::Number(s) if s == "1" => Ok(Profile::Mainnet),
        Value::Number(s) if s == "2" => Ok(Profile::Chipnet),
        _ => Err(()),
    }
}
fn decode_result(value: Value) -> Result<BindingResult> {
    let mut row = Object::new(value)?;
    let result = match row.text("kind")?.as_str() {
        "operation" => BindingResult::Operation {
            operation_id: row.id("operation_id")?,
        },
        "ownerRelay" => BindingResult::OwnerRelay {
            operation_id: row.id("operation_id")?,
            attempt_id: row.id("attempt_id")?,
        },
        "credentialIssued" => BindingResult::CredentialIssued {
            integration_id: row.id("integration_id")?,
            grant_id: row.id("grant_id")?,
            credential_generation: row.u64("credential_generation")?,
            delivery_consumed: row.boolean("delivery_consumed")?,
        },
        "acknowledged" => BindingResult::Acknowledged {
            target_id: decode_optional_id(row.take("target_id")?)?,
            resulting_revision: decode_optional_uint(row.take("resulting_revision")?)?,
        },
        "refused" => BindingResult::Refused {
            code: PublicErrorCode::try_from(row.text("code")?.as_str())?,
        },
        _ => return Err(()),
    };
    row.finish()?;
    Ok(result)
}
pub(super) fn decode(
    root: &mut Object,
    schema: u32,
    approval_at_creation: bool,
) -> Result<AuthorityState> {
    let mut state = AuthorityState {
        approval_at_creation,
        ..AuthorityState::default()
    };
    for value in root.array("integrations")? {
        let mut row = Object::new(value)?;
        let integration = Integration {
            integration_id: row.id("integration_id")?,
            credential_generation: row.u64("credential_generation")?,
            mac_key: decode_optional_id(row.take("mac_key")?)?.map(MacKey::new),
            status: IntegrationStatus::try_from(row.text("status")?.as_str())?,
            recovery_generation: row.id("recovery_generation")?,
        };
        row.finish()?;
        state.integrations.push(integration);
    }
    for value in root.array("grants")? {
        let mut row = Object::new(value)?;
        let grant = Grant {
            grant_id: row.id("grant_id")?,
            integration_id: row.id("integration_id")?,
            account_id: row.id("account_id")?,
            network: decode_network(row.take("network")?)?,
            capabilities: row.u32("capabilities")?,
            expires_at: decode_optional_uint(row.take("expires_at")?)?,
            expired: row.boolean("expired")?,
            revoked: row.boolean("revoked")?,
            revision: row.u64("revision")?,
            policy_revision_at_issue: row.u64("policy_revision_at_issue")?,
            recovery_generation: row.id("recovery_generation")?,
        };
        row.finish()?;
        state.grants.push(grant);
    }
    for value in root.array("request_bindings")? {
        let mut row = Object::new(value)?;
        let binding = RequestBinding {
            principal_id: row.id("principal_id")?,
            effect_tag: EffectTag::try_from(u16::try_from(row.u64("effect_tag")?).map_err(|_| ())?)
                .map_err(|_| ())?,
            request_key: row.id("request_key")?,
            request_format: row.u64("request_format")?.try_into().map_err(|_| ())?,
            canonical_payload: decode_script(&row.text("canonical_payload_hex")?)?,
            payload_digest: row.id("payload_digest")?,
            result: decode_result(row.take("result")?)?,
        };
        row.finish()?;
        state.request_bindings.push(binding);
    }
    for value in root.array("operations")? {
        let mut row = Object::new(value)?;
        let operation_id = row.id("operation_id")?;
        let kind = row.text("kind")?;
        let origin_principal_id = row.id("origin_principal_id")?;
        let origin_grant_id = decode_optional_id(row.take("origin_grant_id")?)?;
        let origin_credential_generation = row.u64("origin_credential_generation")?;
        let origin_recovery_generation = row.id("origin_recovery_generation")?;
        let account_id = row.id("account_id")?;
        let request_binding_digest = row.id("request_binding_digest")?;
        let mut detail = Object::new(row.take("detail")?)?;
        let detail_value = match kind.as_str() {
            "receive" => {
                detail.exact("state", string("published"))?;
                OperationDetail::Receive {
                    allocation_id: detail.id("allocation_id")?,
                    published_at_utc: detail.u64("published_at_utc")?,
                }
            }
            "synchronize" => OperationDetail::Synchronize {
                state: SyncState::try_from(detail.text("state")?.as_str())?,
                requested_from: decode_optional_point(detail.take("requested_from")?)?,
                target_tip: decode_optional_point(detail.take("target_tip")?)?,
                completed_tip: decode_optional_point(detail.take("completed_tip")?)?,
                blocker: match detail.take("blocker")? {
                    Value::Null => None,
                    Value::String(text) => Some(BlockerCode::try_from(text.as_str())?),
                    _ => return Err(()),
                },
            },
            "payment" => OperationDetail::Payment(super::payment::decode_detail(&mut detail)?),
            _ => return Err(()),
        };
        detail.finish()?;
        row.finish()?;
        state.operations.push(Operation {
            operation_id,
            origin_principal_id,
            origin_grant_id,
            origin_credential_generation,
            origin_recovery_generation,
            account_id,
            request_binding_digest,
            detail: detail_value,
        });
    }
    if schema >= 2
        && (!state
            .integrations
            .windows(2)
            .all(|rows| rows[0].integration_id < rows[1].integration_id)
            || !state
                .grants
                .windows(2)
                .all(|rows| rows[0].grant_id < rows[1].grant_id)
            || !state
                .request_bindings
                .windows(2)
                .all(|rows| rows[0].namespace() < rows[1].namespace())
            || !state
                .operations
                .windows(2)
                .all(|rows| rows[0].operation_id < rows[1].operation_id))
    {
        return Err(());
    }
    Ok(state)
}

fn valid_point(profile: Profile, point: ChainPoint) -> bool {
    point.height >= profile.checkpoint_height()
        && point.height <= i32::MAX as u32
        && (point.height != profile.checkpoint_height() || point.hash == profile.checkpoint_hash())
}
pub(super) fn validate_restore(state: &State) -> Result<()> {
    let Some(restore) = state.restore else {
        return Ok(());
    };
    if restore.point == [0; 32]
        || restore.instance == [0; 16]
        || !state.authority_complete
        || !state.discovery_complete
    {
        return Err(());
    }
    let Some(activation) = restore.activation else {
        return if state.restricted
            && state.default_policy == Policy::ApprovalRequired
            && state
                .authority
                .integrations
                .iter()
                .all(|row| row.status == IntegrationStatus::Retired)
            && state.authority.grants.iter().all(|row| row.revoked)
        {
            Ok(())
        } else {
            Err(())
        };
    };
    if activation.commitment != restore.bind_commitment(activation.base_commitment) {
        return Err(());
    }
    let receipt = state
        .authority
        .find_binding(&[0; 16], EffectTag::EnableWallet, &activation.request_key)
        .ok_or(())?;
    if !matches!(
        crate::authority::parse_payload(receipt.effect_tag, &receipt.canonical_payload),
        Ok(Payload::Enable { expected_recovery_generation, expected_state_commitment })
            if expected_recovery_generation == state.generation
                && expected_state_commitment == activation.commitment
    ) || !matches!(
        receipt.result,
        BindingResult::Acknowledged { target_id: None, resulting_revision: Some(sequence) }
            if (2..=state.sequence).contains(&sequence)
    ) {
        return Err(());
    }
    Ok(())
}

pub(super) fn validate(state: &State, schema: u32) -> Result<()> {
    validate_restore(state)?;
    let authority = &state.authority;
    let initial_policy_revision = authority.initial_policy_revision();
    if state.policy_revision < initial_policy_revision
        || Policy::at_revision(state.policy_revision) != Some(state.default_policy)
    {
        return Err(());
    }
    if schema == 1
        && (!authority.integrations.is_empty()
            || !authority.grants.is_empty()
            || authority.request_bindings.iter().any(|row| {
                row.principal_id != [0; 16]
                    || row.effect_tag != EffectTag::Receive
                    || !matches!(row.result, BindingResult::Operation { .. })
            })
            || authority
                .operations
                .iter()
                .any(|row| !matches!(row.detail, OperationDetail::Receive { .. })))
    {
        return Err(());
    }
    let mut identities = BTreeSet::new();
    let mut integrations = BTreeMap::new();
    for integration in &authority.integrations {
        if integration.integration_id == [0; 16]
            || !identities.insert(integration.integration_id)
            || integration.credential_generation == 0
            || integration.recovery_generation != state.generation
            || (integration.status == IntegrationStatus::Active) != integration.mac_key.is_some()
            || (!state.authority_complete && integration.status != IntegrationStatus::Retired)
        {
            return Err(());
        }
        integrations.insert(integration.integration_id, integration);
    }
    let mut grants = BTreeMap::new();
    for grant in &authority.grants {
        let integration = integrations.get(&grant.integration_id).ok_or(())?;
        let terminal = grant.expired || grant.revoked;
        if grant.grant_id != grant.integration_id
            || grant.account_id != state.account
            || grant.network != state.profile
            || grant.recovery_generation != state.generation
            || grant.capabilities & !63 != 0
            || grant.policy_revision_at_issue < initial_policy_revision
            || grant.policy_revision_at_issue > state.policy_revision
            || grant.revision == 0
            || (terminal && grant.revision < 2)
            || (!terminal && grant.revision != 1)
            || (grant.expired && grant.expires_at.is_none())
            || terminal != (integration.status == IntegrationStatus::Retired)
            || grants.insert(grant.grant_id, grant).is_some()
        {
            return Err(());
        }
    }
    if grants.len() != integrations.len() {
        return Err(());
    }
    let mut operations = BTreeMap::new();
    for operation in &authority.operations {
        if operation.operation_id == [0; 16]
            || !identities.insert(operation.operation_id)
            || operation.account_id != state.account
            || operation.origin_recovery_generation != state.generation
            || operations
                .insert(operation.operation_id, operation)
                .is_some()
        {
            return Err(());
        }
        if operation.origin_principal_id == [0; 16] {
            if operation.origin_grant_id.is_some() || operation.origin_credential_generation != 1 {
                return Err(());
            }
        } else {
            let integration = integrations.get(&operation.origin_principal_id).ok_or(())?;
            let grant = grants.get(&operation.origin_principal_id).ok_or(())?;
            let capability = match operation.detail {
                OperationDetail::Receive { .. } => 4,
                OperationDetail::Synchronize { .. } => 2,
                OperationDetail::Payment(_) => 8,
            };
            if operation.origin_grant_id != Some(integration.integration_id)
                || operation.origin_credential_generation == 0
                || operation.origin_credential_generation > integration.credential_generation
                || grant.capabilities & capability == 0
            {
                return Err(());
            }
        }
        if let OperationDetail::Synchronize {
            state: sync,
            requested_from,
            target_tip,
            completed_tip,
            blocker,
        } = operation.detail
        {
            if [requested_from, target_tip, completed_tip]
                .into_iter()
                .flatten()
                .any(|point| !valid_point(state.profile, point))
            {
                return Err(());
            }
            let valid = match sync {
                SyncState::Queued => {
                    target_tip.is_none() && completed_tip.is_none() && blocker.is_none()
                }
                SyncState::Running => completed_tip.is_none() && blocker.is_none(),
                SyncState::Completed => {
                    target_tip.is_some() && target_tip == completed_tip && blocker.is_none()
                }
                SyncState::Failed => completed_tip.is_none() && blocker.is_some(),
            };
            if !valid {
                return Err(());
            }
        }
        if let OperationDetail::Payment(payment) = &operation.detail {
            for attempt in &payment.attempts {
                if attempt.attempt_id == [0; 16] || !identities.insert(attempt.attempt_id) {
                    return Err(());
                }
            }
        }
    }
    let mut allocations = BTreeMap::new();
    for allocation in &state.allocations {
        if allocation.id == [0; 16]
            || !identities.insert(allocation.id)
            || allocations.insert(allocation.id, allocation).is_some()
        {
            return Err(());
        }
    }
    let mut namespaces = BTreeSet::new();
    let mut digests = BTreeSet::new();
    let mut linked_operations = BTreeSet::new();
    let mut linked_allocations = BTreeSet::new();
    let mut cancelled_operations = BTreeSet::new();
    let mut rejected_operations = BTreeSet::new();
    let mut submitted_operations = BTreeSet::new();
    let mut issued = BTreeSet::new();
    let mut revoked = BTreeSet::new();
    let mut policy_changes = BTreeSet::new();
    for binding in &authority.request_bindings {
        if !namespaces.insert(binding.namespace())
            || !digests.insert(binding.payload_digest)
            || binding_digest(
                &state.wallet_id,
                &binding.principal_id,
                binding.effect_tag,
                &binding.request_key,
                binding.request_format,
                &binding.canonical_payload,
            )
            .map_err(|_| ())?
                != binding.payload_digest
        {
            return Err(());
        }
        let payload =
            parse_payload(binding.effect_tag, &binding.canonical_payload).map_err(|_| ())?;
        if binding.principal_id != [0; 16]
            && (!integrations.contains_key(&binding.principal_id)
                || binding.effect_tag.as_u16() >= 32768)
        {
            return Err(());
        }
        match &payload {
            Payload::Account {
                account_id,
                network,
            }
            | Payload::Prepare {
                account_id,
                network,
                ..
            }
            | Payload::Enroll {
                account_id,
                network,
                ..
            } if *account_id != state.account || *network != state.profile => return Err(()),
            _ => {}
        }
        match &binding.result {
            BindingResult::Operation { operation_id } => {
                let operation = operations.get(operation_id).ok_or(())?;
                if matches!(
                    binding.effect_tag,
                    EffectTag::ApprovePayment | EffectTag::RejectPayment
                ) {
                    let OperationDetail::Payment(payment) = &operation.detail else {
                        return Err(());
                    };
                    let Payload::Approval {
                        operation_id: target,
                        preview_digest,
                        expected_policy_revision,
                        expected_recovery_generation,
                    } = payload
                    else {
                        return Err(());
                    };
                    if binding.principal_id != [0; 16]
                        || target != *operation_id
                        || Some(preview_digest) != payment.preview_digest
                        || payment.preview.is_none()
                        || expected_recovery_generation != operation.origin_recovery_generation
                        || expected_policy_revision < payment.policy_revision
                        || expected_policy_revision > state.policy_revision
                        || Policy::at_revision(expected_policy_revision).is_none()
                    {
                        return Err(());
                    }
                    if binding.effect_tag == EffectTag::ApprovePayment {
                        if Policy::at_revision(expected_policy_revision)
                            != Some(Policy::ApprovalRequired)
                            || !payment.submission_requested
                            || payment.approval.is_none()
                        {
                            return Err(());
                        }
                    } else {
                        if payment.attempts.is_empty() {
                            if payment.state != PaymentState::ClosedUnsubmitted
                                || payment.closure_reason != Some(ClosureReason::Rejected)
                            {
                                return Err(());
                            }
                            rejected_operations.insert(*operation_id);
                        } else if Policy::at_revision(expected_policy_revision)
                            != Some(Policy::ApprovalRequired)
                        {
                            return Err(());
                        }
                    }
                    continue;
                }
                if binding.effect_tag == EffectTag::Submit {
                    if !matches!(&operation.detail, OperationDetail::Payment(payment)
                            if payment.submission_requested && matches!(payment.state, PaymentState::PendingApproval | PaymentState::Ready | PaymentState::Submitting | PaymentState::Uncertain | PaymentState::Confirmed | PaymentState::Conflicted | PaymentState::ClosedUnsubmitted))
                        || !matches!(payload,Payload::Operation {operation_id:id} if id==*operation_id)
                        || binding.principal_id == [0; 16]
                        || binding.principal_id != operation.origin_principal_id
                        || grants
                            .get(&binding.principal_id)
                            .is_none_or(|g| g.capabilities & 16 == 0)
                    {
                        return Err(());
                    }
                    submitted_operations.insert(*operation_id);
                    continue;
                }
                if binding.effect_tag == EffectTag::Cancel {
                    if !matches!(&operation.detail, OperationDetail::Payment(payment)
                            if payment.state == PaymentState::ClosedUnsubmitted)
                        || !matches!(payload,Payload::Operation {operation_id:id} if id==*operation_id)
                        || (binding.principal_id != [0; 16]
                            && binding.principal_id != operation.origin_principal_id)
                        || (binding.principal_id != [0; 16]
                            && grants
                                .get(&binding.principal_id)
                                .is_none_or(|g| g.capabilities & 32 == 0))
                    {
                        return Err(());
                    }
                    cancelled_operations.insert(*operation_id);
                    continue;
                }
                if !linked_operations.insert(*operation_id)
                    || operation.origin_principal_id != binding.principal_id
                    || operation.request_binding_digest != binding.payload_digest
                {
                    return Err(());
                }
                match (&operation.detail, binding.effect_tag, &payload) {
                    (
                        OperationDetail::Receive {
                            allocation_id,
                            published_at_utc,
                        },
                        EffectTag::Receive,
                        Payload::Account { .. },
                    ) => {
                        let allocation = allocations.get(allocation_id).ok_or(())?;
                        if *published_at_utc > state.last_effect
                            || allocation.chain != DerivationChain::Receive
                            || allocation.binding_digest != binding.payload_digest
                            || !linked_allocations.insert(*allocation_id)
                        {
                            return Err(());
                        }
                    }
                    (
                        OperationDetail::Synchronize { .. },
                        EffectTag::Synchronize,
                        Payload::Account { .. },
                    ) => {}
                    (
                        OperationDetail::Payment(payment),
                        EffectTag::Prepare,
                        Payload::Prepare { .. },
                    ) => {
                        if binding.principal_id == [0; 16] {
                            return Err(());
                        }
                        if let Some(change) =
                            payment.preview.as_ref().and_then(|p| p.change.as_ref())
                            && !linked_allocations.insert(change.allocation_id)
                        {
                            return Err(());
                        }
                    }
                    _ => return Err(()),
                }
            }
            BindingResult::OwnerRelay {
                operation_id,
                attempt_id,
            } => {
                let operation = operations.get(operation_id).ok_or(())?;
                let OperationDetail::Payment(payment) = &operation.detail else {
                    return Err(());
                };
                let attempt = payment
                    .attempts
                    .iter()
                    .find(|attempt| attempt.attempt_id == *attempt_id)
                    .ok_or(())?;
                let Payload::OwnerRelay {
                    operation_id: target,
                    transaction_digest,
                    expected_policy_revision,
                    expected_recovery_generation,
                    expected_account_restriction_revision,
                } = &payload
                else {
                    return Err(());
                };
                if binding.principal_id != [0; 16]
                    || binding.effect_tag != EffectTag::AuthorizePaymentRelay
                    || target != operation_id
                    || attempt.kind != AttemptKind::Owner
                    || attempt.owner_request_binding_digest != Some(binding.payload_digest)
                    || payment
                        .signed
                        .as_ref()
                        .is_none_or(|signed| signed.digest != *transaction_digest)
                    || attempt.signed_transaction_digest != *transaction_digest
                    || attempt.authority.policy_revision != *expected_policy_revision
                    || attempt.authority.recovery_generation != *expected_recovery_generation
                    || expected_account_restriction_revision
                        .checked_add(1)
                        .is_none_or(|revision| revision > state.restriction_revision)
                {
                    return Err(());
                }
            }
            BindingResult::CredentialIssued {
                integration_id,
                grant_id,
                credential_generation,
                delivery_consumed,
            } => {
                if binding.principal_id != [0; 16]
                    || integration_id != grant_id
                    || !*delivery_consumed
                {
                    return Err(());
                }
                let integration = integrations.get(integration_id).ok_or(())?;
                let grant = grants.get(grant_id).ok_or(())?;
                if *credential_generation == 0
                    || *credential_generation > integration.credential_generation
                    || !issued.insert((*integration_id, *credential_generation))
                {
                    return Err(());
                }
                match (&payload, binding.effect_tag) {
                    (
                        Payload::Enroll {
                            capabilities,
                            expires_at,
                            ..
                        },
                        EffectTag::EnrollIntegration,
                    ) => {
                        if *credential_generation != 1
                            || *capabilities != grant.capabilities
                            || *expires_at != grant.expires_at
                        {
                            return Err(());
                        }
                    }
                    (
                        Payload::Rotate {
                            integration_id: target,
                            expected_credential_generation,
                        },
                        EffectTag::RotateIntegration,
                    ) => {
                        if target != integration_id
                            || expected_credential_generation.checked_add(1)
                                != Some(*credential_generation)
                        {
                            return Err(());
                        }
                    }
                    _ => return Err(()),
                }
            }
            BindingResult::Acknowledged {
                target_id,
                resulting_revision,
            } => {
                if binding.principal_id != [0; 16] {
                    return Err(());
                }
                match (binding.effect_tag, payload) {
                    (
                        EffectTag::EnableWallet,
                        Payload::Enable {
                            expected_recovery_generation,
                            ..
                        },
                    ) => {
                        if expected_recovery_generation != state.generation
                            || target_id.is_some()
                            || !resulting_revision
                                .is_some_and(|revision| revision >= 2 && revision <= state.sequence)
                        {
                            return Err(());
                        }
                    }
                    (EffectTag::RevokeIntegration, Payload::Revoke { integration_id }) => {
                        let grant = grants.get(&integration_id).ok_or(())?;
                        if *target_id != Some(integration_id)
                            || !grant.revoked
                            || !resulting_revision
                                .is_some_and(|revision| revision >= 2 && revision <= grant.revision)
                        {
                            return Err(());
                        }
                        revoked.insert(integration_id);
                    }
                    (
                        EffectTag::SetPaymentPolicy,
                        Payload::Policy {
                            expected_policy_revision,
                            policy,
                            client,
                        },
                    ) => {
                        let revision = resulting_revision.ok_or(())?;
                        if target_id.is_some()
                            || expected_policy_revision < initial_policy_revision
                            || revision > state.policy_revision
                            || Policy::at_revision(revision) != Some(policy)
                        {
                            return Err(());
                        }
                        if let Some((integration_id, generation)) = client {
                            let integration = integrations.get(&integration_id).ok_or(())?;
                            let grant = grants.get(&integration_id).ok_or(())?;
                            if revision == expected_policy_revision
                                || integration.credential_generation < generation
                                || grant.policy_revision_at_issue > expected_policy_revision
                                || grant.capabilities & (8 | 16) != (8 | 16)
                            {
                                return Err(());
                            }
                        }
                        if revision != expected_policy_revision
                            && (expected_policy_revision.checked_add(1) != Some(revision)
                                || !policy_changes.insert(revision))
                        {
                            return Err(());
                        }
                    }
                    _ => return Err(()),
                }
            }
            BindingResult::Refused { .. } => {}
        }
    }
    if linked_operations.len() != operations.len() || linked_allocations.len() != allocations.len()
    {
        return Err(());
    }
    if operations.values().any(|operation| {
        matches!(&operation.detail, OperationDetail::Payment(payment)
                if payment.submission_requested)
            && !submitted_operations.contains(&operation.operation_id)
    }) {
        return Err(());
    }
    if operations.values().any(|operation| {
        matches!(&operation.detail, OperationDetail::Payment(payment)
            if payment.closure_reason == Some(ClosureReason::Rejected))
            && !rejected_operations.contains(&operation.operation_id)
    }) {
        return Err(());
    }
    if state.authority_complete {
        // Reconstruct only the bounded successful transition set. Request-key
        // order and parity alone do not prove a complete policy history.
        let mut previous = initial_policy_revision;
        for revision in policy_changes {
            if previous.checked_add(1) != Some(revision) {
                return Err(());
            }
            previous = revision;
        }
        if previous != state.policy_revision {
            return Err(());
        }
        if operations.values().any(|operation| {
            matches!(&operation.detail, OperationDetail::Payment(payment)
                if payment.closure_reason == Some(ClosureReason::Cancelled))
                && !cancelled_operations.contains(&operation.operation_id)
        }) {
            return Err(());
        }
        if grants
            .values()
            .any(|grant| grant.revoked && !revoked.contains(&grant.grant_id))
        {
            return Err(());
        }
        // A positive complete-history claim must retain every successful key
        // generation receipt. Count/adjacency avoids iterating attacker-chosen
        // u64 generation ranges.
        for integration in integrations.values() {
            let generations: Vec<_> = issued
                .range((integration.integration_id, 0)..=(integration.integration_id, u64::MAX))
                .map(|(_, generation)| *generation)
                .collect();
            if generations.len() as u64 != integration.credential_generation
                || generations.first() != Some(&1)
                || generations.last() != Some(&integration.credential_generation)
                || !generations
                    .windows(2)
                    .all(|pair| pair[0].checked_add(1) == Some(pair[1]))
            {
                return Err(());
            }
        }
    }
    Ok(())
}

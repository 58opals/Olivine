//! Canonical payment records, mandatory safety capacity and graph invariants.
use super::*;
use crate::authority::{
    Approval, ApprovalStatus, Attempt, AttemptAuthority, AttemptKind, AttemptPhase, BindingResult,
    BlockerCode, ClosureReason, OperationDetail, Payload, PaymentChange, PaymentDetail,
    PaymentPreview, PaymentState, Policy, PublicErrorCode, Resolution, ResolutionKind,
    SelectedInput, SignedEvidence, TransportOutcome, parse_payload,
};

/// Active work must leave room for its remaining transition and a retained
/// cancellation receipt. This is a writer invariant, not a new decode limit.
pub(super) fn publication_headroom<'a>(
    payments: impl IntoIterator<Item = &'a PaymentDetail>,
    sequence: u64,
    restriction_revision: u64,
    request_bindings: usize,
    canonical_bytes: usize,
) -> bool {
    let mut sequences = 0u64;
    let mut revisions = 0u64;
    let mut byte_reserve = 0usize;
    let mut cancel_slot = false;
    for payment in payments {
        let (remaining, material, mut bytes) = match payment.state {
            PaymentState::Preparing => {
                cancel_slot = true;
                (2, 2, 1_024)
            }
            PaymentState::Prepared | PaymentState::PendingApproval => {
                cancel_slot = true;
                (1, 1, 1_024)
            }
            PaymentState::Ready => {
                cancel_slot = true;
                if payment.signed.is_some() {
                    (1, 1, 1_024)
                } else {
                    let Some(preview) = &payment.preview else {
                        return false;
                    };
                    let Some(reserve) = (preview.serialized_size as usize)
                        .checked_mul(2)
                        .and_then(|n| n.checked_add(122 + 64 + 1_024))
                    else {
                        return false;
                    };
                    (2, 2, reserve)
                }
            }
            PaymentState::Submitting | PaymentState::Uncertain => {
                let Some(last) = payment.attempts.last() else {
                    return false;
                };
                match last.phase {
                    AttemptPhase::Admitted => (2, 0, 128),
                    AttemptPhase::HandedOff => (1, 0, 128),
                    AttemptPhase::Ended => (0, 0, 0),
                }
            }
            PaymentState::Confirmed | PaymentState::Conflicted => {
                let Some(preview) = &payment.preview else {
                    return false;
                };
                let Some(last) = payment.attempts.last() else {
                    return false;
                };
                let pending = last.phase != AttemptPhase::Ended;
                (
                    1 + u64::from(pending),
                    1,
                    restoration_bytes(preview.inputs.len()) + if pending { 128 } else { 0 },
                )
            }
            PaymentState::ClosedUnsubmitted => (0, 0, 0),
        };
        if matches!(
            payment.state,
            PaymentState::Submitting | PaymentState::Uncertain
        ) && !payment.ordinary_eligibility_retired()
            && payment
                .approval
                .as_ref()
                .is_some_and(|approval| approval.status == ApprovalStatus::Active)
        {
            let Some(reserved) = bytes.checked_add(5) else {
                return false;
            };
            bytes = reserved;
        }
        let Some(next) = sequences.checked_add(remaining) else {
            return false;
        };
        sequences = next;
        let Some(next) = revisions.checked_add(material) else {
            return false;
        };
        revisions = next;
        let Some(next) = byte_reserve.checked_add(bytes) else {
            return false;
        };
        byte_reserve = next;
    }
    sequence.checked_add(sequences).is_some()
        && restriction_revision.checked_add(revisions).is_some()
        && request_bindings <= Limits::SNAPSHOT.array - usize::from(cancel_slot)
        && crate::custody::MAX_PLAINTEXT
            .checked_sub(byte_reserve)
            .is_some_and(|limit| canonical_bytes <= limit)
}

/// Additional next-admission allowance over the canonical mandatory fold.
/// `sequence` still names the source; the real candidate is published next.
pub(super) fn first_admission_headroom<'a>(
    payments: impl IntoIterator<Item = &'a PaymentDetail>,
    sequence: u64,
    revision: u64,
    bindings: usize,
    canonical_bytes: usize,
    inputs: usize,
) -> bool {
    let Some(sequence) = sequence.checked_add(3) else {
        return false;
    };
    let Some(revision) = revision.checked_add(2) else {
        return false;
    };
    let Some(bytes) = canonical_bytes.checked_add(1_024 + restoration_bytes(inputs)) else {
        return false;
    };
    publication_headroom(payments, sequence, revision, bindings, bytes)
}

/// Independent whole-state restoration bound, including all claim annotations.
pub(crate) fn restoration_bytes(inputs: usize) -> usize {
    204 + 30 * inputs
}

fn encode_resolution(row: &Resolution) -> Value {
    obj([
        (
            "kind",
            string(match row.kind {
                ResolutionKind::Confirmed => "confirmed",
                ResolutionKind::Conflicted(_) => "conflicted",
            }),
        ),
        ("supporting_point", chain_point(row.supporting_point)),
        ("transaction_id", hx(&row.transaction_id)),
        (
            "conflicting_input",
            match row.kind {
                ResolutionKind::Confirmed => Value::Null,
                ResolutionKind::Conflicted(input) => outpoint(input),
            },
        ),
        ("account_scan_tip", chain_point(row.account_scan_tip)),
        ("observed_at_utc", uint(row.observed_at_utc)),
        ("valid", Value::Bool(row.valid())),
        (
            "invalidated_at_view",
            row.invalidated_at_view
                .map(chain_point)
                .unwrap_or(Value::Null),
        ),
    ])
}
fn decode_resolution(value: Value) -> Result<Resolution> {
    let mut row = Object::new(value)?;
    let kind = row.text("kind")?;
    let supporting_point = decode_point(row.take("supporting_point")?)?;
    let transaction_id = row.id("transaction_id")?;
    let conflicting_input = optional(row.take("conflicting_input")?, decode_outpoint)?;
    let kind = match (kind.as_str(), conflicting_input) {
        ("confirmed", None) => ResolutionKind::Confirmed,
        ("conflicted", Some(input)) => ResolutionKind::Conflicted(input),
        _ => return Err(()),
    };
    let account_scan_tip = decode_point(row.take("account_scan_tip")?)?;
    let observed_at_utc = row.u64("observed_at_utc")?;
    let valid = row.boolean("valid")?;
    let invalidated_at_view = optional(row.take("invalidated_at_view")?, decode_point)?;
    row.finish()?;
    let resolution = Resolution {
        kind,
        supporting_point,
        transaction_id,
        account_scan_tip,
        observed_at_utc,
        invalidated_at_view,
    };
    if resolution.valid() != valid {
        return Err(());
    }
    Ok(resolution)
}

fn optional<T>(value: Value, decode: impl FnOnce(Value) -> Result<T>) -> Result<Option<T>> {
    if value == Value::Null {
        Ok(None)
    } else {
        decode(value).map(Some)
    }
}
fn network_value(value: Value) -> Result<Profile> {
    match value {
        Value::Number(n) if n == "1" => Ok(Profile::Mainnet),
        Value::Number(n) if n == "2" => Ok(Profile::Chipnet),
        _ => Err(()),
    }
}
fn chain_value(value: Value) -> Result<DerivationChain> {
    match value {
        Value::String(s) if s == "receive" => Ok(DerivationChain::Receive),
        Value::String(s) if s == "change" => Ok(DerivationChain::Change),
        _ => Err(()),
    }
}
fn encode_attempt(attempt: &Attempt) -> Value {
    obj([
        ("attempt_id", hx(&attempt.attempt_id)),
        ("number", uint(attempt.number)),
        ("kind", string(attempt.kind.as_str())),
        (
            "owner_request_binding_digest",
            attempt
                .owner_request_binding_digest
                .map(|digest| hx(&digest))
                .unwrap_or(Value::Null),
        ),
        (
            "signed_transaction_digest",
            hx(&attempt.signed_transaction_digest),
        ),
        ("admitted_at_utc", uint(attempt.admitted_at_utc)),
        (
            "authority",
            obj([
                ("principal_id", hx(&attempt.authority.principal_id)),
                (
                    "credential_generation",
                    uint(attempt.authority.credential_generation),
                ),
                (
                    "grant_id",
                    attempt
                        .authority
                        .grant_id
                        .map(|id| hx(&id))
                        .unwrap_or(Value::Null),
                ),
                ("policy_revision", uint(attempt.authority.policy_revision)),
                (
                    "recovery_generation",
                    hx(&attempt.authority.recovery_generation),
                ),
                (
                    "approval_binding_digest",
                    attempt
                        .authority
                        .approval_binding_digest
                        .map(|digest| hx(&digest))
                        .unwrap_or(Value::Null),
                ),
            ]),
        ),
        ("phase", string(attempt.phase.as_str())),
        (
            "transport_outcome",
            string(attempt.transport_outcome.as_str()),
        ),
    ])
}
fn decode_attempt(value: Value) -> Result<Attempt> {
    let mut row = Object::new(value)?;
    let attempt_id = row.id("attempt_id")?;
    let number = row.u32("number")?;
    let kind = AttemptKind::try_from(row.text("kind")?.as_str())?;
    let owner_request_binding_digest = optional(
        row.take("owner_request_binding_digest")?,
        |value| match value {
            Value::String(text) => unhex(&text),
            _ => Err(()),
        },
    )?;
    let signed_transaction_digest = row.id("signed_transaction_digest")?;
    let admitted_at_utc = row.u64("admitted_at_utc")?;
    let mut authority = Object::new(row.take("authority")?)?;
    let captured = AttemptAuthority {
        principal_id: authority.id("principal_id")?,
        credential_generation: authority.u64("credential_generation")?,
        grant_id: optional(authority.take("grant_id")?, |value| match value {
            Value::String(text) => unhex(&text),
            _ => Err(()),
        })?,
        policy_revision: authority.u64("policy_revision")?,
        recovery_generation: authority.id("recovery_generation")?,
        approval_binding_digest: optional(authority.take("approval_binding_digest")?, |value| {
            match value {
                Value::String(text) => unhex(&text),
                _ => Err(()),
            }
        })?,
    };
    authority.finish()?;
    let phase = AttemptPhase::try_from(row.text("phase")?.as_str())?;
    let transport_outcome = TransportOutcome::try_from(row.text("transport_outcome")?.as_str())?;
    row.finish()?;
    Ok(Attempt {
        attempt_id,
        number,
        kind,
        owner_request_binding_digest,
        signed_transaction_digest,
        admitted_at_utc,
        authority: captured,
        phase,
        transport_outcome,
    })
}
fn encode_approval(approval: &Approval) -> Value {
    obj([
        (
            "owner_request_binding_digest",
            hx(&approval.owner_request_binding_digest),
        ),
        ("preview_digest", hx(&approval.preview_digest)),
        ("policy_revision", uint(approval.policy_revision)),
        ("recovery_generation", hx(&approval.recovery_generation)),
        ("origin_principal_id", hx(&approval.origin_principal_id)),
        (
            "origin_credential_generation",
            uint(approval.origin_credential_generation),
        ),
        ("approved_at_utc", uint(approval.approved_at_utc)),
        ("status", string(approval.status.as_str())),
    ])
}
fn decode_approval(value: Value) -> Result<Approval> {
    let mut row = Object::new(value)?;
    let approval = Approval {
        owner_request_binding_digest: row.id("owner_request_binding_digest")?,
        preview_digest: row.id("preview_digest")?,
        policy_revision: row.u64("policy_revision")?,
        recovery_generation: row.id("recovery_generation")?,
        origin_principal_id: row.id("origin_principal_id")?,
        origin_credential_generation: row.u64("origin_credential_generation")?,
        approved_at_utc: row.u64("approved_at_utc")?,
        status: ApprovalStatus::try_from(row.text("status")?.as_str())?,
    };
    row.finish()?;
    Ok(approval)
}
pub(super) fn encode_detail(p: &PaymentDetail) -> Value {
    obj([
        ("state", string(p.state.as_str())),
        (
            "closure_reason",
            p.closure_reason
                .map(|r| string(r.as_str()))
                .unwrap_or(Value::Null),
        ),
        (
            "preview",
            p.preview
                .as_ref()
                .map(|preview| preview.value())
                .unwrap_or(Value::Null),
        ),
        (
            "preview_digest",
            p.preview_digest.map(|d| hx(&d)).unwrap_or(Value::Null),
        ),
        (
            "preparation_created_at_utc",
            uint(p.preparation_created_at_utc),
        ),
        (
            "preparation_expires_at_utc",
            uint(p.preparation_expires_at_utc),
        ),
        ("policy_revision", uint(p.policy_revision)),
        ("submission_requested", Value::Bool(p.submission_requested)),
        (
            "approval",
            p.approval
                .as_deref()
                .map(encode_approval)
                .unwrap_or(Value::Null),
        ),
        (
            "signed_transaction_hex",
            p.signed
                .as_ref()
                .map(|s| hx(&s.bytes))
                .unwrap_or(Value::Null),
        ),
        (
            "signed_transaction_digest",
            p.signed
                .as_ref()
                .map(|s| hx(&s.digest))
                .unwrap_or(Value::Null),
        ),
        (
            "txid",
            p.signed
                .as_ref()
                .map(|s| hx(&s.txid))
                .unwrap_or(Value::Null),
        ),
        ("ordinary_admissions", uint(p.ordinary_admissions())),
        ("owner_admissions", uint(p.owner_admissions())),
        (
            "next_ordinary_relay_at_utc",
            p.next_ordinary_relay_at_utc()
                .ok()
                .flatten()
                .map(uint)
                .unwrap_or(Value::Null),
        ),
        (
            "ordinary_eligibility_retired",
            Value::Bool(p.ordinary_eligibility_retired()),
        ),
        ("attempts", array(p.attempts.iter().map(encode_attempt))),
        (
            "resolution_history",
            array(p.resolution_history.iter().map(encode_resolution)),
        ),
        ("liability_held", Value::Bool(p.liability_held())),
        (
            "blocker",
            p.blocker.map(|b| string(b.as_str())).unwrap_or(Value::Null),
        ),
    ])
}
pub(super) fn decode_detail(row: &mut Object) -> Result<PaymentDetail> {
    let state = PaymentState::try_from(row.text("state")?.as_str())?;
    let closure_reason = optional(row.take("closure_reason")?, |v| match v {
        Value::String(s) => ClosureReason::try_from(s.as_str()),
        _ => Err(()),
    })?;
    let preview = optional(row.take("preview")?, decode_preview)?.map(Box::new);
    let preview_digest = optional(row.take("preview_digest")?, |v| match v {
        Value::String(s) => unhex(&s),
        _ => Err(()),
    })?;
    let preparation_created_at_utc = row.u64("preparation_created_at_utc")?;
    let preparation_expires_at_utc = row.u64("preparation_expires_at_utc")?;
    let policy_revision = row.u64("policy_revision")?;
    let submission_requested = row.boolean("submission_requested")?;
    let approval = optional(row.take("approval")?, decode_approval)?.map(Box::new);
    let signed_bytes = optional(row.take("signed_transaction_hex")?, |value| {
        let Value::String(text) = value else {
            return Err(());
        };
        if text.is_empty() || text.len() > 28_356 || text.len() % 2 != 0 {
            return Err(());
        }
        text.as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| {
                let raw: [u8; 1] = unhex(std::str::from_utf8(pair).map_err(|_| ())?)?;
                Ok(raw[0])
            })
            .collect::<Result<Vec<_>>>()
    })?;
    let signed_digest = optional(
        row.take("signed_transaction_digest")?,
        |value| match value {
            Value::String(text) => unhex(&text),
            _ => Err(()),
        },
    )?;
    let txid = optional(row.take("txid")?, |value| match value {
        Value::String(text) => unhex(&text),
        _ => Err(()),
    })?;
    let signed = match (signed_bytes, signed_digest, txid) {
        (None, None, None) => None,
        (Some(bytes), Some(digest), Some(txid)) => Some(SignedEvidence {
            bytes,
            digest,
            txid,
        }),
        _ => return Err(()),
    };
    let retired = row.boolean("ordinary_eligibility_retired")?;
    let liability_held = row.boolean("liability_held")?;
    let next_ordinary_relay = optional(row.take("next_ordinary_relay_at_utc")?, decode_uint)?;
    let ordinary_admissions = row.u32("ordinary_admissions")?;
    let owner_admissions = row.u32("owner_admissions")?;
    let attempts = row
        .array("attempts")?
        .into_iter()
        .map(decode_attempt)
        .collect::<Result<Vec<_>>>()?;
    if attempts
        .iter()
        .filter(|attempt| attempt.kind == AttemptKind::Ordinary)
        .count()
        > 3
    {
        return Err(());
    }
    let resolution_history = row
        .array("resolution_history")?
        .into_iter()
        .map(decode_resolution)
        .collect::<Result<Vec<_>>>()?;
    let blocker = optional(row.take("blocker")?, |v| match v {
        Value::String(s) => BlockerCode::try_from(s.as_str()),
        _ => Err(()),
    })?;
    let payment = PaymentDetail {
        state,
        closure_reason,
        preview,
        preview_digest,
        preparation_created_at_utc,
        preparation_expires_at_utc,
        policy_revision,
        submission_requested,
        approval,
        signed,
        attempts,
        resolution_history,
        blocker,
    };
    if payment.ordinary_eligibility_retired() != retired
        || payment.ordinary_admissions() != ordinary_admissions
        || payment.owner_admissions() != owner_admissions
        || payment.liability_held() != liability_held
        || payment.next_ordinary_relay_at_utc()? != next_ordinary_relay
    {
        return Err(());
    }
    Ok(payment)
}
pub(super) fn decode_preview(value: Value) -> Result<PaymentPreview> {
    let mut row = Object::new(value)?;
    let wallet_id = row.id("wallet_id")?;
    let account_id = row.id("account_id")?;
    let operation_id = row.id("operation_id")?;
    let network = network_value(row.take("network")?)?;
    let origin_principal_id = row.id("origin_principal_id")?;
    let origin_credential_generation = row.u64("origin_credential_generation")?;
    let recovery_generation = row.id("recovery_generation")?;
    let recipient = row.text("recipient")?;
    let recipient_script = row.id("recipient_script_hex")?;
    let amount_sat = row.u64("amount_sat")?;
    let mut inputs = Vec::new();
    for value in row.array("inputs")? {
        let mut input = Object::new(value)?;
        inputs.push(SelectedInput {
            outpoint: decode_outpoint(input.take("outpoint")?)?,
            amount_sat: input.u64("amount_sat")?,
            script: input.id("script_hex")?,
            chain: chain_value(input.take("chain")?)?,
            child_index: input.u32("child_index")?,
            creation_point: decode_point(input.take("creation_point")?)?,
            coinbase: input.boolean("coinbase")?,
        });
        input.finish()?;
    }
    let change = optional(row.take("change")?, |v| {
        let mut r = Object::new(v)?;
        let c = PaymentChange {
            allocation_id: r.id("allocation_id")?,
            child_index: r.u32("child_index")?,
            public_key: r.id("public_key")?,
            script: r.id("script_hex")?,
            amount_sat: r.u64("amount_sat")?,
        };
        r.finish()?;
        Ok(c)
    })?;
    let fee_sat = row.u64("fee_sat")?;
    let serialized_size = row.u32("serialized_size")?;
    row.exact("target_fee_rate_sat_per_byte", uint(1u64))?;
    let created_at_utc = row.u64("created_at_utc")?;
    let expires_at_utc = row.u64("expires_at_utc")?;
    let policy_revision = row.u64("policy_revision")?;
    row.finish()?;
    Ok(PaymentPreview {
        wallet_id,
        account_id,
        operation_id,
        network,
        origin_principal_id,
        origin_credential_generation,
        recovery_generation,
        recipient,
        recipient_script,
        amount_sat,
        inputs,
        change,
        fee_sat,
        serialized_size,
        created_at_utc,
        expires_at_utc,
        policy_revision,
    })
}
fn valid_point(profile: Profile, p: ChainPoint) -> bool {
    p.height >= profile.checkpoint_height()
        && p.height <= i32::MAX as u32
        && (p.height != profile.checkpoint_height() || p.hash == profile.checkpoint_hash())
}

/// Historical permission is resolved from the captured successful owner
/// decision, independently of the replaceable current Approval record.
fn approval_binding_matches(
    state: &State,
    operation: &crate::authority::Operation,
    payment: &PaymentDetail,
    digest: crate::authority::Digest,
    policy_revision: u64,
) -> bool {
    state.authority.request_bindings.iter().any(|binding| {
        binding.payload_digest == digest
            && binding.principal_id == [0; 16]
            && binding.effect_tag == EffectTag::ApprovePayment
            && matches!(binding.result, BindingResult::Operation { operation_id } if operation_id == operation.operation_id)
            && matches!(
                parse_payload(binding.effect_tag, &binding.canonical_payload),
                Ok(Payload::Approval {
                    operation_id, preview_digest, expected_policy_revision, expected_recovery_generation,
                }) if operation_id == operation.operation_id
                    && Some(preview_digest) == payment.preview_digest
                    && expected_policy_revision == policy_revision
                    && expected_recovery_generation == operation.origin_recovery_generation
            )
    })
}

pub(super) fn validate(state: &State, receive: &bip32::Key, change: &bip32::Key) -> Result<()> {
    let mut active_count = 0;
    for op in &state.authority.operations {
        let OperationDetail::Payment(p) = &op.detail else {
            continue;
        };
        let grant_policy = state
            .authority
            .grants
            .iter()
            .find(|grant| Some(grant.grant_id) == op.origin_grant_id)
            .ok_or(())?
            .policy_revision_at_issue;
        if op.origin_principal_id == [0; 16]
            || p.policy_revision == 0
            || p.policy_revision < grant_policy
            || p.policy_revision > state.policy_revision
            || p.preparation_created_at_utc.checked_add(300) != Some(p.preparation_expires_at_utc)
            || p.preparation_created_at_utc > state.last_effect
            || (p.submission_requested && p.preview.is_none())
            || (p.signed.is_some() && !p.submission_requested)
            || (p.signed.is_some()
                && Policy::at_revision(p.policy_revision) == Some(Policy::ApprovalRequired)
                && p.approval.is_none())
        {
            return Err(());
        }
        if let Some(approval) = &p.approval {
            let current_generation = state
                .authority
                .integrations
                .iter()
                .find(|integration| integration.integration_id == op.origin_principal_id)
                .ok_or(())?
                .credential_generation;
            if !p.submission_requested
                || Some(approval.preview_digest) != p.preview_digest
                || approval.origin_principal_id != op.origin_principal_id
                || approval.origin_credential_generation < op.origin_credential_generation
                || approval.origin_credential_generation > current_generation
                || approval.recovery_generation != op.origin_recovery_generation
                || approval.policy_revision < p.policy_revision
                || approval.policy_revision > state.policy_revision
                || Policy::at_revision(approval.policy_revision) != Some(Policy::ApprovalRequired)
                || approval.approved_at_utc < p.preparation_created_at_utc
                || approval.approved_at_utc > state.last_effect
                || !approval_binding_matches(
                    state,
                    op,
                    p,
                    approval.owner_request_binding_digest,
                    approval.policy_revision,
                )
                || (matches!(
                    p.state,
                    PaymentState::Preparing
                        | PaymentState::Prepared
                        | PaymentState::PendingApproval
                ))
                || (p.state == PaymentState::ClosedUnsubmitted
                    && approval.status != ApprovalStatus::Invalidated)
            {
                return Err(());
            }
        }
        let unsubmitted = matches!(
            p.state,
            PaymentState::Preparing
                | PaymentState::Prepared
                | PaymentState::PendingApproval
                | PaymentState::Ready
        );
        if !matches!(
            p.state,
            PaymentState::Submitting
                | PaymentState::Uncertain
                | PaymentState::Confirmed
                | PaymentState::Conflicted
        ) && (!p.attempts.is_empty() || !p.resolution_history.is_empty())
        {
            return Err(());
        }
        match p.state {
            PaymentState::Preparing => {
                active_count += 1;
                if p.preview.is_some()
                    || p.preview_digest.is_some()
                    || p.closure_reason.is_some()
                    || p.blocker.is_some()
                    || p.submission_requested
                    || p.signed.is_some()
                {
                    return Err(());
                }
            }
            PaymentState::Prepared | PaymentState::Ready => {
                active_count += 1;
                if p.preview.is_none()
                    || p.closure_reason.is_some()
                    || p.submission_requested != (p.state == PaymentState::Ready)
                    || (p.state == PaymentState::Prepared && p.signed.is_some())
                    || (p.state == PaymentState::Ready
                        && state.default_policy == Policy::ApprovalRequired
                        && p.approval.as_ref().is_none_or(|approval| {
                            approval.status != ApprovalStatus::Active
                                || approval.policy_revision != state.policy_revision
                                || approval.origin_credential_generation
                                    != op.origin_credential_generation
                                || approval.approved_at_utc >= p.preparation_expires_at_utc
                        }))
                    || !matches!(
                        p.blocker,
                        None | Some(BlockerCode::Error(PublicErrorCode::ScanIncomplete))
                    )
                {
                    return Err(());
                }
            }
            PaymentState::PendingApproval => {
                active_count += 1;
                if p.preview.is_none()
                    || p.closure_reason.is_some()
                    || !p.submission_requested
                    || p.signed.is_some()
                    || p.blocker != Some(BlockerCode::ApprovalNeeded)
                    || state.default_policy != Policy::ApprovalRequired
                {
                    return Err(());
                }
            }
            PaymentState::Submitting
            | PaymentState::Uncertain
            | PaymentState::Confirmed
            | PaymentState::Conflicted => {
                if p.preview.is_none()
                    || p.signed.is_none()
                    || !p.submission_requested
                    || p.closure_reason.is_some()
                    || p.attempts.is_empty()
                {
                    return Err(());
                }
                let expected_blocker =
                    if p.state == PaymentState::Uncertain && p.ordinary_admissions() == 3 {
                        BlockerCode::RelayBudgetExhausted
                    } else {
                        BlockerCode::PendingReconciliation
                    };
                if p.blocker
                    != if matches!(p.state, PaymentState::Confirmed | PaymentState::Conflicted) {
                        None
                    } else {
                        Some(expected_blocker)
                    }
                {
                    return Err(());
                }
                let current_generation = state
                    .authority
                    .integrations
                    .iter()
                    .find(|integration| integration.integration_id == op.origin_principal_id)
                    .ok_or(())?
                    .credential_generation;
                let mut previous_generation = op.origin_credential_generation;
                let mut previous_policy = p.policy_revision;
                let mut previous_ordinary: Option<&Attempt> = None;
                let mut ordinary_count = 0u32;
                for (index, attempt) in p.attempts.iter().enumerate() {
                    let number = u32::try_from(index)
                        .map_err(|_| ())?
                        .checked_add(1)
                        .ok_or(())?;
                    if attempt.attempt_id == [0; 16]
                        || attempt.number != number
                        || Some(attempt.signed_transaction_digest)
                            != p.signed.as_ref().map(|signed| signed.digest)
                        || attempt.admitted_at_utc > state.last_effect
                        || attempt.admitted_at_utc < p.preparation_created_at_utc
                        || (index != 0
                            && attempt.admitted_at_utc < p.attempts[index - 1].admitted_at_utc)
                        || Policy::at_revision(attempt.authority.policy_revision).is_none()
                        || attempt.authority.policy_revision < previous_policy
                        || attempt.authority.policy_revision > state.policy_revision
                        || attempt.authority.recovery_generation != state.generation
                    {
                        return Err(());
                    }
                    match attempt.kind {
                        AttemptKind::Ordinary => {
                            ordinary_count = ordinary_count.checked_add(1).ok_or(())?;
                            if ordinary_count > 3
                                || attempt.owner_request_binding_digest.is_some()
                                || attempt.authority.principal_id != op.origin_principal_id
                                || attempt.authority.grant_id != Some(op.origin_principal_id)
                                || attempt.authority.credential_generation < previous_generation
                                || attempt.authority.credential_generation > current_generation
                                || match (
                                    Policy::at_revision(attempt.authority.policy_revision),
                                    attempt.authority.approval_binding_digest,
                                ) {
                                    (Some(Policy::Autonomous), None) => false,
                                    (Some(Policy::ApprovalRequired), Some(digest)) => {
                                        !approval_binding_matches(
                                            state,
                                            op,
                                            p,
                                            digest,
                                            attempt.authority.policy_revision,
                                        ) || p.approval.as_ref().is_none_or(|approval| {
                                            approval.owner_request_binding_digest == digest
                                                && (approval.origin_credential_generation
                                                    != attempt.authority.credential_generation
                                                    || approval.approved_at_utc
                                                        > attempt.admitted_at_utc)
                                        })
                                    }
                                    _ => true,
                                }
                                || (ordinary_count == 1
                                    && (index != 0
                                        || attempt.authority.credential_generation
                                            != op.origin_credential_generation
                                        || attempt.authority.policy_revision != p.policy_revision
                                        || attempt.admitted_at_utc >= p.preparation_expires_at_utc))
                                || previous_ordinary.is_some_and(|previous| {
                                    previous
                                        .admitted_at_utc
                                        .checked_add(if ordinary_count == 2 { 30 } else { 120 })
                                        .is_none_or(|minimum| attempt.admitted_at_utc < minimum)
                                })
                            {
                                return Err(());
                            }
                            previous_generation = attempt.authority.credential_generation;
                            previous_ordinary = Some(attempt);
                        }
                        AttemptKind::Owner => {
                            let Some(cause) = attempt.owner_request_binding_digest else {
                                return Err(());
                            };
                            if ordinary_count == 0
                                || attempt.authority.principal_id != [0; 16]
                                || attempt.authority.credential_generation != 1
                                || attempt.authority.grant_id.is_some()
                                || attempt.authority.approval_binding_digest.is_some()
                                || !state.authority.request_bindings.iter().any(|binding| {
                                    binding.payload_digest == cause
                                        && binding.principal_id == [0; 16]
                                        && binding.effect_tag == EffectTag::AuthorizePaymentRelay
                                        && matches!(binding.result, BindingResult::OwnerRelay { operation_id, attempt_id }
                                            if operation_id == op.operation_id && attempt_id == attempt.attempt_id)
                                })
                            {
                                return Err(());
                            }
                        }
                    }
                    previous_policy = attempt.authority.policy_revision;
                    if (attempt.phase == AttemptPhase::Ended)
                        == (attempt.transport_outcome == TransportOutcome::Pending)
                        || (index + 1 != p.attempts.len() && attempt.phase != AttemptPhase::Ended)
                    {
                        return Err(());
                    }
                }
                let unfinished = p
                    .attempts
                    .last()
                    .is_some_and(|attempt| attempt.phase != AttemptPhase::Ended);
                if !matches!(p.state, PaymentState::Confirmed | PaymentState::Conflicted)
                    && unfinished != (p.state == PaymentState::Submitting)
                {
                    return Err(());
                }
            }
            PaymentState::ClosedUnsubmitted => {
                if !matches!(
                    (p.closure_reason, p.blocker),
                    (
                        Some(ClosureReason::Cancelled | ClosureReason::Rejected),
                        None
                    ) | (
                        Some(ClosureReason::Expired | ClosureReason::RestartInvalidated),
                        Some(BlockerCode::Error(PublicErrorCode::StaleState)),
                    ) | (
                        Some(ClosureReason::AuthorizationInvalidated),
                        Some(BlockerCode::Error(
                            PublicErrorCode::AuthorizationInvalidated
                        )),
                    ) | (
                        Some(ClosureReason::FailedUnsubmitted),
                        Some(BlockerCode::Error(
                            PublicErrorCode::StaleState
                                | PublicErrorCode::InsufficientFunds
                                | PublicErrorCode::FragmentedFunds
                                | PublicErrorCode::PaymentLimitExceeded
                                | PublicErrorCode::AllocationExhausted
                                | PublicErrorCode::InvalidArguments
                                | PublicErrorCode::KeyUnavailable
                                | PublicErrorCode::Internal
                                | PublicErrorCode::NetworkUnavailable
                                | PublicErrorCode::EntropyUnavailable
                                | PublicErrorCode::ClockUncertain,
                        )),
                    )
                ) {
                    return Err(());
                }
            }
        }
        let mut previous_observed = p
            .last_ordinary_attempt()
            .map_or(p.preparation_created_at_utc, |attempt| {
                attempt.admitted_at_utc
            });
        for (index, resolution) in p.resolution_history.iter().enumerate() {
            if !valid_point(state.profile, resolution.supporting_point)
                || !valid_point(state.profile, resolution.account_scan_tip)
                || resolution.supporting_point.height > resolution.account_scan_tip.height
                || resolution.observed_at_utc < previous_observed
                || resolution.observed_at_utc > state.last_effect
                || (resolution.valid()
                    && p.attempts.last().is_some_and(|attempt| {
                        resolution.observed_at_utc < attempt.admitted_at_utc
                    }))
                || match resolution.kind {
                    ResolutionKind::Confirmed => {
                        Some(resolution.transaction_id)
                            != p.signed.as_ref().map(|signed| signed.txid)
                    }
                    ResolutionKind::Conflicted(input) => {
                        Some(resolution.transaction_id)
                            == p.signed.as_ref().map(|signed| signed.txid)
                            || p.preview.as_ref().is_none_or(|preview| {
                                !preview.inputs.iter().any(|row| row.outpoint == input)
                            })
                    }
                }
                || (resolution.valid() && index + 1 != p.resolution_history.len())
                || resolution
                    .invalidated_at_view
                    .is_some_and(|point| !valid_point(state.profile, point))
            {
                return Err(());
            }
            previous_observed = resolution.observed_at_utc;
        }
        if (p.state == PaymentState::Submitting
            && p.ordinary_eligibility_retired()
            && p.attempts
                .last()
                .is_none_or(|attempt| attempt.kind != AttemptKind::Owner))
            || p.valid_resolution()
                .map(|resolution| match resolution.kind {
                    ResolutionKind::Confirmed => PaymentState::Confirmed,
                    ResolutionKind::Conflicted(_) => PaymentState::Conflicted,
                })
                != matches!(p.state, PaymentState::Confirmed | PaymentState::Conflicted)
                    .then_some(p.state)
            || (matches!(p.state, PaymentState::Confirmed | PaymentState::Conflicted)
                && !crate::wallet::payments::resolution_supported(state, op.operation_id))
        {
            return Err(());
        }
        if unsubmitted && p.preparation_expires_at_utc <= state.last_effect {
            return Err(());
        }
        if unsubmitted {
            let integration = state
                .authority
                .integrations
                .iter()
                .find(|i| i.integration_id == op.origin_principal_id)
                .ok_or(())?;
            let grant = state
                .authority
                .grants
                .iter()
                .find(|g| g.integration_id == op.origin_principal_id)
                .ok_or(())?;
            if state.restricted
                || p.policy_revision != state.policy_revision
                || !state.authority_complete
                || !state.discovery_complete
                || integration.status != crate::authority::IntegrationStatus::Active
                || integration.mac_key.is_none()
                || integration.credential_generation != op.origin_credential_generation
                || grant.revoked
                || grant.expired
                || grant.expires_at.is_some_and(|t| t <= state.last_effect)
                || (matches!(p.state, PaymentState::PendingApproval | PaymentState::Ready)
                    && grant.capabilities & 16 == 0)
            {
                return Err(());
            }
        }
        if p.preview.is_some() != p.preview_digest.is_some() {
            return Err(());
        }
        let binding = state
            .authority
            .request_bindings
            .iter()
            .find(|b| b.payload_digest == op.request_binding_digest)
            .ok_or(())?;
        let Payload::Prepare {
            script,
            amount_sat,
            account_id,
            network,
            limits,
        } = parse_payload(binding.effect_tag, &binding.canonical_payload).map_err(|_| ())?
        else {
            return Err(());
        };
        if account_id != state.account || network != state.profile {
            return Err(());
        }
        if p.blocker == Some(BlockerCode::Error(PublicErrorCode::PaymentLimitExceeded))
            && (limits == crate::authority::PaymentLimits::default() || p.preview.is_some())
        {
            return Err(());
        }
        let Some(v) = &p.preview else { continue };
        if v.wallet_id != state.wallet_id
            || v.account_id != state.account
            || v.operation_id != op.operation_id
            || v.network != state.profile
            || v.origin_principal_id != op.origin_principal_id
            || v.origin_credential_generation != op.origin_credential_generation
            || v.recovery_generation != state.generation
            || v.created_at_utc != p.preparation_created_at_utc
            || v.expires_at_utc != p.preparation_expires_at_utc
            || v.policy_revision != p.policy_revision
            || v.recipient_script != script
            || v.amount_sat != amount_sat
            || !limits.permits(v.amount_sat, v.fee_sat)
            || Some(v.digest()?) != p.preview_digest
            || v.inputs.is_empty()
            || v.inputs.len() > 100
        {
            return Err(());
        }
        let address =
            cashaddr::decode(address_network(state.profile), &v.recipient).map_err(|_| ())?;
        if v.recipient != cashaddr::encode(address_network(state.profile), &address)
            || cashaddr::p2pkh_script(&address) != v.recipient_script
            || v.amount_sat < 546
        {
            return Err(());
        }
        let mut points = BTreeSet::new();
        let mut expected_keys = Vec::new();
        let mut previous = None;
        for input in &v.inputs {
            let ordering = (input.amount_sat, input.outpoint.txid, input.outpoint.index);
            let (branch, frontier) = match input.chain {
                DerivationChain::Receive => (receive, state.receive_watch_end()),
                DerivationChain::Change => (change, state.change_watch_end()),
            };
            if previous.is_some_and(|p| p >= ordering)
                || !points.insert(input.outpoint)
                || input.child_index >= frontier
                || !valid_point(state.profile, input.creation_point)
            {
                return Err(());
            }
            previous = Some(ordering);
            let key = branch
                .child(input.child_index)
                .map_err(|_| ())?
                .public_key();
            if input.script != cashaddr::p2pkh_script(&cashaddr::hash160(&key)) {
                return Err(());
            }
            expected_keys.push(key);
            if unsubmitted {
                if input.creation_point.height > state.scan.selected_tip.height
                    || (input.creation_point.height == state.scan.selected_tip.height
                        && input.creation_point.hash != state.scan.selected_tip.hash)
                    || (input.coinbase
                        && state
                            .scan
                            .selected_tip
                            .height
                            .checked_sub(input.creation_point.height)
                            .is_none_or(|n| n < 99))
                {
                    return Err(());
                }
                let known = state
                    .scan
                    .utxos
                    .iter()
                    .find(|r| r.outpoint == input.outpoint);
                if known.is_some_and(|r| {
                    r.asset_kind != AssetKind::PlainBch
                        || r.amount_sat != input.amount_sat
                        || r.script != input.script
                        || r.chain != input.chain
                        || r.child_index != input.child_index
                        || r.creation_point != input.creation_point
                        || r.coinbase != input.coinbase
                }) || (state.scan.complete() && known.is_none())
                    || state.scan.undo.iter().any(|undo| {
                        undo.spent_utxos
                            .iter()
                            .any(|spent| spent.outpoint == input.outpoint)
                    })
                {
                    return Err(());
                }
            }
        }
        if let Some(c) = &v.change {
            let allocation = state
                .allocations
                .iter()
                .find(|a| a.id == c.allocation_id)
                .ok_or(())?;
            if c.allocation_id == [0; 16]
                || c.child_index >= state.change_next
                || c.amount_sat < 546
                || allocation.chain != DerivationChain::Change
                || allocation.index != c.child_index
                || allocation.public_key != c.public_key
                || allocation.script != c.script
                || allocation.binding_digest != op.request_binding_digest
            {
                return Err(());
            }
        }
        let tx = v.transaction().map_err(|_| ())?;
        if tx.fee_sat() != v.fee_sat
            || tx.signed_size() != v.serialized_size as usize
            || v.fee_sat < v.serialized_size as u64
            || (v.change.is_some() && v.fee_sat != v.serialized_size as u64)
        {
            return Err(());
        }
        if let Some(signed) = &p.signed {
            let checked = tx
                .validate_signed_bytes(&signed.bytes, &expected_keys)
                .map_err(|_| ())?;
            if signed.digest != crate::hash::sha256(&signed.bytes) || signed.txid != checked.txid()
            {
                return Err(());
            }
        }
        let total = v
            .inputs
            .iter()
            .try_fold(0u64, |n, i| n.checked_add(i.amount_sat).ok_or(()))?;
        let two = crate::transaction::signed_size_for_counts(v.inputs.len(), 2).ok_or(())? as u64;
        if v.change.is_none()
            && total
                .checked_sub(v.amount_sat)
                .and_then(|n| n.checked_sub(two))
                .is_some_and(|n| n >= 546)
        {
            return Err(());
        }
        if v.inputs.len() > 1 {
            let n = v.inputs.len() - 1;
            let prefix = v.inputs[..n]
                .iter()
                .try_fold(0u64, |s, i| s.checked_add(i.amount_sat).ok_or(()))?;
            if prefix
                >= v.amount_sat
                    .checked_add(crate::transaction::signed_size_for_counts(n, 1).ok_or(())? as u64)
                    .ok_or(())?
            {
                return Err(());
            }
        }
    }
    for undo in &state.scan.undo {
        let mut previous = None;
        for observation in &undo.operation_observations {
            if previous.is_some_and(|id| id >= observation.operation_id) {
                return Err(());
            }
            previous = Some(observation.operation_id);
            let Some(operation) = state
                .authority
                .operations
                .iter()
                .find(|operation| operation.operation_id == observation.operation_id)
            else {
                return Err(());
            };
            let OperationDetail::Payment(payment) = &operation.detail else {
                return Err(());
            };
            if !payment.resolution_history.iter().any(|resolution| {
                crate::wallet::payments::observation_matches(payment, resolution, undo, observation)
            }) {
                return Err(());
            }
        }
    }
    if active_count > 1 {
        return Err(());
    }
    Ok(())
}

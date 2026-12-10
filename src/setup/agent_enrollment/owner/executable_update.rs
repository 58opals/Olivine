//! Owner review of an independently verified replacement for a completed enrollment.

use super::{update_delivery::IDENTITY, *};
use crate::setup::agent_enrollment::update::{
    Binding, COMMIT, INVALID_PROPOSAL as INVALID, Proposal,
};

const FILE: &str = "executable-update";
const CHANGED: &str =
    "The pending executable update changed. Review the current proposal before approving it.";
const OUT_OF_ORDER: &str = "The proposed revision does not follow the retained executable update.";

fn review(proposal: &Proposal<'_>, pending: &Pending, time: u64, manual: bool) -> Value {
    let status = if !proposal.approved.is_empty() {
        "approved"
    } else if proposal.current(time).is_ok() {
        "pending"
    } else {
        "expired"
    };
    let mut review = vec![
        ("status", string(status)),
        ("enrollment", string(hex(&pending.request))),
        ("scope", string(hex(&pending.trust.id))),
        ("installation", string(&pending.trust.installation)),
        ("review", string(hex(&proposal.request))),
        (
            "previousRevision",
            string(proposal.transition.previous.to_string()),
        ),
        ("previousSha256", string(hex(&proposal.transition.old))),
        ("revision", string(proposal.transition.revision.to_string())),
        ("replacementSha256", string(hex(&proposal.transition.new))),
        ("expiresAt", Value::Number(proposal.expires.to_string())),
    ];
    if manual && !proposal.approved.is_empty() {
        review.push(("approval", string(wire::text(&proposal.approval_record()))));
    }
    object(review)
}

pub(in crate::setup) fn apply(
    root: &PrivateDirectory,
    selected: &Offer,
    action: &str,
    form: &ProtectedForm,
) -> Result<Value> {
    root.verify().map_err(|_| STORAGE)?;
    let staged =
        if action == "monitor_update_stage" && form.has_only(&["action", "enrollment", "record"]) {
            let record = wire::parse_text(required(form, "record")?)?;
            Proposal::enrollment(&record)?;
            Some(record)
        } else {
            None
        };
    // This identifier only locates a journal. The selected offer and full
    // installer signature are checked before the record can be retained.
    let id = match form.get("enrollment") {
        Some(text) => unhex(text).map_err(|_| INVALID)?,
        None => Proposal::enrollment(staged.as_deref().ok_or(INVALID)?)?,
    };
    let (_journal, pending, backup) = completed(root, selected, id)?;
    if pending
        .trust_directory
        .present(IDENTITY)
        .map_err(|_| STORAGE)?
    {
        return Err(INVALID);
    }
    let binding = Binding {
        enrollment: id,
        digest: checked_binding(&pending, &backup, selected, None)?,
    };
    let saved = read(&pending.directory, FILE, COMMIT)?;
    let retained = retained_proposal(saved.as_deref(), &pending, binding)?;
    let time = now()?;
    match action {
        "monitor_update_stage" => {
            let proposal =
                Proposal::verify(staged.as_deref().ok_or(INVALID)?, &pending.trust, binding)?;
            let proposal = stage(&pending, proposal, retained, time, false)?;
            Ok(review(&proposal, &pending, time, true))
        }
        "monitor_update_status" if form.has_only(&["action", "enrollment"]) => Ok(retained
            .map_or(Value::Null, |proposal| {
                review(&proposal, &pending, time, true)
            })),
        "monitor_update_approve"
            if form.has_only(&["action", "enrollment", "review", "approve", "vault"]) =>
        {
            let mut proposal = retained.ok_or(CHANGED)?;
            confirm(form, &proposal)?;
            proposal.current(time)?;
            drop(backup.open(pending.trust.profile, vault(form)?)?);
            let (signing, _) = pending.trust.keys(&pending.trust_directory, true)?;
            let signature = approve(&pending, &proposal, signing.as_bytes())?;
            proposal.approved = &signature;
            Ok(review(&proposal, &pending, now()?, true))
        }
        _ => Err(INVALID),
    }
}

pub(in crate::setup) fn delivered(
    root: &PrivateDirectory,
    selected: &Offer,
    delivery: &UpdateDelivery,
    form: &ProtectedForm,
) -> Result<Value> {
    let (_journal, pending, backup) =
        completed(root, selected, delivery.0.pins.binding.enrollment)?;
    delivery.identity(&pending, &backup)?;
    let Some(incoming) = delivery.0.proposal()? else {
        return if form.get("action") == Some("monitor_update_open") {
            Ok(Value::Null)
        } else {
            Err(CHANGED)
        };
    };
    let proposal = Proposal::verify(&incoming, &pending.trust, delivery.0.pins.binding)?;
    let saved = read(&pending.directory, FILE, COMMIT)?;
    let retained = retained_proposal(saved.as_deref(), &pending, delivery.0.pins.binding)?;
    let time = now()?;
    match form.get("action") {
        Some("monitor_update_open") if form.has_only(&["action"]) => {
            let proposal = stage(&pending, proposal, retained, time, true)?;
            if !proposal.approved.is_empty() {
                delivery.return_approval(&proposal)?;
            }
            Ok(review(&proposal, &pending, time, false))
        }
        Some("monitor_update_approve")
            if form.has_only(&[
                "action",
                "enrollment",
                "review",
                "approve",
                "vault",
                "automatic",
            ]) && form.get("automatic") == Some("yes") =>
        {
            let mut retained = retained.ok_or(CHANGED)?;
            if retained.signed != proposal.signed
                || unhex(required(form, "enrollment")?).map_err(|_| CHANGED)? != pending.request
            {
                return Err(CHANGED);
            }
            confirm(form, &retained)?;
            retained.current(time)?;
            let vault = vault(form)?;
            drop(backup.open(pending.trust.profile, vault)?);
            let (signing, recipient) = delivery.open_keys(&pending, &backup, vault)?;
            if checked_binding(&pending, &backup, selected, Some(recipient.as_bytes()))?
                != delivery.0.pins.binding.digest
            {
                return Err(INVALID);
            }
            if delivery.0.proposal()?.as_deref() != Some(proposal.signed) {
                return Err(CHANGED);
            }
            let signature = approve(&pending, &retained, signing.as_bytes())?;
            retained.approved = &signature;
            delivery.return_approval(&retained)?;
            Ok(review(&retained, &pending, now()?, false))
        }
        _ => Err(INVALID),
    }
}

fn completed(
    root: &PrivateDirectory,
    selected: &Offer,
    id: [u8; 32],
) -> Result<(PrivateDirectory, Pending, Backup)> {
    root.verify().map_err(|_| STORAGE)?;
    let mut journal = PrivateDirectory::open(root.child(JOURNAL)).map_err(|_| INVALID)?;
    journal.lock()?;
    let pending = Pending::load_id(root, &journal, id)?;
    if pending.trust.platform.is_none() {
        return Err(INVALID);
    }
    let backup = pending.backup()?;
    let monitor = format!("agent-{}", hex(&backup.reservation.ids[2]));
    if pending.directory.read(COMPLETE).map_err(|_| STORAGE)? != Some(sha256(monitor.as_bytes()))
        || backup.reservation.ids != [selected.wallet_id, selected.generation, selected.account_id]
        || pending.trust.runner_signing != selected.source_pin
        || pending.trust.profile != selected.profile
        || (backup.reservation.public, backup.reservation.chain_code)
            != selected.public_account_parts()
    {
        return Err(INVALID);
    }
    Ok((journal, pending, backup))
}

fn checked_binding(
    pending: &Pending,
    backup: &Backup,
    selected: &Offer,
    recipient: Option<&[u8; 32]>,
) -> Result<[u8; 32]> {
    let saved = pending.raw_reply()?;
    let reply = match recipient {
        Some(key) => pending.checked_reply_with_recipient(&saved, key)?,
        None => pending.checked_reply(&saved)?,
    };
    if reply.offer.bytes() != selected.bytes() || reply.offer.source_pin != selected.source_pin {
        return Err(INVALID);
    }
    Ok(runner::binding_digest(
        pending.trust.id,
        reply.activation,
        reply.session_binding,
        backup.reservation.ids,
    ))
}

fn retained_proposal<'a>(
    saved: Option<&'a [u8]>,
    pending: &Pending,
    binding: Binding,
) -> Result<Option<Proposal<'a>>> {
    saved
        .map(|record| Proposal::verify(record, &pending.trust, binding))
        .transpose()
}

fn stage<'a>(
    pending: &Pending,
    proposal: Proposal<'a>,
    retained: Option<Proposal<'a>>,
    time: u64,
    protected_stage: bool,
) -> Result<Proposal<'a>> {
    let retained = match retained {
        Some(saved) if saved.signed == proposal.signed => return Ok(saved),
        other => other,
    };
    proposal.current(time)?;
    let transition = &proposal.transition;
    let follows = match &retained {
        None => transition.previous == 0,
        Some(saved) if saved.approved.is_empty() => {
            saved.expires <= time
                && proposal.issued > saved.issued
                && transition.previous == saved.transition.previous
                && transition.old == saved.transition.old
        }
        Some(saved) => {
            let advances = transition.previous == saved.transition.revision
                && transition.old == saved.transition.new
                && proposal.issued >= saved.issued;
            // Only a proposal published against the protected selector's
            // current selection may replace an expired, uncommitted approval.
            let renews = protected_stage
                && saved.expires <= time
                && proposal.issued >= saved.expires
                && transition.previous == saved.transition.previous
                && transition.old == saved.transition.old;
            advances || renews
        }
    };
    if !follows {
        return Err(OUT_OF_ORDER);
    }
    replace(&pending.directory, FILE, proposal.signed)?;
    Ok(proposal)
}

fn confirm(form: &ProtectedForm, proposal: &Proposal<'_>) -> Result<()> {
    if form.get("approve") != Some("yes")
        || unhex(required(form, "review")?).map_err(|_| CHANGED)? != proposal.request
        || !proposal.approved.is_empty()
    {
        return Err(CHANGED);
    }
    Ok(())
}

fn approve(pending: &Pending, proposal: &Proposal<'_>, signing: &[u8; 32]) -> Result<[u8; 64]> {
    proposal.current(now()?)?;
    let signed = wire::signed(proposal.message(), signing)?;
    let signature: [u8; 64] = signed[signed.len() - 64..]
        .try_into()
        .expect("fixed signature");
    let mut record = proposal.signed.to_vec();
    record.extend_from_slice(&signature);
    replace(&pending.directory, FILE, &record)?;
    Ok(signature)
}

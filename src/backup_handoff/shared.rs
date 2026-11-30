//! A private, resumable export with a code derived on both paired devices.

use super::proof::{RECIPIENT_CARD_LEN, RecipientCard};
use super::{
    Binding, Identity, InvitationId, REQUEST, Result, SignedRequest, SourceReceive, Unavailable,
    deliver, disjoint, establish, hpke, operation_address, random, retain, signed_request,
};
use crate::{
    cashaddr,
    contextual::Profile,
    hash::Sha256,
    local_client::{read_recovery_package, read_regular_bounded},
    local_protocol::{Command, CorrelationId, Request, UnlockMaterial},
    runtime::EmbeddedClient,
    runtime_client::{OwnerContext, owner_request_via},
    wallet::{Secret, verify_recovery_file},
    wallet_disk::read_private_fixed,
    wallet_state,
};
use std::{fs, io::ErrorKind, path::Path};

pub(super) const OWNER_SECRET: &str = "owner-code.key";
pub(super) const PENDING: &str = "code-intent";
const INTENT_LEN: usize = 113;
const EXPORTER_CONTEXT: &[u8] = b"olivine/portable-backup-code/v1";

pub(super) fn prepare_recipient(pairing: &Path, source: &[u8; 33]) -> Result<()> {
    let identity = Identity::load(pairing)?;
    let secret = match read_private_fixed::<32>(pairing, OWNER_SECRET) {
        Ok(existing) => Secret::from_bytes(existing),
        Err(error) if error.kind() == ErrorKind::NotFound => {
            let chosen = random()?;
            establish(pairing, OWNER_SECRET, chosen.as_bytes())?;
            chosen
        }
        Err(_) => return Err(Unavailable),
    };
    let recipient = hpke::public_key(secret.as_bytes());
    let card = RecipientCard::sign(
        recipient,
        identity.secret.as_bytes(),
        source,
        &identity.public,
    )
    .map_err(|_| Unavailable)?;
    let document = format!("{}\n", wallet_state::hex(&card.encode()));
    let document: &[u8; RECIPIENT_CARD_LEN * 2 + 1] =
        document.as_bytes().try_into().map_err(|_| Unavailable)?;
    retain(pairing, "owner-code-key.txt", document)
}

pub(super) fn card_recipient(card: &Path, source: &[u8; 33], owner: &[u8; 33]) -> Result<[u8; 32]> {
    let bytes = read_regular_bounded(card, RECIPIENT_CARD_LEN * 2 + 1).map_err(|_| Unavailable)?;
    let hex = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
    let raw: [u8; RECIPIENT_CARD_LEN] =
        wallet_state::unhex(std::str::from_utf8(hex).map_err(|_| Unavailable)?)
            .map_err(|_| Unavailable)?;
    RecipientCard::decode(&raw)
        .and_then(|card| card.verify(source, owner))
        .map_err(|_| Unavailable)
}

fn context(
    invitation: InvitationId,
    binding: Binding,
    source: &[u8; 33],
    owner: &[u8; 33],
    recipient: &[u8; 32],
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"olivine/backup-handoff/code-context/v1\0");
    hash.update(&invitation.encode());
    hash.update(source);
    hash.update(owner);
    hash.update(recipient);
    hash.update(&[match binding.profile {
        Profile::Mainnet => 1,
        Profile::Chipnet => 2,
    }]);
    hash.update(&binding.wallet_id);
    hash.update(&binding.account_id);
    hash.update(&binding.operation_id);
    hash.update(&binding.child_index.to_be_bytes());
    hash.update(&binding.address_hash);
    hash.finalize()
}

fn portable(raw: Secret<32>) -> Secret<64> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut text = Secret::from_bytes([0; 64]);
    let (pairs, _) = text.as_mut_bytes().as_chunks_mut::<2>();
    for (output, input) in pairs.iter_mut().zip(raw.as_bytes()) {
        output[0] = HEX[usize::from(input >> 4)];
        output[1] = HEX[usize::from(input & 15)];
    }
    text
}

pub(super) fn receive_code(
    pairing: &Path,
    invitation: InvitationId,
    binding: Binding,
    source: &[u8; 33],
    owner: &Identity,
    enc: [u8; 32],
) -> Result<Secret<64>> {
    let secret = Secret::from_bytes(
        read_private_fixed::<32>(pairing, OWNER_SECRET).map_err(|_| Unavailable)?,
    );
    let recipient = hpke::public_key(secret.as_bytes());
    let info = context(invitation, binding, source, &owner.public, &recipient);
    hpke::recipient(secret.as_bytes(), &enc, &info, EXPORTER_CONTEXT)
        .map(portable)
        .ok_or(Unavailable)
}

pub(super) fn verified_package_hash(
    binding: Binding,
    file: &Path,
    code: &[u8],
) -> Result<[u8; 32]> {
    let address = cashaddr::encode(
        wallet_state::address_network(binding.profile),
        &binding.address_hash,
    );
    verify_recovery_file(
        binding.profile,
        file,
        code,
        binding.wallet_id,
        binding.account_id,
        binding.child_index,
        &address,
    )
    .map_err(|_| Unavailable)
}

fn pending(
    pairing: &Path,
    generation: &[u8; 16],
    info: impl Fn(InvitationId) -> [u8; 32],
) -> Result<(InvitationId, Secret<32>, [u8; 32])> {
    match read_private_fixed::<INTENT_LEN>(pairing, PENDING) {
        Ok(bytes) => {
            let record = Secret::from_bytes(bytes);
            let (identifier, remainder) = record.as_bytes().split_at(33);
            let (saved_generation, remainder) = remainder.split_at(16);
            let (saved_info, ephemeral) = remainder.split_at(32);
            let invitation = InvitationId::decode(identifier).map_err(|_| Unavailable)?;
            let info = info(invitation);
            if saved_generation != generation || saved_info != info {
                return Err(Unavailable);
            }
            let secret = Secret::from_bytes(ephemeral.try_into().map_err(|_| Unavailable)?);
            Ok((invitation, secret, info))
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {
            let invitation = InvitationId::new(*random()?.as_bytes()).map_err(|_| Unavailable)?;
            let info = info(invitation);
            let ephemeral = random()?;
            let mut record = Secret::from_bytes([0; INTENT_LEN]);
            record.as_mut_bytes()[..33].copy_from_slice(&invitation.encode());
            record.as_mut_bytes()[33..49].copy_from_slice(generation);
            record.as_mut_bytes()[49..81].copy_from_slice(&info);
            record.as_mut_bytes()[81..].copy_from_slice(ephemeral.as_bytes());
            establish(pairing, PENDING, record.as_bytes())?;
            Ok((invitation, ephemeral, info))
        }
        Err(_) => Err(Unavailable),
    }
}

fn export(
    source: &SourceReceive<'_>,
    embedded: Option<&EmbeddedClient>,
    filename: &str,
    code: &[u8],
) -> Result<[u8; 32]> {
    let material = UnlockMaterial::from_raw(code.to_vec()).map_err(|_| Unavailable)?;
    let receipt = owner_request_via(
        source.directory,
        source.profile,
        OwnerContext::Unlocked {
            wallet_id: source.wallet_id,
            recovery_generation: source.recovery_generation,
        },
        Request {
            id: CorrelationId::new("backup-handoff-export").map_err(|_| Unavailable)?,
            command: Command::ExportRecovery {
                filename: filename.to_owned(),
                material,
            },
        },
        embedded,
    )
    .map_err(|_| Unavailable)?
    .into_recovery_receipt()
    .map_err(|_| Unavailable)?;
    if receipt.filename != filename {
        return Err(Unavailable);
    }
    Ok(receipt.package_hash)
}

/// Export against the original authenticated operation. The intent owns one
/// invitation and encapsulation across multiple processes and partial saves.
pub(crate) fn issue_shared_for_source_via(
    pairing: &Path,
    source: SourceReceive<'_>,
    owner_code_card: &Path,
    outbox: &Path,
    embedded: Option<&EmbeddedClient>,
) -> Result<[u8; 33]> {
    disjoint(pairing, outbox)?;
    disjoint(source.directory, outbox)?;
    let identity = Identity::load(pairing)?;
    let owner = read_private_fixed(pairing, super::PEER).map_err(|_| Unavailable)?;
    let recipient = card_recipient(owner_code_card, &identity.public, &owner)?;
    super::code_check::check_confirmed_recipient(pairing, &recipient)?;
    let previous = match fs::symlink_metadata(pairing.join(REQUEST)) {
        Ok(_) => {
            let request = signed_request(pairing)?;
            if request
                .verify(&identity.public, &owner)
                .map_err(|_| Unavailable)?
                .encapsulation()
                .is_none()
            {
                return Err(Unavailable);
            }
            Some(request)
        }
        Err(error) if error.kind() == ErrorKind::NotFound => None,
        Err(_) => return Err(Unavailable),
    };
    let mut binding = Binding {
        profile: source.profile,
        wallet_id: source.wallet_id,
        account_id: source.account_id,
        operation_id: source.operation_id,
        child_index: source.child_index,
        address_hash: operation_address(&source, embedded)?,
        package_sha256: [0; 32],
    };
    let (invitation, ephemeral, info) = pending(pairing, &source.recovery_generation, |id| {
        context(id, binding, &identity.public, &owner, &recipient)
    })?;
    let (enc, raw) = hpke::sender(ephemeral.as_bytes(), &recipient, &info, EXPORTER_CONTEXT)
        .ok_or(Unavailable)?;
    let code = portable(raw);
    let filename = format!(
        "handoff-{}.oliv",
        wallet_state::hex(&invitation.encode()[1..])
    );
    let file = source.directory.join(&filename);
    let created = match fs::symlink_metadata(&file) {
        Ok(_) => None,
        Err(error) if error.kind() == ErrorKind::NotFound && previous.is_none() => {
            Some(export(&source, embedded, &filename, code.as_bytes())?)
        }
        Err(_) => return Err(Unavailable),
    };
    let backup = read_recovery_package(&file).map_err(|_| Unavailable)?;
    binding.package_sha256 = verified_package_hash(binding, &file, code.as_bytes())?;
    if binding.package_sha256 != crate::hash::sha256(&backup)
        || created.is_some_and(|digest| digest != binding.package_sha256)
    {
        return Err(Unavailable);
    }
    let request = if let Some(request) = previous {
        let verified = request
            .verify(&identity.public, &owner)
            .map_err(|_| Unavailable)?;
        if request.invitation() != invitation
            || verified.binding() != binding
            || verified.encapsulation() != Some(enc)
        {
            return Err(Unavailable);
        }
        request
    } else {
        let request = SignedRequest::sign_shared(
            invitation,
            binding,
            enc,
            identity.secret.as_bytes(),
            &identity.public,
            &owner,
        )
        .map_err(|_| Unavailable)?;
        establish(pairing, REQUEST, &request.encode())?;
        request
    };
    deliver(outbox, &request, &backup)?;
    Ok(invitation.encode())
}

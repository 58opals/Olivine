//! Offline retirement and restoration of a complete, authenticated checkpoint.

use super::{checkpoint_artifact as artifact, *};
use crate::{
    chain_store::CheckpointHeaders,
    wallet_disk::{CheckpointOutput, read_checkpoint_input},
    wallet_state::RestoreContext,
};
use std::path::PathBuf;

#[cfg(test)]
mod conformance;

fn publication(error: PublishError) -> Error {
    if error.uncertain {
        Error::DurabilityUncertain(error.error)
    } else {
        Error::Storage(error.error)
    }
}

fn decode(payload: artifact::Payload<'_>) -> Result<State> {
    let state = State::decode(payload.snapshot, payload.source).map_err(|_| Error::InvalidState)?;
    if state.scan.start == wallet_scan::ScanStart::Pending {
        return Err(Error::StaleState);
    }
    if !state.authority_complete
        || !state.discovery_complete
        || state.restricted
        || state.sequence.checked_add(2).is_none()
    {
        return Err(Error::InvalidState);
    }
    Ok(state)
}

fn prepare_restore(
    payload: artifact::Payload<'_>,
    chain: &Chain,
    owner: &[u8; 32],
    instance: [u8; 16],
) -> Result<State> {
    let mut state = decode(payload)?;
    let detached = state.scan.reconcile(chain)?;
    payments::reconcile_startup(&mut state, None)?;
    payments::reconcile_detached_observations(&mut state, detached)?;
    payments::invalidate_chain(&mut state, chain)?;
    if state.scan.start != wallet_scan::ScanStart::Checkpoint {
        payments::invalidate_watch(&mut state)?;
        state.scan.start = wallet_scan::ScanStart::Checkpoint;
        state.scan.reset();
    }
    integrations::retire_for_checkpoint(&mut state, payload.point)?;
    state.sequence += 1;
    state.owner_commitment = wallet_state::owner_commitment(owner);
    state.restricted = true;
    state.restriction_revision = state
        .restriction_revision
        .checked_add(1)
        .filter(|revision| revision.checked_add(1).is_some())
        .ok_or(Error::SequenceExhausted)?;
    state.availability = Availability::Unavailable;
    state.restore = Some(RestoreContext {
        point: payload.point,
        instance,
        activation: None,
    });
    let mut header = payload.source.clone();
    header.sequence = state.sequence;
    header.plaintext_schema = state.snapshot_schema();
    let bytes = Plaintext(state.encode().map_err(|_| Error::ResourceUnavailable)?);
    State::decode(&bytes.0, &header).map_err(|_| Error::InvalidState)?;
    let commitment = reads::recovery_commitment(&state)?;
    let request_key = state
        .restore
        .ok_or(Error::InvalidState)?
        .request_key(commitment);
    let activated = integrations::checkpoint_activation_candidate(&state, request_key)?;
    header.sequence = activated.sequence;
    let bytes = Plaintext(activated.encode().map_err(|_| Error::ResourceUnavailable)?);
    State::decode(&bytes.0, &header).map_err(|_| Error::InvalidState)?;
    Ok(state)
}

fn release(
    directory: &Directory,
    output: &CheckpointOutput,
    stage: &[u8],
    profile: Profile,
    phrase: &[u8],
) -> Result<[u8; 32]> {
    let binding = directory.seal_binding().map_err(Error::Storage)?;
    let opened = artifact::open(stage, profile, phrase, Some(binding))?;
    let stage_header = Header::parse(stage, profile, Kind::CheckpointStage)?;
    directory
        .rebarrier_checkpoint(stage)
        .map_err(Error::DurabilityUncertain)?;
    let payload = opened.payload();
    let point = payload.point;
    let matches_output = output
        .verify_existing(artifact::MAX_ARTIFACT_BYTES, |bytes| {
            let existing = artifact::open(bytes, profile, phrase, None)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "checkpoint output"))?;
            let actual = existing.payload();
            if actual.point != point
                || actual.source_digest != payload.source_digest
                || actual.snapshot != payload.snapshot
                || actual.headers != payload.headers
                || actual.source.encode(actual.snapshot.len()).ok()
                    != payload.source.encode(payload.snapshot.len()).ok()
            {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "different checkpoint output",
                ));
            }
            Ok(())
        })
        .map_err(Error::Storage)?;
    if !matches_output {
        let salt = random::<16>(&mut OsEntropy)?.0;
        let nonce = random::<24>(&mut OsEntropy)?.0;
        if salt == stage_header.salt
            || salt == payload.source.salt
            || nonce == stage_header.nonce
            || nonce == payload.source.nonce
        {
            return Err(Error::InvalidRandomIdentity);
        }
        let bytes = artifact::seal(phrase, salt, nonce, payload, None)?;
        output.write(&bytes).map_err(Error::Storage)?;
    }
    Ok(point)
}

impl Wallet {
    pub(crate) fn seal_checkpoint(
        root: &Path,
        wallet: &Path,
        headers: &ChainStore,
        output: &Path,
        vault_phrase: &[u8],
        recovery_phrase: &[u8],
    ) -> Result<[u8; 32]> {
        passphrase(vault_phrase)?;
        passphrase(recovery_phrase)?;
        let output = CheckpointOutput::new(root, output).map_err(Error::Storage)?;
        output.require_absent().map_err(Error::Storage)?;
        let directory = Directory::open_existing(wallet).map_err(Error::Storage)?;
        let binding = directory.seal_binding().map_err(Error::Storage)?;
        let (source_bytes, source_digest) =
            directory.snapshot_with_digest().map_err(Error::Storage)?;
        let profile = headers.chain().profile();
        let source = Header::parse(&source_bytes, profile, Kind::Snapshot)?;
        let key = Key::derive(vault_phrase, &source.salt)?;
        let snapshot = Plaintext(key.open(&source, &source_bytes)?);
        let headers_bytes = headers.capture_checkpoint().map_err(Error::ChainStore)?;
        drop(source_bytes);
        let point = artifact::point(&source, source_digest, &snapshot.0, &headers_bytes)?;
        let payload = artifact::Payload {
            source: &source,
            source_digest,
            point,
            snapshot: &snapshot.0,
            headers: &headers_bytes,
        };
        let bootstrap_key = bootstrap(&directory)?;
        let old = decode(payload)?;
        if wallet_state::owner_commitment(&bootstrap_key.0)
            .iter()
            .zip(old.owner_commitment)
            .fold(0, |diff, (a, b)| diff | (a ^ b))
            != 0
        {
            return Err(Error::OwnerMismatch);
        }
        // Validate retirement, history capacity and scan compatibility before
        // replacing the only locally active snapshot.
        let old_generation = old.generation;
        drop(old);
        prepare_restore(
            payload,
            headers.chain(),
            &random::<32>(&mut OsEntropy)?.0,
            identity(&mut OsEntropy, |id| *id == old_generation)?,
        )?;
        let stage_salt = random::<16>(&mut OsEntropy)?.0;
        let stage_nonce = random::<24>(&mut OsEntropy)?.0;
        if stage_salt == source.salt || stage_nonce == source.nonce {
            return Err(Error::InvalidRandomIdentity);
        }
        let stage = artifact::seal(
            recovery_phrase,
            stage_salt,
            stage_nonce,
            payload,
            Some(binding),
        )?;
        drop((snapshot, headers_bytes, key, bootstrap_key));
        headers.verify_current().map_err(Error::ChainStore)?;
        let (_, current_digest) = directory.snapshot_with_digest().map_err(Error::Storage)?;
        if current_digest != source_digest
            || directory.seal_binding().map_err(Error::Storage)? != binding
        {
            return Err(Error::ExternalChange);
        }
        output.require_absent().map_err(Error::Storage)?;
        directory.publish(&stage, false).map_err(publication)?;
        release(&directory, &output, &stage, profile, recovery_phrase)
    }

    pub(crate) fn resume_checkpoint(
        root: &Path,
        wallet: &Path,
        output: &Path,
        profile: Profile,
        recovery_phrase: &[u8],
    ) -> Result<[u8; 32]> {
        passphrase(recovery_phrase)?;
        let output = CheckpointOutput::new(root, output).map_err(Error::Storage)?;
        let directory = Directory::open_existing(wallet).map_err(Error::Storage)?;
        let stage = directory
            .read("wallet.oliv", artifact::MAX_ARTIFACT_BYTES)
            .map_err(Error::Storage)?;
        release(&directory, &output, &stage, profile, recovery_phrase)
    }

    pub(crate) fn restore_checkpoint(
        destination: impl FnOnce() -> io::Result<(PathBuf, PathBuf)>,
        profile: Profile,
        context: &[[u8; 80]],
        package: &Path,
        point: [u8; 32],
        phrases: (&[u8], &[u8]),
    ) -> Result<Self> {
        let (recovery_phrase, new_phrase) = phrases;
        passphrase(recovery_phrase)?;
        passphrase(new_phrase)?;
        let bytes =
            read_checkpoint_input(package, artifact::MAX_ARTIFACT_BYTES).map_err(Error::Storage)?;
        let opened = artifact::open(&bytes, profile, recovery_phrase, None)?;
        drop(bytes);
        let payload = opened.payload();
        if payload.point != point {
            return Err(Error::StaleState);
        }
        let headers = CheckpointHeaders::validate(payload.headers, profile, context)
            .map_err(Error::ChainStore)?;
        let owner = random::<32>(&mut OsEntropy)?;
        let instance = identity(&mut OsEntropy, |id| {
            *id == payload.source.recovery_generation
        })?;
        let state = prepare_restore(payload, headers.chain(), &owner.0, instance)?;
        let mut header = payload.source.clone();
        header.sequence = state.sequence;
        header.salt = random::<16>(&mut OsEntropy)?.0;
        header.nonce = random::<24>(&mut OsEntropy)?.0;
        if header.salt == payload.source.salt || header.nonce == payload.source.nonce {
            return Err(Error::InvalidRandomIdentity);
        }
        // Initialize validates and encrypts before asking for destination
        // creation. Install the authenticated header graph under a fresh lock
        // before making the completed setup visible.
        Self::initialize(
            || {
                let (wallet, headers_path) = destination()?;
                headers.install(&headers_path).map_err(io::Error::other)?;
                Ok(wallet)
            },
            state,
            header,
            new_phrase,
            &owner.0,
        )
    }
}

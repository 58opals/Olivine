//! The native owner flow for a dedicated wallet and its local host registration.

mod host;
mod preflight;
pub(in crate::setup) use preflight::MonitorCheck;

use super::{
    DENIED, STORAGE, activate, lock_owner,
    owner::{self, Create, PROOF, VAULT, Vault, owner_directory},
    records::{Configuration, image_digest},
    writer::{ACTIVE, Active, WRITER, check_monitor_without_writer},
};
use crate::{
    authority::Policy,
    backup_handoff::monitor::Offer,
    bip32::{AccountPath, Seed},
    contextual::Profile,
    json::{Value, object, string},
    setup::{
        PrivateDirectory, Result, connection::HostEntry, first_run,
        owner_browser::http::ProtectedForm,
    },
    wallet::{MnemonicBackup, monitor::GrantStatus},
    wallet_state::{hex, unhex},
};
use host::{CONFLICT, Host, Registration};
use std::{fs, io, path::PathBuf};

const SLOT: &str = ".local-agent";
const FORM: &str = "Check the local enrollment fields and try again.";
const NO_HOST: &str = "This app does not include a verified local client adapter.";
const NO_GRANT: &str = "The saved wallet grant is inactive or cannot be verified.";

pub(in crate::setup) fn stop_access(
    catalog: &PrivateDirectory,
    original: &Offer,
    phrase: &[u8],
    record_request: impl FnOnce() -> Result<()>,
) -> Result<Offer> {
    catalog.verify().map_err(|_| STORAGE)?;
    let (root, owner) = lock_owner(catalog.child(SLOT))?;
    let vault = Vault::read(&root, &owner, phrase)?;
    let active = active(&root, &vault.config)?;
    drop(vault);
    active.check_current()?;
    let before = active.monitor_offer()?;
    if !original.is_local() || !original.same_account(&before) {
        return Err(DENIED);
    }
    record_request()?;
    if !revoked(&before) {
        active.revoke_grant()?;
    }
    confirmed_stop(&active, original)
}

fn revoked(offer: &Offer) -> bool {
    offer
        .permissions
        .is_some_and(|report| report.status == GrantStatus::Revoked)
}

fn confirmed_stop(active: &Active, original: &Offer) -> Result<Offer> {
    let current = active.monitor_offer()?;
    if !original.is_local() || !original.same_account(&current) || !revoked(&current) {
        return Err("The wallet has not confirmed that this client's access stopped.");
    }
    Ok(current)
}

pub(in crate::setup) fn detach_stopped(catalog: &PrivateDirectory, original: &Offer) -> Result<()> {
    detach_confirmed(catalog, original, |entry| {
        let host = Host::discover()?.ok_or(NO_HOST)?;
        host.remove(entry)
    })
}

fn detach_confirmed(
    catalog: &PrivateDirectory,
    original: &Offer,
    remove: impl FnOnce(&HostEntry) -> Result<()>,
) -> Result<()> {
    catalog.verify().map_err(|_| STORAGE)?;
    let mut active = Active::load(catalog.child(SLOT))?;
    active.root.lock()?;
    confirmed_stop(&active, original)?;
    remove(&active.entry()?)
}

pub(in crate::setup) fn recovery_seed(
    catalog: &PrivateDirectory,
    offer: &Offer,
    phrase: &[u8],
) -> Result<Seed> {
    const WRONG_BACKUP: &str = "The saved owner vault does not match this monitored account.";
    catalog.verify().map_err(|_| STORAGE)?;
    let root = PrivateDirectory::open(catalog.child(SLOT))
        .map_err(|_| "The saved owner vault is unavailable. Use the original recovery words.")?;
    if root.owner() != catalog.owner() || !offer.is_local() {
        return Err(WRONG_BACKUP);
    }
    let owner = owner_directory(&root, false)?;
    let vault = Vault::read(&root, &owner, phrase)?;
    if !vault.matches_monitor_account(offer) {
        return Err(WRONG_BACKUP);
    }
    const REQUEST: &str =
        "Could not authenticate the saved receive request. Use the original recovery words.";
    if root.present(WRITER).map_err(|_| STORAGE)? {
        let original = active(&root, &vault.config)
            .and_then(|active| active.monitor_offer())
            .map_err(|_| REQUEST)?;
        if !original.same_account(offer) {
            return Err(WRONG_BACKUP);
        }
    } else {
        check_monitor_without_writer(&root, &owner, &vault, offer).map_err(|_| REQUEST)?;
    }
    vault.into_recovery_seed()
}

#[derive(Default)]
pub(in crate::setup) struct Session {
    state: Option<Value>,
    words: Option<(Profile, MnemonicBackup)>,
    preflight: preflight::Progress,
}

impl Session {
    pub(in crate::setup) fn state(&self) -> Option<&Value> {
        self.state.as_ref()
    }

    pub(in crate::setup) fn take_words(&mut self) -> Option<(Profile, MnemonicBackup)> {
        self.words.take()
    }

    pub(in crate::setup) fn advance_preflight(
        &mut self,
        catalog: &PrivateDirectory,
        monitor: impl FnOnce(
            MonitorCheck,
            &dyn Fn(&Offer) -> bool,
        ) -> Result<Option<(std::net::SocketAddr, u64)>>,
    ) {
        let Some(Value::Object(fields)) = self.state.as_mut() else {
            return;
        };
        fields.retain(|(name, _)| name != "fundingAddress");
        if !fields
            .iter()
            .any(|(name, value)| name == "stage" && value == &string("registered"))
            || !fields
                .iter()
                .any(|(name, value)| name == "publicMainnet" && value == &Value::Bool(true))
        {
            return;
        }
        let address = Active::load(catalog.child(SLOT))
            .and_then(|active| self.preflight.update(&active, monitor));
        if let Ok(Some(address)) = address {
            fields.push(("fundingAddress".into(), string(address)));
        }
    }

    pub(in crate::setup) fn apply(
        &mut self,
        catalog: &PrivateDirectory,
        action: &str,
        form: &ProtectedForm,
    ) -> Result<()> {
        self.words = None;
        let host = match Host::discover() {
            Ok(Some(host)) => host,
            result => {
                let detail = result.err().unwrap_or(NO_HOST);
                self.state = Some(object([
                    ("stage", string("unavailable")),
                    ("detail", string(detail)),
                ]));
                return if action == "local_enrollment_status" {
                    Ok(())
                } else {
                    Err(detail)
                };
            }
        };
        let result = if action == "local_enrollment_status" && form.has_only(&["action"]) {
            Ok(())
        } else {
            self.act(catalog, &host, action, form)
        };
        self.state = Some(observe(catalog, &host).unwrap_or_else(|detail| {
            object([
                ("stage", string("unavailable")),
                ("target", string(&host.label)),
                ("detail", string(detail)),
            ])
        }));
        result
    }

    fn act(
        &mut self,
        catalog: &PrivateDirectory,
        host: &Host,
        action: &str,
        form: &ProtectedForm,
    ) -> Result<()> {
        catalog.verify().map_err(|_| STORAGE)?;
        let mut lease = PrivateDirectory::open(catalog.path().to_owned()).map_err(|_| STORAGE)?;
        lease.lock()?;
        let path = lease.child(SLOT);
        if action == "local_enrollment_create"
            && form.has_only(&[
                "action",
                "network",
                "review",
                "path",
                "vault",
                "confirmation",
                "seed",
                "seed-confirmation",
            ])
        {
            let profile = match required(form, "network")? {
                "mainnet" => Profile::Mainnet,
                "chipnet" => Profile::Chipnet,
                _ => return Err(FORM),
            };
            let policy = match form.get("review") {
                Some("owner") => Policy::ApprovalRequired,
                None | Some("full-delegation") => Policy::Autonomous,
                _ => return Err(FORM),
            };
            let account = match form.get("path").filter(|path| !path.is_empty()) {
                Some(path) => path.parse::<AccountPath>().map_err(|_| FORM)?,
                None => AccountPath::for_network(profile == Profile::Chipnet),
            };
            if !account.isolates_account() {
                return Err("Choose an account path with a hardened final component.");
            }
            let seed = form.get("seed").unwrap_or("");
            if seed != form.get("seed-confirmation").unwrap_or("") {
                return Err(FORM);
            }
            if host.read()? != Registration::Missing {
                return Err(CONFLICT);
            }
            let settings = Create {
                hosted: true,
                public_mainnet: profile == Profile::Mainnet,
                profile,
                peer: first_run::OFFLINE,
                path: account,
                policy,
                expires: None,
                executable: image_digest()?,
            };
            owner::check_creation(&path, &settings)?;
            return owner::save_vault(
                path,
                settings,
                [
                    required(form, "vault")?.as_bytes(),
                    required(form, "confirmation")?.as_bytes(),
                    seed.as_bytes(),
                ],
            );
        }
        if action == "local_enrollment_register" && form.has_only(&["action"]) {
            let (root, owner) = lock_owner(path)?;
            let config = hosted(Vault::configuration(&root, &owner)?)?;
            return register(catalog, host, &active(&root, &config)?);
        }
        let (root, owner) = lock_owner(path)?;
        let vault = Vault::read(&root, &owner, required(form, "vault")?.as_bytes())?;
        if !vault.config.hosted {
            return Err(DENIED);
        }
        match action {
            "local_enrollment_words" if form.has_only(&["action", "vault"]) => {
                self.words = Some((vault.config.profile, vault.backup()?));
                Ok(())
            }
            "local_enrollment_verify" if form.has_only(&["action", "vault", "words", "seed"]) => {
                owner::verify(
                    &owner,
                    &vault,
                    required(form, "words")?.as_bytes(),
                    form.get("seed").unwrap_or("").as_bytes(),
                )
            }
            "local_enrollment_activate" if form.has_only(&["action", "vault", "consent"]) => {
                let consent = match form.get("consent") {
                    Some("yes") => true,
                    None => false,
                    _ => return Err(FORM),
                };
                if !root.present(ACTIVE).map_err(|_| STORAGE)?
                    && host.read()? != Registration::Missing
                {
                    return Err(CONFLICT);
                }
                let path = root.path().to_owned();
                activate(root, &owner, &vault, consent)?;
                let (root, _) = lock_owner(path)?;
                register(catalog, host, &active(&root, &vault.config)?)
            }
            "local_enrollment_upgrade"
                if form.has_only(&["action", "vault", "previous", "replacement"]) =>
            {
                let from = unhex(required(form, "previous")?).map_err(|_| FORM)?;
                let to = unhex(required(form, "replacement")?).map_err(|_| FORM)?;
                let active = active(&root, &vault.config)?;
                active.check_hosted_grant().map_err(|_| NO_GRANT)?;
                let expected = active.entry()?;
                match host.read()? {
                    Registration::Missing => (),
                    Registration::Entry(entry) if entry == expected => (),
                    _ => return Err(CONFLICT),
                }
                active.approve_hosted_update(from, to)?;
                register(catalog, host, &active)
            }
            _ => Err(FORM),
        }
    }
}

fn required<'a>(form: &'a ProtectedForm, name: &str) -> Result<&'a str> {
    form.get(name).filter(|text| !text.is_empty()).ok_or(FORM)
}

fn active(root: &PrivateDirectory, config: &Configuration) -> Result<Active> {
    let active = Active::load(root.path().to_owned())?;
    if !config.hosted || active.config.encode() != config.encode() {
        return Err(DENIED);
    }
    Ok(active)
}

fn hosted(config: Configuration) -> Result<Configuration> {
    if config.hosted {
        Ok(config)
    } else {
        Err(DENIED)
    }
}

fn register(catalog: &PrivateDirectory, host: &Host, active: &Active) -> Result<()> {
    active.check_current()?;
    active.check_hosted_grant().map_err(|_| NO_GRANT)?;
    host.ensure(&active.entry()?)?;
    active.record_registration()?;
    active.install_monitor(catalog)
}

fn stored(
    catalog: &PrivateDirectory,
) -> Result<Option<(PrivateDirectory, PrivateDirectory, Configuration)>> {
    catalog.verify().map_err(|_| STORAGE)?;
    let path: PathBuf = catalog.child(SLOT);
    let root = match fs::symlink_metadata(&path) {
        Ok(_) => PrivateDirectory::open(path).map_err(|_| STORAGE)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(STORAGE),
    };
    if root.owner() != catalog.owner() {
        return Err(DENIED);
    }
    match fs::symlink_metadata(root.child("o").join(VAULT)) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            // Treat only the same recoverable empty destination as fresh creation.
            owner::check_create_destination(root.path())?;
            return Ok(None);
        }
        Err(_) => return Err(STORAGE),
        Ok(_) => (),
    }
    let owner = owner_directory(&root, false)?;
    let config = hosted(Vault::configuration(&root, &owner)?)?;
    Ok(Some((root, owner, config)))
}

fn observe(catalog: &PrivateDirectory, host: &Host) -> Result<Value> {
    let mut fields = vec![("target", string(&host.label))];
    let Some((root, owner, config)) = stored(catalog)? else {
        match host.read() {
            Ok(Registration::Missing) => fields.push(("stage", string("create"))),
            Ok(_) => {
                fields.push(("stage", string("conflict")));
                fields.push(("detail", string(CONFLICT)));
            }
            Err(detail) => {
                fields.push(("stage", string("unavailable")));
                fields.push(("detail", string(detail)));
            }
        }
        return Ok(object(fields));
    };
    fields.push(("network", string(config.profile.name())));
    if config.public_mainnet() {
        fields.push(("publicMainnet", Value::Bool(true)));
    }
    fields.push((
        "review",
        string(match config.policy {
            Policy::ApprovalRequired => "owner",
            Policy::Autonomous => "full-delegation",
        }),
    ));
    if !root.present(ACTIVE).map_err(|_| STORAGE)? {
        let stage = if owner.read::<32>(PROOF).map_err(|_| STORAGE)?.is_some() {
            "delegate"
        } else {
            "recover"
        };
        fields.push(("stage", string(stage)));
        fields.push((
            "consentRecorded",
            Value::Bool(
                owner
                    .read::<32>(super::activation::CONSENT)
                    .map_err(|_| STORAGE)?
                    .is_some(),
            ),
        ));
        return Ok(object(fields));
    }
    let active = active(&root, &config)?;
    if active.check_hosted_grant().is_err() {
        fields.push(("stage", string("unavailable")));
        fields.push(("detail", string(NO_GRANT)));
        return Ok(object(fields));
    }
    let expected = active.entry()?;
    let current = host.read();
    let (stage, detail) = match current {
        Ok(Registration::Conflict) => ("conflict", Some(CONFLICT)),
        Ok(Registration::Entry(ref entry)) if *entry != expected => ("conflict", Some(CONFLICT)),
        Err(error) => ("register", Some(error)),
        Ok(ref registered) => {
            if let Some((before, after)) = active.update()? {
                fields.push((
                    "update",
                    object([
                        ("previous", string(hex(&before.digest))),
                        ("replacement", string(hex(&after.digest))),
                        ("previousVersion", string(before.version.name())),
                        ("replacementVersion", string(after.version.name())),
                    ]),
                ));
                ("upgrade", None)
            } else if matches!(registered, Registration::Entry(_))
                && active.registration_ready()?
                && active.monitor_installed()?
            {
                ("registered", None)
            } else {
                ("register", None)
            }
        }
    };
    fields.push(("stage", string(stage)));
    if let Some(detail) = detail {
        fields.push(("detail", string(detail)));
    }
    Ok(object(fields))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_fixture::ScratchDirectory;
    use std::cell::Cell;

    const PHRASE: &[u8] = b"disposable owner vault fixture";

    fn activated(catalog: &PrivateDirectory) -> Active {
        activated_for(catalog, Profile::Chipnet, false)
    }

    fn activated_for(catalog: &PrivateDirectory, profile: Profile, public_mainnet: bool) -> Active {
        let path = catalog.child(SLOT);
        owner::save_vault_after_birth(
            path.clone(),
            Create {
                hosted: true,
                public_mainnet,
                profile,
                peer: first_run::OFFLINE,
                path: AccountPath::for_network(profile == Profile::Chipnet),
                policy: Policy::Autonomous,
                expires: None,
                executable: image_digest().unwrap(),
            },
            [PHRASE, PHRASE, b""],
            || Ok(super::super::birth::Birth::fixture()),
        )
        .unwrap();
        let (root, owner) = lock_owner(path.clone()).unwrap();
        let vault = Vault::read(&root, &owner, PHRASE).unwrap();
        let copy = vault.backup().unwrap();
        owner::verify(&owner, &vault, copy.words.as_bytes(), b"").unwrap();
        drop(copy);
        activate(root, &owner, &vault, true).unwrap();
        drop(vault);
        let active = Active::load(path).unwrap();
        active.record_registration().unwrap();
        active
    }

    #[test]
    fn public_mainnet_keeps_the_unqualified_original_request_and_binds_the_owner_proof() {
        let scratch =
            ScratchDirectory::in_parent(std::path::Path::new("/private/tmp"), "local-mainnet");
        let catalog = PrivateDirectory::open(scratch.0.clone()).unwrap();
        let active = activated_for(&catalog, Profile::Mainnet, true);
        let path = active.root.path().to_owned();
        active.install_monitor(&catalog).unwrap();
        let mut offer = active.monitor_offer().unwrap();
        let reserved = active.reserved_receive();
        assert!(active.config.public_mainnet());
        let anchor = super::super::birth::Birth::fixture().point();
        assert_eq!(offer.birth, Some(anchor));
        assert_eq!(offer.history_start, Some(anchor.height));
        assert!(Offer::verify(offer.bytes(), &offer.source_pin).is_err());
        assert!(active.matches_funding_monitor(&offer));
        assert!(!active.funding_journal().unwrap().qualified().unwrap());
        let reopened = Active::load(path.clone()).unwrap();
        assert_eq!(reopened.pin, active.pin);
        assert_eq!(reopened.reserved_receive().operation, reserved.operation);
        assert_eq!(reopened.reserved_receive().request, reserved.request);
        let headers = crate::chain_store::ChainStore::open(
            &reopened.layout.headers(),
            Profile::Mainnet,
            &crate::setup::checkpoint_context(Profile::Mainnet).unwrap(),
        )
        .unwrap();
        assert_eq!(headers.chain().selected_tip().hash, anchor.hash);
        drop(headers);
        offer.profile = Profile::Chipnet;
        assert!(!reopened.matches_funding_monitor(&offer));

        let owner = owner_directory(&active.root, false).unwrap();
        let mut proof = owner.read::<32>(PROOF).unwrap().unwrap();
        proof[0] ^= 1;
        owner.replace(PROOF, &proof).unwrap();
        assert!(Active::open(path, active.pin).is_err());
        assert!(active.funding_journal().is_err());
    }

    #[test]
    fn saved_recovery_matches_the_completed_request_after_stop() {
        let scratch =
            ScratchDirectory::in_parent(std::path::Path::new("/private/tmp"), "local-recovery");
        let catalog = PrivateDirectory::open(scratch.0.clone()).unwrap();
        let active = activated(&catalog);
        active.install_monitor(&catalog).unwrap();
        let mut original = active.monitor_offer().unwrap();
        active.revoke_grant().unwrap();
        let mut recovered = recovery_seed(&catalog, &original, PHRASE).unwrap();
        assert!(original.matches_recovery_seed(&recovered));
        recovered.clear();

        let root = PrivateDirectory::open(catalog.child(SLOT)).unwrap();
        drop(active);
        fs::rename(root.child(WRITER), catalog.child("offline-writer-fixture")).unwrap();
        let mut recovered = recovery_seed(&catalog, &original, PHRASE).unwrap();
        assert!(original.matches_recovery_seed(&recovered));
        recovered.clear();
        assert!(!root.present(WRITER).unwrap());

        original.operation_id[0] ^= 1;
        assert!(recovery_seed(&catalog, &original, PHRASE).is_err());
        original.operation_id[0] ^= 1;
        original.source_pin[0] ^= 1;
        assert!(recovery_seed(&catalog, &original, PHRASE).is_err());
        original.source_pin[0] ^= 1;

        let mut completion = fs::read(root.child(ACTIVE)).unwrap();
        *completion.last_mut().unwrap() ^= 1;
        root.replace(ACTIVE, &completion).unwrap();
        assert!(recovery_seed(&catalog, &original, PHRASE).is_err());
        assert!(!root.present(WRITER).unwrap());
    }

    #[test]
    fn cleanup_requires_confirmed_revocation_and_can_retry_after_reopen() {
        let scratch =
            ScratchDirectory::in_parent(std::path::Path::new("/private/tmp"), "local-stop-access");
        let catalog = PrivateDirectory::open(scratch.0.clone()).unwrap();
        let active = activated(&catalog);
        let original = active.monitor_offer().unwrap();
        assert!(!revoked(&original));
        let expected = active.entry().unwrap();
        drop(active);

        assert!(
            detach_confirmed(&catalog, &original, |_| panic!("cleanup before revocation")).is_err()
        );
        assert!(
            stop_access(&catalog, &original, b"invalid owner vault fixture", || {
                panic!("request retained without owner authentication")
            })
            .is_err()
        );
        let requested = Cell::new(false);
        let stopped = stop_access(&catalog, &original, PHRASE, || {
            requested.set(true);
            Ok(())
        })
        .unwrap();
        assert!(requested.get() && revoked(&stopped));
        assert!(stopped.same_account(&original));

        assert!(
            detach_confirmed(&catalog, &original, |entry| {
                assert!(entry == &expected);
                Err("Fixture adapter unavailable")
            })
            .is_err()
        );
        let reopened = Active::load(catalog.child(SLOT)).unwrap();
        assert!(reopened.check_hosted_grant().is_err());
        assert!(revoked(&reopened.monitor_offer().unwrap()));
        detach_confirmed(&catalog, &original, |entry| {
            assert!(entry == &expected);
            Ok(())
        })
        .unwrap();
        assert!(reopened.check_hosted_grant().is_err());
    }
}

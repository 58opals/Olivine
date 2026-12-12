//! The native owner flow for a dedicated wallet and its local host registration.

mod host;

use super::{
    DENIED, STORAGE, activate, lock_owner,
    owner::{self, Create, PROOF, VAULT, Vault, owner_directory},
    records::{Configuration, image_digest},
    writer::{ACTIVE, Active},
};
use crate::{
    authority::Policy,
    bip32::AccountPath,
    contextual::Profile,
    json::{Value, object, string},
    setup::{PrivateDirectory, Result, first_run, owner_browser::http::ProtectedForm},
    wallet::MnemonicBackup,
    wallet_state::{hex, unhex},
};
use host::{CONFLICT, Host, Registration};
use std::{fs, io, path::PathBuf};

const SLOT: &str = ".local-agent";
const FORM: &str = "Check the local enrollment fields and try again.";
const NO_HOST: &str = "This app does not include a verified local client adapter.";
const NO_GRANT: &str = "The saved wallet grant is inactive or cannot be verified.";

#[derive(Default)]
pub(in crate::setup) struct Session {
    state: Option<Value>,
    words: Option<(Profile, MnemonicBackup)>,
}

impl Session {
    pub(in crate::setup) fn state(&self) -> Option<&Value> {
        self.state.as_ref()
    }

    pub(in crate::setup) fn take_words(&mut self) -> Option<(Profile, MnemonicBackup)> {
        self.words.take()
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
            return register(host, &active(&root, &config)?);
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
                register(host, &active(&root, &vault.config)?)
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
                register(host, &active)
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

fn register(host: &Host, active: &Active) -> Result<()> {
    active.check_current()?;
    active.check_hosted_grant().map_err(|_| NO_GRANT)?;
    host.ensure(&active.entry()?)?;
    active.record_registration()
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
            } else if matches!(registered, Registration::Entry(_)) && active.registration_ready()? {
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

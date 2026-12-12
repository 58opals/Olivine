//! Private public-account profiles for the native monitor.

mod access;
mod activity;
mod all;
mod cache;
mod delivery;
mod inbox;
mod recovery;
mod relay;
mod retirement;
mod updates;

use super::super::{FORM, ProtectedForm, Result, UNAVAILABLE, field};
use crate::{
    backup_handoff::{enrollment, monitor_pins, validate_monitor_delivery},
    contextual::Profile,
    json::{self, Limits, Value, object, string},
    runtime_client::CredentialName,
    setup::{agent_enrollment::owner, layout::PrivateDirectory, monitor_offer::Offer, setup_path},
    wallet_disk::{read_private_bounded, verify_private_published},
    wallet_state::{hex, unhex},
};
use std::{
    collections::BTreeMap,
    ffi::OsStr,
    fs, io,
    net::SocketAddr,
    path::{Path, PathBuf},
};
pub(in crate::setup) use {delivery::local_monitor_publisher, retirement::local_receive_gate};

const DIRECTORY: &str = ".monitors";
const PROFILE: &str = "profile";
const VISIBILITY: &str = "visibility";
const HIDDEN: &str = "This monitor is hidden. Show it again from Management.";
const PEER: &str = "peer";
const PLATFORM: &str = "platform";
const RECEIPTS: &str = "receipts";
const MAX_PROFILE: usize = 8 * 1024;
const PROFILE_ERROR: &str = "Could not open the private monitor profile.";
const INTRODUCTION_FILE: &str = "pairing-introduction";
const PAIRING_ERROR: &str = "Could not confirm the authenticated installation request.";

pub(super) struct Session {
    selected: Option<Selected>,
    others: BTreeMap<String, Result<Selected>>,
    watching_all: bool,
    enrollment: owner::Session,
    enrollment_watch: Option<Selected>,
    recovery_proof: Option<String>,
    executable_update: Option<Value>,
    executable_update_automatic: Option<bool>,
    notice: Option<&'static str>,
    home: Option<PathBuf>,
    relay: Option<relay::Worker>,
}

impl Session {
    pub(super) fn new(default: bool) -> Self {
        let home = if default {
            std::env::var_os("HOME").map(PathBuf::from)
        } else {
            None
        };
        Self {
            selected: None,
            others: BTreeMap::new(),
            watching_all: false,
            enrollment: owner::Session::default(),
            enrollment_watch: None,
            recovery_proof: None,
            executable_update: None,
            executable_update_automatic: None,
            notice: None,
            home,
            relay: None,
        }
    }

    pub(super) fn is_open(&self) -> bool {
        self.selected.is_some()
    }

    pub(super) fn apply(
        &mut self,
        root: &PrivateDirectory,
        action: &str,
        form: &ProtectedForm,
    ) -> Result<()> {
        self.recovery_proof = None;
        self.executable_update = None;
        self.executable_update_automatic = None;
        self.notice = None;
        if action.starts_with("monitor_enrollment_") {
            if !self.watching_all {
                return Err(FORM);
            }
            return self.enrollment.apply(root, action, form);
        }
        if self
            .selected
            .as_ref()
            .is_some_and(|selected| selected.offer.is_local())
            && (action.starts_with("monitor_recovery_")
                || action.starts_with("monitor_update_")
                || matches!(action, "monitor_receipt_import" | "monitor_report_paste"))
        {
            return Err(FORM);
        }
        match action {
            "monitor_watch_all" if form.has_only(&["action"]) => self.watching_all = true,
            "monitor_confirm_pairing"
                if self.selected.is_none() && form.has_only(&["action", "id"]) =>
            {
                let home = self.home.as_deref().ok_or(FORM)?;
                let id = unhex(required(form, "id")?).map_err(|_| FORM)?;
                root.verify().map_err(|_| PAIRING_ERROR)?;
                let source = root.child(inbox::INBOX).join(INTRODUCTION_FILE);
                enrollment::confirm(home, &source, id, now()).map_err(|_| PAIRING_ERROR)?;
                if let Some(relay) = &self.relay {
                    relay.wake();
                }
                self.notice = Some("This Mac is paired with the installation.");
            }
            "monitor_accept_paired" if form.has_only(&["action"]) && self.selected.is_none() => {
                let pending = inbox::Pending::read(root, self.home.as_deref())
                    .ok_or("No authenticated monitor delivery matches this device pairing.")?;
                self.select(pending.accept(root)?);
            }
            "monitor_enroll"
                if form.has_only(&[
                    "action", "name", "pairing", "offer", "expected", "network", "peer",
                ]) && self.selected.is_none() =>
            {
                let name = name(form)?;
                let network = match required(form, "network")? {
                    "mainnet" => Profile::Mainnet,
                    "chipnet" => Profile::Chipnet,
                    _ => return Err(FORM),
                };
                let peer = form
                    .get("peer")
                    .filter(|text| !text.is_empty())
                    .map(|text| parse_peer(text).ok_or("Use a numeric BCH peer address and port."))
                    .transpose()?;
                let pairing = setup_path(OsStr::new(required(form, "pairing")?))?;
                let offer_file = setup_path(OsStr::new(required(form, "offer")?))?;
                let offer = Offer::load(&pairing, &offer_file, required(form, "expected")?)
                    .map_err(|_| "Could not authenticate the monitor offer or match its original receive address.")?;
                if network != offer.profile {
                    return Err("The monitor offer is for a different BCH network.");
                }
                let catalog = catalog(root, true)?.ok_or(PROFILE_ERROR)?;
                let directory = PrivateDirectory::open_or_create(catalog.child(name))
                    .map_err(|_| PROFILE_ERROR)?;
                let mut selected = Selected::new(name, directory, offer, peer)?;
                selected.persist()?;
                selected.start_activity();
                self.select(selected);
            }
            "monitor_open"
                if form.has_only(&["action", "name"])
                    && (self.selected.is_none() || self.watching_all) =>
            {
                let name = name(form)?;
                let catalog = catalog(root, false)?.ok_or(PROFILE_ERROR)?;
                if visibility(&catalog.child(name))? {
                    return Err(HIDDEN);
                }
                if self
                    .selected
                    .as_ref()
                    .is_none_or(|selected| selected.name != name)
                {
                    let mut selected = match self.others.remove(name) {
                        Some(Ok(selected)) => selected,
                        _ => Selected::load(&catalog, name)?,
                    };
                    if selected.activity.is_none() {
                        selected.start_activity();
                    }
                    self.select(selected);
                }
            }
            "monitor_close" if form.has_only(&["action"]) => self.clear_selection(),
            "monitor_remove"
                if form.has_only(&["action", "name", "confirm"])
                    && form.get("confirm") == Some("yes") =>
            {
                let name = name(form)?;
                let selected = self.selected()?;
                if selected.name != name {
                    return Err(FORM);
                }
                set_visibility(&selected.directory, true)?;
                self.selected = None;
            }
            "monitor_show" if self.watching_all && form.has_only(&["action", "name"]) => {
                let catalog = catalog(root, false)?.ok_or(PROFILE_ERROR)?;
                let selected = Selected::load(&catalog, name(form)?)?;
                set_visibility(&selected.directory, false)?;
            }
            "monitor_stop_access"
                if form.has_only(&["action", "name", "confirm", "vault", "vault-format"])
                    && form.get("confirm") == Some("yes") =>
            {
                let selected = self.selected()?;
                if selected.name != name(form)? || !selected.offer.is_local() {
                    return Err(FORM);
                }
                access::stop(root, selected, form)?;
                self.notice = Some("Client access stopped. The monitor remains available.");
            }
            "monitor_retry_stop_cleanup" if form.has_only(&["action", "name"]) => {
                let selected = self.selected()?;
                if selected.name != name(form)? || !selected.offer.is_local() {
                    return Err(FORM);
                }
                access::cleanup(root, selected)?;
                self.notice = Some("Client registration removed.");
            }
            "monitor_retire"
                if form.has_only(&["action", "monitor", "confirm"])
                    && form.get("confirm") == Some("yes") =>
            {
                let selected = self.selected()?;
                if selected.name != required(form, "monitor")? || !selected.offer.is_local() {
                    return Err(FORM);
                }
                root.verify().map_err(|_| PROFILE_ERROR)?;
                retirement::retire(selected)?;
                self.notice =
                    Some("Account retired. Keep this monitor to check for late deposits.");
            }
            "monitor_platform" if form.has_only(&["action", "platform"]) => {
                let label = required(form, "platform")?.trim();
                if label.len() > 96 || label.chars().any(char::is_control) {
                    return Err("Use a platform label of up to 96 bytes on one line.");
                }
                let selected = self.selected()?;
                selected.directory.verify().map_err(|_| PROFILE_ERROR)?;
                crate::wallet_disk::PrivateStateFile::open(&selected.directory.child(PLATFORM))
                    .and_then(|mut state| state.publish(label.as_bytes()))
                    .map_err(|_| PROFILE_ERROR)?;
            }
            "monitor_connect" if form.has_only(&["action", "peer"]) => {
                let peer = parse_peer(required(form, "peer")?)
                    .ok_or("Use a numeric BCH peer address and port.")?;
                self.selected.as_mut().ok_or(UNAVAILABLE)?.connect(peer)?;
            }
            "monitor_local_recovery_verify" | "monitor_local_recovery_restore" => {
                let selected = self.selected()?;
                root.verify().map_err(|_| PROFILE_ERROR)?;
                let destination = if action == "monitor_local_recovery_restore" {
                    Some(root.child(name(form)?))
                } else {
                    None
                };
                let restoring = destination.is_some();
                selected.local_recovery(root, form, destination)?;
                self.notice = Some(if restoring && selected.offer.profile == Profile::Mainnet {
                    "The restored wallet is locked and restricted. Use Recover Wallet Funds in Management to continue."
                } else if restoring {
                    "The restored Chipnet wallet is locked and restricted."
                } else {
                    "Backup verified for this account, its original receive request and both address branches."
                });
            }
            "monitor_recovery_save"
            | "monitor_recovery_import"
            | "monitor_recovery_delivered"
            | "monitor_recovery_verify" => {
                let selected = self.selected()?;
                let proof = match action {
                    "monitor_recovery_save" => selected.save_recovery(form),
                    "monitor_recovery_import" => selected.import_recovery(form),
                    "monitor_recovery_delivered" => selected.import_delivered_recovery(
                        root,
                        self.home.as_deref().ok_or(FORM)?,
                        form,
                    ),
                    _ => selected.verify_recovery(form),
                }?;
                selected.publish_recovery_reply(root, &proof)?;
                if let Some(relay) = &self.relay {
                    relay.wake();
                }
                self.recovery_proof = Some(proof);
            }
            "monitor_recovery_export" => {
                self.selected()?.export_delivered_recovery(
                    root,
                    self.home.as_deref().ok_or(FORM)?,
                    form,
                )?;
                self.notice = Some("Encrypted backup and recovery code saved separately.");
            }
            "monitor_recovery_restore" => {
                let name = name(form)?;
                root.verify().map_err(|_| PROFILE_ERROR)?;
                self.selected()?.restore_recovery(form, root.child(name))?;
                self.notice = Some(
                    "The restored wallet is locked and restricted. Use Recover Wallet Funds in Management to continue.",
                );
            }
            "monitor_receipt_import" if form.has_only(&["action", "receipt"]) => {
                let selected = self.selected()?;
                let path = setup_path(OsStr::new(required(form, "receipt")?))?;
                selected.import_receipt(&path)?;
            }
            "monitor_report_paste" if form.has_only(&["action", "record"]) => {
                let selected = self.selected()?;
                let error = "The signed report does not match this monitored account.";
                let bytes =
                    crate::setup::agent_enrollment::read_public_record(required(form, "record")?)?;
                if let Ok(receipt) = selected.offer.verify_receipt(&bytes) {
                    delivery::retain_receipt(&selected.directory, &receipt).map_err(|_| error)?;
                } else {
                    delivery::retain_permissions(&selected.directory, &selected.offer, &bytes)
                        .map_err(|_| error)?;
                }
                self.notice = Some("Authenticated report saved.");
            }
            "monitor_update_open"
            | "monitor_update_stage"
            | "monitor_update_status"
            | "monitor_update_approve" => {
                self.executable_update_automatic = Some(true);
                let delivery = owner::UpdateDelivery::current()?;
                if delivery.is_none() && form.get("automatic") != Some("yes") {
                    self.executable_update_automatic = Some(false);
                }
                let selected = &self.selected()?.offer;
                let update = match delivery {
                    Some(delivery) => {
                        owner::apply_delivered_update(root, selected, &delivery, form)?
                    }
                    None if form.get("automatic") == Some("yes") => {
                        return Err("The protected installer connection is unavailable.");
                    }
                    None => {
                        if action == "monitor_update_open" && form.has_only(&["action"]) {
                            Value::Null
                        } else {
                            owner::apply_executable_update(root, selected, action, form)?
                        }
                    }
                };
                self.executable_update = Some(update);
            }
            _ => return Err(FORM),
        }
        Ok(())
    }

    fn selected(&self) -> Result<&Selected> {
        self.selected.as_ref().ok_or(UNAVAILABLE)
    }

    fn select(&mut self, mut selected: Selected) {
        self.clear_selection();
        if !selected.offer.is_local()
            && selected.updates.is_none()
            && let Some(home) = self.home.as_deref()
        {
            selected.updates = updates::Worker::start(&selected, home);
        }
        self.selected = Some(selected);
    }

    fn clear_selection(&mut self) {
        if let Some(previous) = self.selected.take()
            && self.watching_all
        {
            self.others.insert(previous.name.clone(), Ok(previous));
        }
    }

    pub(super) fn snapshot(
        &mut self,
        root: &PrivateDirectory,
        fields: &mut Vec<(&'static str, Value)>,
    ) -> Result<()> {
        if self.watching_all {
            self.advance_enrollment(root)?;
            self.enrollment.snapshot(root, fields)?;
        }
        if self.relay.is_none()
            && let Some(home) = self.home.as_deref()
        {
            self.relay = relay::Worker::start(root, home);
        }
        let catalog = catalog(root, false)?;
        let (names, hidden) = match &catalog {
            Some(catalog) => names(catalog)?,
            None => (Vec::new(), Vec::new()),
        };
        if self
            .selected
            .as_ref()
            .is_some_and(|selected| hidden.binary_search(&selected.name).is_ok())
        {
            self.selected = None;
        }
        let view = self.selected.as_ref().and_then(Selected::activity_snapshot);
        if self.watching_all {
            self.others
                .retain(|name, _| names.binary_search(name).is_ok());
            if let Some(catalog) = &catalog {
                for name in &names {
                    if self
                        .selected
                        .as_ref()
                        .is_some_and(|selected| &selected.name == name)
                    {
                        continue;
                    }
                    self.others.entry(name.clone()).or_insert_with(|| {
                        let mut selected = Selected::load(catalog, name)?;
                        selected.start_activity();
                        if !selected.offer.is_local()
                            && let Some(home) = self.home.as_deref()
                        {
                            selected.updates = updates::Worker::start(&selected, home);
                        }
                        Ok(selected)
                    });
                }
            }
            fields.push((
                "allActivity",
                all::snapshot(
                    root,
                    &self.others,
                    self.selected
                        .as_ref()
                        .map(|selected| (selected, view.clone())),
                ),
            ));
            let hidden = catalog.as_ref().into_iter().flat_map(|catalog| {
                hidden.iter().filter_map(|name| {
                    let monitor = Selected::load(catalog, name).ok()?;
                    Some(object([
                        ("name", string(&monitor.name)),
                        ("displayName", string(monitor.display_name())),
                        ("network", string(monitor.offer.profile.name())),
                    ]))
                })
            });
            fields.push(("hiddenMonitors", Value::Array(hidden.collect())));
        }
        let has_monitors = !names.is_empty();
        if has_monitors {
            fields.push((
                "monitors",
                Value::Array(names.into_iter().map(string).collect()),
            ));
        }
        if let Some(selected) = &self.selected {
            fields.push((
                "monitor",
                selected.snapshot(root, self.home.as_deref(), view.as_ref())?,
            ));
        } else {
            let mut awaiting_confirmation = false;
            if let Some(home) = self.home.as_deref() {
                root.verify().map_err(|_| PAIRING_ERROR)?;
                let source = root.child(inbox::INBOX).join(INTRODUCTION_FILE);
                if let Some(introduction) =
                    enrollment::pending(home, &source, now()).map_err(|_| PAIRING_ERROR)?
                {
                    awaiting_confirmation = true;
                    fields.push((
                        "pairingConfirmation",
                        object([
                            ("id", string(hex(&introduction.id))),
                            ("owner", string(hex(&introduction.owner))),
                            ("request", string(hex(&introduction.request))),
                            ("runnerKey", string(hex(&introduction.runner))),
                            ("macKey", string(hex(&introduction.mac))),
                        ]),
                    ));
                }
            }
            if let Some(pending) = inbox::Pending::read(root, self.home.as_deref()) {
                fields.push(("pairedMonitor", string(pending.offer.installation)));
            } else if !has_monitors
                && !awaiting_confirmation
                && let Some(home) = self.home.as_deref()
                && let Ok(Some(pins)) = monitor_pins(home)
            {
                let message = if validate_monitor_delivery(&pins).is_ok() {
                    "Waiting for the installation’s account."
                } else {
                    "Private delivery needs setup."
                };
                fields.push(("pairingStatus", string(message)));
            }
        }
        if let Some(proof) = self.recovery_proof.take() {
            fields.push(("recoveryProof", string(proof)));
        }
        if let Some(update) = self.executable_update.take() {
            fields.push(("executableUpdate", update));
        }
        if let Some(automatic) = self.executable_update_automatic.take() {
            fields.push(("executableUpdateAutomatic", Value::Bool(automatic)));
        }
        Ok(())
    }

    pub(super) fn take_notice(&mut self) -> Option<&'static str> {
        self.notice.take()
    }

    fn advance_enrollment(&mut self, root: &PrivateDirectory) -> Result<()> {
        let Some(candidate) = self.enrollment.candidate(root, now())? else {
            self.enrollment_watch = None;
            return Ok(());
        };
        let catalog = catalog(root, true)?.ok_or(PROFILE_ERROR)?;
        let path = catalog.child(&candidate.id);
        if path.join(PROFILE).is_file() {
            return Ok(());
        }
        if self
            .enrollment_watch
            .as_ref()
            .is_none_or(|current| current.name != candidate.id)
        {
            let directory = PrivateDirectory::open_or_create(path).map_err(|_| PROFILE_ERROR)?;
            let offer = Offer::verify(candidate.offer.bytes(), &candidate.offer.source_pin)
                .map_err(|_| PROFILE_ERROR)?;
            let mut selected =
                Selected::new(&candidate.id, directory, offer, Some(candidate.peer))?;
            selected.label = Some(candidate.name.clone());
            selected.start_activity();
            self.enrollment_watch = Some(selected);
        }
        let watch = self.enrollment_watch.as_ref().ok_or(PROFILE_ERROR)?;
        let verified = watch.activity_snapshot().is_some_and(|view| {
            view.last_verified.as_ref().is_some_and(|last| {
                watch.verification_status(Some(&view)) == "connected"
                    && watch.complete_at(&view, last)
                    && last.selected_tip == candidate.point
            })
        });
        if !verified {
            return Ok(());
        }
        owner::install_backup(&candidate.directory, &watch.directory)?;
        if !candidate.platform.is_empty() {
            publish_exact(
                &watch.directory,
                PLATFORM,
                candidate.platform.as_bytes(),
                96,
            )
            .map_err(|_| PROFILE_ERROR)?;
        }
        let time = now().ok_or("Check the system clock before continuing enrollment.")?;
        if !self.enrollment.complete(&candidate, time)? {
            return Ok(());
        }
        let mut selected = self.enrollment_watch.take().ok_or(PROFILE_ERROR)?;
        selected.offer = candidate.offer;
        selected.persist()?;
        self.select(selected);
        Ok(())
    }

    pub(super) fn local_funding_observation(
        &mut self,
        root: &PrivateDirectory,
        wallet: [u8; 16],
        point: crate::wallet_scan::ChainPoint,
        writer: SocketAddr,
        unfunded: bool,
        matches: impl FnOnce(&Offer) -> bool,
    ) -> Result<Option<(SocketAddr, u64)>> {
        let name = local_name(wallet);
        let selected = if let Some(selected) = self
            .selected
            .as_mut()
            .filter(|selected| selected.name == name)
        {
            selected
        } else {
            let catalog = catalog(root, false)?.ok_or(PROFILE_ERROR)?;
            if visibility(&catalog.child(&name))? {
                return Err(HIDDEN);
            }
            self.others
                .entry(name.clone())
                .or_insert_with(|| Selected::load(&catalog, &name))
                .as_mut()
                .map_err(|error| *error)?
        };
        if selected.offer.birth.is_none()
            || selected.peer.is_some()
            || retirement::status(selected).is_some()
            || !matches(&selected.offer)
        {
            return Err(PROFILE_ERROR);
        }
        let view = selected.activity_snapshot();
        if selected.activity.is_none()
            || view
                .as_ref()
                .and_then(|view| view.peer)
                .is_some_and(|peer| peer.ip() == writer.ip())
        {
            selected.activity = None;
            selected.activity =
                activity::Activity::start(&selected.offer, &selected.directory, None, Some(writer));
            return Ok(None);
        }
        Ok(view.as_ref().and_then(|view| {
            let peer = view.peer.filter(|peer| peer.ip() != writer.ip())?;
            let verified = view.last_verified.as_ref()?;
            (selected.verification_status(Some(view)) == "connected"
                && selected.complete_at(view, verified)
                && verified.selected_tip == point
                && (!unfunded || (verified.confirmed == 0 && verified.history.is_empty())))
            .then_some((peer, verified.checked_utc))
        }))
    }
}

struct Selected {
    name: String,
    label: Option<String>,
    directory: PrivateDirectory,
    offer: Offer,
    peer: Option<SocketAddr>,
    receive: String,
    receive_preview: Option<String>,
    change_preview: Option<String>,
    activity: Option<activity::Activity>,
    handoff: Option<inbox::Handoff>,
    updates: Option<updates::Worker>,
}

fn local_name(wallet_id: [u8; 16]) -> String {
    format!("local-{}", hex(&wallet_id))
}

pub(in crate::setup) fn install_local_monitor(root: &PrivateDirectory, offer: Offer) -> Result<()> {
    if !offer.is_local() {
        return Err(PROFILE_ERROR);
    }
    let catalog = catalog(root, true)?.ok_or(PROFILE_ERROR)?;
    let name = local_name(offer.wallet_id);
    let mut directory =
        PrivateDirectory::open_or_create(catalog.child(&name)).map_err(|_| PROFILE_ERROR)?;
    if directory.owner() != catalog.owner() {
        return Err(PROFILE_ERROR);
    }
    directory.lock()?;
    if directory.present(PROFILE).map_err(|_| PROFILE_ERROR)? {
        let previous = Selected::load(&catalog, &name)?;
        if !previous.offer.same_account(&offer) {
            return Err(PROFILE_ERROR);
        }
        return directory.sync().map_err(|_| PROFILE_ERROR);
    }
    if fs::read_dir(directory.path())
        .map_err(|_| PROFILE_ERROR)?
        .next()
        .is_some()
    {
        return Err(PROFILE_ERROR);
    }
    let mut monitor = Selected::new(&name, directory, offer, None)?;
    monitor.label = Some(monitor.offer.installation.clone());
    monitor.persist()
}

impl Selected {
    fn new(
        name: &str,
        directory: PrivateDirectory,
        offer: Offer,
        peer: Option<SocketAddr>,
    ) -> Result<Self> {
        let addresses = if offer.is_local() {
            (String::new(), None, None)
        } else {
            (
                offer
                    .address(false, offer.child_index)
                    .map_err(|_| PROFILE_ERROR)?,
                offer.address(false, 0).ok(),
                offer.address(true, 0).ok(),
            )
        };
        Ok(Self {
            name: name.into(),
            label: None,
            directory,
            receive: addresses.0,
            receive_preview: addresses.1,
            change_preview: addresses.2,
            offer,
            peer,
            activity: None,
            handoff: None,
            updates: None,
        })
    }

    fn persist(&self) -> Result<()> {
        if visibility(self.directory.path())? {
            return Err(HIDDEN);
        }
        let mut fields = vec![
            ("source", string(hex(&self.offer.source_pin))),
            (
                "peer",
                string(self.peer.map(|peer| peer.to_string()).unwrap_or_default()),
            ),
            ("offer", string(hex(self.offer.bytes()))),
        ];
        if let Some(handoff) = &self.handoff {
            fields.push(("handoff", handoff.encode()?));
        }
        if let Some(label) = &self.label {
            fields.push(("displayName", string(label)));
        }
        let encoded = json::encode(&object(fields), Limits::WIRE).map_err(|_| PROFILE_ERROR)?;
        if encoded.len() > MAX_PROFILE {
            return Err(PROFILE_ERROR);
        }
        publish_exact(&self.directory, PROFILE, &encoded, MAX_PROFILE).map_err(
            |_| "A monitor with this name may already exist. Reopen it from the monitor list.",
        )
    }

    fn load(catalog: &PrivateDirectory, name: &str) -> Result<Self> {
        let directory = PrivateDirectory::open(catalog.child(name)).map_err(|_| PROFILE_ERROR)?;
        if directory.owner() != catalog.owner() {
            return Err(PROFILE_ERROR);
        }
        let encoded = read_private_bounded(directory.path(), PROFILE, MAX_PROFILE)
            .map_err(|_| PROFILE_ERROR)?;
        let value = json::parse(&encoded, Limits::WIRE).map_err(|_| PROFILE_ERROR)?;
        let text = |name| match field(&value, name) {
            Some(Value::String(text)) => Ok(text.as_str()),
            _ => Err(PROFILE_ERROR),
        };
        let source = unhex(text("source")?).map_err(|_| PROFILE_ERROR)?;
        let peer = match text("peer")? {
            "" => match read_private_bounded(directory.path(), PEER, 64) {
                Ok(bytes) => Some(
                    parse_peer(std::str::from_utf8(&bytes).map_err(|_| PROFILE_ERROR)?)
                        .ok_or(PROFILE_ERROR)?,
                ),
                Err(error) if error.kind() == io::ErrorKind::NotFound => None,
                Err(_) => return Err(PROFILE_ERROR),
            },
            value => Some(parse_peer(value).ok_or(PROFILE_ERROR)?),
        };
        let wire = decode_hex(text("offer")?).ok_or(PROFILE_ERROR)?;
        let offer = Offer::verify_catalog(&wire, &source).map_err(|_| PROFILE_ERROR)?;
        let local = offer.is_local();
        if local && (local_name(offer.wallet_id) != name || field(&value, "handoff").is_some()) {
            return Err(PROFILE_ERROR);
        }
        let mut selected = Self::new(name, directory, offer, peer)?;
        if let Some(Value::String(label)) = field(&value, "displayName") {
            selected.label = Some(owner::label(label, false)?);
        }
        selected.handoff = field(&value, "handoff")
            .map(inbox::Handoff::decode)
            .transpose()?;
        Ok(selected)
    }

    fn snapshot(
        &self,
        root: &PrivateDirectory,
        home: Option<&Path>,
        view: Option<&activity::Snapshot>,
    ) -> Result<Value> {
        self.directory.verify().map_err(|_| PROFILE_ERROR)?;
        let mut fields = vec![
            ("name", string(&self.name)),
            ("runnerName", string(&self.offer.installation)),
            ("network", string(self.offer.profile.name())),
            ("identity", string(hex(&self.offer.source_pin))),
            ("path", string(self.offer.path.to_string())),
            ("receiveAddress", string(&self.receive)),
            (
                "canSetPeer",
                Value::Bool(self.peer.is_none() && self.offer.birth.is_none()),
            ),
            (
                "recoveryConfigured",
                Value::Bool(self.recovery_configured().unwrap_or(false)),
            ),
            (
                "recoveryHandoffAvailable",
                Value::Bool(self.handoff.is_some()),
            ),
        ];
        if self.offer.is_local() {
            fields.push(("localWallet", Value::Bool(true)));
            if let Some(status) = retirement::status(self) {
                fields.push(("retirement", string(status)));
            }
        }
        if let Some(home) = home
            && self.delivered_backup(root, home).is_ok()
        {
            fields.push(("deliveredBackupAvailable", Value::Bool(true)));
        }
        self.activity_fields(view, root, &mut fields);
        if let Some(platform) = self.platform() {
            fields.push(("platform", string(platform)));
        }
        if let Some(label) = &self.label {
            fields.push(("displayName", string(label)));
        }
        if let Some(receive) = &self.receive_preview {
            fields.push(("receivePreview", string(receive)));
        }
        if let Some(change) = &self.change_preview {
            fields.push(("changePreview", string(change)));
        }
        let report = delivery::permissions(root, self);
        if self.offer.is_local() {
            fields.push(("localAccess", string(access::status(self, report))));
        }
        if let Some(report) = report {
            let mut permissions = vec![
                ("observedAt", number(report.reported_at)),
                (
                    "source",
                    string(match &self.offer.client {
                        Some(client) => format!("{} · {client}", self.offer.installation),
                        None => self.offer.installation.clone(),
                    }),
                ),
                (
                    "spending",
                    string(match report.policy {
                        crate::authority::Policy::ApprovalRequired => "Owner approval",
                        crate::authority::Policy::Autonomous => "Autonomous",
                    }),
                ),
                ("clientGrant", string(report.status.as_str())),
                (
                    "capabilityNames",
                    Value::Array(
                        crate::authority::GRANT_CAPABILITIES
                            .iter()
                            .filter(|(_, bit)| report.capabilities & bit != 0)
                            .map(|&(name, _)| string(name))
                            .collect(),
                    ),
                ),
                (
                    "stale",
                    Value::Bool(!now().is_some_and(|now| {
                        now >= report.reported_at && now - report.reported_at < 86_400
                    })),
                ),
            ];
            if let Some(client) = &self.offer.client {
                permissions.push(("client", string(client)));
            }
            if let Some(review) = report.review {
                permissions.push(("review", string(review.as_str())));
            }
            fields.push(("permissions", object(permissions)));
        }
        if let Some(start) = self.offer.history_start {
            fields.push(("reportedHistoryStart", number(start)));
        }
        Ok(object(fields))
    }

    fn platform(&self) -> Option<String> {
        let bytes = read_private_bounded(self.directory.path(), PLATFORM, 96).ok()?;
        let label = String::from_utf8(bytes).ok()?;
        (!label.is_empty() && !label.chars().any(char::is_control)).then_some(label)
    }

    fn display_name(&self) -> &str {
        self.label.as_deref().unwrap_or(&self.name)
    }

    fn import_receipt(&self, path: &Path) -> Result<()> {
        const ERROR: &str = "Could not authenticate or retain this monitor payment receipt.";
        let receipt = self.offer.load_receipt(path).map_err(|_| ERROR)?;
        delivery::retain_receipt(&self.directory, &receipt).map_err(|_| ERROR)
    }

    fn connect(&mut self, peer: SocketAddr) -> Result<()> {
        if self.peer.is_some() || self.offer.birth.is_some() {
            return Err("The monitor already has a saved connection.");
        }
        publish_exact(&self.directory, PEER, peer.to_string().as_bytes(), 64)
            .map_err(|_| PROFILE_ERROR)?;
        self.peer = Some(peer);
        self.start_activity();
        Ok(())
    }

    fn start_activity(&mut self) {
        if self.peer.is_some()
            || self.offer.birth.is_some()
            || (self.handoff.is_some() && self.offer.profile == Profile::Mainnet)
        {
            self.activity =
                activity::Activity::start(&self.offer, &self.directory, self.peer, None);
        }
    }
}

fn publish_exact(
    directory: &PrivateDirectory,
    name: &str,
    value: &[u8],
    max: usize,
) -> io::Result<()> {
    match directory.publish(name, value) {
        Ok(()) => Ok(()),
        Err(error) => {
            if verify_private_published(directory.path(), name, max, |bytes| {
                if bytes == value {
                    Ok(())
                } else {
                    Err(io::ErrorKind::InvalidData.into())
                }
            })? {
                Ok(())
            } else {
                Err(error)
            }
        }
    }
}

fn catalog(root: &PrivateDirectory, create: bool) -> Result<Option<PrivateDirectory>> {
    root.verify().map_err(|_| PROFILE_ERROR)?;
    let path = root.child(DIRECTORY);
    let directory = match if create {
        PrivateDirectory::open_or_create(path)
    } else {
        PrivateDirectory::open(path)
    } {
        Ok(directory) => directory,
        Err(error) if !create && error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(PROFILE_ERROR),
    };
    if directory.owner() != root.owner() {
        return Err(PROFILE_ERROR);
    }
    Ok(Some(directory))
}

fn names(catalog: &PrivateDirectory) -> Result<(Vec<String>, Vec<String>)> {
    let mut visible = Vec::new();
    let mut hidden = Vec::new();
    for entry in fs::read_dir(catalog.path()).map_err(|_| PROFILE_ERROR)? {
        let entry = entry.map_err(|_| PROFILE_ERROR)?;
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if CredentialName::new(name.clone()).is_ok()
            && entry.file_type().is_ok_and(|kind| kind.is_dir())
            && fs::symlink_metadata(entry.path().join(PROFILE)).is_ok_and(|meta| meta.is_file())
        {
            if visibility(&entry.path())? {
                hidden.push(name);
            } else {
                visible.push(name);
            }
        }
    }
    catalog.verify().map_err(|_| PROFILE_ERROR)?;
    visible.sort_unstable();
    hidden.sort_unstable();
    Ok((visible, hidden))
}

fn visibility(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path.join(VISIBILITY)) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Ok(_) => (),
        Err(_) => return Err(PROFILE_ERROR),
    }
    match read_private_bounded(path, VISIBILITY, 1) {
        Ok(bytes) => match bytes.as_slice() {
            [0] => Ok(false),
            [1] => Ok(true),
            _ => Err(PROFILE_ERROR),
        },
        Err(_) => Err(PROFILE_ERROR),
    }
}

fn set_visibility(directory: &PrivateDirectory, hidden: bool) -> Result<()> {
    directory.verify().map_err(|_| PROFILE_ERROR)?;
    let mut state = crate::wallet_disk::PrivateStateFile::open(&directory.child(VISIBILITY))
        .map_err(|_| PROFILE_ERROR)?;
    let previous = state.read_bounded(1).map_err(|_| PROFILE_ERROR)?;
    match previous.as_deref() {
        Some([1]) if hidden => directory.sync().map_err(|_| PROFILE_ERROR),
        None | Some([0]) if !hidden => directory.sync().map_err(|_| PROFILE_ERROR),
        None | Some([0] | [1]) => state
            .publish(&[u8::from(hidden)])
            .map_err(|_| PROFILE_ERROR),
        Some(_) => Err(PROFILE_ERROR),
    }
}

fn name(form: &ProtectedForm) -> Result<&str> {
    let name = required(form, "name")?;
    CredentialName::new(name.into()).map_err(
        |_| "Use a monitor name with 1–64 letters, digits, dots, underscores or hyphens.",
    )?;
    Ok(name)
}

fn required<'a>(form: &'a ProtectedForm, field: &str) -> Result<&'a str> {
    form.get(field).ok_or(FORM)
}

fn parse_peer(text: &str) -> Option<SocketAddr> {
    let peer = text.parse::<SocketAddr>().ok()?;
    (peer.port() != 0 && !peer.ip().is_unspecified() && !peer.ip().is_multicast()).then_some(peer)
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    let (pairs, tail) = text.as_bytes().as_chunks::<2>();
    if !tail.is_empty() {
        return None;
    }
    pairs
        .iter()
        .map(|pair| {
            unhex::<1>(std::str::from_utf8(pair).ok()?)
                .ok()
                .map(|byte| byte[0])
        })
        .collect()
}

fn number(value: impl ToString) -> Value {
    Value::Number(value.to_string())
}

fn now() -> Option<u64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|time| time.as_secs())
}

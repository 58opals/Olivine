//! Adopt a private delivery addressed to the already pinned owner device.

use super::{MAX_PROFILE, PROFILE, PrivateDirectory, Selected, catalog, decode_hex, relay};
use crate::{
    backup_handoff::{match_monitor_request, monitor_pins, parse_monitor_delivery},
    json::{Value, object, string},
    setup::monitor_offer::Offer,
    wallet_disk::{read_private_bounded, read_private_fixed},
    wallet_state::{hex, unhex},
};
use std::{
    fs,
    path::{Path, PathBuf},
};

pub(super) const INBOX: &str = ".monitor-inbox";
const PAIRING: &str = ".monitor-pairing";

pub(super) struct Pending {
    pub(super) name: String,
    pub(super) offer: Offer,
    pub(super) handoff: Handoff,
}

pub(super) struct Handoff {
    pub(super) pairing: PathBuf,
    pub(super) invitation: String,
    pub(super) request: String,
}

impl Pending {
    pub(super) fn read(root: &PrivateDirectory, home: Option<&Path>) -> Option<Self> {
        root.verify().ok()?;
        let inbox = root.child(INBOX);
        let (pairing, source, owner) = if let Some(home) = home {
            let pins = monitor_pins(home).ok()??;
            if let Ok(raw) = relay::read_record(&inbox)
                && let Ok(record) = parse_monitor_delivery(&raw, &pins.source, &pins.owner)
                && let Some(pending) = Self::new(
                    root,
                    pins.pairing.clone(),
                    record.offer,
                    record.invitation,
                    &record.request,
                )
            {
                return Some(pending);
            }
            (pins.pairing, pins.source, pins.owner)
        } else {
            // An explicit session root may have its own independently provisioned pins.
            let pairing = root.child(PAIRING);
            let source = read_private_fixed(&pairing, "peer.key").ok()?;
            let owner = read_private_fixed::<67>(&pairing, "owner-public-key.txt").ok()?;
            let owner = unhex(std::str::from_utf8(owner.strip_suffix(b"\n")?).ok()?).ok()?;
            (pairing, source, owner)
        };
        let offer = read_private_bounded(&inbox, "monitor-offer", MAX_PROFILE).ok()?;
        let request = read_private_bounded(&inbox, "words-request", 512).ok()?;
        let offer = Offer::verify(&offer, &source).ok()?;
        let invitation = match_monitor_request(&request, &source, &owner, &offer).ok()?;
        Self::new(root, pairing, offer, invitation, &request)
    }

    fn new(
        root: &PrivateDirectory,
        pairing: PathBuf,
        offer: Offer,
        invitation: String,
        request: &[u8],
    ) -> Option<Self> {
        let name = hex(&offer.account_id);
        if catalog(root, false)
            .ok()?
            .is_some_and(|catalog| fs::symlink_metadata(catalog.child(&name).join(PROFILE)).is_ok())
        {
            return None;
        }
        root.verify().ok()?;
        Some(Self {
            name,
            offer,
            handoff: Handoff {
                pairing,
                invitation,
                request: hex(request),
            },
        })
    }

    pub(super) fn accept(self, root: &PrivateDirectory) -> super::Result<Selected> {
        let catalog = catalog(root, true)?.ok_or(super::PROFILE_ERROR)?;
        let directory = PrivateDirectory::open_or_create(catalog.child(&self.name))
            .map_err(|_| super::PROFILE_ERROR)?;
        let mut selected = Selected::new(&self.name, directory, self.offer, None)?;
        selected.handoff = Some(self.handoff);
        selected.persist()?;
        selected.start_activity();
        Ok(selected)
    }
}

impl Handoff {
    pub(super) fn encode(&self) -> super::Result<Value> {
        Ok(object([
            (
                "pairing",
                string(self.pairing.to_str().ok_or(super::PROFILE_ERROR)?),
            ),
            ("invitation", string(&self.invitation)),
            ("request", string(&self.request)),
        ]))
    }

    pub(super) fn decode(value: &Value) -> super::Result<Self> {
        let text = |name| match super::field(value, name) {
            Some(Value::String(text)) => Ok(text.as_str()),
            _ => Err(super::PROFILE_ERROR),
        };
        let pairing = PathBuf::from(text("pairing")?);
        let invitation = text("invitation")?;
        let request = text("request")?;
        if !pairing.is_absolute()
            || unhex::<33>(invitation).is_err()
            || decode_hex(request).is_none()
        {
            return Err(super::PROFILE_ERROR);
        }
        Ok(Self {
            pairing,
            invitation: invitation.into(),
            request: request.into(),
        })
    }
}

//! Browser connection choices and authenticated attachment of an offline wallet.

use super::{
    Layout, ProtectedForm, Result, Selected, UNAVAILABLE, WRONG_VAULT, Wallet,
    first_run::{self, SavedPeer},
};
use crate::{
    contextual::Profile,
    local_protocol::{Command, ProcessState},
};
use std::{
    net::SocketAddr,
    thread,
    time::{Duration, Instant},
};

const DISCOVERY_FAILED: &str =
    "No public BCH Mainnet peer passed discovery. Your wallet is available offline.";
const MAINNET_ONLY: &str = "Public discovery is available for BCH Mainnet. This wallet is offline.";
const PINNED: &str = "This wallet already has a pinned peer. Its saved peer was kept.";
const STOP_UNCONFIRMED: &str =
    "Could not confirm the wallet stopped. Check its status before reconnecting.";

#[derive(Clone, Copy)]
pub(super) enum Connection {
    Discover,
    Offline,
    Peer(SocketAddr),
}

impl Connection {
    pub(super) fn read(form: &ProtectedForm) -> Result<Self> {
        const NUMERIC: &str = "Use a numeric BCH peer address and port.";
        let peer = form.get("peer").filter(|text| !text.is_empty());
        match (form.get("connection"), peer) {
            (Some("discover"), None) => Ok(Self::Discover),
            (None | Some("offline"), None) => Ok(Self::Offline),
            (None | Some("peer"), Some(peer)) => peer
                .parse::<SocketAddr>()
                .ok()
                .filter(|peer| peer.port() != 0)
                .map(Self::Peer)
                .ok_or(NUMERIC),
            (Some("peer"), None) => Err(NUMERIC),
            _ => Err("Choose one connection option. Enter an address only for a numeric peer."),
        }
    }

    pub(super) fn prepare(self, profile: Profile) -> Result<Prepared> {
        self.prepare_with(profile, super::super::peer_discovery::select)
    }

    fn prepare_with(
        self,
        profile: Profile,
        discover: impl FnOnce() -> Result<SocketAddr>,
    ) -> Result<Prepared> {
        match self {
            Self::Offline => Ok(Prepared::offline(None)),
            Self::Peer(peer) => Ok(Prepared::peer(SavedPeer::desktop_explicit(peer))),
            Self::Discover if profile != Profile::Mainnet => {
                Ok(Prepared::offline(Some(MAINNET_ONLY)))
            }
            Self::Discover => match discover() {
                Ok(address) => Ok(Prepared::peer(SavedPeer::desktop_discovered(address)?)),
                Err(_) => Ok(Prepared::offline(Some(DISCOVERY_FAILED))),
            },
        }
    }
}

pub(super) struct Prepared {
    peer: Option<SavedPeer>,
    notice: Option<&'static str>,
}

impl Prepared {
    fn peer(peer: SavedPeer) -> Self {
        Self {
            peer: Some(peer),
            notice: None,
        }
    }

    fn offline(notice: Option<&'static str>) -> Self {
        Self { peer: None, notice }
    }

    pub(super) fn notice(&self) -> Option<&'static str> {
        self.notice
    }

    pub(super) fn has_peer(&self) -> bool {
        self.peer.is_some()
    }

    pub(super) fn pin(&self, layout: &Layout, vault: &[u8]) -> Result<()> {
        if let Some(peer) = &self.peer {
            first_run::pin_desktop_peer(layout, vault, None, peer)?;
        }
        Ok(())
    }
}

pub(super) enum Reconnect {
    Unchanged(&'static str),
    Connected(Selected),
}

pub(super) fn reattach(selected: &Selected, vault: &[u8]) -> Result<Reconnect> {
    selected.owner()?;
    let layout = &selected.layout;
    let expected = (selected.wallet_id, selected.generation);
    let prepared = prepare_reattachment(
        layout,
        vault,
        expected,
        super::super::peer_discovery::select,
    )?;
    let Some(peer) = prepared.peer else {
        return Ok(Reconnect::Unchanged(
            prepared.notice.unwrap_or(DISCOVERY_FAILED),
        ));
    };

    if first_run::desktop_peer(layout)? != first_run::OFFLINE {
        return Ok(Reconnect::Unchanged(PINNED));
    }
    let shutdown = selected.owner()?.call(Command::Shutdown)?;
    if shutdown
        .into_owner_status()
        .map_err(|_| STOP_UNCONFIRMED)?
        .process_state
        != ProcessState::Stopping
    {
        return Err(STOP_UNCONFIRMED);
    }
    wait_until_stopped(layout)?;
    first_run::pin_desktop_peer(layout, vault, Some(expected), &peer)?;
    let reopened = Layout::open(layout.root.path().to_owned())?;
    let connected = Selected::unlock(&selected.name, reopened, vault)?;
    if (
        connected.wallet_id,
        connected.generation,
        connected.account_id,
    ) != (selected.wallet_id, selected.generation, selected.account_id)
    {
        return Err(UNAVAILABLE);
    }
    Ok(Reconnect::Connected(connected))
}

fn prepare_reattachment(
    layout: &Layout,
    vault: &[u8],
    expected: ([u8; 16], [u8; 16]),
    discover: impl FnOnce() -> Result<SocketAddr>,
) -> Result<Prepared> {
    if first_run::desktop_peer(layout)? != first_run::OFFLINE {
        return Ok(Prepared::offline(Some(PINNED)));
    }
    let authenticated =
        Wallet::authenticate_owner_snapshot(&layout.wallet(), layout.profile, vault, false)
            .map_err(|_| WRONG_VAULT)?;
    if (authenticated.wallet_id, authenticated.generation) != expected {
        return Err(UNAVAILABLE);
    }
    Connection::Discover.prepare_with(layout.profile, discover)
}

pub(super) fn wait_until_stopped(layout: &Layout) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if layout.endpoints_absent() && layout.require_idle_writers().is_ok() {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(50));
    }
    Err(STOP_UNCONFIRMED)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_fixture::ScratchDirectory;

    #[test]
    fn discovery_failure_leaves_offline_route_and_success_pins_only_for_exact_vault() {
        let scratch = ScratchDirectory::new("olivine-browser-network");
        let path = scratch.path("wallet");
        let vault = b"browser discovery vault fixture";
        let layout =
            super::super::super::create_layout(path.clone(), Profile::Mainnet, false, vault)
                .unwrap();
        let initial =
            Wallet::authenticate_owner_snapshot(&layout.wallet(), layout.profile, vault, false)
                .unwrap();
        let expected = (initial.wallet_id, initial.generation);
        assert_eq!(
            prepare_reattachment(&layout, b"wrong discovery vault fixture", expected, || {
                panic!("lookup before vault authentication")
            })
            .err(),
            Some(WRONG_VAULT)
        );
        assert_eq!(
            prepare_reattachment(&layout, vault, (initial.wallet_id, [0; 16]), || {
                panic!("lookup before wallet identity verification")
            })
            .err(),
            Some(UNAVAILABLE)
        );

        let failure = prepare_reattachment(&layout, vault, expected, || {
            Err("injected unavailable peer")
        })
        .unwrap();
        assert_eq!(failure.notice(), Some(DISCOVERY_FAILED));
        assert!(!failure.has_peer());
        failure.pin(&layout, vault).unwrap();
        assert_eq!(
            first_run::desktop_peer(&layout).unwrap(),
            first_run::OFFLINE
        );
        let chipnet = Connection::Discover
            .prepare_with(Profile::Chipnet, || panic!("Chipnet lookup"))
            .unwrap();
        assert_eq!(chipnet.notice(), Some(MAINNET_ONLY));
        assert!(!chipnet.has_peer());

        // The injected routable address is used only as a value; the test opens no network socket.
        let address = "192.1.2.3:8333".parse().unwrap();
        let found = prepare_reattachment(&layout, vault, expected, || Ok(address)).unwrap();
        assert!(found.has_peer() && found.notice().is_none());
        assert!(
            found
                .pin(&layout, b"wrong discovery vault fixture")
                .is_err()
        );
        assert!(
            first_run::pin_desktop_peer(
                &layout,
                vault,
                Some((initial.wallet_id, [0; 16])),
                found.peer.as_ref().unwrap()
            )
            .is_err()
        );
        assert_eq!(
            first_run::desktop_peer(&layout).unwrap(),
            first_run::OFFLINE
        );
        let active_wallet = Wallet::open(&layout.wallet(), layout.profile).unwrap();
        assert!(found.pin(&layout, vault).is_err());
        drop(active_wallet);

        first_run::pin_desktop_peer(&layout, vault, Some(expected), found.peer.as_ref().unwrap())
            .unwrap();
        drop(layout);
        let reopened = Layout::open(path).unwrap();
        assert_eq!(first_run::desktop_peer(&reopened).unwrap(), address);
        let pinned = prepare_reattachment(&reopened, vault, expected, || {
            panic!("pinned wallet lookup")
        })
        .unwrap();
        assert_eq!(pinned.notice(), Some(PINNED));
        let other = Connection::Peer("127.0.0.1:18444".parse().unwrap())
            .prepare(Profile::Mainnet)
            .unwrap();
        assert!(other.pin(&reopened, vault).is_err());
        assert_eq!(first_run::desktop_peer(&reopened).unwrap(), address);
    }
}

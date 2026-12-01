//! Explicit owner choice and the saved peer for a guided wallet.

use super::OFFLINE;
use crate::{
    chain_store::ChainStore,
    contextual::Profile,
    setup::{Layout, Result, peer_discovery},
    wallet::{self, Wallet},
};
use std::{
    fs::File,
    io::{self, Read, Write},
    net::SocketAddr,
    os::fd::AsFd,
};

const RECORD: &str = "guided-peer-v1";
const INVALID: &str =
    "Cannot read the saved network choice. Keep the wallet files and inspect the setup.";
pub(super) const STOP_FIRST: &str =
    "Stop the wallet authority with setup stop before choosing a different network route.";
const SAVED_CHOICE_CHANGED: &str =
    "The saved network choice changed. Run setup onboard again to use the saved route.";

#[derive(Clone, Copy)]
pub(in crate::setup) enum OnboardRoute {
    Saved,
    Offline,
    Discover,
    Peer(SocketAddr),
}

pub(in crate::setup) struct SavedPeer {
    pub(super) address: SocketAddr,
    discovered: bool,
}

impl SavedPeer {
    pub(in crate::setup) fn desktop_discovered(address: SocketAddr) -> Result<Self> {
        if !peer_discovery::is_public_peer(address) {
            return Err(INVALID);
        }
        Ok(Self {
            address,
            discovered: true,
        })
    }

    pub(in crate::setup) fn desktop_explicit(address: SocketAddr) -> Self {
        Self {
            address,
            discovered: false,
        }
    }

    fn load(layout: &Layout) -> Result<Option<Self>> {
        let Some(record) = layout.root.read::<64>(RECORD).map_err(|_| INVALID)? else {
            return Ok(None);
        };
        let discovered = match record[0] {
            b'd' => true,
            b'p' => false,
            _ => return Err(INVALID),
        };
        let address: SocketAddr = std::str::from_utf8(&record[1..])
            .ok()
            .and_then(|text| text.trim_end_matches('\0').parse().ok())
            .filter(|address: &SocketAddr| address.port() != 0)
            .ok_or(INVALID)?;
        if discovered
            && (layout.profile != Profile::Mainnet || !peer_discovery::is_public_peer(address))
        {
            return Err(INVALID);
        }
        let peer = Self {
            address,
            discovered,
        };
        if peer.record()? != record {
            return Err(INVALID);
        }
        Ok(Some(peer))
    }

    fn record(&self) -> Result<[u8; 64]> {
        let mut record = [0; 64];
        record[0] = if self.discovered { b'd' } else { b'p' };
        let address = self.address.to_string();
        record
            .get_mut(1..1 + address.len())
            .ok_or(INVALID)?
            .copy_from_slice(address.as_bytes());
        Ok(record)
    }

    pub(super) fn save(&self, layout: &Layout) -> Result<()> {
        layout
            .root
            .publish(RECORD, &self.record()?)
            .map_err(|_| "Could not confirm the saved network choice. Keep the wallet files and inspect setup status before retrying.")
    }
}

/// Authenticate under both stopped writers, then publish the first peer only.
pub(in crate::setup) fn pin_desktop_peer(
    layout: &Layout,
    phrase: &[u8],
    expected: Option<([u8; 16], [u8; 16])>,
    peer: &SavedPeer,
) -> Result<()> {
    const PINNED: &str = "This wallet already has a pinned peer. Its saved peer was kept.";
    const AUTH: &str = "Could not authenticate the selected wallet with that vault passphrase.";
    if peer.address.port() == 0 || (peer.discovered && layout.profile != Profile::Mainnet) {
        return Err(INVALID);
    }
    let _headers = ChainStore::hold_idle_writer(&layout.headers()).map_err(|_| STOP_FIRST)?;
    let _wallet = Wallet::open(&layout.wallet(), layout.profile).map_err(|_| STOP_FIRST)?;
    if !layout.endpoints_absent() {
        return Err(STOP_FIRST);
    }
    let authenticated =
        Wallet::authenticate_owner_snapshot(&layout.wallet(), layout.profile, phrase, false)
            .map_err(|_| AUTH)?;
    if expected
        .is_some_and(|identity| identity != (authenticated.wallet_id, authenticated.generation))
    {
        return Err(AUTH);
    }
    if let Some(saved) = SavedPeer::load(layout)? {
        return if saved.address == peer.address && saved.discovered == peer.discovered {
            Ok(())
        } else {
            Err(PINNED)
        };
    }
    peer.save(layout)
}

impl OnboardRoute {
    pub(super) fn fresh_peer(self) -> Result<Option<SavedPeer>> {
        match self {
            Self::Discover => {
                eprintln!("Finding a public BCH Mainnet peer…");
                Ok(Some(SavedPeer {
                    address: peer_discovery::select()?,
                    discovered: true,
                }))
            }
            Self::Peer(address) => Ok(Some(SavedPeer {
                address,
                discovered: false,
            })),
            Self::Saved | Self::Offline => Ok(None),
        }
    }

    pub(super) fn needs_public_peer(self, layout: &Layout) -> Result<bool> {
        if !matches!(self, Self::Discover) {
            return Ok(false);
        }
        if layout.profile != Profile::Mainnet {
            return Err("Public BCH Mainnet discovery requires a Mainnet wallet.");
        }
        if let Some(peer) = SavedPeer::load(layout)? {
            if peer.discovered {
                return Ok(false);
            }
            return Err(
                "This wallet has a saved owner-selected peer. Run setup onboard to reuse it, or choose another numeric node with --peer after stopping the authority.",
            );
        }
        if !layout.endpoints_absent() {
            return Err(STOP_FIRST);
        }
        Ok(true)
    }

    pub(super) fn existing_peer(self, layout: &Layout) -> Result<SocketAddr> {
        match self {
            Self::Saved => Ok(SavedPeer::load(layout)?.map_or(OFFLINE, |peer| peer.address)),
            Self::Discover => SavedPeer::load(layout)?
                .filter(|peer| peer.discovered)
                .map(|peer| peer.address)
                .ok_or(SAVED_CHOICE_CHANGED),
            Self::Offline | Self::Peer(_) if !layout.endpoints_absent() => Err(STOP_FIRST),
            Self::Offline => Ok(OFFLINE),
            Self::Peer(peer) => Ok(peer),
        }
    }
}

pub(super) fn attach_public_peer(layout: &Layout, phrase: &[u8]) -> Result<SocketAddr> {
    // Hold both stopped writers in the authority's startup order. Another
    // starter or route selection must not race authentication and publication.
    let _headers = ChainStore::hold_idle_writer(&layout.headers()).map_err(|_| STOP_FIRST)?;
    let wallet = Wallet::open(&layout.wallet(), layout.profile)
        .map_err(|_| "Could not open the stopped wallet for authentication. Inspect setup status before retrying.")?;
    if !OnboardRoute::Discover.needs_public_peer(layout)? {
        return Err(SAVED_CHOICE_CHANGED);
    }
    let owner = wallet.verify_guided_connection(phrase).map_err(|error| {
        if matches!(error, wallet::Error::Restricted) {
            super::RECOVERY_REQUIRED
        } else {
            "Could not authenticate the existing wallet. Check the passphrase and run setup onboard again."
        }
    })?;
    eprintln!("Finding a public BCH Mainnet peer…");
    let peer = SavedPeer {
        address: peer_discovery::select()?,
        discovered: true,
    };
    if wallet.runtime_owner_commitment().ok() != Some(owner) {
        return Err(
            "The wallet changed during discovery. Keep its files and inspect setup status.",
        );
    }
    if !OnboardRoute::Discover.needs_public_peer(layout)? {
        return Err(SAVED_CHOICE_CHANGED);
    }
    peer.save(layout)?;
    Ok(peer.address)
}

pub(super) fn read_choice() -> Result<OnboardRoute> {
    const PROMPT: &str = "Choose a network option\n  1) Connect to public BCH Mainnet\n  2) Set up offline\nEnter 1 or 2 [2]: ";
    const CHOICE: &str = "Enter 1 to connect to public BCH Mainnet or 2 to set up offline. Run setup onboard again to retry.";
    let tty = io::stdin()
        .as_fd()
        .try_clone_to_owned()
        .map_err(|_| CHOICE)?;
    let mut file = File::from(tty);
    let mut stderr = io::stderr().lock();
    stderr
        .write_all(PROMPT.as_bytes())
        .and_then(|()| stderr.flush())
        .map_err(|_| CHOICE)?;
    // Read only the menu line. The subsequent private prompt owns passphrase input.
    let mut answer = [0; 8];
    for position in 0..answer.len() {
        file.read_exact(&mut answer[position..=position])
            .map_err(|_| CHOICE)?;
        if answer[position] == b'\n' {
            stderr.write_all(b"\n").map_err(|_| CHOICE)?;
            return match std::str::from_utf8(&answer[..position])
                .map_err(|_| CHOICE)?
                .trim()
            {
                "1" => Ok(OnboardRoute::Discover),
                "" | "2" => Ok(OnboardRoute::Offline),
                _ => Err(CHOICE),
            };
        }
    }
    Err(CHOICE)
}

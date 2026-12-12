//! Start public peer discovery without blocking the private authority sockets.

use super::{Authority, Error, ProcessState, Result};
use crate::{
    peer::observe::Status,
    runtime::LocalMainnetTip,
    wallet::{Blocker, ChainAvailability, Wallet},
};
use std::{
    net::SocketAddr,
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

type Observer = Box<dyn FnMut(&Wallet, Option<LocalMainnetTip>) + Send>;

const ROUTE_RETRY: Duration = Duration::from_secs(10);
const PEER_LOSS: Duration = Duration::from_secs(30);

pub(super) struct Discovery {
    discover: fn(Option<SocketAddr>) -> Option<SocketAddr>,
    worker: Option<JoinHandle<Option<SocketAddr>>>,
    selected: Option<SocketAddr>,
    next_attempt: Instant,
    next_observation: Instant,
    unready_since: Option<Instant>,
    observe: Observer,
}

impl Authority {
    pub(in crate::runtime) fn enable_local_mainnet_route(
        &mut self,
        discover: fn(Option<SocketAddr>) -> Option<SocketAddr>,
        observe: impl FnMut(&Wallet, Option<LocalMainnetTip>) + Send + 'static,
    ) {
        self.local_route = Some(Discovery {
            discover,
            worker: None,
            selected: None,
            next_attempt: Instant::now(),
            next_observation: Instant::now(),
            unready_since: None,
            observe: Box::new(observe),
        });
    }

    pub(super) fn poll_local_mainnet_route(&mut self) -> Result<()> {
        if self.phase != ProcessState::Unlocked {
            return Ok(());
        }
        let Some(next) = self
            .local_route
            .as_ref()
            .map(|route| route.next_observation)
        else {
            return Ok(());
        };
        let now = Instant::now();
        let previous = (self.peer.port() != 0).then_some(self.peer);
        if now >= next {
            let observation = self.local_mainnet_tip();
            let route = self.local_route.as_mut().ok_or(Error)?;
            if observation.is_some() {
                route.unready_since = None;
            } else if previous.is_some() {
                // A short receipt handshake can succeed even when the peer
                // never completes a current scan. Only readiness resets this.
                route.unready_since.get_or_insert(now);
            }
            (route.observe)(&self.wallet, observation);
            route.next_observation = now + Duration::from_secs(1);
        }
        let route = self.local_route.as_mut().ok_or(Error)?;
        let needs_peer = previous.is_none()
            || route
                .unready_since
                .is_some_and(|since| now.duration_since(since) >= PEER_LOSS);
        if route.worker.as_ref().is_some_and(JoinHandle::is_finished) {
            let selected = route
                .worker
                .take()
                .ok_or(Error)?
                .join()
                .map_err(|_| Error)?;
            route.selected = selected.filter(|_| needs_peer);
            route.next_attempt = now + ROUTE_RETRY;
        }
        if !needs_peer {
            route.selected = None;
            return Ok(());
        }
        if let Some(peer) = route.selected {
            if self.worker.is_none()
                && self.relay.is_none()
                && self
                    .controller
                    .as_mut()
                    .is_some_and(|controller| controller.select_local_peer(&mut self.wallet, peer))
            {
                self.peer = peer;
                route.selected = None;
                route.unready_since = None;
                route.next_observation = now;
                (route.observe)(&self.wallet, None);
            }
        } else if route.worker.is_none() && now >= route.next_attempt {
            let discover = route.discover;
            route.worker = Some(
                thread::Builder::new()
                    .name("olivine-local-peer".into())
                    .spawn(move || discover(previous))
                    .map_err(|_| Error)?,
            );
        }
        Ok(())
    }

    fn local_mainnet_tip(&mut self) -> Option<LocalMainnetTip> {
        if self.phase != ProcessState::Unlocked
            || self.wallet.receive_peer_status() != Status::Online
        {
            return None;
        }
        let sample = self.sample()?;
        let view = self
            .wallet
            .sync_view_sampled(self.headers.as_ref()?, &sample)
            .ok()?;
        if view.availability != ChainAvailability::Current
            || !view.scan_complete
            || !view.discovery_complete
            || view.scan_tip != Some(view.selected_tip)
            || !(view.spend_ready || view.blocker == Some(Blocker::InsufficientFunds))
        {
            return None;
        }
        let unfunded = view.confirmed_sat == Some(0)
            && view.eligible_plain_sat == Some(0)
            && view.transaction_count == 0
            && view.blocker == Some(Blocker::InsufficientFunds);
        Some(LocalMainnetTip {
            peer: self.peer,
            point: view.selected_tip,
            header: *self
                .headers
                .as_ref()?
                .chain()
                .header(&view.selected_tip.hash)?,
            utc: sample.utc(),
            empty_receipt_position: self.wallet.empty_receipt_position().filter(|_| unfunded),
        })
    }
}

//! Private, bounded connections to the existing authority within a process.

use super::{
    AGENT_CONNECTIONS, Authority, Config, Endpoints, Error, OWNER_CONNECTIONS, Result, Runtime,
};
use crate::{
    chain_https::ChainSource, https::Endpoint, local_protocol::FramedStream, wallet::AuthRole,
};
use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{Receiver, SyncSender, sync_channel},
    },
    thread::{self, JoinHandle},
};

#[derive(Clone)]
pub(crate) struct EmbeddedClient {
    owner: SyncSender<FramedStream>,
    integration: SyncSender<FramedStream>,
}

impl EmbeddedClient {
    pub(crate) fn connect(&self, role: AuthRole) -> Result<FramedStream> {
        let (client, server) = FramedStream::in_process_pair().map_err(|_| Error)?;
        match role {
            AuthRole::Owner => &self.owner,
            AuthRole::Integration => &self.integration,
        }
        .try_send(server)
        .map_err(|_| Error)?;
        Ok(client)
    }
}

pub(super) struct Listener {
    owner: Receiver<FramedStream>,
    integration: Receiver<FramedStream>,
    abort: Arc<AtomicBool>,
}

impl Listener {
    pub(super) fn aborted(&self) -> bool {
        self.abort.load(Ordering::Acquire)
    }

    pub(super) fn poll(&self, role: AuthRole) -> Option<FramedStream> {
        match role {
            AuthRole::Owner => &self.owner,
            AuthRole::Integration => &self.integration,
        }
        .try_recv()
        .ok()
    }
}

/// The stdio launcher owns the authority's lifetime. A missing authenticated
/// shutdown causes emergency retirement rather than leaving a writer behind.
pub(crate) struct EmbeddedRuntime {
    client: EmbeddedClient,
    abort: Arc<AtomicBool>,
    worker: Option<JoinHandle<Result<()>>>,
}

impl EmbeddedRuntime {
    pub(crate) fn start(config: Config, receive_directory: Option<PathBuf>) -> Result<Self> {
        Self::start_authority(
            Authority::open_with_directory(config, receive_directory)?,
            true,
        )
    }

    pub(crate) fn start_https(
        config: Config,
        source: ChainSource,
        broadcast: Option<Endpoint>,
    ) -> Result<Self> {
        let start_background_payments = broadcast.is_some();
        Self::start_authority(
            Authority::open_https(config, source, broadcast)?,
            start_background_payments,
        )
    }

    pub(crate) fn start_native(
        config: Config,
        start_background_payments: bool,
        public_receipt_fallback: bool,
    ) -> Result<Self> {
        let mut authority = Authority::open_with_directory(config, None)?;
        authority.set_public_receipt_fallback(public_receipt_fallback);
        Self::start_authority(authority, start_background_payments)
    }

    fn start_authority(authority: Authority, start_background_payments: bool) -> Result<Self> {
        let writer = authority.socket_free_writer()?;
        let (owner, owner_requests) = sync_channel(OWNER_CONNECTIONS);
        let (integration, integration_requests) = sync_channel(AGENT_CONNECTIONS);
        let abort = Arc::new(AtomicBool::new(false));
        let listener = Listener {
            owner: owner_requests,
            integration: integration_requests,
            abort: Arc::clone(&abort),
        };
        let mut runtime =
            Runtime::with_authority(authority, Endpoints::Embedded { listener, writer });
        runtime.start_background_payments = start_background_payments;
        let worker = thread::Builder::new()
            .name("olivine-authority".into())
            .spawn(move || runtime.run())
            .map_err(|_| Error)?;
        Ok(Self {
            client: EmbeddedClient { owner, integration },
            abort,
            worker: Some(worker),
        })
    }

    pub(crate) fn client(&self) -> &EmbeddedClient {
        &self.client
    }

    /// Join after the owner has received an authenticated shutdown reply.
    pub(crate) fn finish(mut self) -> Result<()> {
        self.worker.take().ok_or(Error)?.join().map_err(|_| Error)?
    }
}

impl Drop for EmbeddedRuntime {
    fn drop(&mut self) {
        if let Some(worker) = self.worker.take() {
            self.abort.store(true, Ordering::Release);
            let _ = worker.join();
        }
    }
}

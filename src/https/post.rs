use std::{
    io, mem,
    net::{Shutdown, TcpStream},
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        mpsc::{Receiver, SyncSender, channel, sync_channel},
    },
    thread::{self, JoinHandle},
    time::Instant,
};

use super::{Endpoint, MAX_RESPONSE, MAX_TIMEOUT, Response, invalid_input, native};

const MAX_POST: usize = 4 * 1024 * 1024 + 128;

/// The request body stays with the authority until a completed TLS handshake
/// and a separate handoff. The worker owns at most one body after that handoff.
pub(crate) struct Post {
    worker: Option<JoinHandle<io::Result<Response>>>,
    readiness: Receiver<()>,
    ready: bool,
    handoff: Option<SyncSender<Body>>,
    cancellation: Arc<Cancellation>,
    deadline: Instant,
    stopped: bool,
}

pub(super) struct Body(pub(super) Vec<u8>);

impl Drop for Body {
    fn drop(&mut self) {
        self.0.fill(0);
        std::hint::black_box(self.0.as_slice());
    }
}

#[derive(Default)]
enum Socket {
    #[default]
    Pending,
    Connected(TcpStream),
    Stopped,
}

#[derive(Default)]
pub(crate) struct Cancellation(Mutex<Socket>);

pub(super) struct SocketRegistration<'a>(&'a Cancellation);

impl Drop for SocketRegistration<'_> {
    fn drop(&mut self) {
        let mut socket = self.0.socket();
        if matches!(*socket, Socket::Connected(_)) {
            *socket = Socket::Pending;
        }
    }
}

impl Cancellation {
    fn socket(&self) -> MutexGuard<'_, Socket> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn check(&self) -> io::Result<()> {
        if matches!(*self.socket(), Socket::Stopped) {
            return Err(cancelled());
        }
        Ok(())
    }

    pub(super) fn register(&self, stream: &TcpStream) -> io::Result<SocketRegistration<'_>> {
        let handle = stream.try_clone()?;
        let mut socket = self.socket();
        match *socket {
            Socket::Stopped => return Err(cancelled()),
            Socket::Connected(_) => {
                return Err(io::Error::other("HTTPS socket already registered"));
            }
            Socket::Pending => *socket = Socket::Connected(handle),
        }
        Ok(SocketRegistration(self))
    }

    pub(crate) fn stop(&self) {
        let previous = mem::replace(&mut *self.socket(), Socket::Stopped);
        if let Socket::Connected(stream) = previous {
            let _ = stream.shutdown(Shutdown::Both);
        }
    }
}

fn cancelled() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "HTTPS request cancelled")
}

fn transport_error() -> io::Error {
    io::Error::other("HTTPS transaction transfer did not complete")
}

pub(crate) fn prepare_post(
    endpoint: &Endpoint,
    max_body: usize,
    deadline: Instant,
) -> io::Result<Post> {
    let now = Instant::now();
    let deadline = deadline.min(now + MAX_TIMEOUT);
    if max_body > MAX_RESPONSE || deadline <= now {
        return Err(invalid_input("invalid HTTPS transfer limits"));
    }

    let endpoint = endpoint.clone();
    let cancellation = Arc::new(Cancellation::default());
    let worker_cancellation = Arc::clone(&cancellation);
    let (announce, readiness) = channel();
    let (handoff, receive) = sync_channel(1);
    let worker = thread::Builder::new()
        .name("https-post".into())
        .spawn(move || {
            native::post(&endpoint, max_body, deadline, &worker_cancellation, || {
                announce.send(()).map_err(|_| transport_error())?;
                receive
                    .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                    .map_err(|_| transport_error())
            })
        })?;

    Ok(Post {
        worker: Some(worker),
        readiness,
        ready: false,
        handoff: Some(handoff),
        cancellation,
        deadline,
        stopped: false,
    })
}

impl Post {
    /// Consume the readiness result once. A refusal is returned only after the
    /// worker has finished and its connection has been closed.
    pub(crate) fn poll_ready(&mut self) -> Option<io::Result<()>> {
        if self.ready {
            return None;
        }
        if let Some(result) = self.poll() {
            return Some(Err(result.err().unwrap_or_else(transport_error)));
        }
        if !self.stopped && self.readiness.try_recv().is_ok() {
            self.ready = true;
            return Some(Ok(()));
        }
        None
    }

    /// Transfer one bounded body without waiting on the socket or worker. A
    /// successful return means the bytes may already have reached the peer.
    pub(crate) fn release(&mut self, json: Vec<u8>) -> io::Result<()> {
        let body = Body(json);
        let result = (|| {
            if !self.ready || body.0.is_empty() || body.0.len() > MAX_POST {
                return Err(invalid_input("invalid HTTPS transaction handoff"));
            }
            if self.stopped || Instant::now() >= self.deadline {
                return Err(transport_error());
            }
            let handoff = self
                .handoff
                .take()
                .ok_or_else(|| invalid_input("HTTPS transaction already handed off"))?;
            handoff.try_send(body).map_err(|_| transport_error())
        })();
        if result.is_err() {
            self.stop();
        }
        result
    }

    /// Prevent another handoff and interrupt a registered socket. A pending
    /// DNS or connect syscall remains bounded and cannot register afterward.
    pub(crate) fn stop(&mut self) {
        if !self.stopped {
            self.stopped = true;
            self.cancellation.stop();
            self.handoff.take();
        }
    }

    /// Poll without waiting on socket I/O or a live worker. The result is one-shot.
    pub(crate) fn poll(&mut self) -> Option<io::Result<Response>> {
        if Instant::now() >= self.deadline {
            self.stop();
        }
        if !self.worker.as_ref()?.is_finished() {
            return None;
        }
        let result = self
            .worker
            .take()?
            .join()
            .unwrap_or_else(|_| Err(transport_error()));
        let stopped = self.stopped;
        self.stop();
        Some(if stopped {
            Err(transport_error())
        } else {
            result
        })
    }
}

impl Drop for Post {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use std::{io::Read, net::TcpListener, time::Duration};

    use super::*;

    #[test]
    fn stopping_closes_the_shared_socket_and_refuses_late_registration() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let connection = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut remote, _) = listener.accept().unwrap();
        remote
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        let cancellation = Cancellation::default();
        let registration = cancellation.register(&connection).unwrap();
        cancellation.stop();
        assert_eq!(remote.read(&mut [0]).unwrap(), 0);
        drop(registration);
        assert!(cancellation.register(&connection).is_err());
    }

    #[test]
    fn completed_read_releases_socket_without_stopping_next_read() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let cancellation = Cancellation::default();
        for _ in 0..2 {
            let connection = TcpStream::connect(address).unwrap();
            let (mut remote, _) = listener.accept().unwrap();
            remote
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let registration = cancellation.register(&connection).unwrap();
            drop(connection);
            drop(registration);
            assert_eq!(remote.read(&mut [0]).unwrap(), 0);
        }
    }

    #[test]
    fn post_readiness_failure_has_no_remaining_worker_or_body_handoff() {
        // An IP-literal origin is outside the authenticated DNS profile. It
        // fails preparation before trust, DNS, TCP, or a signed body.
        let endpoint = Endpoint::parse("https://127.0.0.1:1/transaction").unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut post = prepare_post(&endpoint, 16, deadline).unwrap();
        let error = loop {
            if let Some(result) = post.poll_ready() {
                break result.unwrap_err();
            }
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(1));
        };
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(post.poll().is_none());
        assert!(post.release(b"{}".to_vec()).is_err());
    }
}

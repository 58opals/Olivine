use crate::common::{fixture_bytes, sha256d};
use std::{
    fs::{self, DirBuilder},
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    os::unix::{fs::DirBuilderExt, process::ExitStatusExt},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, Command, ExitStatus, Stdio},
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc::{self, Receiver, Sender},
    },
    thread::{self, JoinHandle, Scope, ScopedJoinHandle},
    time::{Duration, Instant},
};

const IO_TIMEOUT: Duration = Duration::from_secs(5);
const REPLY_TIMEOUT: Duration = Duration::from_secs(20);
const CHIPNET_MAGIC: [u8; 4] = [0xe2, 0xb7, 0xda, 0xaf];
static NEXT: AtomicU64 = AtomicU64::new(0);

pub struct Fixture {
    root: PathBuf,
}

impl Fixture {
    pub fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "olivine-watch-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        DirBuilder::new().mode(0o700).create(&root).unwrap();
        let fixture = Self { root };
        DirBuilder::new()
            .mode(0o700)
            .create(fixture.root.join("spool"))
            .unwrap();
        fs::write(
            fixture.root.join("context"),
            include_bytes!("../fixtures/chipnet-325617-325627.headers.hex"),
        )
        .unwrap();
        fixture
    }

    pub fn launch(&self, peer: SocketAddr) -> Service {
        self.launch_profile(peer, "chipnet", &self.root.join("context"), None)
    }

    pub fn create_store_directory(&self) -> PathBuf {
        let directory = self.root.join("store");
        DirBuilder::new().mode(0o700).create(&directory).unwrap();
        directory
    }

    pub fn launch_durable(&self, peer: SocketAddr, directory: &Path, create: bool) -> Service {
        let option = if create { "--create-store" } else { "--store" };
        self.launch_profile(
            peer,
            "chipnet",
            &self.root.join("context"),
            Some((option, directory)),
        )
    }

    pub fn launch_mainnet(&self, peer: SocketAddr, store: Option<&Path>) -> Service {
        let context = self.root.join("mainnet-context");
        fs::write(
            &context,
            include_bytes!("../fixtures/mainnet-970882-970892.headers.hex"),
        )
        .unwrap();
        self.launch_profile(
            peer,
            "mainnet",
            &context,
            store.map(|path| ("--store", path)),
        )
    }

    fn launch_profile(
        &self,
        peer: SocketAddr,
        profile: &str,
        context: &Path,
        store: Option<(&str, &Path)>,
    ) -> Service {
        let mut command = Command::new(env!("CARGO_BIN_EXE_olivine"));
        command
            .args(["watch-only", "--profile", profile, "--peer"])
            .arg(peer.to_string())
            .arg("--context")
            .arg(context)
            .arg("--spool")
            .arg(self.root.join("spool"))
            .current_dir(&self.root);
        if let Some((option, path)) = store {
            command.arg(option).arg(path);
        }
        let mut child = command
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let input = child.stdin.take();
        let mut output = child.stdout.take().unwrap();
        let (sender, receiver) = mpsc::sync_channel(1);
        let mut service = Service {
            child,
            input,
            receiver: Some(receiver),
            reader: None,
        };
        service.reader = Some(thread::spawn(move || {
            loop {
                let reply = read_frame(&mut output);
                let done = !matches!(reply, Ok(Some(_)));
                if sender.send(reply).is_err() || done {
                    return;
                }
            }
        }));
        service
    }

    pub fn assert_clean(&self) {
        let mut names: Vec<_> = fs::read_dir(&self.root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        names.sort_unstable();
        assert_eq!(names, ["context", "spool"]);
        self.assert_spool_empty();
    }

    pub fn assert_spool_empty(&self) {
        assert_eq!(fs::read_dir(self.root.join("spool")).unwrap().count(), 0);
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

type Frame = io::Result<Option<Vec<u8>>>;

fn read_frame(output: &mut impl Read) -> Frame {
    let mut length = [0; 4];
    if output.read(&mut length[..1])? == 0 {
        return Ok(None);
    }
    output.read_exact(&mut length[1..])?;
    let size = u32::from_be_bytes(length) as usize;
    if !(1..=262_144).contains(&size) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut body = vec![0; size];
    output.read_exact(&mut body)?;
    Ok(Some(body))
}

pub struct Service {
    child: Child,
    input: Option<ChildStdin>,
    receiver: Option<Receiver<Frame>>,
    reader: Option<JoinHandle<()>>,
}

impl Service {
    pub fn send(&mut self, bytes: &[u8]) {
        // Each test writes one small frame and awaits its reply before sending
        // another. The largest write fits inside the empty request pipe.
        assert!(bytes.len() <= 512);
        self.input.as_mut().unwrap().write_all(bytes).unwrap();
    }

    pub fn send_request(&mut self, request: &str) {
        let mut frame = (request.len() as u32).to_be_bytes().to_vec();
        frame.extend(request.as_bytes());
        self.send(&frame);
    }

    pub fn exchange(&mut self, request: &str) -> Vec<u8> {
        self.send_request(request);
        self.reply().expect("framed child response")
    }

    pub fn close_input(&mut self) {
        self.input = None;
    }

    fn reply(&self) -> Option<Vec<u8>> {
        self.receiver
            .as_ref()
            .unwrap()
            .recv_timeout(REPLY_TIMEOUT)
            .expect("bounded child stdout")
            .unwrap()
    }

    pub fn assert_exit(&mut self, success: bool) {
        let status = self.exit_after_eof();
        let expected = if success { 0 } else { 1 };
        assert_eq!(status.code(), Some(expected), "{status}");
    }

    fn exit_after_eof(&mut self) -> ExitStatus {
        assert_eq!(self.reply(), None);
        let deadline = Instant::now() + IO_TIMEOUT;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status;
            }
            assert!(
                Instant::now() < deadline,
                "child did not exit after stdout EOF"
            );
            thread::sleep(Duration::from_millis(2));
        }
    }

    pub fn crash(&mut self) {
        self.child.kill().unwrap();
        let status = self.exit_after_eof();
        assert_eq!(status.signal(), Some(9), "{status}");
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        self.close_input();
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        self.receiver.take();
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

pub fn idle_listener() -> TcpListener {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    listener
}

pub fn assert_idle(listener: &TcpListener) {
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

pub struct Block {
    height: u32,
    hash: [u8; 32],
    bytes: Vec<u8>,
}

impl Block {
    pub fn new(height: u32, text: &str) -> Self {
        let bytes = fixture_bytes(text);
        Self {
            height,
            hash: sha256d(&bytes[..80]),
            bytes,
        }
    }
}

pub struct Plan<'a> {
    path: &'a [&'a Block],
    reply: Reply<'a>,
}

#[derive(Clone, Copy)]
enum Reply<'a> {
    Complete,
    RefusedHeaders,
    Interrupt {
        height: u32,
        witness: Option<&'a Sender<()>>,
    },
    OutsideCheckpoint(&'a [u8; 80]),
}

impl<'a> Plan<'a> {
    pub fn complete(path: &'a [&'a Block]) -> Self {
        Self {
            path,
            reply: Reply::Complete,
        }
    }

    pub fn refused_headers(path: &'a [&'a Block]) -> Self {
        Self {
            path,
            reply: Reply::RefusedHeaders,
        }
    }

    pub fn interrupted(path: &'a [&'a Block], height: u32) -> Self {
        Self {
            path,
            reply: Reply::Interrupt {
                height,
                witness: None,
            },
        }
    }

    pub fn hold_partial(path: &'a [&'a Block], height: u32, witness: &'a Sender<()>) -> Self {
        Self {
            path,
            reply: Reply::Interrupt {
                height,
                witness: Some(witness),
            },
        }
    }

    pub fn outside_checkpoint(header: &'a [u8; 80]) -> Self {
        Self {
            path: &[],
            reply: Reply::OutsideCheckpoint(header),
        }
    }

    fn serve(&self, peer: &mut TcpStream) -> Vec<u32> {
        if let Reply::OutsideCheckpoint(header) = self.reply {
            receive(peer, "getheaders").expect("header request");
            let mut payload = vec![1];
            payload.extend(header);
            payload.push(0);
            peer.write_all(&frame("headers", &payload)).unwrap();
            return Vec::new();
        }
        self.headers(peer);
        if matches!(self.reply, Reply::RefusedHeaders) {
            assert!(receive(peer, "getdata").is_none());
            return Vec::new();
        }
        let mut requests = Vec::new();
        while let Some(request) = receive(peer, "getdata") {
            assert!(requests.len() < self.path.len());
            assert_eq!(request.len(), 37);
            assert_eq!(&request[..5], &[1, 2, 0, 0, 0]);
            let block = self
                .path
                .iter()
                .find(|row| request[5..] == row.hash)
                .unwrap();
            requests.push(block.height);
            let body = frame("block", &block.bytes);
            if let Reply::Interrupt { height, witness } = self.reply
                && height == block.height
            {
                // For SIGKILL, stop within the block header before scratch
                // creation. Ordinary disconnects can exercise an open spool.
                let end = if witness.is_some() {
                    24 + 64
                } else {
                    body.len() - 1
                };
                peer.write_all(&body[..end]).unwrap();
                if let Some(witness) = witness {
                    witness.send(()).unwrap();
                    match peer.read(&mut [0]) {
                        Ok(0) => {}
                        Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
                        other => panic!("interrupted child left peer open: {other:?}"),
                    }
                }
                return requests;
            }
            peer.write_all(&body).unwrap();
        }
        assert!(
            matches!(self.reply, Reply::Complete),
            "the selected cut must be reached"
        );
        requests
    }

    fn headers(&self, peer: &mut TcpStream) {
        for attempt in 0..3 {
            let Some(request) = receive(peer, "getheaders") else {
                assert!(attempt > 0 && matches!(self.reply, Reply::RefusedHeaders));
                return;
            };
            let count = request[4] as usize;
            assert!((1..=64).contains(&count));
            assert_eq!(request.len(), 37 + 32 * count);
            let start = request[5..5 + 32 * count]
                .as_chunks::<32>()
                .0
                .iter()
                .find_map(|locator| self.path.iter().position(|block| *locator == block.hash))
                .expect("one header locator must be in the offered path");
            let suffix = &self.path[start + 1..];
            let mut payload = vec![u8::try_from(suffix.len()).unwrap()];
            for block in suffix {
                payload.extend(&block.bytes[..80]);
                payload.push(0);
            }
            peer.write_all(&frame("headers", &payload)).unwrap();
            if suffix.is_empty() {
                return;
            }
        }
        panic!("peer did not observe the offered historical tip");
    }
}

pub fn scripted_peer<'scope, 'env>(
    scope: &'scope Scope<'scope, 'env>,
    plans: &'env [Plan<'env>],
) -> (SocketAddr, ScopedJoinHandle<'scope, Vec<Vec<u32>>>) {
    let listener = idle_listener();
    let address = listener.local_addr().unwrap();
    let thread = scope.spawn(move || {
        plans
            .iter()
            .map(|plan| plan.serve(&mut accept(&listener)))
            .collect()
    });
    (address, thread)
}

fn accept(listener: &TcpListener) -> TcpStream {
    let deadline = Instant::now() + IO_TIMEOUT;
    let mut peer = loop {
        match listener.accept() {
            Ok((stream, address)) => {
                assert!(address.ip().is_loopback());
                break stream;
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                assert!(
                    Instant::now() < deadline,
                    "expected explicit refresh connection"
                );
                thread::sleep(Duration::from_millis(2));
            }
            Err(error) => panic!("fixture accept: {error}"),
        }
    };
    peer.set_nonblocking(false).unwrap();
    peer.set_nodelay(true).unwrap();
    peer.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
    peer.set_write_timeout(Some(IO_TIMEOUT)).unwrap();
    let version = receive(&mut peer, "version").expect("client version");
    assert!(version.len() >= 80, "expected version nonce");
    let mut remote = transport("chipnet-version-peer-fixed", 3);
    for i in 72..80 {
        remote[i] = !version[i];
    }
    peer.write_all(&frame("version", &remote)).unwrap();
    assert_eq!(receive(&mut peer, "verack"), Some(Vec::new()));
    peer.write_all(&transport("chipnet-verack", 4)).unwrap();
    peer
}

fn transport(id: &str, column: usize) -> Vec<u8> {
    fixture_bytes(
        include_str!("../fixtures/transport-frames-v1.tsv")
            .lines()
            .filter_map(|line| line.strip_prefix(id)?.strip_prefix('\t'))
            .find_map(|line| line.split('\t').nth(column - 1))
            .expect("pinned Chipnet transport row"),
    )
}

fn receive(peer: &mut TcpStream, command: &str) -> Option<Vec<u8>> {
    let mut header = [0; 24];
    if peer.read(&mut header[..1]).unwrap() == 0 {
        return None;
    }
    peer.read_exact(&mut header[1..]).unwrap();
    assert_eq!(header[..4], CHIPNET_MAGIC);
    assert_eq!(header[4..16], command_field(command));
    let size = u32::from_le_bytes(header[16..20].try_into().unwrap()) as usize;
    assert!(size <= 4096);
    let mut payload = vec![0; size];
    peer.read_exact(&mut payload).unwrap();
    assert_eq!(header[20..24], sha256d(&payload)[..4]);
    Some(payload)
}

fn command_field(command: &str) -> [u8; 12] {
    let mut field = [0; 12];
    field[..command.len()].copy_from_slice(command.as_bytes());
    field
}

fn frame(command: &str, payload: &[u8]) -> Vec<u8> {
    let mut frame = CHIPNET_MAGIC.to_vec();
    frame.extend(command_field(command));
    frame.extend((payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(&sha256d(payload)[..4]);
    frame.extend_from_slice(payload);
    frame
}

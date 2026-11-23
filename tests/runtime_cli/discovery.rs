//! Actual executable and configured peer composition for bounded owner discovery.
use super::{
    initialize::{Store, Temporary, control, hex},
    recover::cases,
    *,
};
use olivine::{
    hash::{sha256, sha256d},
    local_client,
    wallet::Wallet,
};
use std::{
    net::{Shutdown, TcpStream},
    os::fd::AsFd,
};

const REFERENCE: &str = include_str!("../fixtures/runtime-recovery-discovery-v1.json");
const ENDPOINT_TIMEOUT: Duration = Duration::from_secs(8);

type Pins = ([u8; 16], [u8; 16]);

// The immutable, pretty-printed fixture carries literal argv and frame strings.
// Decode only its string escapes, with the independent hashes pinning the bytes.
fn literal(value: &str) -> String {
    let value = value.trim().trim_end_matches(',');
    let mut chars = value
        .strip_prefix('"')
        .unwrap()
        .strip_suffix('"')
        .unwrap()
        .chars();
    let mut result = String::new();
    while let Some(ch) = chars.next() {
        result.push(match ch {
            '\\' => match chars.next().unwrap() {
                '\\' => '\\',
                '"' => '"',
                'n' => '\n',
                _ => panic!("unexpected reference escape"),
            },
            ch => ch,
        });
    }
    result
}

fn field<'a>(section: &'a str, key: &str) -> &'a str {
    let prefix = format!("\"{key}\": ");
    section
        .lines()
        .find_map(|line| line.trim_start().strip_prefix(&prefix))
        .unwrap()
}

fn case(id: &str) -> &'static str {
    REFERENCE
        .split_once(&format!("\"id\": \"{id}\""))
        .unwrap()
        .1
        .split_once("\n    }")
        .unwrap()
        .0
}

fn framed(row: &str, direction: &str) -> Vec<u8> {
    let part = row.split_once(&format!("\"{direction}\": {{")).unwrap().1;
    let mut expected = bytes(&literal(field(part, "length_prefix_hex")));
    let payload = literal(field(part, "payload_utf8"));
    assert_eq!(expected, (payload.len() as u32).to_be_bytes());
    expected.extend_from_slice(payload.as_bytes());
    assert_eq!(
        hex(&sha256(&expected)),
        literal(field(part, "frame_sha256"))
    );
    expected
}

fn refusal(code: &str) -> &'static str {
    REFERENCE.split_once(&format!("\"{code}\": {{")).unwrap().1
}

fn cli(row: &str, state: &Path, generation: [u8; 16]) -> Command {
    let argv = row
        .split_once("\"argv_without_executable\": [\n")
        .unwrap()
        .1
        .split_once("\n      ]")
        .unwrap()
        .0;
    let args = argv
        .lines()
        .map(|value| match literal(value).as_str() {
            "$STATE_DIR" => state.as_os_str().to_owned(),
            "$RESTORED_GENERATION" => hex(&generation).into(),
            value => value.into(),
        })
        .collect::<Vec<OsString>>();
    command(&args)
}

fn capture(row: &str, output: Output, id: &str) {
    assert_eq!(
        output.status.code(),
        Some(
            field(row, "exit")
                .trim_end_matches(',')
                .parse::<i32>()
                .unwrap()
        ),
        "{id}: exit"
    );
    assert!(
        output.stdout == literal(field(row, "stdout_utf8")).as_bytes(),
        "{id}: stdout"
    );
    assert!(
        output.stderr == literal(field(row, "stderr_utf8")).as_bytes(),
        "{id}: stderr"
    );
}

struct Archive {
    request: Vec<u8>,
    response: Vec<u8>,
}

impl Archive {
    fn new(id: &str, body_hex: &str) -> Self {
        let archived = REFERENCE.split_once(&format!("\"{id}\": {{")).unwrap().1;
        let request = bytes(&literal(field(archived, "getdata_frame_hex")));
        let body = bytes(body_hex);
        let response = peer_frame(&request[..4], "block", &body);
        let pin = archived.split_once("\"block_frame\": {").unwrap().1;
        assert_eq!(
            response.len(),
            field(pin, "bytes")
                .trim_end_matches(',')
                .parse::<usize>()
                .unwrap()
        );
        assert_eq!(hex(&sha256(&response)), literal(field(pin, "sha256")));
        Self { request, response }
    }

    fn getdata(&self, listener: &TcpListener) -> TcpStream {
        let deadline = Instant::now() + ENDPOINT_TIMEOUT;
        loop {
            if let Some(peer) = try_accept(listener) {
                return self.check_getdata(peer);
            }
            assert!(
                Instant::now() < deadline,
                "configured peer saw no discovery connection"
            );
            thread::sleep(Duration::from_millis(5));
        }
    }

    fn check_getdata(&self, mut peer: TcpStream) -> TcpStream {
        peer.set_nonblocking(false).unwrap();
        peer.set_read_timeout(Some(ENDPOINT_TIMEOUT)).unwrap();
        peer.set_write_timeout(Some(ENDPOINT_TIMEOUT)).unwrap();
        let magic = &self.request[..4];
        let version = receive_peer(&mut peer);
        assert_eq!(&version[..16], &[magic, b"version\0\0\0\0\0"].concat());
        let mut reply = [0; 86];
        reply[..4].copy_from_slice(&70_016_i32.to_le_bytes());
        reply[4..12].copy_from_slice(&1_u64.to_le_bytes());
        for (target, source) in reply[72..80].iter_mut().zip(&version[96..104]) {
            *target = !*source;
        }
        peer.write_all(&peer_frame(magic, "version", &reply))
            .unwrap();
        let verack = peer_frame(magic, "verack", &[]);
        assert_eq!(receive_peer(&mut peer), verack);
        peer.write_all(&verack).unwrap();
        assert_eq!(
            receive_peer(&mut peer),
            self.request,
            "exact configured getdata"
        );
        peer
    }

    fn reply(&self, listener: &TcpListener, response: &[u8]) {
        self.getdata(listener).write_all(response).unwrap();
    }
}

fn try_accept(listener: &TcpListener) -> Option<TcpStream> {
    match listener.accept() {
        Ok((peer, _)) => Some(peer),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => None,
        Err(error) => panic!("disposable loopback accept: {error}"),
    }
}

fn peer_frame(magic: &[u8], command: &str, body: &[u8]) -> Vec<u8> {
    let mut prefix = [0; 24];
    prefix[..4].copy_from_slice(magic);
    prefix[4..4 + command.len()].copy_from_slice(command.as_bytes());
    prefix[16..20].copy_from_slice(&(body.len() as u32).to_le_bytes());
    prefix[20..24].copy_from_slice(&sha256d(body)[..4]);
    [prefix.as_slice(), body].concat()
}

fn receive_peer(peer: &mut TcpStream) -> Vec<u8> {
    let mut header = [0; 24];
    peer.read_exact(&mut header).unwrap();
    let len = u32::from_le_bytes(header[16..20].try_into().unwrap()) as usize;
    assert!(len <= 1_024, "bounded peer control/request fixture");
    let mut frame = header.to_vec();
    frame.resize(24 + len, 0);
    peer.read_exact(&mut frame[24..]).unwrap();
    assert_eq!(&header[20..24], &sha256d(&frame[24..])[..4]);
    frame
}

fn pinned_socket(store: &Store<'_>, (wallet, generation): Pins) -> UnixStream {
    let key = local_client::read_owner_bootstrap(store.state).unwrap();
    let hello = key.hello().unwrap();
    let mut stream = UnixStream::connect(store.state.join("owner.sock")).unwrap();
    stream.set_read_timeout(Some(ENDPOINT_TIMEOUT)).unwrap();
    stream.set_write_timeout(Some(ENDPOINT_TIMEOUT)).unwrap();
    write_frame(
        &mut stream,
        wire::encode_auth(&AuthMessage::Hello(hello.clone()))
            .unwrap()
            .as_bytes(),
    );
    let AuthMessage::Challenge(challenge) =
        wire::decode_auth(&read_frame(&mut stream), AuthRole::Owner).unwrap()
    else {
        panic!("recovered owner challenge")
    };
    let proof = key
        .answer_unlocked_owner(store.profile, wallet, generation, &hello, &challenge)
        .unwrap();
    write_frame(
        &mut stream,
        wire::encode_auth(&AuthMessage::Authenticate(proof))
            .unwrap()
            .as_bytes(),
    );
    assert_eq!(
        read_frame(&mut stream),
        b"{\"version\":1,\"type\":\"ready\"}"
    );
    stream
}

fn retained_bytes(state: &Path) -> [Vec<u8>; 3] {
    ["wallet.oliv", "owner.bootstrap", "headers.dat"]
        .map(|name| fs::read(state.join(name)).unwrap())
}

fn admit_selected(state: &Path, profile: Profile) {
    let (context, descendants) = match profile {
        Profile::Mainnet => (
            include_str!("../fixtures/mainnet-970882-970892.headers.hex"),
            vec![
                bytes(include_str!("../fixtures/mainnet-970893-970900.hex"))[..80]
                    .try_into()
                    .unwrap(),
            ],
        ),
        Profile::Chipnet => (
            include_str!("../fixtures/chipnet-325617-325627.headers.hex"),
            vec![
                bytes(include_str!(
                    "../fixtures/chipnet-325628-325635.headers.hex"
                ))[..80]
                    .try_into()
                    .unwrap(),
                bytes(include_str!("../fixtures/chipnet-325629-b.block.hex"))[..80]
                    .try_into()
                    .unwrap(),
            ],
        ),
    };
    private_file(&state.join("context.hex"), context.as_bytes());
    let context = bytes(context);
    let mut chain = ChainStore::create(
        &state.join("headers.dat"),
        profile,
        context.as_chunks::<80>().0,
    )
    .unwrap();
    chain.replay_batch(&descendants).unwrap();
    chain.verify_current().unwrap();
}

fn unlock(store: &Store<'_>, phrase: &[u8], fixture: &cases::StateCase) -> Pins {
    let status = control(
        store.owner(None, "unlock", None, Some(phrase)),
        store.profile,
        wire::ProcessState::Unlocked,
    );
    let pins = (
        status.wallet_id.unwrap(),
        status.recovery_generation.unwrap(),
    );
    assert_eq!(hex(&pins.0), fixture.wallet);
    assert_ne!(hex(&pins.1), fixture.source_generation);
    pins
}

fn serve_cli(store: &Store<'_>, pins: Pins, archive: &Archive, id: &str) {
    let row = case(id);
    let process = Process::spawn(cli(row, store.state, pins.1));
    archive.reply(&store.peer, &archive.response);
    capture(row, process.finish(), id);
}

fn peer_refusals(store: &Store<'_>, pins: Pins, archive: &Archive, row: &str) {
    let magic = &archive.request[..4];
    let mut bad_merkle = archive.response[24..].to_vec();
    // The one coinbase's final byte is part of locktime. Its change leaves
    // complete syntax and the selected header intact but changes the txid.
    *bad_merkle.last_mut().unwrap() ^= 1;
    let wrong_header = bytes(include_str!("../fixtures/chipnet-325629-a.block.hex"));
    for (label, response) in [
        ("wrong header", peer_frame(magic, "block", &wrong_header)),
        ("wrong Merkle root", peer_frame(magic, "block", &bad_merkle)),
        (
            "matching notfound",
            peer_frame(magic, "notfound", &archive.request[24..]),
        ),
    ] {
        let process = Process::spawn(cli(row, store.state, pins.1));
        archive.reply(&store.peer, &response);
        capture(refusal("unavailable"), process.finish(), label);
    }
}

fn disconnected_result_cannot_follow_same_correlation(
    store: &Store<'_>,
    pins: Pins,
    archive: &Archive,
    original_request: &[u8],
    disjoint_row: &str,
) {
    let mut old = pinned_socket(store, pins);
    old.write_all(original_request).unwrap();
    let mut late_peer = archive.getdata(&store.peer);
    old.shutdown(Shutdown::Write).unwrap();
    assert_retired(&mut old);
    drop(old);
    late_peer.write_all(&archive.response).unwrap();
    assert_eq!(late_peer.read(&mut [0; 1]).unwrap(), 0, "old peer finished");

    // The abandoned request had one output. The new request uses the same
    // correlation with a disjoint selector and requires its own acquisition.
    let request = framed(disjoint_row, "request");
    let busy = framed(refusal("busy"), "response");
    let deadline = Instant::now() + ENDPOINT_TIMEOUT;
    let (mut fresh, peer) = 'retry: loop {
        let mut fresh = pinned_socket(store, pins);
        fresh.write_all(&request).unwrap();
        fresh.set_nonblocking(true).unwrap();
        let mut response = vec![0; busy.len()];
        loop {
            assert!(Instant::now() < deadline, "orphan did not drain");
            if let Some(peer) = try_accept(&store.peer) {
                break 'retry (fresh, peer);
            }
            match fresh.read(&mut response[..1]) {
                Ok(1) => {
                    fresh.set_nonblocking(false).unwrap();
                    fresh.read_exact(&mut response[1..]).unwrap();
                    assert!(response == busy, "old result reached a fresh descriptor");
                    break;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                other => panic!("fresh descriptor input: {other:?}"),
            }
        }
    };
    let mut peer = archive.check_getdata(peer);
    assert!(
        matches!(fresh.read(&mut [0; 1]), Err(error) if error.kind() == io::ErrorKind::WouldBlock),
        "fresh descriptor received bytes before its peer supplied a body"
    );
    peer.write_all(&archive.response).unwrap();
    fresh.set_nonblocking(false).unwrap();
    let expected = framed(disjoint_row, "response");
    let mut response = vec![0; expected.len()];
    fresh.read_exact(&mut response).unwrap();
    assert!(response == expected, "fresh descriptor's disjoint response");
}

#[test]
fn selected_archives_are_inspected_by_pinned_foreground_cli_without_publication() {
    for (profile, restore, archive_id, body, ids) in [
        (
            Profile::Mainnet,
            "mainnet-autonomous-none",
            "mainnet-970893",
            include_str!("../fixtures/mainnet-970893.block.hex"),
            &["mainnet-970893-empty"][..],
        ),
        (
            Profile::Chipnet,
            "chipnet-autonomous-none",
            "chipnet-B",
            include_str!("../fixtures/chipnet-325629-b.block.hex"),
            &["chipnet-B-receive-zero", "chipnet-B-receive-one-empty"][..],
        ),
    ] {
        let root = Temporary::new();
        let state = root.0.join("state");
        let recovery = cases::state_cases()
            .into_iter()
            .find(|row| row.id == restore)
            .unwrap();
        assert!(!recovery.discovery);
        let phrase = cases::new_phrase(false);
        assert!(
            Wallet::recover(
                &state,
                profile,
                &recovery.package,
                &recovery.recovery_phrase,
                &phrase
            )
            .unwrap()
            .is_locked()
        );
        admit_selected(&state, profile);
        let peer = TcpListener::bind("127.0.0.1:0").unwrap();
        peer.set_nonblocking(true).unwrap();
        let fixture = Fixture {
            directory: state,
            profile,
            peer,
        };
        let store = Store {
            state: &fixture.directory,
            profile,
            peer: fixture.peer.try_clone().unwrap(),
        };
        let archive = Archive::new(archive_id, body);
        let server = fixture.start_connected();
        let pins = unlock(&store, &phrase, &recovery);
        let before = retained_bytes(store.state);

        // The CLI consumes typed public DATA. A separate raw call sees the exact
        // length and payload from the same foreground endpoint over the real peer.
        let row = case(ids[0]);
        let mut raw = pinned_socket(&store, pins);
        let request = framed(row, "request");
        raw.write_all(&request).unwrap();
        archive.reply(&store.peer, &archive.response);
        let expected = framed(row, "response");
        let mut response = vec![0; expected.len()];
        raw.read_exact(&mut response).unwrap();
        assert!(response == expected, "{}: actual wire response", ids[0]);
        drop(raw);
        for id in ids {
            serve_cli(&store, pins, &archive, id);
        }
        assert!(retained_bytes(store.state) == before, "read-only success");

        if profile == Profile::Chipnet {
            peer_refusals(&store, pins, &archive, row);
            disconnected_result_cannot_follow_same_correlation(
                &store,
                pins,
                &archive,
                &request,
                case(ids[1]),
            );
            assert!(
                retained_bytes(store.state) == before,
                "peer refusals and disconnect are read-only"
            );
            let mut raw = pinned_socket(&store, pins);
            raw.write_all(&request).unwrap();
            let mut stalled = archive.getdata(&store.peer);
            control(
                store.owner(Some(pins), "lock", None, None),
                profile,
                wire::ProcessState::Locked,
            );
            assert_retired(&mut raw);
            // EOF here would show that lock waited for acquisition to return.
            stalled
                .set_read_timeout(Some(Duration::from_millis(150)))
                .unwrap();
            assert!(
                matches!(stalled.read(&mut [0; 1]), Err(error)
                    if matches!(error.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock)),
                "lock retired the requester while the acquired peer was still stalled"
            );
            drop(stalled);
        }
        let shutdown_pins = (profile == Profile::Mainnet).then_some(pins);
        control(
            store.owner(shutdown_pins, "shutdown", None, None),
            profile,
            wire::ProcessState::Stopping,
        );
        assert_output(
            server.finish(),
            0,
            b"",
            b"",
            "clean discovery foreground exit",
        );
        assert!(
            retained_bytes(store.state) == before,
            "lock and shutdown preserve sources"
        );

        if profile == Profile::Chipnet {
            let reopened = fixture.start_connected();
            control(
                store.owner(None, "get_owner_status", None, None),
                profile,
                wire::ProcessState::Locked,
            );
            assert_eq!(unlock(&store, &phrase, &recovery), pins);
            serve_cli(&store, pins, &archive, ids[0]);
            control(
                store.owner(Some(pins), "shutdown", None, None),
                profile,
                wire::ProcessState::Stopping,
            );
            assert_output(
                reopened.finish(),
                0,
                b"",
                b"",
                "clean restarted foreground exit",
            );
            assert!(
                retained_bytes(store.state) == before,
                "reopened read-only sources"
            );
        }
        fixture.assert_no_peer_connection();
    }
}

#[test]
fn discovery_cli_grammar_denies_before_endpoint_or_stdin_io() {
    let root = Temporary::new();
    private_file(&root.0.join("owner.bootstrap"), &OWNER);
    let listeners = ["owner.sock", "agent.sock"].map(|name| {
        let path = root.0.join(name);
        let listener = UnixListener::bind(&path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        listener.set_nonblocking(true).unwrap();
        listener
    });
    for id in ["locked-owner", "agent", "owner-width-65"] {
        let row = case(id);
        let mut cmd = cli(row, &root.0, bytes(RECOVERY).try_into().unwrap());
        cmd.env("OLIVINE_INTEGRATION_ID", AGENT_ID)
            .env("OLIVINE_CREDENTIAL_GENERATION", "2")
            .env("OLIVINE_CREDENTIAL_KEY", AGENT_KEY);
        let (reader, mut writer) = io::pipe().unwrap();
        let mut observer = fs::File::from(reader.as_fd().try_clone_to_owned().unwrap());
        let sentinel = b"discovery syntax sentinel";
        writer.write_all(sentinel).unwrap();
        cmd.stdin(Stdio::from(reader));
        capture(row, Process::spawn(cmd).finish(), id);
        drop(writer);
        let mut retained = Vec::new();
        observer.read_to_end(&mut retained).unwrap();
        assert_eq!(retained, sentinel, "{id}: stdin untouched");
        assert!(
            listeners.iter().all(
                |listener| matches!(listener.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock)
            ),
            "{id}: no endpoint connection"
        );
    }
}

#[test]
fn authenticated_integration_wire_discovery_is_unavailable_without_peer_work() {
    let fixture = Fixture::new(Profile::Mainnet);
    let server = fixture.start();
    control(
        fixture.client(true, true, "unlock", None, Some(PASS)),
        fixture.profile,
        wire::ProcessState::Unlocked,
    );
    let before = retained_bytes(&fixture.directory);
    let mut agent = raw_agent(&fixture);
    let success = framed(case("mainnet-970893-empty"), "request");
    let restored_wallet = "505152535455565758595a5b5c5d5e5f";
    let payload = std::str::from_utf8(&success[4..]).unwrap();
    assert!(payload.contains(restored_wallet));
    // Select this authenticated integration's actual wallet and selected point.
    let payload = payload.replacen(restored_wallet, WALLET, 1);
    write_frame(&mut agent, payload.as_bytes());
    let expected = framed(refusal("unavailable"), "response");
    let mut response = vec![0; expected.len()];
    agent.read_exact(&mut response).unwrap();
    assert!(
        response == expected,
        "server role refusal over the agent socket"
    );
    fixture.assert_no_peer_connection();
    assert!(
        retained_bytes(&fixture.directory) == before,
        "role refusal is read-only"
    );
    control(
        fixture.client(true, false, "shutdown", None, None),
        fixture.profile,
        wire::ProcessState::Stopping,
    );
    assert_output(server.finish(), 0, b"", b"", "clean role-test exit");
}

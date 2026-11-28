//! Actual one-shot socket exchange against an independently packed test peer.
//! Integration material is explicit owned data; parent environment is never read.
use super::*;
use crate::{
    hmac::HmacSha256,
    json::{self, Limits},
    local_protocol::conformance::{array, field, text_field},
};
use std::{
    cell::Cell,
    fs,
    io::{Read, Write},
    os::unix::{
        fs::{DirBuilderExt, PermissionsExt},
        net::UnixListener,
    },
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
};
static NEXT: AtomicU64 = AtomicU64::new(0);
struct Root(PathBuf);
impl Root {
    fn empty() -> Self {
        let p = PathBuf::from(format!(
            "/tmp/o-e3c-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
        Self(p)
    }
    fn new() -> Self {
        let root = Self::empty();
        fs::write(
            root.0.join("owner.bootstrap"),
            std::array::from_fn::<_, 32, _>(|i| i as u8),
        )
        .unwrap();
        fs::set_permissions(
            root.0.join("owner.bootstrap"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        root
    }
}
impl Drop for Root {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}
fn request(profile: Profile, method: &str) -> Request {
    let d = json::parse(
        include_bytes!("../../tests/fixtures/runtime-requests-v1.json"),
        Limits::SNAPSHOT,
    )
    .unwrap();
    let id = format!(
        "{}-{method}",
        if profile == Profile::Mainnet { 1 } else { 2 }
    );
    let r = array(field(&d, "rows"))
        .iter()
        .find(|r| text_field(r, "id") == id)
        .unwrap();
    wire::decode_request(text_field(r, "json").as_bytes(), profile).unwrap()
}
fn read_frame(s: &mut UnixStream) -> Vec<u8> {
    let mut len = [0; 4];
    s.read_exact(&mut len).unwrap();
    let n = u32::from_be_bytes(len) as usize;
    assert!((1..=262144).contains(&n));
    let mut b = vec![0; n];
    s.read_exact(&mut b).unwrap();
    b
}
fn write_frame(s: &mut UnixStream, b: &[u8]) {
    s.write_all(&(b.len() as u32).to_be_bytes()).unwrap();
    s.write_all(b).unwrap();
}
fn mac(c: &WireChallenge, p: &[u8; 16], key: &[u8; 32], label: &[u8]) -> [u8; 32] {
    let mut b = b"OLIVINE-LOCAL-AUTH-V1\0".to_vec();
    b.push(if c.role == AuthRole::Owner { 0 } else { 1 });
    b.extend(
        (if c.profile == Profile::Mainnet {
            1u32
        } else {
            2
        })
        .to_le_bytes(),
    );
    b.extend(c.wallet_id);
    b.extend(c.recovery_generation);
    b.extend(p);
    b.extend(c.credential_generation.to_le_bytes());
    b.extend(c.runtime_epoch);
    b.extend(c.client_nonce);
    b.extend(c.server_nonce);
    assert_eq!(b.len(), 179);
    let mut m = HmacSha256::new(key);
    m.update(label);
    m.update(&b);
    m.finalize()
}
fn server(
    listener: UnixListener,
    profile: Profile,
    role: AuthRole,
    locked: bool,
    disruption: &'static str,
) -> thread::JoinHandle<()> {
    authenticated_peer(listener, profile, role, locked, disruption, move |mut s| {
        write_frame(&mut s, b"{\"version\":1,\"type\":\"ready\"}");
        let actual = read_frame(&mut s);
        let method = if role == AuthRole::Owner && locked {
            "get_owner_status"
        } else {
            "list_wallets"
        };
        assert_eq!(
            actual,
            format!("{{\"version\":1,\"id\":\"cli\",\"method\":\"{method}\",\"params\":{{}}}}")
                .as_bytes()
        );
        if role == AuthRole::Owner && locked {
            let network = if profile == Profile::Mainnet { 1 } else { 2 };
            write_frame(&mut s, format!("{{\"version\":1,\"id\":\"cli\",\"result\":{{\"process_state\":\"locked\",\"network\":{network},\"wallet_id\":null,\"recovery_generation\":null}}}}").as_bytes());
            return;
        }
        write_frame(
            &mut s,
            if disruption == "reply-id" {
                b"{\"version\":1,\"id\":\"wrong\",\"result\":{\"wallets\":[]}}"
            } else {
                b"{\"version\":1,\"id\":\"cli\",\"result\":{\"wallets\":[]}}"
            },
        );
    })
}

fn authenticated_peer(
    listener: UnixListener,
    profile: Profile,
    role: AuthRole,
    locked: bool,
    disruption: &'static str,
    after_auth: impl FnOnce(UnixStream) + Send + 'static,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
        let hello = read_frame(&mut s);
        let AuthMessage::Hello(h) = wire::decode_auth(&hello, role).unwrap() else {
            panic!("hello")
        };
        assert_eq!(
            h.principal_id,
            if role == AuthRole::Owner {
                [0; 16]
            } else {
                [0x22; 16]
            }
        );
        assert_eq!(
            h.credential_generation,
            if role == AuthRole::Owner { 1 } else { 7 }
        );
        let key = std::array::from_fn(|i| i as u8);
        let mut c = WireChallenge {
            role,
            profile,
            wallet_id: if locked { [0; 16] } else { [0x10; 16] },
            recovery_generation: if locked { [0; 16] } else { [0x30; 16] },
            credential_generation: h.credential_generation,
            runtime_epoch: [0x40; 32],
            client_nonce: h.client_nonce,
            server_nonce: [0x80; 32],
            server_proof: [0; 32],
        };
        match disruption {
            "wallet" => c.wallet_id = [0x11; 16],
            "network" => {
                c.profile = if profile == Profile::Mainnet {
                    Profile::Chipnet
                } else {
                    Profile::Mainnet
                }
            }
            "echo" => c.client_nonce = [0xaa; 32],
            "generation" => c.credential_generation += 1,
            _ => {}
        }
        c.server_proof = mac(&c, &h.principal_id, &key, b"server\0");
        let message = format!(
            "{{\"version\":1,\"type\":\"challenge\",\"role\":\"{}\",\"network\":{},\"wallet_id\":\"{}\",\"recovery_generation\":\"{}\",\"credential_generation\":\"{}\",\"runtime_epoch\":\"{}\",\"client_nonce\":\"{}\",\"server_nonce\":\"{}\",\"server_proof\":\"{}\"}}",
            if role == AuthRole::Owner {
                "owner"
            } else {
                "integration"
            },
            if c.profile == Profile::Mainnet { 1 } else { 2 },
            hex(&c.wallet_id),
            hex(&c.recovery_generation),
            c.credential_generation,
            hex(&c.runtime_epoch),
            hex(&c.client_nonce),
            hex(&c.server_nonce),
            hex(&c.server_proof)
        );
        write_frame(&mut s, message.as_bytes());
        if matches!(disruption, "wallet" | "network" | "echo" | "generation") {
            let mut b = [0];
            assert_eq!(
                s.read(&mut b).unwrap(),
                0,
                "client must not send authenticate under wrong pinned context"
            );
            return;
        }
        let a = read_frame(&mut s);
        let AuthMessage::Authenticate(proof) = wire::decode_auth(&a, role).unwrap() else {
            panic!("authenticate")
        };
        assert_eq!(proof, mac(&c, &h.principal_id, &key, b"client\0"));
        if disruption == "missing-ready" {
            return;
        }
        after_auth(s);
    })
}
fn listener(root: &Root, role: AuthRole) -> UnixListener {
    let p = root.0.join(if role == AuthRole::Owner {
        "owner.sock"
    } else {
        "agent.sock"
    });
    let l = UnixListener::bind(&p).unwrap();
    fs::set_permissions(p, fs::Permissions::from_mode(0o600)).unwrap();
    l
}
fn integration() -> IntegrationCredentials {
    IntegrationCredentials::from_values(
        Some("22".repeat(16).into()),
        Some("7".into()),
        Some(
            (0u8..32)
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
                .into(),
        ),
    )
    .unwrap()
}

fn bridge_reference() -> json::Value {
    json::parse(
        include_bytes!("../../tests/fixtures/runtime-mcp-stdio-v2.json"),
        Limits::WIRE,
    )
    .unwrap()
}

fn framed_hex(value: &str) -> Vec<u8> {
    let (pairs, remainder) = value.as_bytes().as_chunks::<2>();
    assert!(remainder.is_empty());
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn bridge_request(
    root: &Root,
    profile: Profile,
    payload: &str,
    control: BridgeControl<'_>,
) -> std::result::Result<VerifiedIntegrationReply, BridgeExchangeError> {
    bridge_integration_with(
        ConnectionTarget::Socket(&root.0),
        profile,
        [0x10; 16],
        [0x30; 16],
        || Ok(integration()),
        wire::decode_request(payload.as_bytes(), profile).unwrap(),
        control,
    )
}

#[test]
fn bridge_denied_claim_sends_nothing_and_stop_after_prefix_sends_no_body() {
    let reference = bridge_reference();
    let auth = field(&reference, "auth");
    let local_request = field(auth, "local_request");
    let expected_frame = framed_hex(text_field(local_request, "framed_hex"));
    let expected_prefix: [u8; 4] = expected_frame[..4].try_into().unwrap();
    let ready = framed_hex(text_field(field(auth, "ready"), "framed_hex"));
    let profile = Profile::Mainnet;
    for allow_claim in [false, true] {
        let root = Root::empty();
        let (prefix_seen, prefix_notice) = mpsc::sync_channel(1);
        let ready = ready.clone();
        let peer = authenticated_peer(
            listener(&root, AuthRole::Integration),
            profile,
            AuthRole::Integration,
            false,
            "ok",
            move |mut socket| {
                socket.write_all(&ready).unwrap();
                if allow_claim {
                    let mut prefix = [0; 4];
                    socket.read_exact(&mut prefix).unwrap();
                    assert_eq!(prefix, expected_prefix);
                    prefix_seen.send(()).unwrap();
                }
                assert_eq!(socket.read(&mut [0]).unwrap(), 0);
            },
        );
        let claims = Cell::new(0);
        let result = bridge_request(
            &root,
            profile,
            text_field(local_request, "payload"),
            BridgeControl {
                stopped: &|| {
                    if claims.get() == 0 {
                        return false;
                    }
                    assert!(allow_claim);
                    // The first post-claim probe must follow the prefix write
                    // and precede the first body write, without a timing race.
                    prefix_notice.recv_timeout(Duration::from_secs(5)).unwrap();
                    true
                },
                claim_application: &|| {
                    claims.set(claims.get() + 1);
                    allow_claim
                },
            },
        );
        assert!(matches!(result, Err(BridgeExchangeError::Unavailable)));
        assert_eq!(claims.get(), 1);
        peer.join().unwrap();
    }
}

#[test]
fn bridge_incomplete_ready_never_reaches_application_claim() {
    let reference = bridge_reference();
    let auth = field(&reference, "auth");
    let profile = Profile::Mainnet;
    for partial in array(field(auth, "partial_ready_framed_hex")) {
        let json::Value::String(partial) = partial else {
            panic!("partial Ready frame hex");
        };
        let ready = framed_hex(partial);
        let root = Root::empty();
        let peer = authenticated_peer(
            listener(&root, AuthRole::Integration),
            profile,
            AuthRole::Integration,
            false,
            "ok",
            move |mut socket| socket.write_all(&ready).unwrap(),
        );
        let result = bridge_request(
            &root,
            profile,
            text_field(field(auth, "local_request"), "payload"),
            BridgeControl {
                stopped: &|| false,
                claim_application: &|| panic!("incomplete Ready reached application claim"),
            },
        );
        assert!(matches!(result, Err(BridgeExchangeError::Unavailable)));
        peer.join().unwrap();
    }
}

#[test]
fn bridge_classifies_only_complete_bad_authenticated_replies_as_invalid() {
    use BridgeExchangeError::{InvalidReply, Unavailable};

    let reference = bridge_reference();
    let auth = field(&reference, "auth");
    let local_request = field(auth, "local_request");
    let ready = framed_hex(text_field(field(auth, "ready"), "framed_hex"));
    let expected_request = framed_hex(text_field(local_request, "framed_hex"));
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        for (reply_hex, expected_error) in [
            (text_field(field(auth, "local_reply"), "framed_hex"), None),
            (
                text_field(field(auth, "wrong_correlation"), "framed_hex"),
                Some(InvalidReply),
            ),
            (
                text_field(auth, "complete_malformed_reply_framed_hex"),
                Some(InvalidReply),
            ),
            (
                text_field(auth, "incomplete_reply_framed_hex"),
                Some(Unavailable),
            ),
        ] {
            let root = Root::empty();
            let ready = ready.clone();
            let expected_request = expected_request.clone();
            let reply = framed_hex(reply_hex);
            let peer = authenticated_peer(
                listener(&root, AuthRole::Integration),
                profile,
                AuthRole::Integration,
                false,
                "ok",
                move |mut socket| {
                    socket.write_all(&ready).unwrap();
                    let mut request = vec![0; expected_request.len()];
                    socket.read_exact(&mut request).unwrap();
                    assert_eq!(request, expected_request);
                    socket.write_all(&reply).unwrap();
                },
            );
            let result = bridge_request(
                &root,
                profile,
                text_field(local_request, "payload"),
                BridgeControl {
                    stopped: &|| false,
                    claim_application: &|| true,
                },
            );
            if let Some(error) = expected_error {
                assert!(matches!(result, Err(actual) if actual == error));
            } else {
                assert_eq!(
                    result.unwrap().into_reply().into_public_json().unwrap(),
                    b"{\"ok\":true,\"data\":{\"wallets\":[]}}",
                );
            }
            peer.join().unwrap();
        }
    }
}

#[test]
fn real_pinned_one_shot_exchange_both_profiles_and_all_three_role_contexts() {
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        for (role, locked) in [
            (AuthRole::Owner, true),
            (AuthRole::Owner, false),
            (AuthRole::Integration, false),
        ] {
            let root = Root::new();
            let l = listener(&root, role);
            let peer = server(l, profile, role, locked, "ok");
            let reply = if role == AuthRole::Owner {
                owner_request(
                    &root.0,
                    profile,
                    if locked {
                        OwnerContext::Locked
                    } else {
                        OwnerContext::Unlocked {
                            wallet_id: [0x10; 16],
                            recovery_generation: [0x30; 16],
                        }
                    },
                    request(
                        profile,
                        if locked {
                            "get_owner_status"
                        } else {
                            "list_wallets"
                        },
                    ),
                )
            } else {
                integration_with(
                    &root.0,
                    profile,
                    [0x10; 16],
                    [0x30; 16],
                    integration(),
                    request(profile, "list_wallets"),
                )
            };
            let reply = reply.unwrap();
            let expected = if role == AuthRole::Owner && locked {
                format!("{{\"ok\":true,\"data\":{{\"process_state\":\"locked\",\"network\":{},\"wallet_id\":null,\"recovery_generation\":null}}}}", if profile == Profile::Mainnet {1} else {2}).into_bytes()
            } else {
                b"{\"ok\":true,\"data\":{\"wallets\":[]}}".to_vec()
            };
            assert_eq!(reply.into_public_json().unwrap(), expected);
            peer.join().unwrap();
            assert!(!root.0.join("wallet.oliv").exists());
            assert!(!root.0.join("wallet.lock").exists());
        }
    }
}
#[test]
fn valid_server_mac_wrong_context_and_incomplete_exchange_never_return_data() {
    for disruption in [
        "wallet",
        "network",
        "echo",
        "generation",
        "missing-ready",
        "reply-id",
    ] {
        let root = Root::new();
        let peer = server(
            listener(&root, AuthRole::Integration),
            Profile::Mainnet,
            AuthRole::Integration,
            false,
            disruption,
        );
        let result = integration_with(
            &root.0,
            Profile::Mainnet,
            [0x10; 16],
            [0x30; 16],
            integration(),
            request(Profile::Mainnet, "list_wallets"),
        );
        assert!(result.is_err(), "{disruption}");
        peer.join().unwrap();
    }
}
#[test]
fn endpoint_type_mode_and_missing_keys_refuse_before_connect() {
    for mode in [0o644, 0o666] {
        let root = Root::new();
        let l = listener(&root, AuthRole::Owner);
        l.set_nonblocking(true).unwrap();
        fs::set_permissions(root.0.join("owner.sock"), fs::Permissions::from_mode(mode)).unwrap();
        assert!(
            owner_request(
                &root.0,
                Profile::Mainnet,
                OwnerContext::Locked,
                request(Profile::Mainnet, "get_owner_status")
            )
            .is_err()
        );
        assert!(matches!(l.accept(),Err(e)if e.kind()==std::io::ErrorKind::WouldBlock));
    }
    let root = Root::new();
    let l = listener(&root, AuthRole::Owner);
    l.set_nonblocking(true).unwrap();
    fs::remove_file(root.0.join("owner.bootstrap")).unwrap();
    assert!(
        owner_request(
            &root.0,
            Profile::Mainnet,
            OwnerContext::Locked,
            request(Profile::Mainnet, "get_owner_status")
        )
        .is_err()
    );
    assert!(matches!(l.accept(),Err(e)if e.kind()==std::io::ErrorKind::WouldBlock));
    assert!(!root.0.join("owner.bootstrap").exists());
}

#[path = "inspection_conformance.rs"]
mod inspection;

//! Closed native argv and the existing formatter's one-result delivery boundary.
use super::*;
use std::os::unix::ffi::OsStringExt;
#[path = "../../tests/runtime_cli/inspect_cases.rs"]
#[allow(
    dead_code,
    reason = "Library parity and executable tests check the shared HELP selectors."
)]
pub(super) mod cases;

#[test]
fn inspection_native_argv_is_closed_and_preserves_nonempty_opaque_paths() {
    assert_eq!(HELP.as_bytes(), cases::mcp_help(cases::HELP));
    assert_eq!(
        include_bytes!("../../tests/fixtures/runtime-endpoint-recovery-help-v1.txt").len(),
        1604
    );
    assert_eq!(USAGE.as_bytes(), cases::USAGE);
    assert_eq!(USAGE.len(), 56);
    assert_eq!(UNAVAILABLE.len(), 89);
    let mut counts = [0; 3];
    for case in cases::cases() {
        let mut args = case.arguments.into_iter();
        assert_eq!(args.next().unwrap(), b"runtime");
        let parsed = parse(args.map(OsString::from_vec));
        match case.parse_expected {
            "inspect-owner" => {
                let Action::InspectOwner { profile, directory } = parsed.unwrap() else {
                    panic!("{}: fixed inspection", case.id)
                };
                let typed = case.typed.unwrap();
                assert_eq!(
                    profile,
                    if typed.profile == "mainnet" {
                        Profile::Mainnet
                    } else {
                        Profile::Chipnet
                    }
                );
                assert_eq!(
                    directory.as_os_str().as_encoded_bytes(),
                    typed.state_dir,
                    "{}",
                    case.id
                );
                counts[0] += 1;
            }
            "help" => {
                assert!(matches!(parsed, Ok(Action::Help)));
                counts[1] += 1;
            }
            "usage2" => {
                assert!(parsed.is_err(), "{}", case.id);
                counts[2] += 1;
            }
            _ => panic!("closed inspection outcome"),
        }
    }
    assert_eq!(counts, [5, 2, 37]);
    assert!(!agent_method("inspect-owner"));
}

struct PrefixFailure {
    accepted: Vec<u8>,
    limit: usize,
    failed: bool,
    after_failure: usize,
}
impl Write for PrefixFailure {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.failed {
            self.after_failure += 1;
            self.accepted.extend(bytes);
            return Ok(bytes.len());
        }
        let n = bytes.len().min(self.limit - self.accepted.len());
        if n == 0 {
            self.failed = true;
            return Err(io::Error::other("owned output refusal"));
        }
        self.accepted.extend(&bytes[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
#[test]
fn inspection_status_stdout_failure_keeps_only_each_accepted_prefix_without_secondary_result() {
    let wire = b"{\"version\":1,\"id\":\"inspect-owner\",\"result\":{\"process_state\":\"locked\",\"network\":1,\"wallet_id\":null,\"recovery_generation\":null}}";
    let expected = b"{\"ok\":true,\"data\":{\"process_state\":\"locked\",\"network\":1,\"wallet_id\":null,\"recovery_generation\":null}}\n";
    for limit in 0..=expected.len() {
        let mut output = PrefixFailure {
            accepted: Vec::new(),
            limit,
            failed: false,
            after_failure: 0,
        };
        let reply = wire::decode_reply(wire).unwrap();
        let code = client_with(&mut output, Ok(reply));
        assert_eq!(
            code,
            if limit == expected.len() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        );
        assert_eq!(output.accepted, &expected[..limit]);
        assert_eq!(
            output.after_failure, 0,
            "no second result after output error"
        );
    }
    let mut output = Vec::new();
    assert_eq!(
        client_with(&mut output, Err(local_client::ClientError)),
        ExitCode::FAILURE
    );
    assert_eq!(output, UNAVAILABLE);
}

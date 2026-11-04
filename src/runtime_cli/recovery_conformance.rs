//! Deferred creator parsing and the exact new HELP compatibility edge.
use super::*;
use std::os::unix::ffi::OsStringExt;
#[path = "../../tests/runtime_cli/recover_cases.rs"]
#[allow(
    dead_code,
    reason = "Shared carrier fields are checked by library parity and executable tests in separate crates."
)]
pub(super) mod cases;

pub(super) fn passphrase_help(prior: &[u8]) -> Vec<u8> {
    assert_eq!(
        prior,
        include_bytes!("../../tests/fixtures/runtime-owner-passphrase-help-v1.txt")
    );
    cases::HELP.to_vec()
}

#[test]
fn recovery_native_argv_is_closed_and_defers_both_inputs_and_creation() {
    assert_eq!(cases::HELP.len(), 1104);
    for (data, hash) in [
        (
            cases::HELP,
            "16e3141ee4282f1af6f464f80eb0ff0f3145781d48cf9b11d0db8203327fd911",
        ),
        (
            cases::QUALIFICATIONS.as_bytes(),
            "fd47601130210fee97f11e4e878e1f1ed8cb297244987a00178e38859289dfdc",
        ),
        (
            include_bytes!("../../tests/fixtures/runtime-recover-contract-v1.json").as_slice(),
            "b50e0b5ca51269fea25dacb40eda5ae05def46f4096a90b2ee816567849ef94b",
        ),
    ] {
        assert_eq!(olivine::hash::sha256(data).as_slice(), cases::bytes(hash));
    }
    let mut counts = [0; 3];
    for case in cases::cases() {
        let mut arguments = case.arguments.into_iter();
        assert_eq!(arguments.next().unwrap(), b"runtime");
        let parsed = parse(arguments.map(OsString::from_vec));
        match case.parse_expected {
            "recover" => {
                let Action::Recover {
                    profile,
                    directory,
                    package,
                } = parsed.unwrap()
                else {
                    panic!("{}: recovery creator", case.id)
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
                assert_eq!(
                    package.as_os_str().as_encoded_bytes(),
                    typed.package,
                    "{}",
                    case.id
                );
                assert!(case.output.is_none());
                counts[0] += 1;
            }
            "help" => {
                assert!(matches!(parsed, Ok(Action::Help)));
                let arguments = [b"runtime".to_vec(), b"recover".to_vec(), b"--help".to_vec()];
                assert_eq!(
                    HELP.as_bytes(),
                    super::inspection_conformance::cases::recover_help(
                        &case.id,
                        &arguments,
                        cases::HELP
                    )
                );
                counts[1] += 1;
            }
            "usage2" => {
                assert!(parsed.is_err(), "{}", case.id);
                counts[2] += 1;
            }
            _ => panic!("closed frozen outcome"),
        }
    }
    assert_eq!(counts, [5, 1, 40]);
    let old = include_str!("../../tests/fixtures/runtime-owner-passphrase-help-v1.txt");
    let anchor = "  olivine runtime initialize --profile PROFILE --state-dir DIR\n";
    let inserted =
        "  olivine runtime recover --profile PROFILE --state-dir NEW_DIR --recovery-package PATH\n";
    let appended = "Recover requires a new state directory and FIFO stdin with two raw 16..1024-byte phrases: u16LE recovery length/bytes, u16LE new length/bytes, then EOF.\n";
    assert_eq!(old.matches(anchor).count(), 1);
    assert_eq!(
        std::str::from_utf8(cases::HELP).unwrap(),
        old.replacen(anchor, &(anchor.to_owned() + inserted), 1) + appended
    );
}

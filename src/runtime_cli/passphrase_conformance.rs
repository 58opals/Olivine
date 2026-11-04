//! Closed deferred phrase admission and exact successor HELP, without IO.
use super::*;
use std::os::unix::ffi::OsStringExt;
#[path = "../../tests/runtime_cli/passphrase_cases.rs"]
mod cases;
const CURRENT: &[u8] = include_bytes!("../../tests/fixtures/runtime-owner-passphrase-help-v1.txt");
const QUALIFICATIONS: &str = include_str!(
    "../../tests/fixtures/runtime-owner-passphrase-help-current-qualifications-v1.tsv"
);

pub(super) fn current_help(corpus: &str, historical: &[&str], prior: &[u8]) -> Vec<u8> {
    super::export_conformance::cases::legacy_help(
        corpus,
        historical,
        prior,
        QUALIFICATIONS,
        CURRENT,
        "tests/fixtures/runtime-owner-export-help-current-qualifications-v1.tsv",
    )
}
pub(super) fn initialize_help(historical: &[&str], prior: &[u8]) -> Vec<u8> {
    assert_eq!(historical.len(), 7);
    assert_eq!(&historical[..3], &["initialize-help", "help", "help-no-io"]);
    assert_eq!(
        historical[3],
        "72756e74696d651f696e697469616c697a651f2d2d68656c70"
    );
    assert_eq!(
        super::conformance::bytes(historical[4]),
        include_bytes!("../../tests/fixtures/runtime-cli-initialize-help-v1.txt")
    );
    assert_eq!((historical[5], historical[6]), ("", "0"));
    assert_eq!(
        prior,
        include_bytes!("../../tests/fixtures/runtime-owner-export-help-v1.txt")
    );
    CURRENT.to_vec()
}

#[test]
fn passphrase_rotation_argv_defers_raw_input_and_keeps_pinned_owner_scope() {
    for (data, hash) in [
        (
            CURRENT,
            "651b961a05c1467958b9131d67e1de54c5e3568f7640c70d0cb6724074e085cc",
        ),
        (
            QUALIFICATIONS.as_bytes(),
            "74e3980241a3f6ab00c32c643e7f36a22582973fbd435723b43fde61fb682274",
        ),
    ] {
        assert_eq!(
            olivine::hash::sha256(data).as_slice(),
            super::conformance::bytes(hash)
        );
    }
    assert_eq!(
        super::recovery_conformance::cases::HELP,
        super::recovery_conformance::passphrase_help(CURRENT)
    );
    let rows = cases::cases();
    assert_eq!(rows.len(), 36);
    let mut accepted = 0;
    for case in rows {
        let mut args = case.arguments.into_iter();
        assert_eq!(args.next().unwrap(), b"runtime");
        let result = parse(args.map(OsString::from_vec));
        let Some(expected) = case.expected else {
            assert!(result.is_err(), "{}", case.id);
            continue;
        };
        let Action::Owner {
            profile,
            directory,
            context,
            body: OwnerBody::RotatePassphrase,
        } = result.unwrap()
        else {
            panic!("{}: deferred owner rotation", case.id)
        };
        assert_eq!(
            directory.as_os_str().as_encoded_bytes(),
            expected.directory,
            "{}",
            case.id
        );
        assert_eq!(
            profile,
            if expected.profile == "mainnet" {
                Profile::Mainnet
            } else {
                Profile::Chipnet
            }
        );
        assert_eq!(
            context,
            OwnerContext::Unlocked {
                wallet_id: super::conformance::bytes(cases::WALLET).try_into().unwrap(),
                recovery_generation: super::conformance::bytes(cases::GENERATION)
                    .try_into()
                    .unwrap(),
            }
        );
        accepted += 1;
    }
    assert_eq!(accepted, 5);
    assert!(!agent_method("rotate_passphrase"));
}

//! Frozen export argv admission and narrow HELP successors; parsing has no IO.
use super::*;
use std::os::unix::ffi::OsStringExt;

#[path = "../../tests/runtime_cli/export_cases.rs"]
pub(super) mod cases;
const CURRENT: &[u8] = include_bytes!("../../tests/fixtures/runtime-owner-export-help-v1.txt");
const QUALIFICATIONS: &str =
    include_str!("../../tests/fixtures/runtime-owner-export-help-current-qualifications-v1.tsv");

fn references() {
    for (data, hash) in [
        (
            CURRENT,
            "26cf9f58c84f19b9b83cf919d76060fac8505f8a812a4ff720315941aa3dc630",
        ),
        (
            QUALIFICATIONS.as_bytes(),
            "992f44b7b6395abbf3ca34a5da077d292d5d8dd00454fd35314bad63fa54d73b",
        ),
        (
            include_bytes!("../../tests/fixtures/runtime-owner-export-contract-v1.json").as_slice(),
            "fab44ceda051d4888b2d785da4f481d169e8a893fb41ca7d5f5fcd037bffd4a3",
        ),
        (
            include_bytes!("../../tests/fixtures/runtime-owner-export-argv-v1.json").as_slice(),
            "65b0eccd8fbca0b25e82bb3bc004a3851e25e5085f5fc532e994e976dac76090",
        ),
        (
            include_bytes!("../../tests/fixtures/runtime-owner-export-roles-v1.json").as_slice(),
            "72299f21eef1de73ed1e9ee6efdcb10e08649682f7e7a0023175df18506171d9",
        ),
    ] {
        assert_eq!(
            olivine::hash::sha256(data).as_slice(),
            super::conformance::bytes(hash)
        );
    }
    assert_eq!(CURRENT.len(), 844);
}

pub(super) fn current_help(corpus: &str, historical: &[&str], prior: &[u8]) -> Vec<u8> {
    references();
    let exported = cases::legacy_help(
        corpus,
        historical,
        prior,
        QUALIFICATIONS,
        CURRENT,
        "tests/fixtures/runtime-cli-initialize-help-current-qualifications-v1.tsv",
    );
    let rotated = super::passphrase_conformance::current_help(corpus, historical, &exported);
    let recovered = super::recovery_conformance::cases::current_help(corpus, historical, &rotated);
    super::inspection_conformance::cases::current_help(corpus, historical, &recovered)
}
pub(super) fn initialize_help(historical: &[&str]) -> Vec<u8> {
    references();
    let exported = cases::initialize_help(
        historical,
        include_bytes!("../../tests/fixtures/runtime-cli-initialize-help-v1.txt"),
        CURRENT,
    );
    let rotated = super::passphrase_conformance::initialize_help(historical, &exported);
    let recovered = super::recovery_conformance::cases::initialize_help(historical, &rotated);
    super::inspection_conformance::cases::initialize_help(historical, &recovered)
}

#[test]
fn exact_export_native_argv_parse_to_deferred_public_body_before_protected_input() {
    references();
    let cases = cases::cases();
    assert_eq!(cases.len(), 52);
    let mut accepted = 0;
    for case in cases {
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
            body,
        } = result.unwrap()
        else {
            panic!("typed owner")
        };
        let OwnerBody::Export { filename } = body else {
            panic!("deferred export")
        };
        assert_eq!(filename, expected.filename, "{}", case.id);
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
    assert_eq!(accepted, 6);
    assert!(!agent_method("export_recovery"));
}

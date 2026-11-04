//! Protected startup against an explicitly conditional post-validation graph.
//! This is not winning-fork PoW, mined-inclusion or network qualification.
use super::*;
use crate::{
    custody::{Header, Key, Kind},
    json::{self, Limits, Value},
    wallet::{Wallet, payments::conformance as pc},
};
use std::{fs, path::Path};

fn field<'a>(value: &'a Value, key: &str) -> &'a Value {
    let Value::Object(rows) = value else {
        panic!("object")
    };
    &rows.iter().find(|(name, _)| name == key).unwrap().1
}
fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    let Value::String(value) = field(value, key) else {
        panic!("string")
    };
    value
}
fn cases(value: &Value) -> &[Value] {
    let Value::Array(rows) = field(value, "cases") else {
        panic!("cases")
    };
    rows
}
fn fixture(path: &str) -> Vec<u8> {
    fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join(path)).unwrap()
}
fn data(path: &str) -> Value {
    json::parse(&fixture(path), Limits::SNAPSHOT).unwrap()
}

#[test]
fn confirmation_known_conditional_fork_normalizes_and_restores_in_one_unlock_publication() {
    let answers = data("tests/fixtures/confirmation-states-v1.json");
    let branches = data("tests/fixtures/confirmation-conditional-branches-v1.json");
    let key = Key::derive(pc::PASS, &std::array::from_fn(|i| i as u8)).unwrap();
    for profile in [Profile::Mainnet, Profile::Chipnet] {
        let network = Value::Number(
            if profile == Profile::Mainnet {
                "1"
            } else {
                "2"
            }
            .into(),
        );
        let branch = cases(&branches)
            .iter()
            .find(|row| field(row, "network") == &network)
            .unwrap();
        for phase in ["admitted", "handedoff"] {
            let (scratch, store) = pc::directory(profile, false);
            let mut chain = store.chain().clone();
            let header: [u8; 80] = pc::bytes(text(branch, "header_hex")).try_into().unwrap();
            let hash: Hash = pc::bytes(text(field(branch, "competing_selected_tip"), "hash"))
                .try_into()
                .unwrap();
            assert_eq!(sha256d(&header), hash);
            // Production validation does not accept this synthetic header.
            let mut checked = chain.clone();
            assert!(checked.replay_batch(&[header]).is_err());
            assert_eq!(checked, chain);
            let parent_hash: Hash = pc::bytes(text(field(branch, "common_ancestor"), "hash"))
                .try_into()
                .unwrap();
            let parent = chain.indices[&parent_hash];
            let mut one = [0; 32];
            one[0] = 1;
            let work = chain
                .selected_tip()
                .work
                .checked_add(Work::from_le_bytes(one))
                .unwrap();
            let height = chain.nodes[parent].tip.height + 1;
            let validator = chain.nodes[parent].validator.clone();
            // The graph-core premise supplies a selected competing node. It
            // asserts neither contextual target validity nor real chainwork.
            chain.insert_validated(Node {
                header,
                tip: Tip { height, hash, work },
                parent: Some(parent),
                validator,
            });
            assert_eq!(chain.selected_tip().hash, hash);

            let prefix = pc::name(profile);
            let before_id = format!("{prefix}-confirmed-pending-{phase}");
            let after_id = format!("{prefix}-startup-lost-pending-{phase}");
            let before = cases(&answers)
                .iter()
                .find(|row| text(row, "id") == before_id)
                .unwrap();
            let after = cases(&answers)
                .iter()
                .find(|row| text(row, "id") == after_id)
                .unwrap();
            let plaintext = fixture(text(before, "snapshot_path"));
            let sequence = text(before, "sequence").parse().unwrap();
            let envelope_header = Header {
                profile,
                wallet_id: std::array::from_fn(|i| 16 + i as u8),
                recovery_generation: std::array::from_fn(|i| 48 + i as u8),
                salt: std::array::from_fn(|i| i as u8),
                nonce: [0xd7; 24],
                sequence,
                kind: Kind::Snapshot,
                plaintext_schema: 3,
            };
            fs::write(
                scratch.0.join("w/wallet.oliv"),
                key.seal(&envelope_header, &plaintext).unwrap(),
            )
            .unwrap();
            let mut wallet = Wallet::open(&scratch.0.join("w"), profile).unwrap();
            wallet
                .runtime_unlock(pc::PASS, Some(&chain), &mut pc::FixedEntropy::new())
                .unwrap();
            let (published, actual) = pc::disk(&scratch, profile);
            assert_eq!(published.sequence, sequence + 1);
            assert_eq!(published.sequence.to_string(), text(after, "sequence"));
            assert_eq!(actual, fixture(text(after, "snapshot_path")), "{after_id}");
            wallet.lock();
            // A repeat with the same known view cannot append or re-normalize.
            let retained = fs::read(scratch.0.join("w/wallet.oliv")).unwrap();
            wallet
                .runtime_unlock(pc::PASS, Some(&chain), &mut pc::FixedEntropy::new())
                .unwrap();
            assert_eq!(fs::read(scratch.0.join("w/wallet.oliv")).unwrap(), retained);
        }
    }
}

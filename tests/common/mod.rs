// Fixed mined mainnet headers keep successful peer scripts valid without a
// production validation bypass. Wire and snapshot encoders remain independent;
// dynamic peer checksums share only the hashing implementation. Fixed hashes,
// wire messages and snapshots provide independent byte-for-byte oracles.
#[path = "../../src/hash.rs"]
mod hash;
pub use hash::sha256d;

pub const CHECKPOINT_HEIGHT: u32 = 970892;
pub const CHECKPOINT_TEXT: &str =
    "000000000000000000e76270e57f4ebbd2b282db46a1695984935126c0a68cd8";
pub const CHECKPOINT: [u8; 32] = [
    0xd8, 0x8c, 0xa6, 0xc0, 0x26, 0x51, 0x93, 0x84, 0x59, 0x69, 0xa1, 0x46, 0xdb, 0x82, 0xb2, 0xd2,
    0xbb, 0x4e, 0x7f, 0xe5, 0x70, 0x62, 0xe7, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

// Displayed hashes independently checked with Python hashlib; see fixtures/README.md.
const HEADER_HASHES: [&str; 8] = [
    "0000000000000000002d7e2e530101deda516d7e0d85e0c3df7e28dac7b858ca",
    "000000000000000000cfe33403b6ce3e123c990a96b40831c174c6cbeb8098fb",
    "0000000000000000022696aac063a0a9ff89c741019af787033c437bfedc7f00",
    "000000000000000001029c54bca58063da30f599e06b4dfe260e0955adbe1189",
    "000000000000000001a232cc6b867c408c577bb9d5f30d328ea0fcde6144f957",
    "0000000000000000006259fb6a3466e3636164c3de9f3dab55e175afc487ae8e",
    "00000000000000000056107cee3995c1cf933b19634d7abe52d0c341924dbc52",
    "000000000000000001404b6e41143ed15e699ac14cf46225898e43071ff544c2",
];

pub fn fixture_bytes(text: &str) -> Vec<u8> {
    let text: String = text.split_whitespace().collect();
    assert!(text.len().is_multiple_of(2));
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
        .collect()
}

pub fn header(index: usize) -> [u8; 80] {
    let line = include_str!("../fixtures/mainnet-970893-970900.hex")
        .lines()
        .nth(index)
        .expect("fixture header index");
    let bytes: [u8; 80] = fixture_bytes(line).try_into().unwrap();
    let mut expected_hash = fixture_bytes(HEADER_HASHES[index]);
    expected_hash.reverse();
    assert_eq!(sha256d(&bytes).as_slice(), expected_hash);
    bytes
}

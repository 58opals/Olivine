// Fixed mined mainnet headers keep successful peer scripts valid without a
// production validation bypass. Wire and snapshot encoders remain independent.
pub const CHECKPOINT_HEIGHT: u32 = 970892;
pub const CHECKPOINT_TEXT: &str =
    "000000000000000000e76270e57f4ebbd2b282db46a1695984935126c0a68cd8";
pub const CHECKPOINT: [u8; 32] = [
    0xd8, 0x8c, 0xa6, 0xc0, 0x26, 0x51, 0x93, 0x84, 0x59, 0x69, 0xa1, 0x46, 0xdb, 0x82, 0xb2, 0xd2,
    0xbb, 0x4e, 0x7f, 0xe5, 0x70, 0x62, 0xe7, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

pub fn header(index: usize) -> [u8; 80] {
    let line = include_str!("../fixtures/mainnet-970893-970900.hex")
        .lines()
        .nth(index)
        .expect("fixture header index");
    assert_eq!(line.len(), 160);
    let mut bytes = [0; 80];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&line[index * 2..index * 2 + 2], 16).unwrap();
    }
    bytes
}

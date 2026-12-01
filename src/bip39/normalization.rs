//! NFKD uses recursive Unicode decomposition and stable canonical ordering.

use std::hint::black_box;

// UnicodeData.txt 18.0.0, https://www.unicode.org/Public/18.0.0/ucd/UnicodeData.txt
// Source SHA-256 0736451de439ae7baf1425136617da495e09ee5afbe6e394374db7009ea08950.
// Table SHA-256 b9283007bbec9dbe33c359899eeef94e1e8e9d0ee81f75ae8ed62d5a51aff8e1.
// The table stores the nonzero combining classes and nonempty decomposition
// mappings from zero-based fields 3 and 5. All integers are little-endian. Two u16 row counts
// precede the sorted (u32 scalar, u8 class) and (u32 scalar, u16 offset, u8 count)
// tables. Offsets count u32 scalars in the following decomposition pool.
// See THIRD_PARTY_NOTICES.md for the data's copyright and license.
const DATA: &[u8] = include_bytes!("nfkd-18.0.0.bin");
const CLASS_START: usize = 4;
const DECOMPOSITION_START: usize =
    CLASS_START + u16::from_le_bytes([DATA[0], DATA[1]]) as usize * 5;
const POOL_START: usize = DECOMPOSITION_START + u16::from_le_bytes([DATA[2], DATA[3]]) as usize * 7;

fn lookup<const N: usize>(table: &[u8], scalar: char) -> Option<&[u8; N]> {
    let (rows, _) = table.as_chunks::<N>();
    let index = rows
        .binary_search_by_key(&(scalar as u32), |row| {
            u32::from_le_bytes(row[..4].try_into().expect("Unicode row scalar"))
        })
        .ok()?;
    Some(&rows[index])
}

fn decomposition(scalar: char, emit: &mut impl FnMut(char)) {
    // Unicode Standard §3.12 decomposes Hangul syllables algorithmically.
    const SYLLABLE: u32 = 0xac00;
    const LEAD: u32 = 0x1100;
    const VOWEL: u32 = 0x1161;
    const TAIL: u32 = 0x11a7;
    const TAIL_COUNT: u32 = 28;
    const GROUP: u32 = 21 * TAIL_COUNT;

    let code = scalar as u32;
    if (SYLLABLE..SYLLABLE + 19 * GROUP).contains(&code) {
        let index = code - SYLLABLE;
        emit(char::from_u32(LEAD + index / GROUP).expect("Hangul lead jamo"));
        emit(char::from_u32(VOWEL + index % GROUP / TAIL_COUNT).expect("Hangul vowel jamo"));
        let tail = index % TAIL_COUNT;
        if tail != 0 {
            emit(char::from_u32(TAIL + tail).expect("Hangul tail jamo"));
        }
    } else if let Some(row) = lookup::<7>(&DATA[DECOMPOSITION_START..POOL_START], scalar) {
        let start = POOL_START + usize::from(u16::from_le_bytes([row[4], row[5]])) * 4;
        let end = start + usize::from(row[6]) * 4;
        for &component in DATA[start..end].as_chunks::<4>().0 {
            let value =
                char::from_u32(u32::from_le_bytes(component)).expect("Unicode decomposition");
            decomposition(value, emit);
        }
    } else {
        emit(scalar);
    }
}

#[derive(Default)]
struct Marks(Vec<(char, u8)>);

impl Marks {
    fn insert(&mut self, scalar: char, class: u8) {
        if self.0.len() == self.0.capacity() {
            // Clear the old allocation before relinquishing it on growth.
            let mut larger = Vec::with_capacity(self.0.capacity().saturating_mul(2).max(8));
            larger.extend_from_slice(&self.0);
            self.clear();
            self.0 = larger;
        }
        let index = self.0.partition_point(|&(_, previous)| previous <= class);
        self.0.insert(index, (scalar, class));
    }

    fn emit(&mut self, emit: &mut impl FnMut(char)) {
        for &(scalar, _) in &self.0 {
            emit(scalar);
        }
        self.clear();
    }

    fn clear(&mut self) {
        self.0.fill(('\0', 0));
        black_box(&self.0);
        self.0.clear();
    }
}

impl Drop for Marks {
    fn drop(&mut self) {
        self.clear();
    }
}

pub(super) fn for_each_nfkd(input: &str, mut emit: impl FnMut(char)) {
    let mut marks = Marks::default();
    for scalar in input.chars() {
        decomposition(scalar, &mut |value| {
            if let Some(row) = lookup::<5>(&DATA[CLASS_START..DECOMPOSITION_START], value) {
                marks.insert(value, row[4]);
            } else {
                marks.emit(&mut emit);
                emit(value);
            }
        });
    }
    marks.emit(&mut emit);
}

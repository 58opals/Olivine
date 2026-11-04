//! Argon2id version 1.3, following RFC 9106.
//!
//! Lanes are evaluated sequentially within each synchronized slice. This
//! preserves the algorithm without requiring a thread pool. The public bounds
//! include the selected 64-MiB wallet profile and small independent vectors.

use std::{error::Error as StdError, fmt};

use crate::blake2b::{Blake2b, blake2b};

type Block = [u64; 128];

const MAX_MEMORY_KIB: u32 = 65_536;
const MAX_INPUT_LENGTH: usize = 1_048_576;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    pub memory_kib: u32,
    pub iterations: u32,
    pub lanes: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Memory,
    Iterations,
    Lanes,
    InputLength,
    OutputLength,
    Allocation,
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Memory => "Argon2id memory must be 8*lanes through 65536 KiB",
            Self::Iterations => "Argon2id iterations must be 1 through 10",
            Self::Lanes => "Argon2id lanes must be 1 through 4",
            Self::InputLength => {
                "Argon2id inputs exceed their bounds or salt is shorter than 8 bytes"
            }
            Self::OutputLength => "Argon2id output must be 4 through 1024 bytes",
            Self::Allocation => "Argon2id memory allocation failed",
        })
    }
}

impl StdError for Error {}

/// Derive a tag without modifying `output` on parameter/allocation failure.
///
/// Memory is 8*lanes..65536 KiB, iterations 1..10, lanes 1..4, and output
/// length 4..1024 bytes. Each input is at most 1 MiB; salt is at least 8 bytes.
/// The optional secret and associated data may be empty. This primitive's
/// bounds are not permission to vary the wallet's fixed production profile.
pub fn derive(
    password: &[u8],
    salt: &[u8],
    secret: &[u8],
    associated_data: &[u8],
    params: Params,
    output: &mut [u8],
) -> Result<(), Error> {
    if !(1..=4).contains(&params.lanes) {
        return Err(Error::Lanes);
    }
    if !(1..=10).contains(&params.iterations) {
        return Err(Error::Iterations);
    }
    if params.memory_kib < 8 * params.lanes || params.memory_kib > MAX_MEMORY_KIB {
        return Err(Error::Memory);
    }
    if !(4..=1024).contains(&output.len()) {
        return Err(Error::OutputLength);
    }
    if salt.len() < 8
        || [password, salt, secret, associated_data]
            .iter()
            .any(|input| input.len() > MAX_INPUT_LENGTH)
    {
        return Err(Error::InputLength);
    }

    let lanes = params.lanes as usize;
    let segment_length = params.memory_kib as usize / (4 * lanes);
    let lane_length = segment_length * 4;
    let blocks = lanes * lane_length;
    let mut memory = Vec::<Block>::new();
    memory
        .try_reserve_exact(blocks)
        .map_err(|_| Error::Allocation)?;
    memory.resize(blocks, [0; 128]);

    let mut initial = Blake2b::new(64, &[]).expect("fixed BLAKE2b digest length");
    for value in [
        params.lanes,
        output.len() as u32,
        params.memory_kib,
        params.iterations,
        0x13,
        2,
    ] {
        initial.update(&value.to_le_bytes());
    }
    for input in [password, salt, secret, associated_data] {
        initial.update(&(input.len() as u32).to_le_bytes());
        initial.update(input);
    }
    let mut starting_input = [0; 72];
    starting_input[..64].copy_from_slice(&initial.finalize());
    for lane in 0..lanes {
        starting_input[68..].copy_from_slice(&(lane as u32).to_le_bytes());
        for index in 0..2 {
            starting_input[64..68].copy_from_slice(&(index as u32).to_le_bytes());
            let mut bytes = [0; 1024];
            h_prime(&starting_input, &mut bytes);
            memory[lane * lane_length + index] = std::array::from_fn(|word| {
                u64::from_le_bytes(bytes[word * 8..word * 8 + 8].try_into().unwrap())
            });
        }
    }

    for pass in 0..params.iterations as usize {
        for slice in 0..4 {
            for lane in 0..lanes {
                let independent = pass == 0 && slice < 2;
                let mut address_input = [0; 128];
                address_input[..6].copy_from_slice(&[
                    pass as u64,
                    lane as u64,
                    slice as u64,
                    blocks as u64,
                    params.iterations as u64,
                    2,
                ]);
                let mut addresses = [0; 128];
                let start = if pass == 0 && slice == 0 { 2 } else { 0 };
                if independent && start != 0 {
                    next_addresses(&mut address_input, &mut addresses);
                }
                for index in start..segment_length {
                    let position = slice * segment_length + index;
                    let previous_position = if position == 0 {
                        lane_length - 1
                    } else {
                        position - 1
                    };
                    let previous = lane * lane_length + previous_position;
                    let random = if independent {
                        if index.is_multiple_of(128) {
                            next_addresses(&mut address_input, &mut addresses);
                        }
                        addresses[index % 128]
                    } else {
                        memory[previous][0]
                    };
                    let reference_lane = if pass == 0 && slice == 0 {
                        lane
                    } else {
                        (random >> 32) as usize % lanes
                    };
                    let same_lane = reference_lane == lane;
                    let area = if pass == 0 {
                        if slice == 0 {
                            index - 1
                        } else if same_lane {
                            slice * segment_length + index - 1
                        } else {
                            slice * segment_length - usize::from(index == 0)
                        }
                    } else if same_lane {
                        lane_length - segment_length + index - 1
                    } else {
                        lane_length - segment_length - usize::from(index == 0)
                    };
                    let low = random & 0xffff_ffff;
                    let squared = (low * low) >> 32;
                    let relative = area - 1 - ((area as u64 * squared) >> 32) as usize;
                    let first = if pass == 0 || slice == 3 {
                        0
                    } else {
                        (slice + 1) * segment_length
                    };
                    let reference = reference_lane * lane_length + (first + relative) % lane_length;
                    let current = lane * lane_length + position;
                    let mut next = compress(&memory[previous], &memory[reference]);
                    if pass != 0 {
                        for (word, old) in next.iter_mut().zip(&memory[current]) {
                            *word ^= old;
                        }
                    }
                    memory[current] = next;
                }
            }
        }
    }

    let mut final_block = [0; 128];
    for lane in 0..lanes {
        for (word, value) in final_block
            .iter_mut()
            .zip(&memory[(lane + 1) * lane_length - 1])
        {
            *word ^= value;
        }
    }
    let mut final_bytes = [0; 1024];
    for (bytes, word) in final_bytes
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .zip(final_block)
    {
        bytes.copy_from_slice(&word.to_le_bytes());
    }
    h_prime(&final_bytes, output);
    Ok(())
}

fn h_prime(input: &[u8], output: &mut [u8]) {
    let mut initial =
        Blake2b::new(output.len().min(64), &[]).expect("validated BLAKE2b variable digest length");
    initial.update(&(output.len() as u32).to_le_bytes());
    initial.update(input);
    let mut value = initial.finalize();
    if output.len() <= 64 {
        output.copy_from_slice(&value);
        return;
    }
    let rounds = output.len().div_ceil(32) - 2;
    for index in 0..rounds {
        output[index * 32..index * 32 + 32].copy_from_slice(&value[..32]);
        if index + 1 != rounds {
            value = blake2b(&value, 64, &[]).expect("fixed BLAKE2b digest length");
        }
    }
    let offset = rounds * 32;
    let tail =
        blake2b(&value, output.len() - offset, &[]).expect("validated BLAKE2b final digest length");
    output[offset..].copy_from_slice(&tail);
}

fn next_addresses(input: &mut Block, output: &mut Block) {
    input[6] += 1;
    *output = compress(&[0; 128], &compress(&[0; 128], input));
}

fn compress(left: &Block, right: &Block) -> Block {
    let original = std::array::from_fn::<_, 128, _>(|index| left[index] ^ right[index]);
    let mut value = original;
    for row in value.as_chunks_mut::<16>().0 {
        round(row);
    }
    for column in 0..8 {
        let mut words =
            std::array::from_fn(|index| value[(index / 2) * 16 + column * 2 + index % 2]);
        round(&mut words);
        for (index, word) in words.into_iter().enumerate() {
            value[(index / 2) * 16 + column * 2 + index % 2] = word;
        }
    }
    std::array::from_fn(|index| value[index] ^ original[index])
}

fn round(words: &mut [u64; 16]) {
    for indices in [
        [0, 4, 8, 12],
        [1, 5, 9, 13],
        [2, 6, 10, 14],
        [3, 7, 11, 15],
        [0, 5, 10, 15],
        [1, 6, 11, 12],
        [2, 7, 8, 13],
        [3, 4, 9, 14],
    ] {
        let [a, b, c, d] = indices;
        let (mut va, mut vb, mut vc, mut vd) = (words[a], words[b], words[c], words[d]);
        va = add(va, vb);
        vd = (vd ^ va).rotate_right(32);
        vc = add(vc, vd);
        vb = (vb ^ vc).rotate_right(24);
        va = add(va, vb);
        vd = (vd ^ va).rotate_right(16);
        vc = add(vc, vd);
        vb = (vb ^ vc).rotate_right(63);
        (words[a], words[b], words[c], words[d]) = (va, vb, vc, vd);
    }
}

fn add(left: u64, right: u64) -> u64 {
    left.wrapping_add(right).wrapping_add(
        (left & 0xffff_ffff)
            .wrapping_mul(right & 0xffff_ffff)
            .wrapping_mul(2),
    )
}

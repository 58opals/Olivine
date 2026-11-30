use std::{
    fs::{self, File},
    io::{self, BufRead, BufReader, Read},
    path::{Path, PathBuf},
};

use olivine::{
    contextual::{Profile, Validator, checkpoint_context},
    hash::{Sha256, sha256},
};

const HELP: &str = "Usage: olivine verify-headers --profile mainnet|chipnet \
--headers PATH [--context PATH] [--format hex|raw|olivhdr1]

Read-only deterministic contextual replay from the profile's fixed checkpoint.
Omit --context to use the profile's bundled context. An explicit context file
must contain exactly eleven 80-byte headers, oldest first, one hexadecimal
header per line. Descendants default to the same hex encoding. Raw input is
consecutive 80-byte headers; olivhdr1 reads an existing mainnet snapshot.
No peer connection, live-clock admission, file creation or replacement occurs.
";

#[derive(Clone, Copy)]
enum Format {
    Hex,
    Raw,
    Olivhdr1,
}

struct Arguments {
    profile: Profile,
    context: Option<PathBuf>,
    headers: PathBuf,
    format: Format,
}

pub fn run(mut args: impl Iterator<Item = String>) -> io::Result<()> {
    let mut profile = None;
    let mut context = None;
    let mut headers = None;
    let mut format = None;
    while let Some(flag) = args.next() {
        if flag == "--help" || flag == "-h" {
            print!("{HELP}");
            return Ok(());
        }
        if !matches!(
            flag.as_str(),
            "--profile" | "--context" | "--headers" | "--format"
        ) {
            return Err(input("unknown verify-headers option; use --help for usage"));
        }
        let value = args.next().ok_or_else(|| input("missing option value"))?;
        let duplicate = match flag.as_str() {
            "--profile" => profile
                .replace(match value.as_str() {
                    "mainnet" => Profile::Mainnet,
                    "chipnet" => Profile::Chipnet,
                    _ => return Err(input("profile must be mainnet or chipnet")),
                })
                .is_some(),
            "--context" => context.replace(PathBuf::from(value)).is_some(),
            "--headers" => headers.replace(PathBuf::from(value)).is_some(),
            "--format" => format
                .replace(match value.as_str() {
                    "hex" => Format::Hex,
                    "raw" => Format::Raw,
                    "olivhdr1" => Format::Olivhdr1,
                    _ => return Err(input("format must be hex, raw or olivhdr1")),
                })
                .is_some(),
            _ => unreachable!(),
        };
        if duplicate {
            return Err(input("verify-headers option specified more than once"));
        }
    }
    let args = Arguments {
        profile: profile.ok_or_else(|| input("--profile is required"))?,
        context,
        headers: headers.ok_or_else(|| input("--headers is required"))?,
        format: format.unwrap_or(Format::Hex),
    };
    let context = match args.context.as_deref() {
        Some(path) => load_context(path)?,
        None => checkpoint_context(args.profile).map_err(invalid)?.to_vec(),
    };
    let mut validator = Validator::new(args.profile, &context).map_err(invalid)?;
    let count = verify(&args, &mut validator)?;
    let mut displayed_hash = validator.tip_hash();
    displayed_hash.reverse();
    let displayed_hash: String = displayed_hash
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    println!(
        "Verified {count} contextual headers; height {} hash {displayed_hash} (deterministic replay)",
        validator.tip_height()
    );
    Ok(())
}

fn verify(args: &Arguments, validator: &mut Validator) -> io::Result<u64> {
    let file = open_regular(&args.headers)?;
    let length = file.metadata()?.len();
    let mut reader = BufReader::new(file);
    let mut batch = Vec::with_capacity(2000);
    let mut count = 0;
    match args.format {
        Format::Hex => {
            while let Some(header) = read_hex_header(&mut reader)? {
                push(&mut batch, validator, header)?;
                count += 1;
            }
        }
        Format::Raw => {
            if !length.is_multiple_of(80) {
                return Err(invalid("raw headers length must be a multiple of 80 bytes"));
            }
            count = length / 80;
            for _ in 0..count {
                let mut header = [0; 80];
                reader.read_exact(&mut header)?;
                push(&mut batch, validator, header)?;
            }
            require_eof(&mut reader)?;
        }
        Format::Olivhdr1 => {
            if !matches!(args.profile, Profile::Mainnet) {
                return Err(invalid(
                    "legacy OLIVHDR1 replay supports the mainnet profile only",
                ));
            }
            let mut prefix = [0; 56];
            reader.read_exact(&mut prefix)?;
            if &prefix[..8] != b"OLIVHDR1" || prefix[8..12] != [0xe3, 0xe1, 0xf3, 0xe8] {
                return Err(invalid("unrecognized mainnet OLIVHDR1 snapshot"));
            }
            if u32::from_le_bytes(prefix[12..16].try_into().unwrap()) != validator.tip_height()
                || prefix[16..48] != validator.tip_hash()
            {
                return Err(invalid(
                    "snapshot checkpoint does not match the contextual profile",
                ));
            }
            count = u64::from_le_bytes(prefix[48..56].try_into().unwrap());
            let expected = count.checked_mul(80).and_then(|n| n.checked_add(88));
            if expected != Some(length) || count > i32::MAX as u64 - validator.tip_height() as u64 {
                return Err(invalid("snapshot length or header count is invalid"));
            }
            let mut engine = Sha256::new();
            engine.update(&prefix);
            for _ in 0..count {
                let mut header = [0; 80];
                reader.read_exact(&mut header)?;
                engine.update(&header);
                push(&mut batch, validator, header)?;
            }
            let mut checksum = [0; 32];
            reader.read_exact(&mut checksum)?;
            if sha256(&engine.finalize()) != checksum {
                return Err(invalid("snapshot checksum mismatch"));
            }
            require_eof(&mut reader)?;
        }
    }
    validator.replay_batch(&batch).map_err(invalid)?;
    Ok(count)
}

fn push(batch: &mut Vec<[u8; 80]>, validator: &mut Validator, header: [u8; 80]) -> io::Result<()> {
    batch.push(header);
    if batch.len() == 2000 {
        validator.replay_batch(batch).map_err(invalid)?;
        batch.clear();
    }
    Ok(())
}

pub(super) fn load_context(path: &Path) -> io::Result<Vec<[u8; 80]>> {
    let mut reader = BufReader::new(open_regular(path)?);
    let mut context = Vec::with_capacity(11);
    while let Some(header) = read_hex_header(&mut reader)? {
        if context.len() == 11 {
            return Err(invalid("context must contain exactly eleven headers"));
        }
        context.push(header);
    }
    Ok(context)
}

fn read_hex_header(reader: &mut impl BufRead) -> io::Result<Option<[u8; 80]>> {
    let mut line = Vec::with_capacity(162);
    if reader.take(163).read_until(b'\n', &mut line)? == 0 {
        return Ok(None);
    }
    if line.last() == Some(&b'\n') {
        line.pop();
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    if line.len() != 160 {
        return Err(invalid(
            "each hexadecimal header line must contain exactly 160 characters",
        ));
    }
    let mut header = [0; 80];
    for (byte, pair) in header.iter_mut().zip(line.as_chunks::<2>().0) {
        let digit = |b: u8| match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            b'A'..=b'F' => Ok(b - b'A' + 10),
            _ => Err(invalid("header contains a non-hexadecimal character")),
        };
        *byte = (digit(pair[0])? << 4) | digit(pair[1])?;
    }
    Ok(Some(header))
}

fn open_regular(path: &Path) -> io::Result<File> {
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(input(
            "header input must be a regular file, not a symlink or special file",
        ));
    }
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(input("header input is not a regular file"));
    }
    Ok(file)
}

fn require_eof(reader: &mut impl Read) -> io::Result<()> {
    let mut extra = [0];
    if reader.read(&mut extra)? != 0 {
        return Err(invalid("trailing bytes after headers"));
    }
    Ok(())
}

fn input(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

fn invalid(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

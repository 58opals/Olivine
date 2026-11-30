//! Native command-only MCP entries. Follow the original executable's link
//! without copying or modifying its signing or quarantine metadata.

use super::{Result, connection::HostEntry, layout::PrivateDirectory};
use crate::{
    hash::sha256,
    json::{self, Limits, Value},
    wallet_disk::read_private_bounded,
    wallet_state::hex,
};
use std::{
    env,
    ffi::{OsStr, OsString},
    fs, io,
    os::unix::fs::{MetadataExt, symlink},
    path::Path,
    process::ExitCode,
};

const PREFIX: &str = "mcp-native-";
const MAX_RECORD: usize = 262_144;
const INVALID: &str = "Could not prepare or open the private MCP launcher. Keep the client files and inspect the launcher path and permissions.";

fn leaf(record: &[u8]) -> String {
    format!("{PREFIX}{}", hex(&sha256(record)[..16]))
}

fn valid_leaf(name: &str) -> bool {
    name.strip_prefix(PREFIX).is_some_and(|digest| {
        digest.len() == 32
            && digest
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    })
}

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

fn check_link(client: &PrivateDirectory, alias: &Path, target: &Path) -> io::Result<()> {
    let named = fs::symlink_metadata(alias)?;
    if !named.file_type().is_symlink()
        || named.uid() != client.owner()
        || fs::read_link(alias)? != target
    {
        return Err(invalid());
    }
    let after = fs::symlink_metadata(alias)?;
    if (after.dev(), after.ino(), after.mode(), after.uid())
        != (named.dev(), named.ino(), named.mode(), named.uid())
    {
        return Err(invalid());
    }
    client.verify()
}

pub(super) fn prepare(client: &PrivateDirectory, entry: HostEntry) -> Result<String> {
    let target = entry.command.clone();
    let record = json::encode(&entry.into_value(), Limits::WIRE).map_err(|_| INVALID)?;
    let name = leaf(&record);
    let alias = client.child(&name);
    let descriptor = format!("{name}.json");
    let command = alias
        .to_str()
        .filter(|path| !path.chars().any(char::is_control))
        .ok_or("The launcher path cannot be displayed safely. Use the structured arguments from setup connect for this enrolled client.")?;
    let publish = || -> io::Result<()> {
        let target = Path::new(&target);
        if !target.is_absolute() {
            return Err(invalid());
        }
        let exists = client.present(&name)?;
        if exists {
            check_link(client, &alias, target)?;
        }
        if client.present(&descriptor)? {
            if read_private_bounded(client.path(), &descriptor, MAX_RECORD)? != record {
                return Err(invalid());
            }
        } else {
            if exists {
                return Err(invalid());
            }
            client.publish(&descriptor, &record)?;
        }
        if !exists {
            client.verify()?;
            symlink(target, &alias)?;
        }
        check_link(client, &alias, target)?;
        client.sync()
    };
    publish().map_err(|_| INVALID)?;
    Ok(command.to_owned())
}

fn arguments(alias: &Path, name: &str) -> Result<Vec<OsString>> {
    let parent = alias.parent().ok_or(INVALID)?;
    let client = PrivateDirectory::open(parent.to_owned()).map_err(|_| INVALID)?;
    let record = read_private_bounded(client.path(), &format!("{name}.json"), MAX_RECORD)
        .map_err(|_| INVALID)?;
    if leaf(&record) != name {
        return Err(INVALID);
    }
    let Value::Object(fields) = json::parse(&record, Limits::WIRE).map_err(|_| INVALID)? else {
        return Err(INVALID);
    };
    let [
        (key, Value::String(command)),
        (args_key, Value::Array(args)),
    ] = fields.as_slice()
    else {
        return Err(INVALID);
    };
    if key != "command" || args_key != "args" {
        return Err(INVALID);
    }
    let target = Path::new(command);
    if !target.is_absolute()
        || target.canonicalize().map_err(|_| INVALID)?
            != env::current_exe()
                .and_then(fs::canonicalize)
                .map_err(|_| INVALID)?
    {
        return Err(INVALID);
    }
    check_link(&client, alias, target).map_err(|_| INVALID)?;
    let args: Vec<_> = args
        .iter()
        .map(|arg| match arg {
            Value::String(value) => Ok(value.as_str()),
            _ => Err(INVALID),
        })
        .collect::<Result<_>>()?;
    let [
        "setup",
        "mcp",
        "--directory",
        directory,
        "--client",
        client_name,
        "--expected-connection",
        _,
        ..,
    ] = args.as_slice()
    else {
        return Err(INVALID);
    };
    if Path::new(directory).join("clients").join(client_name) != client.path() {
        return Err(INVALID);
    }
    Ok(args[1..].iter().map(OsString::from).collect())
}

pub(super) fn run(invoked: &OsStr, with_arguments: bool) -> Option<ExitCode> {
    let alias = Path::new(invoked);
    let name = alias.file_name()?.to_str()?;
    if !valid_leaf(name) {
        return None;
    }
    if with_arguments {
        eprintln!("Olivine MCP launcher takes no arguments.");
        return Some(ExitCode::from(2));
    }
    let result = if alias.is_absolute() {
        arguments(alias, name)
    } else {
        Err("Use the absolute command path printed by setup launcher.")
    };
    Some(match result {
        Ok(args) => super::run(args.into_iter()),
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    })
}

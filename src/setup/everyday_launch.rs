//! Open the macOS wallet in the default browser through a private local file.

use super::Result;
use crate::{wallet::fresh_client_nonce, wallet_disk::publish_private_new, wallet_state::hex};
#[cfg(target_os = "macos")]
use std::process::{Command, Stdio};
use std::{
    fs::{self, DirBuilder},
    net::{Ipv4Addr, SocketAddrV4},
    os::unix::fs::DirBuilderExt,
    path::PathBuf,
};

const FILE: &str = "open-olivine.html";
const LAUNCH_UNAVAILABLE: &str = "Cannot open the private Olivine launch page.";

pub(super) struct LaunchFile {
    directory: PathBuf,
    file: PathBuf,
}

impl LaunchFile {
    fn create(url: &str) -> Result<Self> {
        let mut html = launch_page(url).ok_or(LAUNCH_UNAVAILABLE)?.into_bytes();
        let result = Self::publish(&html);
        html.fill(0);
        std::hint::black_box(&mut html);
        result
    }

    fn publish(html: &[u8]) -> Result<Self> {
        let suffix = fresh_client_nonce().map_err(|_| LAUNCH_UNAVAILABLE)?;
        let directory = std::env::temp_dir()
            .canonicalize()
            .map_err(|_| LAUNCH_UNAVAILABLE)?
            .join(format!("olivine-launch-{}", hex(&suffix)));
        DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .map_err(|_| LAUNCH_UNAVAILABLE)?;
        let launch = Self {
            file: directory.join(FILE),
            directory,
        };
        publish_private_new(&launch.directory, FILE, html).map_err(|_| LAUNCH_UNAVAILABLE)?;
        Ok(launch)
    }
}

impl Drop for LaunchFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.file);
        let _ = fs::remove_dir(&self.directory);
    }
}

#[cfg(target_os = "macos")]
pub(super) fn open(url: &str) -> Result<LaunchFile> {
    let launch = LaunchFile::create(url)?;
    let status = browser_command(&launch)
        .status()
        .map_err(|_| LAUNCH_UNAVAILABLE)?;
    status.success().then_some(launch).ok_or(LAUNCH_UNAVAILABLE)
}

#[cfg(target_os = "macos")]
fn browser_command(launch: &LaunchFile) -> Command {
    let mut command = Command::new("/usr/bin/open");
    command
        .arg(&launch.file)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    command
}

fn launch_page(url: &str) -> Option<String> {
    let (host, path) = url.strip_prefix("http://")?.split_once('/')?;
    let address: SocketAddrV4 = host.parse().ok()?;
    if *address.ip() != Ipv4Addr::LOCALHOST
        || address.port() == 0
        || address.to_string() != host
        || path.len() != 64
        || !path
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return None;
    }
    let safe = escape_attribute(url);
    Some(format!(
        concat!(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">",
            "<meta name=\"referrer\" content=\"no-referrer\">",
            "<meta http-equiv=\"refresh\" content=\"0; url={0}\">",
            "<title>Open Olivine</title></head>",
            "<body><p><a href=\"{0}\" rel=\"noreferrer\">Open Olivine</a></p></body></html>\n"
        ),
        safe
    ))
}

fn escape_attribute(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            _ => escaped.push(character),
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    const TOKEN: &str = "1725aeab1725aeab1725aeab1725aeab1725aeab1725aeab1725aeab1725aeab";

    #[test]
    fn launch_page_escapes_attributes_and_refuses_other_destinations() {
        assert_eq!(escape_attribute("&<>\"'"), "&amp;&lt;&gt;&quot;&#39;");
        for url in [
            format!("http://example.test:49152/{TOKEN}"),
            format!("http://localhost:49152/{TOKEN}"),
            format!("http://127.0.0.2:49152/{TOKEN}"),
            format!("https://127.0.0.1:49152/{TOKEN}"),
            format!("http://127.0.0.1:0/{TOKEN}"),
            format!("http://127.0.0.1:049152/{TOKEN}"),
            format!("http://127.0.0.1:49152@example.test/{TOKEN}"),
            format!("http://127.0.0.1:49152/{TOKEN}?to=example.test"),
            format!("http://127.0.0.1:49152/{TOKEN}#fragment"),
            format!("http://127.0.0.1:49152/{TOKEN}/"),
            format!("http://127.0.0.1:49152/{TOKEN}\";url=http://example.test"),
            format!("http://127.0.0.1:49152/{}", TOKEN.to_uppercase()),
        ] {
            assert!(launch_page(&url).is_none());
        }
    }

    #[test]
    fn launch_file_is_private_and_cleanup_retires_both_paths() {
        let url = format!("http://127.0.0.1:49152/{TOKEN}");
        let launch = LaunchFile::create(&url).unwrap();
        let other = LaunchFile::create(&url).unwrap();
        assert_ne!(launch.directory, other.directory);
        assert!(launch.file.is_absolute());
        assert_eq!(launch.file.parent(), Some(launch.directory.as_path()));
        let directory = fs::symlink_metadata(&launch.directory).unwrap();
        let file = fs::symlink_metadata(&launch.file).unwrap();
        assert!(directory.is_dir());
        assert_eq!(directory.permissions().mode() & 0o7777, 0o700);
        assert!(file.is_file());
        assert_eq!(file.permissions().mode() & 0o7777, 0o600);
        assert_eq!(file.uid(), directory.uid());
        let html = fs::read_to_string(&launch.file).unwrap();
        assert!(html.contains(&format!("http-equiv=\"refresh\" content=\"0; url={url}\"")));
        assert!(html.contains(&format!(
            "<a href=\"{url}\" rel=\"noreferrer\">Open Olivine</a>"
        )));
        assert_eq!(html.matches("http://").count(), 2);

        #[cfg(target_os = "macos")]
        {
            let command = browser_command(&launch);
            assert_eq!(command.get_program(), "/usr/bin/open");
            assert_eq!(
                command.get_args().collect::<Vec<_>>(),
                [launch.file.as_os_str()]
            );
            assert!(
                !launch
                    .file
                    .as_os_str()
                    .as_encoded_bytes()
                    .windows(TOKEN.len())
                    .any(|part| part == TOKEN.as_bytes())
            );
        }

        let directory = launch.directory.clone();
        let file = launch.file.clone();
        drop(launch);
        assert!(!file.exists());
        assert!(!directory.exists());
        assert!(other.file.exists());
    }
}

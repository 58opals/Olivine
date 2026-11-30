use olivine::{
    contextual::Profile,
    local_protocol::{ExpectedServer, Hello, WireChallenge, answer_challenge},
    wallet::{OwnerSession, Wallet},
};
use std::{
    error::Error,
    fs::{self, DirBuilder, OpenOptions},
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

pub type Result<T> = std::result::Result<T, Box<dyn Error>>;
pub const PROFILE: Profile = Profile::Mainnet;

pub fn bytes(text: &str) -> Vec<u8> {
    let compact: String = text.split_ascii_whitespace().collect();
    assert_eq!(compact.len() % 2, 0);
    compact
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

pub fn context() -> Vec<[u8; 80]> {
    bytes(include_str!(
        "../../tests/fixtures/mainnet-970882-970892.headers.hex"
    ))
    .as_chunks::<80>()
    .0
    .to_vec()
}

pub fn descendants() -> Vec<[u8; 80]> {
    bytes(include_str!(
        "../../tests/fixtures/mainnet-970893-970900.hex"
    ))
    .as_chunks::<80>()
    .0
    .to_vec()
}

pub struct Scratch(pub PathBuf);

impl Scratch {
    pub fn new(workload: &str) -> io::Result<Self> {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "olivine-{workload}-bench-{}-{nonce}",
            std::process::id()
        ));
        DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.0) {
            eprintln!("benchmark scratch cleanup failed: {error}");
        }
    }
}

pub fn install_fixture(path: &Path, envelope: &[u8]) -> io::Result<()> {
    DirBuilder::new().mode(0o700).create(path)?;
    let bootstrap: Vec<_> = (0x60..0x80).collect();
    for (name, contents) in [
        ("wallet.oliv", envelope),
        ("owner.bootstrap", &bootstrap),
        ("wallet.lock", &[]),
    ] {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path.join(name))?;
        file.write_all(contents)?;
        file.sync_all()?;
    }
    Ok(())
}

pub fn owner(wallet: &mut Wallet) -> Result<OwnerSession> {
    let info = wallet.info()?;
    let hello = Hello {
        principal_id: [0; 16],
        credential_generation: 1,
        client_nonce: [0x55; 32],
    };
    let attempt = wallet.owner_auth_attempt()?;
    let pending = wallet.owner_challenge(attempt, hello.client_nonce)?;
    let expected =
        ExpectedServer::unlocked_owner(PROFILE, info.wallet_id, info.recovery_generation)?;
    let key = std::array::from_fn(|index| 0x60 + index as u8);
    let proof = answer_challenge(
        &key,
        &hello,
        &expected,
        &WireChallenge::from(pending.challenge()),
    )?;
    Ok(wallet.authenticate_owner(pending, proof)?)
}

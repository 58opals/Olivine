use super::{Result, Secret};
use crate::{
    hash::sha256,
    hkdf::{hkdf_sha256_expand, hkdf_sha256_extract},
    hmac::hmac_sha256,
};

const ZERO: [u8; 32] = [0; 32];

pub fn label<const LEN: usize>(
    secret: &[u8; 32],
    suffix: &str,
    context: &[u8],
) -> Result<[u8; LEN]> {
    let mut info = Vec::with_capacity(4 + 6 + suffix.len() + context.len());
    info.extend(u16::try_from(LEN)?.to_be_bytes());
    info.push(u8::try_from(6 + suffix.len())?);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(suffix.as_bytes());
    info.push(u8::try_from(context.len())?);
    info.extend_from_slice(context);
    let mut output = [0; LEN];
    hkdf_sha256_expand(secret, &info, &mut output)?;
    Ok(output)
}

pub struct EpochSecrets {
    pub client: Secret,
    pub server: Secret,
}

pub struct Handshake {
    secret: [u8; 32],
    pub traffic: EpochSecrets,
}

impl Handshake {
    pub fn start(shared: &[u8; 32], hello_hash: &[u8; 32]) -> Result<Self> {
        let early = hkdf_sha256_extract(&ZERO, &ZERO);
        let derived = label::<32>(&early, "derived", &sha256(b""))?;
        let secret = hkdf_sha256_extract(&derived, shared);
        let traffic = EpochSecrets {
            client: Secret(label(&secret, "c hs traffic", hello_hash)?),
            server: Secret(label(&secret, "s hs traffic", hello_hash)?),
        };
        Ok(Self { secret, traffic })
    }

    pub fn application(&self, through_server_finished: &[u8; 32]) -> Result<EpochSecrets> {
        let derived = label::<32>(&self.secret, "derived", &sha256(b""))?;
        let master = hkdf_sha256_extract(&derived, &ZERO);
        Ok(EpochSecrets {
            client: Secret(label(&master, "c ap traffic", through_server_finished)?),
            server: Secret(label(&master, "s ap traffic", through_server_finished)?),
        })
    }
}

pub fn finished(traffic_secret: &[u8; 32], transcript_hash: &[u8; 32]) -> Result<[u8; 32]> {
    let key = label::<32>(traffic_secret, "finished", b"")?;
    Ok(hmac_sha256(&key, transcript_hash))
}

pub fn equal_authenticator(expected: &[u8; 32], actual: &[u8]) -> bool {
    actual.len() == expected.len()
        && expected
            .iter()
            .zip(actual)
            .fold(0_u8, |difference, (a, b)| difference | (a ^ b))
            == 0
}

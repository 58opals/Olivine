//! Bounded path construction for DNS TLS servers.

use crate::hash::sha256;

use super::{
    cert::{Certificate, anchor_subject},
    ecdsa::Curve,
};

const MAX_CERTIFICATES: usize = 8;
const MAX_ANCHORS: usize = 512;
const MAX_MATCHING_ANCHORS: usize = 16;
const MAX_PATH: usize = 6;
const MAX_ISSUER_CHECKS: usize = 64;
const LIMIT: &str = "TLS path inputs exceed limits";

pub(crate) struct VerifiedPath<'a> {
    pub leaf_point: &'a [u8],
    pub leaf_curve: Curve,
}

struct Candidate<'a> {
    cert: Certificate<'a>,
    fingerprint: [u8; 32],
}

impl<'a> Candidate<'a> {
    fn new(cert: Certificate<'a>) -> Self {
        Self {
            fingerprint: sha256(cert.der),
            cert,
        }
    }

    fn valid_at(&self, now: u64) -> bool {
        (self.cert.not_before..=self.cert.not_after).contains(&now)
    }

    fn may_issue(&self) -> bool {
        self.cert.ca && self.cert.key_cert_sign && self.cert.server_auth != Some(false)
    }

    fn is_self_issued(&self) -> bool {
        self.cert.issuer == self.cert.subject
    }
}

pub(crate) fn validate<'a>(
    chain: &[&'a [u8]],
    anchors: &'a [Vec<u8>],
    name: &str,
    now: u64,
) -> Result<VerifiedPath<'a>, &'static str> {
    if chain.len() > MAX_CERTIFICATES || anchors.len() > MAX_ANCHORS {
        return Err(LIMIT);
    }
    if anchors.is_empty() {
        return Err("HTTPS trust store is empty");
    }
    if !valid_dns_name(name) {
        return Err("invalid TLS DNS reference name");
    }
    let (leaf, presented) = chain
        .split_first()
        .ok_or("missing TLS server certificate")?;
    let leaf = Candidate::new(Certificate::parse(leaf)?);
    if !leaf.valid_at(now) {
        return Err("TLS server certificate outside validity period");
    }
    if leaf.cert.ca
        || leaf.cert.key_cert_sign
        || !leaf.cert.digital_signature
        || leaf.cert.server_auth != Some(true)
    {
        return Err("TLS server certificate purpose is unsupported");
    }
    if !leaf
        .cert
        .dns_names
        .iter()
        .any(|name_in_san| dns_matches(name_in_san, name))
    {
        return Err("TLS server DNS SAN does not match");
    }

    let mut issuers: Vec<Candidate<'_>> = Vec::new();
    for der in presented {
        // An unused candidate carries no authority.
        let Ok(cert) = Certificate::parse(der) else {
            continue;
        };
        let candidate = Candidate::new(cert);
        if candidate.may_issue()
            && candidate.valid_at(now)
            && !issuers
                .iter()
                .any(|old| old.fingerprint == candidate.fingerprint)
        {
            issuers.push(candidate);
        }
    }

    let mut trusted: Vec<Candidate<'_>> = Vec::new();
    let mut matching = 0;
    for der in anchors {
        let Some(subject) = anchor_subject(der) else {
            continue;
        };
        if !std::iter::once(&leaf)
            .chain(&issuers)
            .any(|child| child.cert.issuer == subject)
        {
            continue;
        }
        matching += 1;
        if matching > MAX_MATCHING_ANCHORS {
            return Err(LIMIT);
        }
        let Ok(cert) = Certificate::parse(der) else {
            continue;
        };
        let anchor = Candidate::new(cert);
        if anchor.may_issue()
            && anchor.is_self_issued()
            && anchor.valid_at(now)
            && !trusted
                .iter()
                .any(|old| old.fingerprint == anchor.fingerprint)
            && anchor.cert.is_signed_by(&anchor.cert)
        {
            trusted.push(anchor);
        }
    }
    let search = Search { trusted, issuers };
    let mut search_state = SearchState {
        path: vec![leaf.fingerprint],
        remaining: MAX_ISSUER_CHECKS,
    };
    if !search.extend(&leaf, &mut search_state, 0)? {
        return Err("no valid TLS certificate path to the supplied trust anchors");
    }
    Ok(VerifiedPath {
        leaf_point: leaf.cert.point,
        leaf_curve: leaf.cert.curve,
    })
}

struct Search<'a> {
    trusted: Vec<Candidate<'a>>,
    issuers: Vec<Candidate<'a>>,
}

struct SearchState {
    path: Vec<[u8; 32]>,
    remaining: usize,
}

impl Search<'_> {
    fn extend(
        &self,
        child: &Candidate<'_>,
        state: &mut SearchState,
        subordinate_cas: u8,
    ) -> Result<bool, &'static str> {
        if state.path.len() >= MAX_PATH {
            return Ok(false);
        }

        let choices = self
            .trusted
            .iter()
            .map(|anchor| (anchor, true))
            .chain(self.issuers.iter().map(|issuer| (issuer, false)));
        for (issuer, trusted) in choices {
            if child.cert.issuer != issuer.cert.subject
                || state.path.contains(&issuer.fingerprint)
                || issuer
                    .cert
                    .path_len
                    .is_some_and(|limit| subordinate_cas > limit)
            {
                continue;
            }
            state.remaining = state.remaining.checked_sub(1).ok_or(LIMIT)?;
            if !child.cert.is_signed_by(&issuer.cert) {
                continue;
            }
            state.path.push(issuer.fingerprint);
            // pathLen counts only subordinate CA certificates that are not
            // self-issued. The end-entity certificate does not consume it.
            if trusted
                || self.extend(
                    issuer,
                    state,
                    subordinate_cas + u8::from(!issuer.is_self_issued()),
                )?
            {
                return Ok(true);
            }
            state.path.pop();
        }
        Ok(false)
    }
}

pub(super) fn valid_dns_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 253 {
        return false;
    }
    let Some((_, last)) = name.rsplit_once('.') else {
        return false;
    };
    last.bytes().any(|byte| byte.is_ascii_alphabetic())
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

fn dns_matches(presented: &str, expected: &str) -> bool {
    if let Some(suffix) = presented.strip_prefix("*.") {
        return valid_dns_name(suffix)
            && expected
                .split_once('.')
                .is_some_and(|(_, rest)| rest.eq_ignore_ascii_case(suffix));
    }
    valid_dns_name(presented) && presented.eq_ignore_ascii_case(expected)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_san_matches_exact_name_or_one_complete_leftmost_wildcard() {
        assert!(valid_dns_name("CHIPNET.Public.example"));
        assert!(dns_matches(
            "CHIPNET.Public.example",
            "chipnet.public.example"
        ));
        assert!(dns_matches("*.public.example", "CHIPNET.Public.example"));
        for (pattern, expected) in [
            ("*.public.example", "deep.chipnet.public.example"),
            ("*.public.example", "public.example"),
            ("*.public.example", "chipnet.public.example.evil.test"),
            ("chip*.public.example", "chipnet.public.example"),
            ("*.*.public.example", "x.y.public.example"),
            ("*.example", "public.example"),
        ] {
            assert!(!dns_matches(pattern, expected), "{pattern:?}, {expected:?}");
        }
        for invalid in [
            ".public.example",
            "chipnet.public.example.",
            "a..test",
            "127.0.0.1",
            "-a.test",
            "a-.test",
            "a_test.cash",
        ] {
            assert!(!valid_dns_name(invalid), "{invalid:?}");
        }
    }

    #[test]
    fn rejects_excess_input_before_certificate_parsing() {
        let invalid: &[u8] = &[];
        let chain = vec![invalid; MAX_CERTIFICATES + 1];
        let anchors = vec![Vec::new(); MAX_ANCHORS + 1];
        assert_eq!(
            validate(&chain, &[Vec::new()], "valid.test", 1).err(),
            Some(LIMIT)
        );
        assert_eq!(
            validate(&[invalid], &anchors, "valid.test", 1).err(),
            Some(LIMIT)
        );
    }
}

//! Bounded public BCH acquisition. The synchronization engine owns
//! contextual header admission, block parsing, and wallet publication.

use std::{
    io,
    time::{Duration, Instant},
};

use crate::{
    block_download::{AcquireLimits, BlockPayload},
    chain::Hash,
    contextual::Profile,
    hash::sha256d,
    header_download::Request,
    https::{self, Endpoint},
    json::{self, Value},
    peer::{AcquireError, check_deadline, operation_deadline},
    wallet_scan::ChainPoint,
    wallet_state::{hex, unhex},
};

const MAX_PAGE: usize = 19;
const CHIPNET_PAGES_PER_BATCH: usize = 8;
const MAX_TIP_BYTES: usize = 16 * 1024;
const MAX_PAGE_BYTES: usize = 64 * 1024;
const BAD_TIP: AcquireError = AcquireError::Protocol("invalid HTTPS chain tip response");
const BAD_HEADER: AcquireError = AcquireError::Protocol("invalid HTTPS block header response");

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ChainSource {
    tip: Endpoint,
    headers_base: Endpoint,
    body_template: Endpoint,
}

impl ChainSource {
    pub(crate) fn new(tip_url: &str, headers_base: &str, body_template: &str) -> io::Result<Self> {
        let tip = Endpoint::parse(tip_url)?;
        if headers_base.contains(['?', '{', '}']) {
            return Err(invalid_config("invalid HTTPS headers base"));
        }
        let headers_base = Endpoint::parse(headers_base.trim_end_matches('/'))?;
        // Leave room for the largest supported comma-separated u32 height page.
        let largest_page = "4294967295,".repeat(MAX_PAGE);
        for profile in [Profile::Mainnet, Profile::Chipnet] {
            header_endpoint(&headers_base, profile, &largest_page)?;
        }
        if host(&tip).eq_ignore_ascii_case(host(&headers_base)) {
            return Err(invalid_config(
                "HTTPS tip and headers require distinct hosts",
            ));
        }
        let Some((prefix, suffix)) = body_template.split_once("{hash}") else {
            return Err(invalid_config(
                "HTTPS body URL needs one {hash} placeholder",
            ));
        };
        if body_template.contains('?') || prefix.contains(['{', '}']) || suffix.contains(['{', '}'])
        {
            return Err(invalid_config("invalid HTTPS body URL template"));
        }
        // Parsing the template itself prevents the placeholder from being part
        // of the authority. Parsing the longest expansion checks the URI bound.
        let body_template = Endpoint::parse(body_template)?;
        Endpoint::parse(&format!("{prefix}{}{suffix}", "0".repeat(64)))?;
        Ok(Self {
            tip,
            headers_base,
            body_template,
        })
    }

    pub(crate) fn urls(&self) -> [&str; 3] {
        [
            self.tip.as_str(),
            self.headers_base.as_str(),
            self.body_template.as_str(),
        ]
    }

    pub(crate) fn headers(
        &self,
        request: &Request,
        timeout: Duration,
    ) -> Result<Vec<[u8; 80]>, AcquireError> {
        let profile = request.profile();
        let deadline = operation_deadline(timeout)?;
        let tip = parse_tip(profile, &get(&self.tip, MAX_TIP_BYTES, deadline)?)?;
        let batch = next_batch(profile, tip, request.locator_points(), |heights| {
            let path = heights
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(",");
            let endpoint = header_endpoint(&self.headers_base, profile, &path)
                .map_err(AcquireError::Network)?;
            get(&endpoint, MAX_PAGE_BYTES, deadline)
        })?;
        // Every GET checked this deadline. Keep a prefix completed before a
        // later interruption, and check all normal completions once more.
        if !batch.interrupted {
            check_deadline(deadline)?;
        }
        Ok(batch.headers)
    }

    pub(crate) fn block(
        &self,
        header: &[u8; 80],
        timeout: Duration,
    ) -> Result<BlockPayload, AcquireError> {
        let deadline = operation_deadline(timeout)?;
        let mut hash = sha256d(header);
        hash.reverse();
        let endpoint = Endpoint::parse(&self.body_template.as_str().replacen(
            "{hash}",
            &hex(&hash),
            1,
        ))
        .map_err(AcquireError::Network)?;
        let bytes = get(
            &endpoint,
            AcquireLimits::default().max_block_bytes,
            deadline,
        )?;
        BlockPayload::from_bytes(bytes, header)
    }
}

fn invalid_config(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn host(endpoint: &Endpoint) -> &str {
    let authority = endpoint.as_str()["https://".len()..]
        .split(['/', '?'])
        .next()
        .expect("validated HTTPS authority");
    if authority.starts_with('[') {
        authority.split(']').next().expect("validated IPv6 host")
    } else {
        authority
            .split(':')
            .next()
            .expect("validated host")
            .trim_end_matches('.')
    }
}

fn header_endpoint(base: &Endpoint, profile: Profile, heights: &str) -> io::Result<Endpoint> {
    let base = base.as_str();
    match profile {
        Profile::Mainnet => Endpoint::parse(&format!("{base}?heights={heights}&notx=true")),
        Profile::Chipnet => Endpoint::parse(&format!("{base}/{heights}")),
    }
}

fn get(endpoint: &Endpoint, limit: usize, deadline: Instant) -> Result<Vec<u8>, AcquireError> {
    check_deadline(deadline)?;
    let bytes = https::get(endpoint, limit, deadline).map_err(AcquireError::Network)?;
    check_deadline(deadline)?;
    Ok(bytes)
}

fn parse_tip(profile: Profile, bytes: &[u8]) -> Result<ChainPoint, AcquireError> {
    let value = json::parse(bytes, json::Limits::WIRE).map_err(|_| BAD_TIP)?;
    let height = integer(&value, "blocks").ok_or(BAD_TIP)?;
    let network = match profile {
        Profile::Mainnet => "main",
        Profile::Chipnet => "chip",
    };
    if string(&value, "chain") != Some(network)
        || integer(&value, "headers") != Some(height)
        || member(&value, "initialblockdownload") != Some(&Value::Bool(false))
        || height < profile.checkpoint_height()
    {
        return Err(BAD_TIP);
    }
    let hash = hash_field(&value, "bestblockhash").ok_or(BAD_TIP)?;
    Ok(ChainPoint { height, hash })
}

struct Header {
    point: ChainPoint,
    bytes: [u8; 80],
}

fn parse_headers(
    profile: Profile,
    bytes: &[u8],
    heights: &[u32],
) -> Result<Vec<Header>, AcquireError> {
    let Value::Array(rows) = json::parse(bytes, json::Limits::WIRE).map_err(|_| BAD_HEADER)? else {
        return Err(BAD_HEADER);
    };
    let mut decoded = Vec::with_capacity(heights.len());
    for row in &rows {
        if profile == Profile::Mainnet {
            match member(row, "mainchain") {
                Some(Value::Bool(false)) => continue,
                Some(Value::Bool(true)) => {}
                _ => return Err(BAD_HEADER),
            }
        }
        decoded.push(decode_header(profile, row).ok_or(BAD_HEADER)?);
    }
    if decoded.len() != heights.len() {
        return Err(AcquireError::Protocol("incomplete HTTPS headers page"));
    }
    heights
        .iter()
        .map(|height| {
            let index = decoded
                .iter()
                .position(|row| row.point.height == *height)
                .ok_or(BAD_HEADER)?;
            Ok(decoded.swap_remove(index))
        })
        .collect()
}

fn decode_header(profile: Profile, value: &Value) -> Option<Header> {
    let height = integer(value, "height")?;
    let hash = hash_field(value, "hash")?;
    let version = integer::<i32>(value, "version")?;
    let (previous, merkle_root, bits) = match profile {
        Profile::Mainnet => (
            hash_field(value, "previous")?,
            hash_field(value, "merkle")?,
            integer::<u32>(value, "bits")?,
        ),
        Profile::Chipnet => (
            hash_field(value, "previousblockhash")?,
            hash_field(value, "merkleroot")?,
            u32::from_be_bytes(unhex(string(value, "bits")?).ok()?),
        ),
    };
    let time = integer::<u32>(value, "time")?;
    let nonce = integer::<u32>(value, "nonce")?;
    let mut bytes = [0; 80];
    bytes[..4].copy_from_slice(&version.to_le_bytes());
    bytes[4..36].copy_from_slice(&previous);
    bytes[36..68].copy_from_slice(&merkle_root);
    bytes[68..72].copy_from_slice(&time.to_le_bytes());
    bytes[72..76].copy_from_slice(&bits.to_le_bytes());
    bytes[76..].copy_from_slice(&nonce.to_le_bytes());
    (sha256d(&bytes) == hash).then_some(Header {
        point: ChainPoint { height, hash },
        bytes,
    })
}

fn member<'a>(value: &'a Value, name: &str) -> Option<&'a Value> {
    let Value::Object(fields) = value else {
        return None;
    };
    fields
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value)
}

fn string<'a>(value: &'a Value, name: &str) -> Option<&'a str> {
    match member(value, name)? {
        Value::String(text) => Some(text),
        _ => None,
    }
}

fn integer<T: std::str::FromStr>(value: &Value, name: &str) -> Option<T> {
    match member(value, name)? {
        Value::Number(number) => number.parse().ok(),
        _ => None,
    }
}

fn hash_field(value: &Value, name: &str) -> Option<Hash> {
    let mut hash = unhex(string(value, name)?).ok()?;
    hash.reverse();
    Some(hash)
}

#[derive(Default)]
struct HeaderBatch {
    headers: Vec<[u8; 80]>,
    interrupted: bool,
}

fn next_batch(
    profile: Profile,
    tip: ChainPoint,
    locators: &[ChainPoint],
    mut fetch: impl FnMut(&[u32]) -> Result<Vec<u8>, AcquireError>,
) -> Result<HeaderBatch, AcquireError> {
    let frontier = locators.first().ok_or(AcquireError::InvalidLimits)?;
    let first_eligible = locators
        .iter()
        .position(|point| point.height <= tip.height)
        .ok_or(AcquireError::Protocol(
            "HTTPS tip is below the known checkpoint",
        ))?;
    let candidates = &locators[first_eligible..];
    let first = candidates[0];
    let probe = [first.height, tip.height];
    let probe = &probe[..if first.height == tip.height { 1 } else { 2 }];
    let mut page = |heights: &[u32]| parse_headers(profile, &fetch(heights)?, heights);
    let rows = page(probe)?;
    if rows.last().is_none_or(|row| row.point != tip) {
        return Err(AcquireError::Protocol(
            "HTTPS sources disagree about the selected tip",
        ));
    }

    let mut anchor = (rows[0].point == first).then_some(first);
    if anchor.is_none() {
        for locators in candidates[1..].chunks(MAX_PAGE) {
            let heights: Vec<_> = locators.iter().map(|point| point.height).collect();
            let rows = page(&heights)?;
            anchor = locators
                .iter()
                .zip(rows)
                .find_map(|(point, row)| (*point == row.point).then_some(*point));
            if anchor.is_some() {
                break;
            }
        }
    }
    let mut anchor = anchor.ok_or(AcquireError::Protocol(
        "HTTPS headers do not match a trusted locator",
    ))?;
    if anchor.height == tip.height {
        return if *frontier == tip {
            Ok(HeaderBatch::default())
        } else {
            Err(AcquireError::Protocol(
                "HTTPS tip is behind the download cursor",
            ))
        };
    }

    let pages = match profile {
        Profile::Chipnet => CHIPNET_PAGES_PER_BATCH,
        Profile::Mainnet => 1,
    };
    // Share one checked tip and locator across pages. An interrupted transfer
    // can keep the linked prefix. Inconsistent responses still fail the batch.
    let mut batch = HeaderBatch::default();
    for _ in 0..pages {
        let end = tip
            .height
            .min(anchor.height.saturating_add(MAX_PAGE as u32));
        let heights: Vec<_> = (anchor.height + 1..=end).collect();
        let rows = match page(&heights) {
            Err(AcquireError::Network(error))
                if !batch.headers.is_empty()
                    && matches!(
                        error.kind(),
                        io::ErrorKind::TimedOut
                            | io::ErrorKind::WouldBlock
                            | io::ErrorKind::Interrupted
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::ConnectionAborted
                            | io::ErrorKind::BrokenPipe
                            | io::ErrorKind::UnexpectedEof
                    ) =>
            {
                batch.interrupted = true;
                return Ok(batch);
            }
            result => result?,
        };
        for row in rows {
            if row.bytes[4..36] != anchor.hash {
                return Err(AcquireError::Protocol(
                    "HTTPS header page does not link to the trusted locator",
                ));
            }
            anchor = row.point;
            batch.headers.push(row.bytes);
        }
        if end == tip.height {
            if anchor != tip {
                return Err(AcquireError::Protocol(
                    "HTTPS selected tip changed during header acquisition",
                ));
            }
            break;
        }
    }
    Ok(batch)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHECKPOINT: &str = "000000002bb8a32bd6b1022e5370b10e7dc139770d626e1a0911e6b596cf3069";
    const SHARED: &str = "00000000312c30c0e75f77982519b715bce72023fb5a2a28a3b1f8c737ef917e";
    const SHARED_JSON: &str = r#"{"hash":"00000000312c30c0e75f77982519b715bce72023fb5a2a28a3b1f8c737ef917e","height":325628,"version":536870912,"merkleroot":"5c75200209e03c53239fdf3cc65363bec2ed1c6368bb99d57b6bd73552955c01","time":1790714662,"nonce":4168216119,"bits":"1c3b0ba4","previousblockhash":"000000002bb8a32bd6b1022e5370b10e7dc139770d626e1a0911e6b596cf3069","confirmations":123}"#;

    fn display_hash(mut raw: Hash) -> String {
        raw.reverse();
        hex(&raw)
    }

    fn body_header(hex_body: &str) -> [u8; 80] {
        unhex(&hex_body[..160]).unwrap()
    }

    fn expected_point(height: u32, hash: &str) -> ChainPoint {
        let mut hash: Hash = unhex(hash).unwrap();
        hash.reverse();
        ChainPoint { height, hash }
    }

    fn row(height: u32, header: &[u8; 80]) -> String {
        let version = i32::from_le_bytes(header[..4].try_into().unwrap());
        let previous = display_hash(header[4..36].try_into().unwrap());
        let merkle = display_hash(header[36..68].try_into().unwrap());
        let time = u32::from_le_bytes(header[68..72].try_into().unwrap());
        let bits = u32::from_le_bytes(header[72..76].try_into().unwrap());
        let nonce = u32::from_le_bytes(header[76..].try_into().unwrap());
        let hash = display_hash(sha256d(header));
        format!(
            r#"{{"hash":"{hash}","height":{height},"version":{version},"merkleroot":"{merkle}","time":{time},"bits":"{bits:08x}","nonce":{nonce},"previousblockhash":"{previous}"}}"#
        )
    }

    #[test]
    fn authenticates_exact_tip_and_serialized_header_fields() {
        let expected = expected_point(325628, SHARED);
        let tip = format!(
            r#"{{"chain":"chip","blocks":325628,"headers":325628,"bestblockhash":"{SHARED}","initialblockdownload":false}}"#
        );
        assert_eq!(
            parse_tip(Profile::Chipnet, tip.as_bytes()).unwrap(),
            expected
        );
        for bad in [
            tip.replace("chip", "test"),
            tip.replace("false", "true"),
            tip.replace("\"headers\":325628", "\"headers\":325627"),
        ] {
            assert!(parse_tip(Profile::Chipnet, bad.as_bytes()).is_err());
        }

        let authentic = format!("[{SHARED_JSON}]");
        let rows = parse_headers(Profile::Chipnet, authentic.as_bytes(), &[325628]).unwrap();
        assert_eq!(rows[0].point, expected);
        assert_eq!(
            rows[0].bytes,
            body_header(include_str!("../tests/fixtures/chipnet-325628.block.hex"))
        );
        let corrupted = authentic.replace("4168216119", "4168216120");
        assert!(parse_headers(Profile::Chipnet, corrupted.as_bytes(), &[325628]).is_err());
        assert!(parse_headers(Profile::Chipnet, authentic.as_bytes(), &[325627]).is_err());
        assert!(parse_headers(Profile::Chipnet, authentic.as_bytes(), &[325627, 325628]).is_err());
    }

    #[test]
    fn mainnet_requires_a_main_tip_and_one_selected_header_per_height() {
        const HASH: &str = "0000000000000000002d7e2e530101deda516d7e0d85e0c3df7e28dac7b858ca";
        const HEADER: &str = r#"{"hash":"0000000000000000002d7e2e530101deda516d7e0d85e0c3df7e28dac7b858ca","height":970893,"version":615145472,"previous":"000000000000000000e76270e57f4ebbd2b282db46a1695984935126c0a68cd8","merkle":"43ec29c43abf879c52111b64da185f7ac3aa97dd479b2d2b38bf0f69729d55e5","time":1790792966,"bits":402793988,"nonce":2776323131,"mainchain":true}"#;
        let tip = format!(
            r#"{{"chain":"main","blocks":970893,"headers":970893,"bestblockhash":"{HASH}","initialblockdownload":false}}"#
        );
        let expected = expected_point(970893, HASH);
        assert_eq!(
            parse_tip(Profile::Mainnet, tip.as_bytes()).unwrap(),
            expected
        );
        assert!(parse_tip(Profile::Chipnet, tip.as_bytes()).is_err());
        assert!(parse_tip(Profile::Mainnet, tip.replace("970893", "970891").as_bytes()).is_err());

        // The provider can return a competing row for a requested height.
        let competing = HEADER.replace("true", "false");
        let page = format!("[{competing},{HEADER}]");
        let rows = parse_headers(Profile::Mainnet, page.as_bytes(), &[970893]).unwrap();
        assert_eq!(rows[0].point, expected);
        assert_eq!(
            rows[0].bytes,
            body_header(include_str!("../tests/fixtures/mainnet-970893.block.hex"))
        );
        for bad_page in [
            format!("[{competing}]"),
            format!("[{HEADER},{HEADER}]"),
            format!("[{}]", HEADER.replace("402793988", "402793989")),
        ] {
            assert!(parse_headers(Profile::Mainnet, bad_page.as_bytes(), &[970893]).is_err());
        }

        let endpoint = Endpoint::parse("https://headers.example/blocks/heights").unwrap();
        assert_eq!(
            header_endpoint(&endpoint, Profile::Mainnet, "970892,970893")
                .unwrap()
                .as_str(),
            "https://headers.example/blocks/heights?heights=970892,970893&notx=true"
        );
    }

    #[test]
    fn only_the_exact_download_frontier_can_receive_a_terminal_response() {
        let shared = expected_point(325628, SHARED);
        let checkpoint = expected_point(325627, CHECKPOINT);
        let next = body_header(include_str!("../tests/fixtures/chipnet-325629-a.block.hex"));
        let ahead = ChainPoint {
            height: 325629,
            hash: sha256d(&next),
        };
        let mut calls = 0;
        let mut get_tip = |heights: &[u32]| {
            calls += 1;
            assert_eq!(heights, &[325628]);
            Ok(format!("[{SHARED_JSON}]").into_bytes())
        };
        assert!(
            next_batch(
                Profile::Chipnet,
                shared,
                &[shared, checkpoint],
                &mut get_tip
            )
            .unwrap()
            .headers
            .is_empty()
        );
        assert!(matches!(
            next_batch(
                Profile::Chipnet,
                shared,
                &[ahead, shared, checkpoint],
                get_tip
            ),
            Err(AcquireError::Protocol(
                "HTTPS tip is behind the download cursor"
            ))
        ));
        assert_eq!(calls, 2);
    }

    #[test]
    fn crosses_reorganization_at_highest_matching_locator_and_rechecks_tip() {
        let checkpoint = expected_point(325627, CHECKPOINT);
        let shared = expected_point(325628, SHARED);
        let checkpoint_header =
            body_header(include_str!("../tests/fixtures/chipnet-325627.block.hex"));
        let old_header = body_header(include_str!("../tests/fixtures/chipnet-325629-a.block.hex"));
        let new_header = body_header(include_str!("../tests/fixtures/chipnet-325629-b.block.hex"));
        let old = ChainPoint {
            height: 325629,
            hash: sha256d(&old_header),
        };
        let tip = ChainPoint {
            height: 325629,
            hash: sha256d(&new_header),
        };
        let new_row = row(tip.height, &new_header);
        let old_row = row(old.height, &old_header);

        for (final_page, should_pass) in [(&new_row, true), (&old_row, false)] {
            let mut calls = 0;
            let headers = next_batch(
                Profile::Chipnet,
                tip,
                &[old, shared, checkpoint],
                |request| {
                    calls += 1;
                    let response = match calls {
                        1 => {
                            assert_eq!(request, &[325629]);
                            format!("[{new_row}]")
                        }
                        2 => {
                            assert_eq!(request, &[325628, 325627]);
                            // A provider may reorder rows. The highest trusted
                            // common ancestor still wins, independent of ordering.
                            format!("[{}, {SHARED_JSON}]", row(325627, &checkpoint_header))
                        }
                        3 => {
                            assert_eq!(request, &[325629]);
                            format!("[{final_page}]")
                        }
                        _ => panic!("unexpected header request"),
                    };
                    Ok(response.into_bytes())
                },
            );
            assert_eq!(calls, 3);
            if should_pass {
                assert_eq!(headers.unwrap().headers, vec![new_header]);
            } else {
                assert!(matches!(
                    headers,
                    Err(AcquireError::Protocol(
                        "HTTPS selected tip changed during header acquisition"
                    ))
                ));
            }
        }
    }

    #[test]
    fn chipnet_batches_bounded_linked_pages_and_rejects_a_bad_continuation() {
        let checkpoint = expected_point(325627, CHECKPOINT);
        let checkpoint_header =
            body_header(include_str!("../tests/fixtures/chipnet-325627.block.hex"));
        // The caller checks contextual proof of work. These headers isolate
        // transport bounds, linkage, and the distinction from a terminal page.
        let mut prev = checkpoint.hash;
        let descendants: Vec<_> = (1..=153u32)
            .map(|nonce| {
                let mut header = checkpoint_header;
                header[4..36].copy_from_slice(&prev);
                header[76..].copy_from_slice(&nonce.to_le_bytes());
                prev = sha256d(&header);
                header
            })
            .collect();
        let tip = ChainPoint {
            height: 325780,
            hash: prev,
        };
        let mut unlinked = descendants[19];
        unlinked[4..36].copy_from_slice(&checkpoint.hash);
        enum Continuation {
            Valid,
            TimeoutOnFirstPage,
            TimeoutOnSecondPage,
            Truncated,
            Unlinked,
        }
        for continuation in [
            Continuation::Valid,
            Continuation::TimeoutOnFirstPage,
            Continuation::TimeoutOnSecondPage,
            Continuation::Truncated,
            Continuation::Unlinked,
        ] {
            let mut requests = Vec::new();
            let result = next_batch(Profile::Chipnet, tip, &[checkpoint], |heights| {
                requests.push(heights.to_vec());
                if requests.len() == 1 {
                    return Ok(format!(
                        "[{},{}]",
                        row(325627, &checkpoint_header),
                        row(325780, &descendants[152])
                    )
                    .into_bytes());
                }
                let second_page = requests.len() == 3;
                if (requests.len() == 2 && matches!(continuation, Continuation::TimeoutOnFirstPage))
                    || (second_page && matches!(continuation, Continuation::TimeoutOnSecondPage))
                {
                    return Err(AcquireError::Network(io::ErrorKind::TimedOut.into()));
                }
                let delivered = if second_page && matches!(continuation, Continuation::Truncated) {
                    &heights[..heights.len() - 1]
                } else {
                    heights
                };
                let rows: Vec<_> = delivered
                    .iter()
                    .map(|&height| {
                        let header = if second_page
                            && matches!(continuation, Continuation::Unlinked)
                            && height == 325647
                        {
                            &unlinked
                        } else {
                            &descendants[(height - checkpoint.height - 1) as usize]
                        };
                        row(height, header)
                    })
                    .collect();
                Ok(format!("[{}]", rows.join(",")).into_bytes())
            });
            assert_eq!(requests[0], [325627, 325780]);
            let expected_error = match continuation {
                Continuation::Valid => {
                    let actual = result.unwrap();
                    assert!(!actual.interrupted);
                    assert_eq!(actual.headers.len(), 152);
                    assert_eq!(actual.headers, descendants[..152]);
                    assert_eq!(requests.len(), 9);
                    for (actual, expected) in requests[1..]
                        .iter()
                        .zip((325628..=325779).collect::<Vec<_>>().chunks(19))
                    {
                        assert_eq!(actual, expected);
                    }
                    continue;
                }
                Continuation::TimeoutOnFirstPage => {
                    assert_eq!(requests.len(), 2);
                    assert!(
                        matches!(result, Err(AcquireError::Network(error)) if error.kind() == io::ErrorKind::TimedOut)
                    );
                    continue;
                }
                Continuation::TimeoutOnSecondPage => {
                    assert_eq!(requests.len(), 3);
                    let actual = result.unwrap();
                    assert!(actual.interrupted);
                    assert_eq!(actual.headers.len(), 19);
                    assert_eq!(actual.headers, descendants[..19]);
                    continue;
                }
                Continuation::Truncated => "incomplete HTTPS headers page",
                Continuation::Unlinked => "HTTPS header page does not link to the trusted locator",
            };
            assert_eq!(requests.len(), 3);
            assert!(
                matches!(result, Err(AcquireError::Protocol(message)) if message == expected_error)
            );
        }
    }

    #[test]
    fn requires_public_https_endpoint_shapes() {
        let tip = "https://tip.example/api/blockchain/info/";
        let headers = "https://headers.example/api/block-headers-by-height";
        let body = "https://bodies.example/block/{hash}/block.bin";
        assert!(ChainSource::new(tip, headers, body).is_ok());
        assert!(ChainSource::new(tip, "https://TIP.example.:443/headers/", body).is_err());
        assert!(ChainSource::new(tip, "https://headers.example/headers?height=", body).is_err());
        assert!(ChainSource::new(tip, headers, "https://{hash}.example/raw").is_err());
        assert!(ChainSource::new(tip, headers, "https://bodies.example/{hash}/{hash}").is_err());
        assert!(
            ChainSource::new(tip, headers, "https://bodies.example/blocks?hash={hash}").is_err()
        );
    }
}

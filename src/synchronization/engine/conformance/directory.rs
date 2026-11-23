use super::*;
use crate::{hash::sha256d, peer::AcquireError};

fn chipnet() -> (chain::Chain, Vec<[u8; 80]>) {
    let context: Vec<[u8; 80]> =
        include_str!("../../../../tests/fixtures/chipnet-325617-325627.headers.hex")
            .lines()
            .map(|line| bytes(line).try_into().unwrap())
            .collect();
    let headers: Vec<[u8; 80]> =
        include_str!("../../../../tests/fixtures/chipnet-325628-325635.headers.hex")
            .lines()
            .map(|line| bytes(line).try_into().unwrap())
            .collect();
    (
        chain::Chain::new(Profile::Chipnet, &context).unwrap(),
        headers,
    )
}

#[test]
fn directory_header_snapshot_selects_the_requested_branch_and_refuses_an_older_head() {
    let scratch = Scratch::new();
    let path = scratch.0.join("headers.bin");
    let (mut chain, headers) = chipnet();
    let deadline = Instant::now() + Duration::from_secs(10);
    fs::write(&path, headers.as_flattened()).unwrap();
    let anchor = header_download::Request::prepare(&chain, &chain.selected_tip().hash).unwrap();
    assert_eq!(
        receive_directory::headers(&scratch.0, &anchor, deadline).unwrap(),
        headers
    );

    chain.replay_batch(&headers).unwrap();
    let request = header_download::Request::prepare(&chain, &sha256d(&headers[2])).unwrap();
    assert_eq!(
        receive_directory::headers(&scratch.0, &request, deadline).unwrap(),
        headers[3..]
    );
    let current = header_download::Request::prepare(&chain, &chain.selected_tip().hash).unwrap();
    assert!(
        receive_directory::headers(&scratch.0, &current, deadline)
            .unwrap()
            .is_empty()
    );
    fs::write(path, headers[..3].as_flattened()).unwrap();
    assert!(matches!(
        receive_directory::headers(&scratch.0, &current, deadline),
        Err(Error::PeerBehind)
    ));
}

#[test]
fn directory_header_snapshot_checks_linkage_beyond_the_first_batch() {
    let scratch = Scratch::new();
    let path = scratch.0.join("headers.bin");
    let (chain, _) = chipnet();
    let anchor = header_download::Request::prepare(&chain, &chain.selected_tip().hash).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    // Synthetic headers exercise file linkage only. The engine independently
    // checks contextual proof of work before any acquired header is admitted.
    let mut headers = Vec::new();
    let mut parent = Profile::Chipnet.checkpoint_hash();
    for nonce in 0u32..2_001 {
        let mut header = [0; 80];
        header[4..36].copy_from_slice(&parent);
        header[76..].copy_from_slice(&nonce.to_le_bytes());
        parent = sha256d(&header);
        headers.push(header);
    }
    fs::write(&path, headers.as_flattened()).unwrap();
    assert_eq!(
        receive_directory::headers(&scratch.0, &anchor, deadline).unwrap(),
        headers[..2_000]
    );
    headers[2_000][4] ^= 1;
    fs::write(&path, headers.as_flattened()).unwrap();
    assert!(matches!(
        receive_directory::headers(&scratch.0, &anchor, deadline),
        Err(Error::Acquire(AcquireError::Protocol(_)))
    ));
}

use super::*;
use std::{io::Write, sync::mpsc};

#[test]
fn discovery_wait_expires_during_silence_and_refuses_a_complete_queued_reply() {
    let (client, mut peer) = UnixStream::pair().unwrap();
    let (done, pending) = mpsc::channel();
    let reader = thread::spawn(move || {
        let mut stream = FramedStream::new(client).unwrap();
        stream.switch_to_application_frames().unwrap();
        assert!(matches!(stream.poll_read().unwrap(), ReadStatus::Pending));
        let deadline = Instant::now() + Duration::from_millis(15);
        let result = read(&mut stream, Some(deadline));
        done.send((result, deadline, Instant::now(), stream))
            .unwrap();
    });

    // Keep the peer open and silent until the read returns. The watchdog
    // closes it on regression so a missing deadline cannot hang this test.
    let Ok((result, deadline, finished, mut stream)) = pending.recv_timeout(Duration::from_secs(2))
    else {
        drop(peer);
        reader.join().unwrap();
        panic!("discovery read did not finish with a silent connected peer");
    };
    reader.join().unwrap();
    assert!(result.is_err());
    assert!(finished >= deadline);

    let payload = br#"{"version":1,"id":"cli","error":{"code":"busy","message":"Authority is busy.","operation_id":null}}"#;
    peer.write_all(&u32::try_from(payload.len()).unwrap().to_be_bytes())
        .unwrap();
    peer.write_all(payload).unwrap();
    assert!(read(&mut stream, Some(deadline)).is_err());
    assert_eq!(read(&mut stream, None).unwrap().as_bytes(), payload);
}

use super::*;

struct Prefix {
    limit: usize,
    bytes: Vec<u8>,
}
impl Write for Prefix {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let n = bytes.len().min(self.limit.saturating_sub(self.bytes.len()));
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "closed public output",
            ));
        }
        self.bytes.extend_from_slice(&bytes[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
#[test]
fn recovery_output_failure_keeps_only_the_accepted_fixed_ack_prefix() {
    assert_eq!(RECOVERED, b"{\"ok\":true,\"data\":{\"recovered\":true}}\n");
    for limit in 0..RECOVERED.len() {
        let mut output = Prefix {
            limit,
            bytes: Vec::new(),
        };
        assert_eq!(
            write_response(&mut output, Some(RECOVERED)),
            ExitCode::FAILURE
        );
        assert_eq!(output.bytes, RECOVERED[..limit]);
    }
    let mut output = Vec::new();
    assert_eq!(
        write_response(&mut output, Some(RECOVERED)),
        ExitCode::SUCCESS
    );
    assert_eq!(output, RECOVERED);
    output.clear();
    assert_eq!(write_response(&mut output, None), ExitCode::FAILURE);
    assert_eq!(output, UNAVAILABLE);
}

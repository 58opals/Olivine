use std::{
    process::{Child, Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

// Reap the executable even if a peer assertion aborts the test. Watch tests
// stop it externally through the same process boundary as an operator.
pub struct Process(Option<Child>);

impl Process {
    pub fn spawn(command: &mut Command) -> Self {
        Self(Some(
            command
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        ))
    }

    pub fn wait(mut self, timeout: Duration) -> Output {
        let deadline = Instant::now() + timeout;
        loop {
            if self.0.as_mut().unwrap().try_wait().unwrap().is_some() {
                return self.0.take().unwrap().wait_with_output().unwrap();
            }
            assert!(Instant::now() < deadline, "executable did not finish");
            thread::sleep(Duration::from_millis(10));
        }
    }

    pub fn stop(mut self) -> Output {
        let mut child = self.0.take().unwrap();
        assert!(
            child.try_wait().unwrap().is_none(),
            "watch exited before external stop"
        );
        child.kill().unwrap();
        child.wait_with_output().unwrap()
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        if let Some(child) = self.0.as_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

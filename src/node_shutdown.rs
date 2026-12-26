//! Node-only process lifecycle. Console/pipe input is deliberately not a
//! Tokio blocking task: a pending blocking stdin read cannot be cancelled,
//! and would prevent the runtime from shutting down on an idle console.
use std::io::{self, BufRead, Read};
use tokio::sync::mpsc;

pub struct Signals {
    #[cfg(unix)]
    interrupt: tokio::signal::unix::Signal,
    #[cfg(unix)]
    terminate: tokio::signal::unix::Signal,
    #[cfg(windows)]
    interrupt: tokio::signal::windows::CtrlC,
    #[cfg(windows)]
    terminate: tokio::signal::windows::CtrlBreak,
}

impl Signals {
    pub(super) fn install() -> io::Result<Self> {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            Ok(Self {
                interrupt: signal(SignalKind::interrupt())?,
                terminate: signal(SignalKind::terminate())?,
            })
        }
        #[cfg(windows)]
        {
            Ok(Self {
                interrupt: tokio::signal::windows::ctrl_c()?,
                terminate: tokio::signal::windows::ctrl_break()?,
            })
        }
        #[cfg(not(any(unix, windows)))]
        Err(io::Error::other(
            "node shutdown signals unsupported on this platform",
        ))
    }

    pub(super) async fn wait(&mut self) -> io::Result<&'static str> {
        #[cfg(unix)]
        let names = ("SIGINT", "SIGTERM");
        #[cfg(windows)]
        let names = ("CTRL+C", "CTRL+BREAK");
        #[cfg(any(unix, windows))]
        {
            let (event, name) = tokio::select! {
                event = self.interrupt.recv() => (event, names.0),
                event = self.terminate.recv() => (event, names.1),
            };
            event
                .map(|_| name)
                .ok_or_else(|| io::Error::other("shutdown signal stream closed"))
        }
        #[cfg(not(any(unix, windows)))]
        Err(io::Error::other(
            "node shutdown signals unsupported on this platform",
        ))
    }
}

const MAX_FRAME: usize = 4096;
const QUEUE_DEPTH: usize = 16;

// Bound bytes before allocating the full line, including optional CRLF.
// An oversized/invalid frame closes the control reader rather than treating
// its suffix as another command. EOF alone never stops a headless node.
fn read_frame(reader: &mut impl BufRead) -> io::Result<Option<String>> {
    let mut bytes = Vec::new();
    let n = reader
        .take((MAX_FRAME + 2) as u64)
        .read_until(b'\n', &mut bytes)?;
    if n == 0 {
        return Ok(None);
    }
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
        if bytes.last() == Some(&b'\r') {
            bytes.pop();
        }
    }
    if bytes.len() > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "local control frame exceeds 4096 bytes",
        ));
    }
    String::from_utf8(bytes).map(Some).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "local control frame is not UTF-8",
        )
    })
}

pub(super) fn control_reader() -> io::Result<mpsc::Receiver<io::Result<String>>> {
    let (tx, rx) = mpsc::channel(QUEUE_DEPTH);
    // Detached OS thread: only this thread owns stdin and it never owns node
    // state, keys or transport. Dropping rx unblocks a pending channel send.
    // A read already blocked in the OS ends at process exit, not runtime drop.
    std::thread::Builder::new()
        .name("dh-local-control".into())
        .spawn(move || {
            let stdin = io::stdin();
            let mut reader = stdin.lock();
            loop {
                match read_frame(&mut reader) {
                    Ok(Some(line)) => {
                        if tx.blocking_send(Ok(line)).is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(error) => {
                        let _ = tx.blocking_send(Err(error));
                        break;
                    }
                }
            }
        })?;
    Ok(rx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn control_frames_keep_crlf_and_eof_semantics() {
        let mut input = Cursor::new(b"first\r\nsecond\nlast");
        assert_eq!(read_frame(&mut input).unwrap().as_deref(), Some("first"));
        assert_eq!(read_frame(&mut input).unwrap().as_deref(), Some("second"));
        assert_eq!(read_frame(&mut input).unwrap().as_deref(), Some("last"));
        assert!(read_frame(&mut input).unwrap().is_none());
    }

    #[test]
    fn control_frames_are_bounded_before_parsing() {
        let mut good = vec![b'x'; MAX_FRAME];
        good.extend_from_slice(b"\r\n");
        assert_eq!(
            read_frame(&mut Cursor::new(good)).unwrap().unwrap().len(),
            MAX_FRAME
        );
        let mut large = Cursor::new(vec![b'x'; MAX_FRAME * 100]);
        assert!(read_frame(&mut large).is_err());
        assert_eq!(large.position(), (MAX_FRAME + 2) as u64);
        assert!(read_frame(&mut Cursor::new([0xff, b'\n'])).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn signal_child() {
        let Some(path) = std::env::var_os("DH_SHUTDOWN_TEST_CHILD_DIR") else {
            return;
        };
        let path = std::path::PathBuf::from(path);
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let mut signals = Signals::install().unwrap();
            let lock =
                crate::process_lock::ProcessLock::acquire(&path.join("host-offers.lock")).unwrap();
            let _reader = control_reader().unwrap();
            std::fs::write(path.join("ready"), b"ready").unwrap();
            let name = signals.wait().await.unwrap();
            drop(lock);
            std::fs::write(path.join("stopped"), name).unwrap();
        });
        // The parent intentionally keeps stdin open with no input. This
        // runtime drop must not wait for a blocking console read.
        drop(runtime);
    }

    #[cfg(unix)]
    #[test]
    fn unix_signals_exit_even_with_idle_stdin() {
        use std::process::{Child, Command, Stdio};
        use std::time::{Duration, Instant};
        struct ChildGuard(Child);
        impl Drop for ChildGuard {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        for (signal, name) in [(libc::SIGINT, "SIGINT"), (libc::SIGTERM, "SIGTERM")] {
            let dir = crate::owner_file_access::private_test_dir();
            let mut child = ChildGuard(
                Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "node_shutdown::tests::signal_child",
                        "--nocapture",
                    ])
                    .env("DH_SHUTDOWN_TEST_CHILD_DIR", dir.path())
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .unwrap(),
            );
            let _stdin = child.0.stdin.take().unwrap();
            let deadline = Instant::now() + Duration::from_secs(15);
            while !dir.path().join("ready").exists() {
                assert!(
                    child.0.try_wait().unwrap().is_none(),
                    "child exited before signal registration"
                );
                assert!(Instant::now() < deadline, "child did not become ready");
                std::thread::sleep(Duration::from_millis(20));
            }
            let lock = dir.path().join("host-offers.lock");
            assert!(crate::process_lock::ProcessLock::acquire(&lock).is_err());
            // Only signal the child we just spawned.
            assert_eq!(
                unsafe { libc::kill(child.0.id() as libc::pid_t, signal) },
                0
            );
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                if let Some(status) = child.0.try_wait().unwrap() {
                    assert!(status.success(), "signal child failed: {status}");
                    break;
                }
                assert!(Instant::now() < deadline, "runtime hung with stdin open");
                std::thread::sleep(Duration::from_millis(20));
            }
            assert_eq!(
                std::fs::read_to_string(dir.path().join("stopped")).unwrap(),
                name
            );
            assert!(crate::process_lock::ProcessLock::acquire(&lock).is_ok());
        }
    }
}

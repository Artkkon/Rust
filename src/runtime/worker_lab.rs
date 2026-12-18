//! Process lifetime experiment only. The child accepts no guest bytes or paths.
//! A local review ticket cannot invoke it. No OS privilege isolation is implied.
use super::{build_demo_wasm_app, execute_workload_in_sandbox};
use crate::owner_file_access::private_test_dir;
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::Path,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const MODE: &str = "DH_RUNTIME_LAB_CASE";
const RESPONSE: &[u8] = b"DecentralHost Wasm Microservice (Sandbox OK) | Route: /worker";
const POLL: Duration = Duration::from_millis(5);

#[test]
#[ignore = "internal child of the fixed WASM process tests"]
fn child() {
    let mode = std::env::var(MODE).unwrap();
    assert!(matches!(
        mode.as_str(),
        "demo" | "before" | "after" | "failed" | "oversize"
    ));
    let live = File::create_new("live").unwrap();
    live.try_lock().unwrap();
    File::create_new("ready")
        .unwrap()
        .write_all(&std::process::id().to_be_bytes())
        .unwrap();
    if mode == "before" {
        thread::sleep(Duration::from_secs(60));
    }
    let bytes = execute_workload_in_sandbox(&build_demo_wasm_app(), "/worker", 1).unwrap();
    let mut out = File::create_new("reply").unwrap();
    out.write_all(&bytes).unwrap();
    if mode == "oversize" {
        out.write_all(&[0]).unwrap();
    }
    drop(out);
    if mode == "after" {
        File::create_new("waiting").unwrap();
        thread::sleep(Duration::from_secs(60));
    }
    assert_ne!(mode, "failed", "injected failure after output");
}

struct Running(Child);

impl Running {
    fn stop(&mut self) -> io::Result<()> {
        if self.0.try_wait()?.is_none() {
            if let Err(err) = self.0.kill() {
                // A concurrent normal exit is possible. Never accept its output.
                if self.0.try_wait()?.is_none() {
                    return Err(err);
                }
            }
        }
        self.0.wait()?;
        Ok(())
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

#[derive(Debug, PartialEq)]
enum Outcome {
    Completed,
    Timeout,
    Cancelled,
    Failed,
}

fn supervise(
    root: &Path,
    mode: &str,
    budget: Duration,
    cancelled: impl Fn() -> bool,
) -> io::Result<Outcome> {
    let deadline = Instant::now()
        .checked_add(budget)
        .ok_or_else(|| io::Error::other("invalid budget"))?;
    let interrupted = || {
        if cancelled() {
            Some(Outcome::Cancelled)
        } else if Instant::now() >= deadline {
            Some(Outcome::Timeout)
        } else {
            None
        }
    };
    let mut cmd = Command::new(std::env::current_exe()?);
    cmd.args([
        "--exact",
        "runtime::worker_lab::child",
        "--ignored",
        "--nocapture",
    ])
    .current_dir(root)
    .env_clear()
    .env(MODE, mode)
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::null());
    #[cfg(windows)]
    if let Some(system) = std::env::var_os("SystemRoot") {
        cmd.env("SystemRoot", system);
    }
    if let Some(reason) = interrupted() {
        return Ok(reason);
    }
    let mut running = Running(cmd.spawn()?);
    let pid = running.0.id();
    loop {
        if let Some(reason) = interrupted() {
            running.stop()?;
            return Ok(reason);
        }
        if let Some(status) = running.0.try_wait()? {
            if !status.success() {
                return Ok(Outcome::Failed);
            }
            break;
        }
        thread::sleep(POLL.min(deadline.saturating_duration_since(Instant::now())));
    }
    // A test filter matching zero tests can also exit successfully.
    let mut reply = Vec::new();
    File::open(root.join("reply"))?
        .take(RESPONSE.len() as u64 + 1)
        .read_to_end(&mut reply)?;
    if let Some(reason) = interrupted() {
        return Ok(reason);
    }
    let mut ready = Vec::new();
    File::open(root.join("ready"))?
        .take(5)
        .read_to_end(&mut ready)?;
    if ready != pid.to_be_bytes() || reply != RESPONSE {
        return Ok(Outcome::Failed);
    }
    Ok(interrupted().unwrap_or(Outcome::Completed))
}

#[test]
fn fixed_guest_requires_complete_output_and_clean_exit() {
    for (mode, expected) in [
        ("demo", Outcome::Completed),
        ("failed", Outcome::Failed),
        ("oversize", Outcome::Failed),
    ] {
        let dir = private_test_dir();
        assert_eq!(
            supervise(dir.path(), mode, Duration::from_secs(15), || false).unwrap(),
            expected
        );
        assert!(fs::read(dir.path().join("reply"))
            .unwrap()
            .starts_with(RESPONSE));
    }
}

#[test]
fn expired_or_cancelled_before_spawn() {
    let dir = private_test_dir();
    assert_eq!(
        supervise(dir.path(), "demo", Duration::ZERO, || false).unwrap(),
        Outcome::Timeout
    );
    assert_eq!(
        supervise(dir.path(), "demo", Duration::from_secs(15), || true).unwrap(),
        Outcome::Cancelled
    );
    assert!(fs::read_dir(dir.path()).unwrap().next().is_none());
}

fn assert_lock_released(root: &Path) {
    File::options()
        .read(true)
        .write(true)
        .open(root.join("live"))
        .unwrap()
        .try_lock()
        .expect("child still holds lock");
}

#[test]
fn deadline_covers_precompile_stall() {
    let dir = private_test_dir();
    let start = Instant::now();
    let budget = Duration::from_secs(3);
    let outcome = supervise(dir.path(), "before", budget, || false).unwrap();
    assert_eq!(outcome, Outcome::Timeout);
    assert!(start.elapsed() >= budget && start.elapsed() < Duration::from_secs(15));
    assert!(dir.path().join("ready").is_file());
    assert_lock_released(dir.path());
    assert!(!dir.path().join("reply").try_exists().unwrap());
}

#[test]
fn cancellation_discards_complete_but_uncommitted_output() {
    let dir = private_test_dir();
    let outcome = supervise(dir.path(), "after", Duration::from_secs(15), || {
        dir.path().join("waiting").is_file()
    })
    .unwrap();
    assert_eq!(outcome, Outcome::Cancelled);
    assert_lock_released(dir.path());
    assert_eq!(fs::read(dir.path().join("reply")).unwrap(), RESPONSE);
}

//! Process lifetime experiment only. The child accepts no guest bytes or paths.
//! A local review ticket cannot invoke it. No OS privilege isolation is implied.
use super::{build_demo_wasm_app, execute_with_engine};
#[cfg_attr(windows, path = "worker_lab/windows.rs")]
#[cfg_attr(target_os = "linux", path = "worker_lab/linux.rs")]
mod os;
const MEMORY: usize = 512 * 1024 * 1024;
const CPU_SECS: u64 = 3;
const START: u8 = 0xA5;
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
pub(super) const RESPONSE: &[u8] = b"DecentralHost Wasm Microservice (Sandbox OK) | Route: /worker";
const POLL: Duration = Duration::from_millis(5);

#[test]
#[ignore = "internal child of the fixed WASM process tests"]
fn child() {
    let mode = std::env::var(MODE).unwrap();
    // The trusted harness can start, but no fixture or compiler before admission.
    let mut gate = [0];
    std::io::stdin().read_exact(&mut gate).unwrap();
    assert_eq!(gate, [START]);
    assert!(matches!(
        mode.as_str(),
        "demo" | "before" | "after" | "failed" | "oversize" | "uncommitted" | "probe" | "busy"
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
    if mode == "busy" {
        loop {
            std::hint::spin_loop();
        }
    }
    if mode == "probe" {
        os::probe_memory();
    }
    // Keep the test engine's virtual reservation inside the process budget.
    let mut config = wasmtime::Config::new();
    config
        .consume_fuel(true)
        .memory_reservation(1024 * 1024)
        .memory_reservation_for_growth(0);
    let engine = wasmtime::Engine::new(&config).unwrap();
    let bytes = execute_with_engine(engine, &build_demo_wasm_app(), "/worker", 1).unwrap();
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
    if mode != "uncommitted" {
        File::create_new("completed")
            .unwrap()
            .write_all(&std::process::id().to_be_bytes())
            .unwrap();
    }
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
pub(super) enum Outcome {
    Completed,
    Timeout,
    Cancelled,
    Failed,
}

fn command(root: &Path, mode: &str) -> io::Result<Command> {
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
    .stdin(Stdio::piped())
    .stdout(Stdio::null())
    .stderr(Stdio::null());
    #[cfg(windows)]
    if let Some(system) = std::env::var_os("SystemRoot") {
        cmd.env("SystemRoot", system);
    }
    Ok(cmd)
}

fn start(mut cmd: Command) -> io::Result<(Running, os::Limits)> {
    let limits = os::Limits::configure(&mut cmd)?;
    let mut running = Running(cmd.spawn()?);
    limits.attach(&running.0)?;
    running.0.stdin.take().unwrap().write_all(&[START])?;
    Ok((running, limits))
}

fn completed(root: &Path, pid: u32) -> io::Result<bool> {
    let mut bytes = Vec::new();
    match File::open(root.join("completed")) {
        Ok(f) => f.take(5).read_to_end(&mut bytes)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    Ok(bytes == pid.to_be_bytes())
}

pub(super) fn supervise(
    root: &Path,
    mode: &str,
    budget: Duration,
    cancelled: impl Fn() -> bool,
) -> io::Result<Outcome> {
    supervise_with_reply(root, mode, budget, cancelled).map(|(status, _)| status)
}

// Transfer the exact buffer that passed the supervisor checks. A reply on disk
// by itself is never sufficient, including after cancellation or a late exit.
pub(super) fn supervise_with_reply(
    root: &Path,
    mode: &str,
    budget: Duration,
    cancelled: impl Fn() -> bool,
) -> io::Result<(Outcome, Option<Vec<u8>>)> {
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
    let cmd = command(root, mode)?;
    if let Some(reason) = interrupted() {
        return Ok((reason, None));
    }
    let (mut running, _limits) = start(cmd)?;
    let pid = running.0.id();
    loop {
        if let Some(reason) = interrupted() {
            running.stop()?;
            return Ok((reason, None));
        }
        if let Some(status) = running.0.try_wait()? {
            if !status.success() {
                return Ok((Outcome::Failed, None));
            }
            break;
        }
        thread::sleep(POLL.min(deadline.saturating_duration_since(Instant::now())));
    }
    // A killed job can report exit code zero on Windows. Require a final
    // event from the trusted harness even when its reply looks complete.
    if !completed(root, pid)? {
        return Ok((Outcome::Failed, None));
    }
    // A test filter matching zero tests can also exit successfully.
    let mut reply = Vec::new();
    File::open(root.join("reply"))?
        .take(RESPONSE.len() as u64 + 1)
        .read_to_end(&mut reply)?;
    if let Some(reason) = interrupted() {
        return Ok((reason, None));
    }
    let mut ready = Vec::new();
    File::open(root.join("ready"))?
        .take(5)
        .read_to_end(&mut ready)?;
    if ready != pid.to_be_bytes() || reply != RESPONSE {
        return Ok((Outcome::Failed, None));
    }
    match interrupted() {
        Some(reason) => Ok((reason, None)),
        None => Ok((Outcome::Completed, Some(reply))),
    }
}

#[test]
fn fixed_guest_requires_complete_output_and_clean_exit() {
    for (mode, expected) in [
        ("demo", Outcome::Completed),
        ("probe", Outcome::Completed),
        ("failed", Outcome::Failed),
        ("uncommitted", Outcome::Failed),
        ("oversize", Outcome::Failed),
    ] {
        let dir = private_test_dir();
        assert_eq!(
            supervise(dir.path(), mode, Duration::from_secs(15), || false).unwrap(),
            expected
        );
        assert!(
            fs::read(dir.path().join("reply"))
                .unwrap()
                .starts_with(RESPONSE)
        );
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

fn wait_for_exit(running: &mut Running, limit: Duration) -> std::process::ExitStatus {
    let deadline = Instant::now() + limit;
    loop {
        if let Some(status) = running.0.try_wait().unwrap() {
            return status;
        }
        assert!(Instant::now() < deadline, "OS did not stop the worker");
        thread::sleep(POLL);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn inherited_cpu_limit_is_not_relaxed() {
    use std::os::unix::process::CommandExt;
    let dir = private_test_dir();
    let mut cmd = command(dir.path(), "probe").unwrap();
    unsafe {
        cmd.pre_exec(|| {
            let mut limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::getrlimit(libc::RLIMIT_CPU, &mut limit) != 0 {
                return Err(io::Error::last_os_error());
            }
            limit.rlim_cur = limit.rlim_cur.min(2);
            limit.rlim_max = limit.rlim_cur;
            if libc::setrlimit(libc::RLIMIT_CPU, &limit) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let limits = os::Limits::configure(&mut cmd).unwrap();
    let mut running = Running(cmd.spawn().unwrap());
    limits.attach(&running.0).unwrap();
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    assert_eq!(
        unsafe {
            libc::prlimit(
                running.0.id() as libc::pid_t,
                libc::RLIMIT_CPU,
                std::ptr::null(),
                &mut limit,
            )
        },
        0
    );
    assert!(limit.rlim_cur <= 2);
    assert_eq!(limit.rlim_cur, limit.rlim_max);
    running.0.stdin.take().unwrap().write_all(&[START]).unwrap();
    assert!(wait_for_exit(&mut running, Duration::from_secs(15)).success());
    assert!(completed(dir.path(), running.0.id()).unwrap());
}

#[test]
fn closed_gate_cannot_start_guest() {
    let dir = private_test_dir();
    let mut cmd = command(dir.path(), "demo").unwrap();
    let limits = os::Limits::configure(&mut cmd).unwrap();
    let mut running = Running(cmd.spawn().unwrap());
    limits.attach(&running.0).unwrap();
    drop(running.0.stdin.take());
    assert!(!wait_for_exit(&mut running, Duration::from_secs(10)).success());
    assert!(fs::read_dir(dir.path()).unwrap().next().is_none());
}

#[test]
fn os_stops_busy_worker_before_watchdog() {
    let dir = private_test_dir();
    let start_time = Instant::now();
    let (mut running, _limits) = start(command(dir.path(), "busy").unwrap()).unwrap();
    let status = wait_for_exit(&mut running, Duration::from_secs(30));
    assert!(!status.success());
    assert!(dir.path().join("ready").is_file());
    assert!(start_time.elapsed() >= Duration::from_secs(CPU_SECS - 1));
    #[cfg(target_os = "linux")]
    assert_eq!(
        std::os::unix::process::ExitStatusExt::signal(&status),
        Some(libc::SIGKILL)
    );
    assert_lock_released(dir.path());
    assert!(!dir.path().join("reply").try_exists().unwrap());
}

#[test]
fn losing_supervisor_stops_live_worker() {
    let dir = private_test_dir();
    let root = dir.path().to_owned();
    // Linux tracks the spawning thread. Windows tracks the last job handle.
    // Return the child handle so the test can reap without triggering Running::drop.
    let mut running = thread::spawn(move || {
        let (mut running, _limits) = start(command(&root, "after").unwrap()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while !root.join("waiting").is_file() {
            assert!(Instant::now() < deadline);
            assert!(running.0.try_wait().unwrap().is_none());
            thread::sleep(POLL);
        }
        let live = File::options()
            .read(true)
            .write(true)
            .open(root.join("live"))
            .unwrap();
        assert!(matches!(live.try_lock(), Err(fs::TryLockError::WouldBlock)));
        assert!(running.0.try_wait().unwrap().is_none());
        running
    })
    .join()
    .unwrap();
    let status = wait_for_exit(&mut running, Duration::from_secs(10));
    eprintln!("supervisor loss: {status}");
    assert!(!completed(dir.path(), running.0.id()).unwrap());
    #[cfg(target_os = "linux")]
    assert_eq!(
        std::os::unix::process::ExitStatusExt::signal(&status),
        Some(libc::SIGKILL)
    );
    assert_lock_released(dir.path());
    assert_eq!(fs::read(dir.path().join("reply")).unwrap(), RESPONSE);
}

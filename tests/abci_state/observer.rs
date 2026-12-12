//! Opt-in real engine handshakes against fresh synthetic checkpoints.
#[path = "validators.rs"]
mod validator_lab;
use crate::{
    machine::checkpoint::{
        session::{server::Server, Session},
        Store,
    },
    pins, validators, LABELS, X, Y,
};
use std::path::{Path, PathBuf};
use std::{
    env, fs,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

fn command(exe: &Path, home: &Path, action: &str) -> Command {
    let mut cmd = Command::new(exe);
    cmd.env_clear()
        .current_dir(home)
        .args([action, "--home", "."])
        .stdin(Stdio::null());
    if let Some(root) = env::var_os("SystemRoot") {
        cmd.env("SystemRoot", root);
    }
    cmd
}

struct Engine(Child);
impl Drop for Engine {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn engine() -> PathBuf {
    let exe = fs::canonicalize(env::var_os("DH_COMETBFT").expect("set DH_COMETBFT")).unwrap();
    let build = Command::new("go")
        .args(["version", "-m"])
        .arg(&exe)
        .output()
        .expect("go version -m");
    let metadata = String::from_utf8_lossy(&build.stdout);
    assert!(build.status.success() && metadata.lines().any(|l| l.trim()=="mod\tgithub.com/cometbft/cometbft\tv0.38.27\th1:8HZKn/budpvTemBcSEMSA37yTdGA0O1hCT1v2rJg7CA=")
        && metadata.lines().any(|l| l.trim()=="path\tgithub.com/cometbft/cometbft/cmd/cometbft"),"unexpected CometBFT build metadata");

    exe
}

#[test]
#[ignore = "requires Go on PATH and DH_COMETBFT pointing to a trusted v0.38.27 binary"]
fn observer_handshake() {
    let exe = engine();
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    fs::create_dir(home.join("config")).unwrap();
    fs::write(
        home.join("config/genesis.json"),
        include_bytes!("observer_genesis.json"),
    )
    .unwrap();
    let hash = handshake(&exe, home, &validators(), "This node is not a validator");
    dir.close().unwrap();
    println!("PASS: CometBFT observer handshake at height 0, AppHash {hash}");
}

fn handshake(exe: &Path, home: &Path, keys: &[[u8; 32]; 5], role: &str) -> String {
    let entries = vec![(pins(X), LABELS), (pins(Y), LABELS)];
    let store = Store::create(&home.join("lab"), keys, &entries).unwrap();
    let app = Session::new(store);
    let hash: String = app
        .info()
        .unwrap()
        .app_hash
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect();
    let server = Server::bind(app, entries).unwrap();
    let addr = server.address().unwrap();
    fs::write(
        home.join("config/config.toml"),
        format!(
            r#"proxy_app = "tcp://{addr}"
[rpc]
laddr = ""
[p2p]
laddr = "tcp://127.0.0.1:0"
pex = false
upnp = false
"#
        ),
    )
    .unwrap();
    let log = home.join("handshake.log");
    let file = fs::File::create(&log).unwrap();
    let mut cmd = command(exe, home, "start");
    cmd.stdout(file.try_clone().unwrap()).stderr(file);
    thread::scope(|scope| {
        let mut node = Engine(cmd.spawn().unwrap());
        drop(cmd);
        let worker = scope.spawn(move || server.serve(4));
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let output = fs::read_to_string(&log).unwrap();
            let synced = output.lines().any(|line| {
                line.contains("Completed ABCI Handshake")
                    && line.contains("appHeight=0")
                    && line.contains(&format!("appHash={hash}"))
            });
            if synced && output.contains(role) {
                break;
            }
            assert!(
                node.0.try_wait().unwrap().is_none()
                    && !worker.is_finished()
                    && Instant::now() < deadline,
                "engine did not sync as {role}: {output}"
            );
            thread::sleep(Duration::from_millis(40));
        }
        assert!(node.0.try_wait().unwrap().is_none() && !worker.is_finished());
        drop(node);
        // Forced shutdown can reset the engine sockets on Windows.
        if let Err(e) = worker.join().unwrap() {
            assert!(
                matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                ),
                "{e}"
            );
        }
    });
    hash
}

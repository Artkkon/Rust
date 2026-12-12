//! Opt-in real engine handshake against a fresh synthetic checkpoint.
use crate::{
    machine::checkpoint::{
        session::{server::Server, Session},
        Store,
    },
    pins, validators, LABELS, X, Y,
};
use std::{
    env, fs,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

struct Observer(Child);
impl Drop for Observer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
#[ignore = "requires Go on PATH and DH_COMETBFT pointing to a trusted v0.38.27 binary"]
fn observer_handshake() {
    let exe = fs::canonicalize(env::var_os("DH_COMETBFT").expect("set DH_COMETBFT")).unwrap();
    let build = Command::new("go")
        .args(["version", "-m"])
        .arg(&exe)
        .output()
        .expect("go version -m");
    let metadata = String::from_utf8_lossy(&build.stdout);
    assert!(build.status.success() && metadata.lines().any(|l| l.trim()=="mod\tgithub.com/cometbft/cometbft\tv0.38.27\th1:8HZKn/budpvTemBcSEMSA37yTdGA0O1hCT1v2rJg7CA=")
        && metadata.lines().any(|l| l.trim()=="path\tgithub.com/cometbft/cometbft/cmd/cometbft"),"unexpected CometBFT build metadata");

    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    fs::create_dir(home.join("config")).unwrap();
    fs::write(
        home.join("config/genesis.json"),
        include_bytes!("observer_genesis.json"),
    )
    .unwrap();
    let entries = vec![(pins(X), LABELS), (pins(Y), LABELS)];
    let store = Store::create(&home.join("lab"), &validators(), &entries).unwrap();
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
    let log = home.join("observer.log");
    let file = fs::File::create(&log).unwrap();
    let mut cmd = Command::new(exe);
    cmd.env_clear()
        .current_dir(home)
        .args(["start", "--home", "."])
        .stdin(Stdio::null())
        .stdout(file.try_clone().unwrap())
        .stderr(file);
    if let Some(root) = env::var_os("SystemRoot") {
        cmd.env("SystemRoot", root);
    }
    thread::scope(|scope| {
        let mut node = Observer(cmd.spawn().unwrap());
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
            if synced && output.contains("This node is not a validator") {
                break;
            }
            assert!(
                node.0.try_wait().unwrap().is_none()
                    && !worker.is_finished()
                    && Instant::now() < deadline,
                "observer did not sync: {output}"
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
    dir.close().unwrap();
    println!("PASS: CometBFT observer handshake at height 0, AppHash {hash}");
}

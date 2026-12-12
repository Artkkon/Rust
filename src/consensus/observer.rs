//! Disposable loopback observer. Never start a user-supplied engine home.
use super::{Store, INVALID};
use crate::consensus::{
    machine::checkpoint::session::{server::Server, Session},
    roles::Pins,
};
use sha2::{Digest, Sha256};
use std::{
    env, fs,
    io::{self, Read},
    path::Path,
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

type Id = [u8; 32];
const ERROR: &str = "isolated CometBFT observer handshake failed";

// Standard base64 for exactly 32 public bytes.
fn public_key(key: Id) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut result = String::with_capacity(44);
    let mut bits = 0u16;
    let mut count = 0;
    for b in key {
        bits = (bits << 8) | u16::from(b);
        count += 8;
        while count >= 6 {
            count -= 6;
            result.push(ALPHABET[((bits >> count) & 63) as usize] as char);
        }
    }
    result.push(ALPHABET[((bits << 2) & 63) as usize] as char);
    result.push('=');
    result
}

pub(super) struct Engine<'a>(pub(super) Child, pub(super) &'a AtomicBool);
impl Drop for Engine<'_> {
    fn drop(&mut self) {
        self.1.store(true, Ordering::Release);
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn handshake(exe: &Path, home: &Path, server: Server<'_>, hash: &str) -> io::Result<()> {
    let path = home.join("observer.log");
    let log = fs::File::create(&path)?;
    let mut cmd = command(exe, home, "start");
    cmd.stdout(log.try_clone()?).stderr(log);
    let stop = AtomicBool::new(false);
    thread::scope(|scope| {
        let mut child = Engine(cmd.spawn()?, &stop);
        let worker = scope.spawn(|| server.serve_observer(&stop));
        let deadline = Instant::now() + Duration::from_secs(15);
        let expected = format!("appHash={}", hash.to_ascii_uppercase());
        let synced = loop {
            if worker.is_finished() || child.0.try_wait()?.is_some() || Instant::now() >= deadline {
                break false;
            }
            let mut bytes = Vec::new();
            fs::File::open(&path)?
                .take(262145)
                .read_to_end(&mut bytes)?;
            if bytes.len() > 262144 {
                break false;
            }
            let text = String::from_utf8_lossy(&bytes);
            if text.contains("This node is not a validator")
                && text.lines().any(|line| {
                    line.contains("Completed ABCI Handshake")
                        && line.contains("appHeight=0")
                        && line.contains(&expected)
                })
            {
                break true;
            }
            thread::sleep(Duration::from_millis(40));
        };
        drop(child);
        worker.join().map_err(|_| io::Error::other(ERROR))??;
        if synced {
            Ok(())
        } else {
            Err(io::Error::other(ERROR))
        }
    })
}

pub(super) fn run<'a>(
    exe: &Path,
    digest: Id,
    store: Store<'a>,
    keys: [Id; 5],
    entries: Vec<(Pins<'a>, [Id; 5])>,
) -> Result<(), &'static str> {
    verify(exe, digest)?;
    let hash: String = store
        .verified_head()
        .map_err(|_| ERROR)?
        .app_hash
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    // parse_pins restricts the chain ID to ASCII letters, digits and hyphens.
    let chain = std::str::from_utf8(entries[0].0.chain).map_err(|_| INVALID)?;
    let genesis = genesis(keys, chain, &hash);
    let dir = tempfile::tempdir().map_err(|_| ERROR)?;
    let config = dir.path().join("config");
    fs::create_dir(&config).map_err(|_| ERROR)?;
    fs::write(config.join("genesis.json"), genesis).map_err(|_| ERROR)?;
    let server = Server::bind(Session::new(store), entries).map_err(|_| ERROR)?;
    let addr = server.address().map_err(|_| ERROR)?;
    fs::write(
        config.join("config.toml"),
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
    .map_err(|_| ERROR)?;
    let result = handshake(exe, dir.path(), server, &hash);
    dir.close()
        .map_err(|_| "observer cleanup failed; keep temporary engine keys private")?;
    result.map_err(|_| ERROR)
}

pub(super) fn command(exe: &Path, home: &Path, action: &str) -> Command {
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

pub(super) fn verify(exe: &Path, digest: Id) -> Result<(), &'static str> {
    if !exe.is_absolute() || !exe.is_file() {
        return Err(INVALID);
    }
    #[cfg(windows)]
    if !exe
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
    {
        return Err(INVALID);
    }
    let mut sha = Sha256::new();
    io::copy(&mut fs::File::open(exe).map_err(|_| INVALID)?, &mut sha).map_err(|_| INVALID)?;
    if Id::from(sha.finalize()) != digest {
        return Err("unexpected CometBFT executable digest");
    }

    Ok(())
}

pub(super) fn genesis(keys: [Id; 5], chain: &str, hash: &str) -> String {
    let members = keys
        .map(|key| {
            format!(
                r#"{{"pub_key":{{"type":"tendermint/PubKeyEd25519","value":"{}"}},"power":"1"}}"#,
                public_key(key)
            )
        })
        .join(",");
    format!(
        r#"{{"genesis_time":"2023-11-14T22:13:20Z","chain_id":"{chain}","initial_height":"1","validators":[{members}],"app_state":{{"dhas_v1":"{hash}"}}}}"#
    )
}

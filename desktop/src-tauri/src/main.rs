#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use sysinfo::Disks;

mod hardware;
#[cfg(feature = "preview")]
mod limits;
#[cfg(feature = "preview")]
#[path = "../../../src/manifest.rs"]
mod manifest;
#[cfg(feature = "preview")]
#[path = "../../../src/privacy_profile.rs"]
mod privacy_profile;
use tauri::{Manager, State};

struct NodeProcess {
    node: Mutex<Option<ManagedNode>>,
    events: Arc<Mutex<VecDeque<ControlEvent>>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ControlEvent {
    command_id: String,
    status: String,
    offer_version: Option<u64>,
    peers_targeted: Option<usize>,
    error_code: Option<String>,
    #[serde(default)]
    peer_id: Option<String>,
    #[serde(default)]
    peer_status: Option<String>,
}

struct ManagedNode {
    child: Child,
    control_stdin: ChildStdin,
}

#[derive(Serialize)]
struct Volume {
    drive: Option<String>,
    total_mib: u64,
    free_mib: u64,
}

// Avoid exposing account names, device names, network paths or mount directories.
fn drive_label(mount: &std::path::Path) -> Option<String> {
    let path = mount.to_str()?;
    if path == "/" {
        return Some("/".into());
    }
    let bytes = path.as_bytes();
    if bytes.len() == 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'/' | b'\\')
    {
        return Some(path[..2].to_ascii_uppercase());
    }
    None
}

#[derive(Serialize)]
struct HostSnapshot {
    preview: bool,
    platform: String,
    cpu_cores: usize,
    total_ram_mb: u64,
    available_ram_mb: u64,
    available_disk_mb: u64,
    volumes: Vec<Volume>,
    node_running: bool,
    node_pid: Option<u32>,
    cpu_model: Option<String>,
    cpu_usage: Option<f32>,
    gpu: Option<hardware::Gpu>,
}

fn node_log_path() -> Result<PathBuf, String> {
    #[cfg(target_os = "windows")]
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .ok_or("LOCALAPPDATA is not available")?;
    #[cfg(not(target_os = "windows"))]
    let base = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/state")))
        .ok_or("Neither XDG_STATE_HOME nor HOME is available")?;
    Ok(base.join("DecentralHost").join("logs").join("node.log"))
}

#[tauri::command]
fn get_node_logs() -> Result<String, String> {
    let path = node_log_path()?;
    if !path.exists() {
        return Ok("Логи узла пока отсутствуют. Запустите узел из раздела «Обзор».".to_string());
    }
    let mut file = File::open(path).map_err(|error| format!("Cannot open node log: {error}"))?;
    let mut contents = String::new();
    file.read_to_string(&mut contents)
        .map_err(|error| format!("Cannot read node log: {error}"))?;
    let lines: Vec<&str> = contents.lines().collect();
    let start = lines.len().saturating_sub(250);
    Ok(lines[start..].join("\n"))
}

fn node_binary_path(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    if let Some(path) = std::env::var_os("DECENTRALHOST_NODE_BIN") {
        return Ok(PathBuf::from(path));
    }
    let current = std::env::current_exe()
        .map_err(|error| format!("Cannot locate desktop executable: {error}"))?;
    let directory = current
        .parent()
        .ok_or("Desktop executable has no parent directory")?;
    #[cfg(target_os = "windows")]
    let candidates = ["decentralhost.exe", "rust.exe"];
    #[cfg(not(target_os = "windows"))]
    let candidates = ["decentralhost", "rust"];
    for name in candidates {
        let candidate = directory.join(name);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    let resource_directory = app
        .path()
        .resource_dir()
        .map_err(|error| format!("Cannot locate bundled resources: {error}"))?;
    for name in candidates {
        let candidate = resource_directory.join(name);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    Ok(directory.join(candidates[0]))
}

#[tauri::command]
fn get_host_snapshot(
    process: State<'_, NodeProcess>,
    monitor: State<'_, Mutex<hardware::Monitor>>,
) -> Result<HostSnapshot, String> {
    let readings = monitor
        .lock()
        .map_err(|_| "Hardware monitor unavailable")?
        .sample();
    let disks = Disks::new_with_refreshed_list();
    let mut volumes: Vec<_> = disks
        .iter()
        .filter(|disk| disk.total_space() > 0 && disk.available_space() <= disk.total_space())
        .map(|disk| Volume {
            drive: drive_label(disk.mount_point()),
            total_mib: disk.total_space() / (1024 * 1024),
            free_mib: disk.available_space() / (1024 * 1024),
        })
        .collect();
    volumes.sort_by_key(|volume| std::cmp::Reverse(volume.free_mib));
    let available_disk_mb = volumes.first().map_or(0, |volume| volume.free_mib);

    let mut child = process
        .node
        .lock()
        .map_err(|_| "Node process lock poisoned")?;
    let mut node_pid = None;
    let exited = match child.as_mut() {
        Some(running) => match running.child.try_wait() {
            Ok(None) => {
                node_pid = Some(running.child.id());
                false
            }
            Ok(Some(_)) => true,
            Err(error) => return Err(format!("Cannot inspect node process: {error}")),
        },
        None => false,
    };
    if exited {
        *child = None;
    }

    Ok(HostSnapshot {
        preview: cfg!(feature = "preview"),
        platform: std::env::consts::OS.to_string(),
        cpu_cores: readings.threads,
        total_ram_mb: readings.total_bytes / (1024 * 1024),
        available_ram_mb: readings.available_bytes / (1024 * 1024),
        available_disk_mb,
        volumes,
        node_running: node_pid.is_some(),
        node_pid,
        cpu_model: readings.model,
        cpu_usage: readings.usage,
        gpu: readings.gpu,
    })
}

#[tauri::command]
fn start_node(
    app: tauri::AppHandle,
    port: u16,
    process: State<'_, NodeProcess>,
) -> Result<u32, String> {
    if port == 0 {
        return Err("Port must be between 1 and 65535".to_string());
    }
    let mut slot = process
        .node
        .lock()
        .map_err(|_| "Node process lock poisoned")?;
    if let Some(node) = slot.as_mut() {
        if node
            .child
            .try_wait()
            .map_err(|error| error.to_string())?
            .is_none()
        {
            return Ok(node.child.id());
        }
        *slot = None;
    }

    let executable = node_binary_path(&app)?;
    if !executable.is_file() {
        return Err(format!(
            "Node binary not found at {}. Set DECENTRALHOST_NODE_BIN to its full path.",
            executable.display()
        ));
    }
    let log_path = node_log_path()?;
    let log_dir = log_path
        .parent()
        .ok_or("Node log path has no parent directory")?;
    fs::create_dir_all(log_dir)
        .map_err(|error| format!("Cannot create node log directory: {error}"))?;
    if log_path
        .metadata()
        .map(|metadata| metadata.len() > 10 * 1024 * 1024)
        .unwrap_or(false)
    {
        let rotated = log_path.with_extension("log.1");
        if rotated.exists() {
            fs::remove_file(&rotated)
                .map_err(|error| format!("Cannot rotate old node log: {error}"))?;
        }
        fs::rename(&log_path, &rotated)
            .map_err(|error| format!("Cannot rotate node log: {error}"))?;
    }
    let log_file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .map_err(|error| format!("Cannot open node log: {error}"))?;
    let stderr_file = log_file
        .try_clone()
        .map_err(|error| format!("Cannot clone node log handle: {error}"))?;

    let mut command = Command::new(executable);
    command
        .arg("p2p")
        .arg(port.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::from(stderr_file));
    if let Ok(bootstrap) = std::env::var("DECENTRALHOST_BOOTSTRAP") {
        if !bootstrap.trim().is_empty() {
            command.arg(bootstrap.trim());
        }
    }
    let mut child = command
        .spawn()
        .map_err(|error| format!("Cannot start node: {error}"))?;
    let pid = child.id();
    let control_stdin = child
        .stdin
        .take()
        .ok_or("Node control pipe was not created")?;
    let stdout: ChildStdout = child
        .stdout
        .take()
        .ok_or("Node response pipe was not created")?;
    let events = process.events.clone();
    let reader_log_path = log_path.clone();
    thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    let trimmed = line.trim_end_matches(['\r', '\n']);
                    if let Some(payload) = trimmed.strip_prefix("DH_CONTROL_RESPONSE:") {
                        if let Ok(event) = serde_json::from_str::<ControlEvent>(payload) {
                            if let Ok(mut queue) = events.lock() {
                                if queue.len() >= 1024 {
                                    queue.pop_front();
                                }
                                queue.push_back(event);
                            }
                        }
                    } else if let Ok(mut log) = OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(&reader_log_path)
                    {
                        let _ = writeln!(log, "{}", trimmed);
                    }
                }
                Err(_) => break,
            }
        }
    });
    *slot = Some(ManagedNode {
        child,
        control_stdin,
    });
    Ok(pid)
}

fn validate_control_query(query: &str) -> Result<(), String> {
    if query.is_empty() || query.len() > 2048 {
        return Err("Control query must contain 1..=2048 bytes".to_string());
    }

    let mut seen = std::collections::HashSet::new();
    for pair in query.split('&') {
        let (key, value) = pair
            .split_once('=')
            .ok_or("Every host-offer parameter must use key=value syntax")?;
        if value.is_empty() || !seen.insert(key) {
            return Err("Policy parameters must be non-empty and unique".to_string());
        }
        match key {
            "storage" | "bw" | "ram" | "vram" | "gpu_sec" => {
                value
                    .parse::<u64>()
                    .map_err(|_| "Price parameters must be unsigned integers")?;
            }
            _ => return Err(format!("Unsupported host-offer parameter: {key}")),
        }
    }
    Ok(())
}

fn send_node_control(
    process: State<'_, NodeProcess>,
    command: &str,
    query: String,
) -> Result<String, String> {
    validate_control_query(&query)?;
    let command_id = uuid::Uuid::new_v4().to_string();
    let payload = serde_json::json!({
        "protocol_version": 1,
        "command_id": command_id.clone(),
        "command": command,
        "payload": { "query": query }
    });
    let encoded = serde_json::to_vec(&payload).map_err(|error| error.to_string())?;
    let mut slot = process
        .node
        .lock()
        .map_err(|_| "Node process lock poisoned")?;
    let node = slot.as_mut().ok_or("Node is not running")?;
    if node
        .child
        .try_wait()
        .map_err(|error| error.to_string())?
        .is_some()
    {
        *slot = None;
        return Err("Node process has exited".to_string());
    }
    node.control_stdin
        .write_all(&encoded)
        .map_err(|error| format!("Cannot write to node control pipe: {error}"))?;
    node.control_stdin
        .write_all(b"\n")
        .map_err(|error| format!("Cannot delimit node control message: {error}"))?;
    node.control_stdin
        .flush()
        .map_err(|error| format!("Cannot flush node control pipe: {error}"))?;
    Ok(command_id)
}

#[tauri::command]
fn update_node_host_offer(
    query: String,
    process: State<'_, NodeProcess>,
) -> Result<String, String> {
    send_node_control(process, "update_host_offer", query)
}

#[tauri::command]
fn get_control_events(process: State<'_, NodeProcess>) -> Result<Vec<ControlEvent>, String> {
    let events = process
        .events
        .lock()
        .map_err(|_| "Control event queue lock poisoned")?;
    Ok(events.iter().cloned().collect())
}

#[tauri::command]
fn stop_node(process: State<'_, NodeProcess>) -> Result<(), String> {
    let mut slot = process
        .node
        .lock()
        .map_err(|_| "Node process lock poisoned")?;
    if let Some(mut node) = slot.take() {
        node.child
            .kill()
            .map_err(|error| format!("Cannot stop node: {error}"))?;
        node.child
            .wait()
            .map_err(|error| format!("Cannot reap node process: {error}"))?;
    }
    Ok(())
}

fn main() {
    let builder = tauri::Builder::default()
        .manage(Mutex::new(hardware::Monitor::default()))
        .manage(NodeProcess {
            node: Mutex::new(None),
            events: Arc::new(Mutex::new(VecDeque::new())),
        });

    // Keep the command boundary in Rust even if the webview is modified.
    #[cfg(feature = "preview")]
    let builder = builder.invoke_handler(tauri::generate_handler![
        get_host_snapshot,
        limits::check_draft_limits
    ]);
    #[cfg(not(feature = "preview"))]
    let builder = builder.invoke_handler(tauri::generate_handler![
        get_host_snapshot,
        get_node_logs,
        start_node,
        update_node_host_offer,
        get_control_events,
        stop_node
    ]);
    let app = builder
        .build(tauri::generate_context!())
        .expect("error while building DecentralHost desktop");

    app.run(|handle, event| {
        if let tauri::RunEvent::Exit = event {
            let state = handle.state::<NodeProcess>();
            if let Ok(mut slot) = state.node.lock() {
                if let Some(mut node) = slot.take() {
                    let _ = node.child.kill();
                    let _ = node.child.wait();
                }
            };
        }
    });
}

#[cfg(test)]
mod volume_tests {
    use super::*;
    #[test]
    fn labels_do_not_leak_paths() {
        for (path, label) in [
            ("c:\\", Some("C:")),
            ("/", Some("/")),
            ("D:/", Some("D:")),
            ("/home/test", None),
            ("D:/data", None),
            ("\\\\server\\share", None),
        ] {
            assert_eq!(drive_label(std::path::Path::new(path)).as_deref(), label);
        }
    }
}

//! Local protection boundary for the single-account loopback harness.
//! The private directory is separate from the backed-up run directory.
use super::{invalid, random, Key};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::Path,
};
use zeroize::Zeroizing;

pub(super) fn publish(dir: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist_noclobber(dir.join(name)).map_err(|e| e.error)?;
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    Ok(())
}

pub(super) fn directory(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(dir)
    }
    #[cfg(not(unix))]
    fs::create_dir(dir)
}

#[cfg(unix)]
fn permissions(meta: &fs::Metadata, mode: u32) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    if meta.mode() & 0o7777 != mode || (meta.is_file() && meta.nlink() != 1) {
        return Err(invalid());
    }
    #[cfg(target_os = "linux")]
    if meta.uid() != fs::metadata("/proc/self")?.uid() {
        return Err(invalid());
    }
    Ok(())
}

// DPAPI CurrentUser via the system Windows PowerShell runtime. The fixed
// script receives binary data over pipes. No key is placed on the command line.
#[cfg(windows)]
fn dpapi(input: &[u8], protect: bool) -> io::Result<Zeroizing<Vec<u8>>> {
    use std::process::{Command, Stdio};
    let system = std::env::var_os("SystemRoot").ok_or_else(invalid)?;
    let exe = Path::new(&system).join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    if !exe.is_absolute() {
        return Err(invalid());
    }
    let op = if protect { "Protect" } else { "Unprotect" };
    let script = r#"
    $ErrorActionPreference='Stop'
    Add-Type -AssemblyName System.Security
    $m = New-Object System.IO.MemoryStream
    [Console]::OpenStandardInput().CopyTo($m)
    $out = [System.Security.Cryptography.ProtectedData]::ACTION($m.ToArray(),$null,[System.Security.Cryptography.DataProtectionScope]::CurrentUser)
    [Console]::OpenStandardOutput().Write($out,0,$out.Length)
    "#.replace("ACTION", op);
    let mut child = Command::new(exe)
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &script,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let sent = child.stdin.take().unwrap().write_all(input);
    let out = child.wait_with_output()?;
    let bytes = Zeroizing::new(out.stdout);
    sent?;
    if !out.status.success() || bytes.is_empty() || bytes.len() > 4096 {
        return Err(invalid());
    }
    Ok(bytes)
}

pub(super) fn initialize(dir: &Path) -> io::Result<Zeroizing<Key>> {
    directory(dir)?;
    let wrap = random::<32>();
    #[cfg(unix)]
    publish(dir, "local.key", &wrap[..])?;
    #[cfg(windows)]
    publish(dir, "local.key", &dpapi(&wrap[..], true)?)?;
    #[cfg(not(any(unix, windows)))]
    return Err(invalid());
    Ok(wrap)
}

#[cfg(windows)]
fn reject_reparse(meta: &fs::Metadata) -> io::Result<()> {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(invalid());
    }
    Ok(())
}

pub(super) fn unlock(dir: &Path) -> io::Result<Zeroizing<Key>> {
    let path = dir.join("local.key");
    for parent in [dir.parent().ok_or_else(invalid)?, dir] {
        let meta = fs::symlink_metadata(parent)?;
        if !meta.is_dir() {
            return Err(invalid());
        }
        #[cfg(unix)]
        permissions(&meta, 0o700)?;
        #[cfg(windows)]
        reject_reparse(&meta)?;
    }
    let entry = fs::symlink_metadata(&path)?;
    #[cfg(windows)]
    reject_reparse(&entry)?;
    if !entry.is_file() {
        return Err(invalid());
    }
    let file = File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > 4096 {
        return Err(invalid());
    }
    #[cfg(unix)]
    permissions(&meta, 0o600)?;
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(4097).read_to_end(&mut bytes)?;
    #[cfg(windows)]
    let bytes = dpapi(&bytes, false)?;
    Ok(Zeroizing::new(
        bytes.as_slice().try_into().map_err(|_| invalid())?,
    ))
}

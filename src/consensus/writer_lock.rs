//! Exclusive access to the existing, persistent writer marker.
use std::{fs::File, io};

pub(super) struct WriterLock {
    _file: File,
    #[cfg(target_os = "linux")]
    owner: u32,
}

impl WriterLock {
    pub(super) fn acquire(file: File) -> io::Result<Self> {
        file.try_lock().map_err(io::Error::from)?;
        Ok(Self {
            _file: file,
            #[cfg(target_os = "linux")]
            owner: std::process::id(),
        })
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(super) fn duplicate_for_test(&self) -> io::Result<File> {
        self._file.try_clone()
    }
}

// A concurrent fork can retain the open file description until exec, even
// with CLOEXEC. End ownership at guard drop rather than the last close.
// A forked child must never unlock the parent's still-active writer.
#[cfg(target_os = "linux")]
impl Drop for WriterLock {
    fn drop(&mut self) {
        if self.owner == std::process::id() {
            let _ = self._file.unlock();
        }
    }
}

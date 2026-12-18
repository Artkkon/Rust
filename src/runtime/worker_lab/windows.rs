use super::{CPU_SECS, MEMORY};
use std::{
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    process::{Child, Command},
    ptr,
};
use windows_sys::Win32::System::{JobObjects::*, Memory::*};

pub(super) struct Limits(OwnedHandle);

impl Limits {
    pub fn configure(_: &mut Command) -> io::Result<Self> {
        // Unnamed, non-inheritable. The supervisor holds the sole job handle.
        let handle = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        let job = Self(unsafe { OwnedHandle::from_raw_handle(handle) });
        let info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
            BasicLimitInformation: JOBOBJECT_BASIC_LIMIT_INFORMATION {
                LimitFlags: JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
                    | JOB_OBJECT_LIMIT_PROCESS_MEMORY
                    | JOB_OBJECT_LIMIT_PROCESS_TIME
                    | JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
                ActiveProcessLimit: 1,
                PerProcessUserTimeLimit: CPU_SECS as i64 * 10_000_000,
                ..Default::default()
            },
            ProcessMemoryLimit: MEMORY,
            ..Default::default()
        };
        // The kernel copies the typed, initialized record during this call.
        if unsafe {
            SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                ptr::from_ref(&info).cast(),
                std::mem::size_of_val(&info) as u32,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let mut actual = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        // The buffer and handle live through this synchronous query.
        if unsafe {
            QueryInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                ptr::from_mut(&mut actual).cast(),
                std::mem::size_of_val(&actual) as u32,
                ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let basic = actual.BasicLimitInformation;
        let requested = info.BasicLimitInformation;
        if basic.LimitFlags & requested.LimitFlags != requested.LimitFlags
            || basic.ActiveProcessLimit != 1
            || actual.ProcessMemoryLimit != MEMORY
            || basic.PerProcessUserTimeLimit != requested.PerProcessUserTimeLimit
        {
            return Err(io::Error::other("job limits differ from request"));
        }
        Ok(job)
    }

    pub fn attach(&self, child: &Child) -> io::Result<()> {
        // Both handles remain owned for the duration of the call.
        if unsafe { AssignProcessToJobObject(self.0.as_raw_handle(), child.as_raw_handle()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

pub(super) fn probe_memory() {
    // No pages are touched. Release even an unexpected successful allocation.
    let alloc =
        |size| unsafe { VirtualAlloc(ptr::null(), size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) };
    let small = alloc(4096);
    assert!(!small.is_null());
    assert_ne!(unsafe { VirtualFree(small, 0, MEM_RELEASE) }, 0);
    let big = alloc(MEMORY + 4096);
    if !big.is_null() {
        unsafe { VirtualFree(big, 0, MEM_RELEASE) };
        panic!("job commit limit not enforced");
    }
}

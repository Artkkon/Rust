use super::{CPU_SECS, MEMORY};
use std::{
    io,
    os::unix::process::CommandExt,
    process::{Child, Command},
    ptr,
};

pub(super) struct Limits;

impl Limits {
    pub fn configure(cmd: &mut Command) -> io::Result<Self> {
        // Use only libc calls and non-allocating error paths after fork.
        let parent = unsafe { libc::getpid() };
        unsafe {
            cmd.pre_exec(move || {
                if libc::prctl(
                    libc::PR_SET_PDEATHSIG,
                    libc::SIGKILL as libc::c_ulong,
                    0usize,
                    0usize,
                    0usize,
                ) != 0
                    || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1usize, 0usize, 0usize, 0usize) != 0
                {
                    return Err(io::Error::last_os_error());
                }
                if libc::getppid() != parent {
                    return Err(io::Error::from_raw_os_error(libc::ESRCH));
                }
                for (resource, cap) in [
                    (libc::RLIMIT_AS, MEMORY as libc::rlim_t),
                    (libc::RLIMIT_CPU, CPU_SECS as libc::rlim_t),
                    (libc::RLIMIT_CORE, 0),
                ] {
                    let mut r = libc::rlimit {
                        rlim_cur: 0,
                        rlim_max: 0,
                    };
                    if libc::getrlimit(resource, &mut r) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    // Never relax an inherited soft or hard limit.
                    r.rlim_cur = r.rlim_cur.min(cap);
                    r.rlim_max = r.rlim_cur;
                    if libc::setrlimit(resource, &r) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        Ok(Self)
    }
    pub fn attach(&self, _: &Child) -> io::Result<()> {
        Ok(())
    }
}

pub(super) fn probe_memory() {
    // Read back kernel limits in the admitted child, not the supervisor.
    for (resource, cap) in [
        (libc::RLIMIT_AS, MEMORY as libc::rlim_t),
        (libc::RLIMIT_CPU, CPU_SECS as libc::rlim_t),
        (libc::RLIMIT_CORE, 0),
    ] {
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        assert_eq!(unsafe { libc::getrlimit(resource, &mut limit) }, 0);
        assert_eq!(limit.rlim_cur, limit.rlim_max);
        assert!(limit.rlim_max <= cap);
        // An unprivileged worker must not be able to raise its hard limit.
        let raised = libc::rlimit {
            rlim_cur: limit.rlim_cur,
            rlim_max: limit.rlim_max + 1,
        };
        assert_eq!(unsafe { libc::setrlimit(resource, &raised) }, -1);
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));
    }
    // PROT_NONE checks address space without touching physical pages.
    let map = |size| unsafe {
        libc::mmap(
            ptr::null_mut(),
            size,
            libc::PROT_NONE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    let small = map(4096);
    assert_ne!(small, libc::MAP_FAILED);
    assert_eq!(unsafe { libc::munmap(small, 4096) }, 0);
    let big = map(MEMORY + 4096);
    if big != libc::MAP_FAILED {
        unsafe { libc::munmap(big, MEMORY + 4096) };
        panic!("address space limit not enforced");
    }
    assert_eq!(
        io::Error::last_os_error().raw_os_error(),
        Some(libc::ENOMEM)
    );
    assert_eq!(
        unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0usize, 0usize, 0usize, 0usize) },
        1
    );
}

use windows_sys::Win32::System::ErrorReporting::{
    WerGetFlags, WerSetFlags, WER_FAULT_REPORTING_FLAG_NOHEAP,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

pub(super) fn exclude_heap_from_error_reports() -> Result<(), &'static str> {
    // SAFETY: the setter takes only flags and applies to the calling process.
    if unsafe { WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP) } != 0 {
        return Err("cannot exclude dh-owner heap from Windows Error Reporting");
    }

    let mut flags = 0;
    // SAFETY: the pseudo-handle denotes this process and flags is writable.
    let status = unsafe { WerGetFlags(GetCurrentProcess(), &mut flags) };
    if status != 0 || flags & WER_FAULT_REPORTING_FLAG_NOHEAP == 0 {
        return Err("cannot confirm Windows Error Reporting heap exclusion for dh-owner");
    }
    Ok(())
}

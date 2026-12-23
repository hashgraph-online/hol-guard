//! Strict job lifetime for the Guard-owned browser. Detached children keep their own path.

use super::{
    command_line, create_null_handle, create_suspended_process, process_lifecycle, size_of,
    wide_path, AsRawHandle, ManagedChild, OsStr, Path, DWORD, GENERIC_WRITE, HANDLE,
    SECURITY_ATTRIBUTES, TRUE,
};
use std::{io, ptr::null_mut};
use winapi::um::winnt::GENERIC_READ;

/// Launch with null stdio and the caller's working directory and environment.
/// The process starts in a kill-on-close job or does not start at all.
pub fn spawn_owned_browser_child(executable: &Path, args: &[&OsStr]) -> io::Result<ManagedChild> {
    let executable_w = wide_path(executable)?;
    let mut line = command_line(executable.as_os_str(), args)?;
    let mut security = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as DWORD,
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: TRUE,
    };
    let stdin = create_null_handle(GENERIC_READ, &mut security)?;
    let stdout = create_null_handle(GENERIC_WRITE, &mut security)?;
    let stderr = create_null_handle(GENERIC_WRITE, &mut security)?;
    let handles = [&stdin, &stdout, &stderr].map(|handle| handle.as_raw_handle() as HANDLE);

    let job = process_lifecycle::create_process_job()?;
    process_lifecycle::set_kill_on_close(&job, true)?;
    let jobs = [job.as_raw_handle() as HANDLE];
    // This assigns the child at creation, before resume. No uncontained fallback.
    // The job is not a standard handle, so only the parent retains it.
    let (process, thread) =
        create_suspended_process(&executable_w, &mut line, &handles, Some(&jobs))?;
    // If resume fails, the retained job drops and terminates the suspended child.
    process_lifecycle::resume_thread(&thread)?;
    Ok(ManagedChild {
        process,
        job: Some(job),
        stdin: None,
    })
}

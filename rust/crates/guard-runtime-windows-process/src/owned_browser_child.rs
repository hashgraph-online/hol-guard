//! Strict job lifetime for the Guard-owned browser. Detached children keep their own path.

use super::{
    command_line, create_null_handle, create_stdin_pipe, create_suspended_process,
    process_lifecycle, size_of, wide_path, AsRawHandle, CreatePipe, FromRawHandle, ManagedChild,
    OsStr, OwnedHandle, Path, RawHandle, SetHandleInformation, DWORD, FALSE, GENERIC_WRITE, HANDLE,
    HANDLE_FLAG_INHERIT, SECURITY_ATTRIBUTES, TRUE,
};
use std::{ffi::OsString, fs::File, io, ptr::null_mut};
use winapi::um::winnt::GENERIC_READ;

/// A started browser and this process's two ends of its debugging pipe.
pub struct OwnedBrowserChild {
    pub child: ManagedChild,
    pub from_browser: File,
    pub to_browser: File,
}

/// Launch with null stdio, a debugging pipe, and the caller's working directory and environment.
/// The process starts in a kill-on-close job or does not start at all. `args` asks for the
/// debugging pipe; the switch that names its handles is added here.
pub fn spawn_owned_browser_child(
    executable: &Path,
    args: &[&OsStr],
) -> io::Result<OwnedBrowserChild> {
    let executable_w = wide_path(executable)?;
    let mut security = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as DWORD,
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: TRUE,
    };
    let stdin = create_null_handle(GENERIC_READ, &mut security)?;
    let stdout = create_null_handle(GENERIC_WRITE, &mut security)?;
    let stderr = create_null_handle(GENERIC_WRITE, &mut security)?;
    let standard = [&stdin, &stdout, &stderr].map(|handle| handle.as_raw_handle() as HANDLE);
    let (browser_reads, to_browser) = create_stdin_pipe(&mut security)?;
    let (from_browser, browser_writes) = create_output_pipe(&mut security)?;
    let pipe = [&browser_reads, &browser_writes].map(|handle| handle.as_raw_handle() as HANDLE);

    // The browser takes the handle it reads first, then the one it writes. An inherited handle
    // has the same value in the child.
    let named = OsString::from(format!(
        "--remote-debugging-io-pipes={},{}",
        pipe[0] as usize, pipe[1] as usize
    ));
    // Before the caller's own arguments, so it precedes a page address.
    let args: Vec<&OsStr> = std::iter::once(named.as_os_str())
        .chain(args.iter().copied())
        .collect();
    let mut line = command_line(executable.as_os_str(), &args)?;

    let job = process_lifecycle::create_process_job()?;
    process_lifecycle::set_kill_on_close(&job, true)?;
    let jobs = [job.as_raw_handle() as HANDLE];
    // This assigns the child at creation, before resume. No uncontained fallback.
    // The job is not an inherited handle, so only the parent retains it.
    let (process, thread) =
        create_suspended_process(&executable_w, &mut line, &standard, &pipe, Some(&jobs))?;
    // If resume fails, the retained job drops and terminates the suspended child.
    process_lifecycle::resume_thread(&thread)?;
    // The browser's own ends close here, so the pipe ends when the browser does.
    Ok(OwnedBrowserChild {
        child: ManagedChild {
            process,
            job: Some(job),
            stdin: None,
        },
        from_browser: File::from(from_browser),
        to_browser: File::from(to_browser),
    })
}

/// A pipe the child writes: this process's reading end, which no child inherits, and the child's.
fn create_output_pipe(
    security: &mut SECURITY_ATTRIBUTES,
) -> io::Result<(OwnedHandle, OwnedHandle)> {
    let mut parent_read = null_mut();
    let mut child_write = null_mut();
    // SAFETY: Output pointers and SECURITY_ATTRIBUTES remain valid for the call.
    if unsafe { CreatePipe(&mut parent_read, &mut child_write, security, 0) } == FALSE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: CreatePipe returned each handle exactly once; OwnedHandle now owns both.
    let parent_read = unsafe { OwnedHandle::from_raw_handle(parent_read as RawHandle) };
    let child_write = unsafe { OwnedHandle::from_raw_handle(child_write as RawHandle) };
    // SAFETY: `parent_read` remains owned and valid for this call.
    let kept = unsafe {
        SetHandleInformation(
            parent_read.as_raw_handle() as HANDLE,
            HANDLE_FLAG_INHERIT,
            0,
        )
    };
    if kept == FALSE {
        return Err(io::Error::last_os_error());
    }
    Ok((parent_read, child_write))
}

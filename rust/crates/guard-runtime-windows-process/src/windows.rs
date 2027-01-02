use std::ffi::OsStr;
use std::io;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, IntoRawHandle, OwnedHandle, RawHandle};
use std::path::Path;
use std::ptr::{null, null_mut};

use winapi::shared::basetsd::SIZE_T;
use winapi::shared::minwindef::{DWORD, FALSE, TRUE};
use winapi::shared::ntdef::HANDLE;
use winapi::shared::winerror::WAIT_TIMEOUT;
use winapi::um::errhandlingapi::GetLastError;
#[cfg(test)]
use winapi::um::fileapi::GetFileType;
use winapi::um::fileapi::{CreateFileW, OPEN_EXISTING};
#[cfg(test)]
use winapi::um::handleapi::GetHandleInformation;
use winapi::um::handleapi::{SetHandleInformation, INVALID_HANDLE_VALUE};
use winapi::um::minwinbase::SECURITY_ATTRIBUTES;
use winapi::um::namedpipeapi::CreatePipe;
use winapi::um::processthreadsapi::{
    CreateProcessW, DeleteProcThreadAttributeList, GetExitCodeProcess,
    InitializeProcThreadAttributeList, OpenProcess, TerminateProcess, UpdateProcThreadAttribute,
    PROCESS_INFORMATION,
};
#[cfg(test)]
use winapi::um::synchapi::CreateEventW;
use winapi::um::synchapi::WaitForSingleObject;
#[cfg(test)]
use winapi::um::winbase::FILE_TYPE_UNKNOWN;
use winapi::um::winbase::{
    CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, EXTENDED_STARTUPINFO_PRESENT,
    HANDLE_FLAG_INHERIT, STARTF_USESTDHANDLES, STARTUPINFOEXW, WAIT_FAILED, WAIT_OBJECT_0,
};
use winapi::um::winnt::{FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE, GENERIC_WRITE};

#[path = "owned_browser_child.rs"]
mod owned_browser_child;
pub use owned_browser_child::{spawn_owned_browser_child, OwnedBrowserChild};

#[path = "bound_open.rs"]
mod bound_open;
#[path = "windows/capture.rs"]
mod capture;
#[path = "windows/child_tree.rs"]
mod child_tree;
#[path = "directory_binding.rs"]
mod directory_binding;
#[path = "file_identity.rs"]
mod file_identity;
#[path = "image_machine.rs"]
mod image_machine;
#[path = "windows/job_guard.rs"]
mod job_guard;
#[path = "package_links.rs"]
mod package_links;
#[path = "private_files.rs"]
mod private_files;
#[path = "process_command_line.rs"]
mod process_command_line;
#[path = "process_identity.rs"]
mod process_identity;
#[path = "process_lifecycle.rs"]
mod process_lifecycle;
pub use bound_open::{
    directory_file_id, exact_handle_file_id, handle_file_id, handle_final_path, link_stat,
    open_bound_executable_file, open_bound_regular_file, open_bound_replaceable_file,
    open_skill_directory, path_stat, regular_file_id, FileId, PathStat,
};
pub use capture::{
    capture as capture_managed_child, capture_owned_child, capture_pipes, CaptureCommand,
    CapturePipes, CapturedOutput, InheritWindow,
};
pub use child_tree::{
    disinherit_standard_handles, spawn_contained_file_child, spawn_contained_output_child,
    ChildTree, ChildTreeOptions, CHILD_TREE_CREATION_FLAGS,
};
pub use directory_binding::{
    bind_directory, bind_private_directory, bind_readonly_directory, bind_traversal_directory,
    create_private_directory, path_is_within, PrivateDirectoryBinding,
};
pub use file_identity::{
    is_single_link_file, is_single_link_handle, remove_file_if_same, rename_no_replace,
};
pub use image_machine::runs_emulated;
pub use job_guard::{attach_suspended_process, ChildJobGuard, ResourceLimits};
pub use package_links::{links_stay_in_package_stores, PackageStores};
pub use private_files::{
    create_private_file, delete_private_file_handle, mark_handle_for_delete,
    open_private_directory, open_private_file, rename_into_directory,
};
pub use process_command_line::{process_ids, ProcessQuery};
pub use process_identity::{
    command_line_to_argv, process_creation_time, process_owner_sid, terminate_if_creation_time,
};
pub use process_lifecycle::{
    process_is_gone_or_replaced, process_liveness, process_parent_ids, process_start_marker,
    running_process_image_path, running_process_start_marker, terminate_process,
    terminate_process_verified, wait_for_process_exit, wait_for_process_exit_or_replacement,
};

// SAFETY: This module is the sole Win32 FFI boundary; borrowed handles remain valid
// for each call, and newly owned handles are wrapped exactly once before returning.

// PROC_THREAD_ATTRIBUTE_HANDLE_LIST and PROC_THREAD_ATTRIBUTE_JOB_LIST are
// missing from winapi 0.3.9's constants.
const PROC_THREAD_ATTRIBUTE_HANDLE_LIST: usize = 0x0002_0002;
const PROC_THREAD_ATTRIBUTE_JOB_LIST: usize = 0x0002_000D;

fn open_process(process_id: u32, access: DWORD) -> io::Result<OwnedHandle> {
    if process_id == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "process identifier must be non-zero",
        ));
    }
    // SAFETY: Access mask and process ID are plain values; the returned handle is wrapped exactly once.
    let process = unsafe { OpenProcess(access, FALSE, process_id) };
    if process.is_null() {
        Err(io::Error::last_os_error())
    } else {
        // SAFETY: OpenProcess returned this handle exactly once.
        Ok(unsafe { OwnedHandle::from_raw_handle(process as RawHandle) })
    }
}

/// A managed child process whose standard streams cannot leak to descendants.
pub struct ManagedChild {
    process: OwnedHandle,
    job: Option<OwnedHandle>,
    stdin: Option<std::fs::File>,
}

impl ManagedChild {
    /// Return the process identifier associated with this owned process handle.
    pub fn id(&self) -> u32 {
        // SAFETY: `process` owns a valid process handle until this method returns.
        unsafe {
            winapi::um::processthreadsapi::GetProcessId(self.process.as_raw_handle() as HANDLE)
        }
    }

    /// Take ownership of the parent's write side of the child's standard input.
    pub fn take_stdin(&mut self) -> Option<std::fs::File> {
        self.stdin.take()
    }

    /// Return the exact creation-time marker associated with this owned child.
    pub fn start_marker(&self) -> io::Result<String> {
        process_lifecycle::process_start_marker_for_handle(&self.process)
    }

    /// Wait for the child and report whether it exited successfully.
    pub fn wait_success(&self) -> io::Result<bool> {
        self.wait_success_with_timeout(std::time::Duration::from_secs(60 * 60 + 2))
    }

    /// Wait for the child with an explicit finite timeout.
    pub fn wait_success_with_timeout(&self, timeout: std::time::Duration) -> io::Result<bool> {
        // SAFETY: `process` owns a live process handle until this method returns.
        let millis = process_lifecycle::duration_to_wait_millis(timeout);
        let wait = unsafe { WaitForSingleObject(self.process.as_raw_handle() as HANDLE, millis) };
        match wait {
            WAIT_OBJECT_0 => {}
            WAIT_TIMEOUT => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "process wait timed out",
                ))
            }
            WAIT_FAILED => return Err(io::Error::last_os_error()),
            _ => return Err(io::Error::other("unexpected process wait result")),
        }
        let mut exit_code = 0;
        // SAFETY: The process handle is owned and `exit_code` is a valid output pointer.
        if unsafe { GetExitCodeProcess(self.process.as_raw_handle() as HANDLE, &mut exit_code) }
            == FALSE
        {
            return Err(io::Error::last_os_error());
        }
        Ok(exit_code == 0)
    }

    /// Terminate the child if it is still running, then wait for it to exit.
    pub fn terminate(&self) -> io::Result<()> {
        self.terminate_with_timeout(std::time::Duration::from_secs(2))
    }

    /// Terminate the child with an explicit finite timeout.
    pub fn terminate_with_timeout(&self, timeout: std::time::Duration) -> io::Result<()> {
        if let Some(job) = &self.job {
            let _ = process_lifecycle::terminate_job(job);
        }
        if process_lifecycle::process_is_running(&self.process)? {
            // SAFETY: The process handle is owned and termination is followed by a wait.
            if unsafe { TerminateProcess(self.process.as_raw_handle() as HANDLE, 1) } == FALSE {
                let error = io::Error::last_os_error();
                // Windows refuses to end a process that is already ending, as it is once its job
                // was terminated above. The wait below says whether it did end.
                if self.job.is_none() || error.kind() != io::ErrorKind::PermissionDenied {
                    return Err(error);
                }
            }
        }
        let millis = process_lifecycle::duration_to_wait_millis(timeout);
        // SAFETY: `process` owns a live process handle until this method returns.
        let wait = unsafe { WaitForSingleObject(self.process.as_raw_handle() as HANDLE, millis) };
        match wait {
            WAIT_OBJECT_0 => Ok(()),
            WAIT_TIMEOUT => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "process termination wait timed out",
            )),
            WAIT_FAILED => Err(io::Error::last_os_error()),
            _ => Err(io::Error::other("unexpected process wait result")),
        }
    }
}

/// Spawn a child with only its three standard handles in the inherited list.
pub fn spawn_managed_child(executable: &Path, args: &[&OsStr]) -> io::Result<ManagedChild> {
    create_suspended_managed_child(executable, args)?.resume()
}

/// A managed child that has been created suspended and not yet resumed.
///
/// The child sits in a kill-on-close job from the moment it exists. If this
/// process dies before `resume` (a hook timeout or case cleanup terminating
/// it mid-spawn), closing the last job handle kills the child. Without that,
/// the child would stay suspended forever: it never runs, so it never reads
/// its closed stdin and never exits. Dropping it unresumed kills it too.
pub(crate) struct SuspendedManagedChild {
    process: Option<OwnedHandle>,
    thread: Option<OwnedHandle>,
    job: Option<OwnedHandle>,
    stdin: Option<std::fs::File>,
}

impl SuspendedManagedChild {
    #[cfg(test)]
    pub(crate) fn id(&self) -> u32 {
        self.process.as_ref().map_or(0, |process| {
            // SAFETY: `process` owns a valid process handle until this call returns.
            unsafe {
                winapi::um::processthreadsapi::GetProcessId(process.as_raw_handle() as HANDLE)
            }
        })
    }

    /// Let the child run. Kill-on-close is cleared only once it is running,
    /// so the resumed child can outlive this process as before.
    pub(crate) fn resume(mut self) -> io::Result<ManagedChild> {
        let thread = self
            .thread
            .take()
            .expect("suspended child keeps its thread");
        process_lifecycle::resume_thread(&thread)?;
        drop(thread);
        if let Some(job) = &self.job {
            process_lifecycle::set_kill_on_close(job, false)?;
        }
        Ok(ManagedChild {
            process: self
                .process
                .take()
                .expect("suspended child keeps its process"),
            job: self.job.take(),
            stdin: self.stdin.take(),
        })
    }
}

impl Drop for SuspendedManagedChild {
    fn drop(&mut self) {
        // Reached only when the child was never handed out running: a failed
        // resume, a failed kill-on-close clear, or an abandoned spawn.
        if let Some(job) = &self.job {
            let _ = process_lifecycle::terminate_job(job);
        }
        if let Some(process) = &self.process {
            // SAFETY: The process handle is owned; the child must not survive.
            let _ = unsafe { TerminateProcess(process.as_raw_handle() as HANDLE, 1) };
        }
    }
}

/// Create the child suspended, inside a kill-on-close job when one can be made.
pub(crate) fn create_suspended_managed_child(
    executable: &Path,
    args: &[&OsStr],
) -> io::Result<SuspendedManagedChild> {
    let executable_w = wide_path(executable)?;
    let mut command_line_w = command_line(executable.as_os_str(), args)?;

    let mut security = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as DWORD,
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: TRUE,
    };
    let (child_stdin, parent_stdin) = create_stdin_pipe(&mut security)?;
    let child_stdout = create_null_handle(GENERIC_WRITE, &mut security)?;
    let child_stderr = create_null_handle(GENERIC_WRITE, &mut security)?;

    let handles = [
        child_stdin.as_raw_handle() as HANDLE,
        child_stdout.as_raw_handle() as HANDLE,
        child_stderr.as_raw_handle() as HANDLE,
    ];
    // The job exists before the child does, so on the normal path no instant
    // of the child's life is outside it. Parent-death cleanup stays best
    // effort: if the job cannot be created, or the fallback below cannot
    // assign it, the child runs without one as it did before, and on the
    // fallback path it is outside the job until the assignment completes.
    let job = process_lifecycle::create_process_job()
        .and_then(|job| {
            process_lifecycle::set_kill_on_close(&job, true)?;
            Ok(job)
        })
        .ok();
    let job_list = job.as_ref().map(|job| [job.as_raw_handle() as HANDLE]);
    let mut created = create_suspended_process(
        &executable_w,
        &mut command_line_w,
        &handles,
        &[],
        job_list.as_ref().map(|list| &list[..]),
    );
    let mut in_job = job_list.is_some();
    if created.is_err() && in_job {
        // Older Windows releases refuse the job-list attribute; fall back to
        // assigning the job right after creation.
        created = create_suspended_process(&executable_w, &mut command_line_w, &handles, &[], None);
        in_job = false;
    }
    let (process, thread) = created?;
    let mut suspended = SuspendedManagedChild {
        process: Some(process),
        thread: Some(thread),
        job,
        stdin: None,
    };
    if !in_job {
        let assigned = match (&suspended.job, &suspended.process) {
            (Some(job), Some(process)) => {
                process_lifecycle::assign_process_to_job(job, process).is_ok()
            }
            _ => false,
        };
        if !assigned {
            suspended.job = None;
        }
    }
    // SAFETY: `parent_stdin` is transferred exactly once into the File owner.
    suspended.stdin =
        Some(unsafe { std::fs::File::from_raw_handle(parent_stdin.into_raw_handle()) });
    Ok(suspended)
}

/// Starts the program with `standard` as its standard handles. It inherits those and `extra`,
/// and no other handle.
fn create_suspended_process(
    executable_w: &[u16],
    command_line_w: &mut [u16],
    standard: &[HANDLE; 3],
    extra: &[HANDLE],
    job_list: Option<&[HANDLE]>,
) -> io::Result<(OwnedHandle, OwnedHandle)> {
    let mut attributes = AttributeList::new(if job_list.is_some() { 2 } else { 1 })?;
    let inherited = [standard, extra].concat();
    attributes.set_handle_list(&inherited)?;
    if let Some(job_list) = job_list {
        attributes.set_job_list(job_list)?;
    }

    // SAFETY: STARTUPINFOEXW is a plain C struct where an all-zero value is valid.
    let mut startup = unsafe { zeroed::<STARTUPINFOEXW>() };
    startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as DWORD;
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = standard[0];
    startup.StartupInfo.hStdOutput = standard[1];
    startup.StartupInfo.hStdError = standard[2];
    startup.lpAttributeList = attributes.as_mut_ptr();

    // SAFETY: PROCESS_INFORMATION is a plain C struct where an all-zero value is valid.
    let mut process_info = unsafe { zeroed::<PROCESS_INFORMATION>() };
    // SAFETY: All pointers reference live, nul-terminated or initialized storage;
    // the attribute list names only the three inheritable standard handles above
    // and, when given, the job the child starts in. Both arrays outlive the call.
    let created = unsafe {
        CreateProcessW(
            executable_w.as_ptr(),
            command_line_w.as_mut_ptr(),
            null_mut(),
            null_mut(),
            TRUE,
            CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED,
            null_mut(),
            null(),
            &mut startup.StartupInfo,
            &mut process_info,
        )
    };
    if created == FALSE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: CreateProcessW returned each handle exactly once on success.
    let process = unsafe { OwnedHandle::from_raw_handle(process_info.hProcess as RawHandle) };
    // SAFETY: CreateProcessW returned the thread handle exactly once on success.
    let thread = unsafe { OwnedHandle::from_raw_handle(process_info.hThread as RawHandle) };
    Ok((process, thread))
}

fn create_stdin_pipe(security: &mut SECURITY_ATTRIBUTES) -> io::Result<(OwnedHandle, OwnedHandle)> {
    let mut child_read = null_mut();
    let mut parent_write = null_mut();
    // SAFETY: Output pointers and SECURITY_ATTRIBUTES remain valid for the call.
    if unsafe { CreatePipe(&mut child_read, &mut parent_write, security, 0) } == FALSE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: CreatePipe returned each handle exactly once; OwnedHandle now owns both.
    let child_read = unsafe { OwnedHandle::from_raw_handle(child_read as RawHandle) };
    let parent_write = unsafe { OwnedHandle::from_raw_handle(parent_write as RawHandle) };
    // SAFETY: `parent_write` remains owned and valid for this call.
    if unsafe {
        SetHandleInformation(
            parent_write.as_raw_handle() as HANDLE,
            HANDLE_FLAG_INHERIT,
            0,
        )
    } == FALSE
    {
        return Err(io::Error::last_os_error());
    }
    Ok((child_read, parent_write))
}

fn create_null_handle(
    access: DWORD,
    security: &mut SECURITY_ATTRIBUTES,
) -> io::Result<OwnedHandle> {
    let path: Vec<u16> = OsStr::new(r"\\.\NUL").encode_wide().chain([0]).collect();
    // SAFETY: The path is nul-terminated and all pointer arguments remain valid for the call.
    let handle = unsafe {
        CreateFileW(
            path.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            security,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        Err(io::Error::last_os_error())
    } else {
        // SAFETY: CreateFileW returned this handle exactly once.
        Ok(unsafe { OwnedHandle::from_raw_handle(handle as RawHandle) })
    }
}

/// `MAX_PATH` includes the terminating NUL. A path already at that limit
/// cannot be opened unless `CreateFileW` receives the `\\?\` prefix. Shorter
/// paths stay in Win32 form: the prefix disables 8.3 expansion.
pub(crate) const MAX_PATH: usize = 260;

fn wide_path(path: &Path) -> io::Result<Vec<u16>> {
    if path.as_os_str().encode_wide().any(|unit| unit == 0) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "NUL in path"));
    }
    let wide = path.as_os_str().encode_wide().collect::<Vec<_>>();
    let mut wide = extend_over_max_path(wide, path.is_absolute());
    wide.push(0);
    Ok(wide)
}

fn extend_over_max_path(wide: Vec<u16>, absolute: bool) -> Vec<u16> {
    const EXTENDED_PREFIX: &[u16] = &[92, 92, 63, 92];
    const DEVICE_PREFIX: &[u16] = &[92, 92, 46, 92];
    if wide.len() < MAX_PATH
        || wide.starts_with(EXTENDED_PREFIX)
        || wide.starts_with(DEVICE_PREFIX)
        || !absolute
    {
        return wide;
    }
    // The verbatim prefix disables Win32 slash conversion.
    let wide = wide
        .into_iter()
        .map(|unit| if unit == 47 { 92 } else { unit })
        .collect::<Vec<_>>();
    let mut extended = Vec::with_capacity(wide.len() + 8);
    if wide.starts_with(&[92, 92]) {
        extended.extend_from_slice(&[92, 92, 63, 92, 85, 78, 67, 92]);
        extended.extend_from_slice(&wide[2..]);
    } else {
        extended.extend_from_slice(EXTENDED_PREFIX);
        extended.extend_from_slice(&wide);
    }
    extended
}

fn command_line(executable: &OsStr, args: &[&OsStr]) -> io::Result<Vec<u16>> {
    // The image comes from the application name; argv[0] only names it.
    // Programs such as cmd.exe scan the raw command line for switches, so a
    // `/` in the program name (`System32/cmd.exe`) would read as `/c md.exe`
    // and run a different command. Name the program with native separators.
    let program = executable
        .encode_wide()
        .map(|unit| {
            if unit == b'/' as u16 {
                b'\\' as u16
            } else {
                unit
            }
        })
        .collect();
    let mut output = quote_units(program)?;
    for arg in args {
        output.push(' ' as u16);
        output.extend(quote_units(arg.encode_wide().collect())?);
    }
    output.push(0);
    Ok(output)
}

fn quote_units(value: Vec<u16>) -> io::Result<Vec<u16>> {
    if value.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "NUL in argument",
        ));
    }
    if !value.is_empty()
        && !value
            .iter()
            .any(|unit| *unit == b' ' as u16 || *unit == b'\t' as u16 || *unit == b'"' as u16)
    {
        return Ok(value);
    }
    let mut output = vec![b'"' as u16];
    let mut backslashes = 0;
    for unit in value {
        if unit == b'\\' as u16 {
            backslashes += 1;
        } else if unit == b'"' as u16 {
            output.extend(std::iter::repeat_n(b'\\' as u16, backslashes * 2 + 1));
            output.push(unit);
            backslashes = 0;
        } else {
            output.extend(std::iter::repeat_n(b'\\' as u16, backslashes));
            output.push(unit);
            backslashes = 0;
        }
    }
    output.extend(std::iter::repeat_n(b'\\' as u16, backslashes * 2));
    output.push(b'"' as u16);
    Ok(output)
}

struct AttributeList {
    storage: Vec<usize>,
    list: *mut winapi::um::processthreadsapi::PROC_THREAD_ATTRIBUTE_LIST,
}

impl AttributeList {
    fn new(count: DWORD) -> io::Result<Self> {
        let mut size: SIZE_T = 0;
        // SAFETY: The sizing probe intentionally passes a null list and a valid size pointer.
        let _ = unsafe { InitializeProcThreadAttributeList(null_mut(), count, 0, &mut size) };
        if size == 0
            // SAFETY: GetLastError reads the calling thread's Win32 error state.
            || unsafe { GetLastError() } != winapi::shared::winerror::ERROR_INSUFFICIENT_BUFFER
        {
            return Err(io::Error::last_os_error());
        }
        let storage_units = size.div_ceil(size_of::<usize>() as SIZE_T);
        let mut storage = vec![0usize; storage_units];
        let list = storage.as_mut_ptr() as *mut _;
        // SAFETY: `list` points to aligned, exclusively owned storage of the requested size.
        if unsafe { InitializeProcThreadAttributeList(list, count, 0, &mut size) } == FALSE {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { storage, list })
    }

    fn as_mut_ptr(&mut self) -> *mut winapi::um::processthreadsapi::PROC_THREAD_ATTRIBUTE_LIST {
        self.list
    }

    fn set_handle_list(&mut self, handles: &[HANDLE]) -> io::Result<()> {
        self.set_handle_array(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, handles)
    }

    fn set_job_list(&mut self, jobs: &[HANDLE]) -> io::Result<()> {
        self.set_handle_array(PROC_THREAD_ATTRIBUTE_JOB_LIST, jobs)
    }

    /// The list stores the pointer, not a copy: `handles` must outlive every
    /// CreateProcessW call that uses this list.
    fn set_handle_array(&mut self, attribute: usize, handles: &[HANDLE]) -> io::Result<()> {
        // SAFETY: The initialized list and handle slice remain valid for this call.
        if unsafe {
            UpdateProcThreadAttribute(
                self.list,
                0,
                attribute,
                handles.as_ptr() as *mut _,
                std::mem::size_of_val(handles) as SIZE_T,
                null_mut(),
                null_mut(),
            )
        } == FALSE
        {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}

impl Drop for AttributeList {
    fn drop(&mut self) {
        // SAFETY: `self.list` was initialized successfully and is dropped exactly once.
        unsafe { DeleteProcThreadAttributeList(self.list) };
        let _ = &self.storage;
    }
}

#[cfg(test)]
#[path = "windows_tests.rs"]
mod tests;

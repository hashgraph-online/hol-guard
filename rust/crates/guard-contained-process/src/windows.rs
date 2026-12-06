use crate::{CapturedOutput, Isolation, PinnedCommand};
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::mem::{size_of, zeroed};
use std::os::windows::{
    ffi::OsStrExt,
    io::{AsRawHandle, FromRawHandle, OwnedHandle},
};
use std::path::Path;
use std::ptr::null_mut;
use std::sync::atomic::AtomicBool;
use std::time::Instant;
use winapi::shared::ntdef::HANDLE;
use winapi::um::accctrl::{
    EXPLICIT_ACCESS_W, NO_MULTIPLE_TRUSTEE, SET_ACCESS, SE_FILE_OBJECT, TRUSTEE_IS_SID,
    TRUSTEE_IS_USER,
};
use winapi::um::aclapi::{GetSecurityInfo, SetEntriesInAclW, SetSecurityInfo};
use winapi::um::handleapi::INVALID_HANDLE_VALUE;
use winapi::um::processthreadsapi::{
    CreateProcessW, DeleteProcThreadAttributeList, InitializeProcThreadAttributeList,
    UpdateProcThreadAttribute, PROCESS_INFORMATION,
};
use winapi::um::securitybaseapi::FreeSid;
use winapi::um::userenv::{CreateAppContainerProfile, DeleteAppContainerProfile};
use winapi::um::winbase::{
    CreateActCtxW, LocalFree, ReleaseActCtx, ACTCTXW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT,
    EXTENDED_STARTUPINFO_PRESENT, STARTF_USESTDHANDLES, STARTUPINFOEXW,
};
use winapi::um::winnt::{
    DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PACL,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
};

const ACTCTX_FLAG_RESOURCE_NAME_VALID: u32 = 0x8;
const HANDLE_LIST: usize = 0x0002_0002;
const SECURITY_CAPABILITIES: usize = 0x0002_0009;
// LPAC excludes ALL_APPLICATION_PACKAGES. Only explicitly granted snapshot
// objects and the OS's ALL_RESTRICTED_APPLICATION_PACKAGES runtime remain readable.
const ALL_APPLICATION_PACKAGES_POLICY: usize = 0x0002_000f;
const ALL_APPLICATION_PACKAGES_OPT_OUT: u32 = 1;
const FILE_READ_EXECUTE: u32 = 0x0012_00a9;
const FILE_READ_WRITE_EXECUTE: u32 = 0x0013_01ff;

#[repr(C)]
struct SecurityCapabilities {
    app_container_sid: PSID,
    capabilities: *mut winapi::um::winnt::SID_AND_ATTRIBUTES,
    capability_count: u32,
    reserved: u32,
}

mod app_container;
pub use app_container::AppContainer;
mod desktop;
mod publish;
pub(crate) mod publish_changes;
pub(crate) mod readonly;

/// Builds and releases the activation context of a DLL's embedded manifest
/// (resource 2) without loading the DLL.
fn build_activation_context(path: &Path) {
    let Ok(source) = wide(path.as_os_str()) else {
        return;
    };
    let mut context: ACTCTXW = unsafe { zeroed() };
    context.cbSize = size_of::<ACTCTXW>() as u32;
    context.dwFlags = ACTCTX_FLAG_RESOURCE_NAME_VALID;
    context.lpSource = source.as_ptr();
    context.lpResourceName = 2 as _;
    let handle = unsafe { CreateActCtxW(&context) };
    if handle != INVALID_HANDLE_VALUE {
        unsafe { ReleaseActCtx(handle) };
    }
}

fn wide(value: &OsStr) -> io::Result<Vec<u16>> {
    let mut result: Vec<u16> = value.encode_wide().collect();
    if result.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "NUL in process value",
        ));
    }
    result.push(0);
    Ok(result)
}

fn quoted(value: &OsStr, output: &mut Vec<u16>) -> io::Result<()> {
    let value: Vec<u16> = value.encode_wide().collect();
    if value.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "NUL in process argument",
        ));
    }
    output.push(b'"' as u16);
    let mut slashes = 0;
    for ch in value {
        if ch == b'\\' as u16 {
            slashes += 1;
            continue;
        }
        if ch == b'"' as u16 {
            output.extend(std::iter::repeat_n(b'\\' as u16, slashes * 2 + 1));
        } else {
            output.extend(std::iter::repeat_n(b'\\' as u16, slashes));
        }
        slashes = 0;
        output.push(ch);
    }
    output.extend(std::iter::repeat_n(b'\\' as u16, slashes * 2));
    output.push(b'"' as u16);
    Ok(())
}

struct Attributes {
    storage: Vec<usize>,
}
impl Attributes {
    fn new(count: u32) -> io::Result<Self> {
        let mut bytes = 0;
        unsafe {
            InitializeProcThreadAttributeList(null_mut(), count, 0, &mut bytes);
        }
        if bytes == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut storage = vec![0usize; bytes.div_ceil(size_of::<usize>())];
        if unsafe {
            InitializeProcThreadAttributeList(storage.as_mut_ptr().cast(), count, 0, &mut bytes)
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { storage })
    }
    fn add<T>(&mut self, attribute: usize, value: &mut T) -> io::Result<()> {
        if unsafe {
            UpdateProcThreadAttribute(
                self.storage.as_mut_ptr().cast(),
                0,
                attribute,
                (value as *mut T).cast(),
                size_of::<T>(),
                null_mut(),
                null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}
impl Drop for Attributes {
    fn drop(&mut self) {
        unsafe {
            DeleteProcThreadAttributeList(self.storage.as_mut_ptr().cast());
        }
    }
}

pub(crate) fn capture(
    command: PinnedCommand,
    input: &[u8],
    cap: usize,
    deadline: Instant,
    cancel: &AtomicBool,
    mut isolation: Isolation,
) -> io::Result<CapturedOutput> {
    if isolation.resources.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "legacy CPU/address-space/file/descriptor resource guarantees unavailable on Windows",
        ));
    }
    // Fail closed: a caller asking for a Seatbelt profile or a completion
    // report must never get an unconfined launch or an empty report.
    if isolation.seatbelt.is_some() || isolation.completion_report {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Seatbelt profiles and completion reports are unavailable on Windows",
        ));
    }
    command.verify_bindings()?;
    let result = capture_native(&command, &isolation, input, cap, deadline, cancel);
    let cleanup = isolation
        .app_container
        .as_mut()
        .map_or(Ok(()), AppContainer::close);
    cleanup?;
    result
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn CreateRestrictedToken(
        existing: HANDLE,
        flags: u32,
        disable_count: u32,
        disable: *mut winapi::um::winnt::SID_AND_ATTRIBUTES,
        delete_count: u32,
        delete: *mut winapi::um::winnt::LUID_AND_ATTRIBUTES,
        restrict_count: u32,
        restrict: *mut winapi::um::winnt::SID_AND_ATTRIBUTES,
        token: *mut HANDLE,
    ) -> i32;
    fn CreateProcessAsUserW(
        token: HANDLE,
        application: *const u16,
        command_line: *mut u16,
        process_attributes: *mut winapi::um::minwinbase::SECURITY_ATTRIBUTES,
        thread_attributes: *mut winapi::um::minwinbase::SECURITY_ATTRIBUTES,
        inherit: i32,
        flags: u32,
        environment: *mut core::ffi::c_void,
        cwd: *const u16,
        startup: *mut winapi::um::processthreadsapi::STARTUPINFOW,
        information: *mut PROCESS_INFORMATION,
    ) -> i32;
    fn ConvertStringSidToSidW(text: *const u16, sid: *mut PSID) -> i32;
}

/// A restricted copy of this process's token whose second access check
/// admits only Users, Everyone and the run's own SID.
fn restricted_token(run_sid: PSID) -> io::Result<OwnedHandle> {
    use winapi::um::processthreadsapi::{GetCurrentProcess, OpenProcessToken};
    let mut own: HANDLE = null_mut();
    if unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            winapi::um::winnt::TOKEN_DUPLICATE
                | winapi::um::winnt::TOKEN_QUERY
                | winapi::um::winnt::TOKEN_ASSIGN_PRIMARY
                | winapi::um::winnt::TOKEN_ADJUST_DEFAULT,
            &mut own,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let own = unsafe { OwnedHandle::from_raw_handle(own) };
    let mut sids: Vec<PSID> = Vec::new();
    for text in ["S-1-5-32-545", "S-1-1-0"] {
        let wide_text = wide(OsStr::new(text))?;
        let mut sid: PSID = null_mut();
        if unsafe { ConvertStringSidToSidW(wide_text.as_ptr(), &mut sid) } == 0 {
            let error = io::Error::last_os_error();
            for sid in sids {
                unsafe { LocalFree(sid.cast()) };
            }
            return Err(error);
        }
        sids.push(sid);
    }
    let mut restrict: Vec<winapi::um::winnt::SID_AND_ATTRIBUTES> = sids
        .iter()
        .copied()
        .chain([run_sid])
        .map(|sid| winapi::um::winnt::SID_AND_ATTRIBUTES {
            Sid: sid,
            Attributes: 0,
        })
        .collect();
    let mut token: HANDLE = null_mut();
    let created = unsafe {
        CreateRestrictedToken(
            own.as_raw_handle() as HANDLE,
            0,
            0,
            null_mut(),
            0,
            null_mut(),
            restrict.len() as u32,
            restrict.as_mut_ptr(),
            &mut token,
        )
    };
    let error = io::Error::last_os_error();
    for sid in sids {
        unsafe { LocalFree(sid.cast()) };
    }
    if created == 0 {
        return Err(error);
    }
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    // Objects the run creates (its own child processes and threads) take the
    // token's default DACL, which names only the user. Without the run SID the
    // restricting pass would deny the run every handle to its own children.
    allow_run_sid_by_default(&token, run_sid)?;
    Ok(token)
}

fn allow_run_sid_by_default(token: &OwnedHandle, run_sid: PSID) -> io::Result<()> {
    use winapi::um::securitybaseapi::{GetTokenInformation, SetTokenInformation};
    use winapi::um::winnt::{TokenDefaultDacl, TOKEN_DEFAULT_DACL};
    let handle = token.as_raw_handle() as HANDLE;
    let mut size = 0u32;
    unsafe { GetTokenInformation(handle, TokenDefaultDacl, null_mut(), 0, &mut size) };
    if size == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
    if unsafe {
        GetTokenInformation(
            handle,
            TokenDefaultDacl,
            buffer.as_mut_ptr().cast(),
            size,
            &mut size,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let current = unsafe { (*buffer.as_ptr().cast::<TOKEN_DEFAULT_DACL>()).DefaultDacl };
    let mut entry: EXPLICIT_ACCESS_W = unsafe { zeroed() };
    entry.grfAccessPermissions = winapi::um::winnt::GENERIC_ALL;
    entry.grfAccessMode = winapi::um::accctrl::GRANT_ACCESS;
    entry.grfInheritance = 0;
    entry.Trustee.pMultipleTrustee = null_mut();
    entry.Trustee.MultipleTrusteeOperation = NO_MULTIPLE_TRUSTEE;
    entry.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    entry.Trustee.TrusteeType = winapi::um::accctrl::TRUSTEE_IS_UNKNOWN;
    entry.Trustee.ptstrName = run_sid.cast();
    let mut acl: winapi::um::winnt::PACL = null_mut();
    let status = unsafe { SetEntriesInAclW(1, &mut entry, current, &mut acl) };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let mut value = TOKEN_DEFAULT_DACL { DefaultDacl: acl };
    let set = unsafe {
        SetTokenInformation(
            handle,
            TokenDefaultDacl,
            (&mut value as *mut TOKEN_DEFAULT_DACL).cast(),
            size_of::<TOKEN_DEFAULT_DACL>() as u32,
        )
    };
    let error = io::Error::last_os_error();
    unsafe { LocalFree(acl.cast()) };
    if set == 0 {
        return Err(error);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
unsafe fn create_process(
    token: Option<&OwnedHandle>,
    application: *const u16,
    command_line: *mut u16,
    process_attributes: *mut winapi::um::minwinbase::SECURITY_ATTRIBUTES,
    thread_attributes: *mut winapi::um::minwinbase::SECURITY_ATTRIBUTES,
    inherit: i32,
    flags: u32,
    environment: *mut winapi::ctypes::c_void,
    cwd: *const u16,
    startup: *mut winapi::um::processthreadsapi::STARTUPINFOW,
    information: *mut PROCESS_INFORMATION,
) -> i32 {
    match token {
        Some(token) => unsafe {
            CreateProcessAsUserW(
                token.as_raw_handle() as HANDLE,
                application,
                command_line,
                process_attributes,
                thread_attributes,
                inherit,
                flags,
                environment.cast(),
                cwd,
                startup,
                information,
            )
        },
        None => unsafe {
            CreateProcessW(
                application,
                command_line,
                process_attributes,
                thread_attributes,
                inherit,
                flags,
                environment,
                cwd,
                startup,
                information,
            )
        },
    }
}

fn convert(output: guard_runtime_windows_process::CapturedOutput) -> CapturedOutput {
    CapturedOutput {
        exit_code: output.exit_code,
        stdout: output.stdout,
        stderr: output.stderr,
        timed_out: output.timed_out,
        output_limited: output.output_limited,
        cancelled: output.cancelled,
        completion: Vec::new(),
    }
}

fn capture_native(
    command: &PinnedCommand,
    isolation: &Isolation,
    input: &[u8],
    cap: usize,
    deadline: Instant,
    cancel: &AtomicBool,
) -> io::Result<CapturedOutput> {
    let container = isolation.app_container.as_ref();
    let job_limits = isolation.job_limits;
    let per_stream = isolation.output_per_stream;
    if Instant::now() >= deadline || cancel.load(std::sync::atomic::Ordering::Acquire) {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "AppContainer deadline before launch",
        ));
    }
    if container.is_some()
        && guard_runtime_windows_process::runs_emulated(&command.executable_path)?
    {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "this program is built for x64 and this ARM64 machine runs it only through emulation, which Guard's sandbox does not allow; install the ARM64 build to run it contained",
        ));
    }
    let pipes = guard_runtime_windows_process::capture_pipes()?;
    let mut handles = [
        pipes.child_stdin.as_raw_handle() as HANDLE,
        pipes.child_stdout.as_raw_handle() as HANDLE,
        pipes.child_stderr.as_raw_handle() as HANDLE,
    ];
    let mut granted = container
        .filter(|container| !container.registry_read.is_null())
        .map(|container| winapi::um::winnt::SID_AND_ATTRIBUTES {
            Sid: container.registry_read,
            Attributes: winapi::um::winnt::SE_GROUP_ENABLED,
        });
    let mut capabilities = SecurityCapabilities {
        app_container_sid: container.map_or(null_mut(), |container| container.sid),
        capabilities: granted.as_mut().map_or(null_mut(), |granted| granted),
        capability_count: u32::from(granted.is_some()),
        reserved: 0,
    };
    let mut lpac = ALL_APPLICATION_PACKAGES_OPT_OUT;
    let mut attributes = Attributes::new(if container.is_some() { 3 } else { 1 })?;
    attributes.add(HANDLE_LIST, &mut handles)?;
    if container.is_some() {
        attributes.add(SECURITY_CAPABILITIES, &mut capabilities)?;
        attributes.add(ALL_APPLICATION_PACKAGES_POLICY, &mut lpac)?;
    }
    let executable = wide(command.executable_path.as_os_str())?;
    let cwd = wide(command.cwd.path().as_os_str())?;
    let mut argv = Vec::new();
    quoted(command.argument_zero.as_os_str(), &mut argv)?;
    for arg in &command.arguments {
        argv.push(b' ' as u16);
        quoted(arg, &mut argv)?;
    }
    argv.push(0);
    if argv.len() > 32767 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Windows argv byte budget exceeded",
        ));
    }
    let mut env = environment_block(&command.environment)?;
    // Held until the child exits; see `desktop` for why a container needs it.
    let mut desktop = container
        .map(|container| desktop::PrivateDesktop::create(container.sid, container.run_sid))
        .transpose()?;
    let mut startup: STARTUPINFOEXW = unsafe { zeroed() };
    startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = handles[0];
    startup.StartupInfo.hStdOutput = handles[1];
    startup.StartupInfo.hStdError = handles[2];
    startup.lpAttributeList = attributes.storage.as_mut_ptr().cast();
    if let Some(desktop) = desktop.as_mut() {
        startup.StartupInfo.lpDesktop = desktop.path.as_mut_ptr();
    }
    let mut process: PROCESS_INFORMATION = unsafe { zeroed() };
    if Instant::now() >= deadline || cancel.load(std::sync::atomic::Ordering::Acquire) {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "AppContainer request expired before process creation",
        ));
    }
    let window = pipes.inheritable_window()?;
    // `registryRead` would also open the user's hive, which grants that
    // capability. A restricting-SID pass that names only Users, Everyone and
    // the run's own SID closes HKCU (granted to the user, SYSTEM, Administrators
    // and RESTRICTED alone) while machine keys and installed files that grant
    // Users stay readable.
    let restricted = container
        .filter(|container| !container.registry_read.is_null())
        .map(|container| restricted_token(container.run_sid))
        .transpose()?;
    let created = unsafe {
        create_process(
            restricted.as_ref(),
            executable.as_ptr(),
            argv.as_mut_ptr(),
            null_mut(),
            null_mut(),
            1,
            CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT,
            env.as_mut_ptr().cast(),
            cwd.as_ptr(),
            &mut startup.StartupInfo,
            &mut process,
        )
    };
    let launch_error = io::Error::last_os_error();
    drop(window);
    if created == 0 {
        return Err(launch_error);
    }
    let process_handle = unsafe { OwnedHandle::from_raw_handle(process.hProcess) };
    let thread_handle = unsafe { OwnedHandle::from_raw_handle(process.hThread) };
    let guard = guard_runtime_windows_process::attach_suspended_process(
        process_handle,
        thread_handle,
        job_limits,
        deadline,
        cancel,
    )?;
    guard_runtime_windows_process::capture_owned_child(
        guard, pipes, input, cap, per_stream, deadline, cancel,
    )
    .map(convert)
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetSystemDirectoryW(buffer: *mut u16, length: u32) -> u32;
}
pub(crate) fn system_directory() -> io::Result<std::path::PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    let mut buffer = [0u16; 32768];
    let length = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) };
    if length == 0 || length as usize >= buffer.len() {
        return Err(io::Error::last_os_error());
    }
    Ok(std::path::PathBuf::from(OsString::from_wide(
        &buffer[..length as usize],
    )))
}

mod files;
pub(crate) use files::{promote_transaction, remove_bound_directory, remove_bound_file};

pub(crate) fn job_containment_probe() -> io::Result<bool> {
    use winapi::um::winnt::JOBOBJECT_EXTENDED_LIMIT_INFORMATION;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn IsProcessInJob(process: HANDLE, job: HANDLE, result: *mut i32) -> i32;
        fn QueryInformationJobObject(
            job: HANDLE,
            class: i32,
            information: *mut std::ffi::c_void,
            size: u32,
            returned: *mut u32,
        ) -> i32;
    }
    let mut member = 0;
    if unsafe {
        IsProcessInJob(
            winapi::um::processthreadsapi::GetCurrentProcess(),
            null_mut(),
            &mut member,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if member == 0 {
        return Ok(false);
    }
    let mut information: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
    if unsafe {
        QueryInformationJobObject(
            null_mut(),
            9,
            (&mut information as *mut JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let flags = information.BasicLimitInformation.LimitFlags;
    Ok(flags & 0x2000 != 0 && flags & (0x800 | 0x1000) == 0)
}

fn environment_block(entries: &[(OsString, OsString)]) -> io::Result<Vec<u16>> {
    let mut environment = entries.to_vec();
    environment.sort_by_key(|(key, _)| key.to_string_lossy().to_uppercase());
    let mut env = Vec::new();
    let mut names = std::collections::BTreeSet::new();
    for (key, value) in environment {
        if !names.insert(key.to_string_lossy().to_uppercase()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "duplicate environment name",
            ));
        }
        if key.is_empty() || key.to_string_lossy().contains('=') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid environment key",
            ));
        }
        let key = wide(&key)?;
        let value = wide(&value)?;
        env.extend_from_slice(&key[..key.len() - 1]);
        env.push(b'=' as u16);
        env.extend_from_slice(&value);
    }
    env.push(0);
    if env.len() == 1 {
        env.push(0);
    }
    Ok(env)
}

#[cfg(test)]
#[path = "windows/environment_tests.rs"]
mod environment_tests;

#[cfg(test)]
#[path = "windows/pinned_launch_tests.rs"]
mod pinned_launch_tests;

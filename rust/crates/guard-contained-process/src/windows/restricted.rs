//! The restricted token a contained run starts under. `registryRead` also
//! opens HKCU; the token's restricting pass admits only Users, Everyone and a
//! per-run SID, none of which HKCU grants.
use super::*;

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
pub(super) fn restricted_token(run_sid: PSID) -> io::Result<OwnedHandle> {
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
pub(super) unsafe fn create_process(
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

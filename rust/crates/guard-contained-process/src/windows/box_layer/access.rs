//! Whether a live file or folder has access rules of its own. What replaces it
//! takes the rules of its folder, which may let more people in.
use std::fs::File;
use std::io;
use std::os::windows::io::AsRawHandle;
use std::ptr::null_mut;
use winapi::shared::minwindef::LPVOID;
use winapi::um::accctrl::SE_FILE_OBJECT;
use winapi::um::aclapi::GetSecurityInfo;
use winapi::um::securitybaseapi::{GetAce, GetSecurityDescriptorControl};
use winapi::um::winbase::LocalFree;
use winapi::um::winnt::{
    ACE_HEADER, DACL_SECURITY_INFORMATION, INHERITED_ACE, PACL, PSECURITY_DESCRIPTOR,
    SE_DACL_PROTECTED,
};

/// Frees what [`GetSecurityInfo`] returned.
struct Descriptor(PSECURITY_DESCRIPTOR);

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: the descriptor came from `GetSecurityInfo` and is freed once.
        unsafe {
            LocalFree(self.0);
        }
    }
}

/// Whether any rule of `file` is not one its folder handed down, or its rules
/// are kept apart from the folder's. No rule at all lets nobody in.
pub(super) fn own_rules(file: &File) -> io::Result<bool> {
    let mut rules: PACL = null_mut();
    let mut raw: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: the borrowed file keeps the handle open, both pointers are
    // writable, and the parts not asked for may be null.
    let status = unsafe {
        GetSecurityInfo(
            file.as_raw_handle().cast(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &mut rules,
            null_mut(),
            &mut raw,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let descriptor = Descriptor(raw);
    // Without a list everyone has access: nothing is narrower than that.
    if rules.is_null() {
        return Ok(false);
    }
    let (mut control, mut revision) = (0, 0);
    // SAFETY: the descriptor is valid until it is dropped, and both outputs
    // are writable.
    if unsafe { GetSecurityDescriptorControl(descriptor.0, &mut control, &mut revision) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `rules` points into the descriptor, which is still held.
    let count = u32::from(unsafe { (*rules).AceCount });
    if control & SE_DACL_PROTECTED != 0 || count == 0 {
        return Ok(true);
    }
    for index in 0..count {
        let mut rule: LPVOID = null_mut();
        // SAFETY: `rules` is valid as above and `index` is below its count.
        if unsafe { GetAce(rules, index, &mut rule) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: every rule starts with this header.
        let flags = unsafe { (*rule.cast::<ACE_HEADER>()).AceFlags };
        if flags & INHERITED_ACE == 0 {
            return Ok(true);
        }
    }
    Ok(false)
}

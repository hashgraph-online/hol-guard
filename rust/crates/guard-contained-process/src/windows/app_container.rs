use super::*;

pub struct AppContainer {
    name: Vec<u16>,
    pub(super) sid: PSID,
    /// The `registryRead` capability SID, once requested.
    pub(super) registry_read: PSID,
    /// A per-run SID that only this run's restricted token carries. Staged
    /// objects grant it beside the container SID, so the token's restricting
    /// pass admits them while still refusing HKCU and other user-only objects.
    pub(super) run_sid: PSID,
    /// Started without LPAC so Winsock can create sockets; see `allow_winsock`.
    pub(super) winsock: bool,
    closed: bool,
}

/// How many random 32-bit sub-authorities a per-run SID carries: 256 bits,
/// the same as an AppContainer SID's derived part.
const RUN_SID_SUB_AUTHORITIES: usize = 8;

/// The per-run SID string for `entropy`, under the resource manager
/// authority (9).
pub(super) fn run_sid_text(entropy: &[u8; RUN_SID_SUB_AUTHORITIES * 4]) -> String {
    let mut text = String::from("S-1-9");
    for chunk in entropy.chunks_exact(4) {
        let value = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        text.push_str(&format!("-{value}"));
    }
    text
}

/// A SID as `S-1-…` text.
pub(super) fn sid_string(sid: PSID) -> io::Result<String> {
    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn ConvertSidToStringSidW(sid: PSID, text: *mut *mut u16) -> i32;
    }
    let mut text = null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let length = (0..)
        .take_while(|&index| unsafe { *text.add(index) } != 0)
        .count();
    let value = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, length) });
    unsafe { LocalFree(text.cast()) };
    Ok(value)
}

impl AppContainer {
    /// Every run uses a new per-run SID; no network capabilities or loopback exemption
    /// are requested. Creation and LPAC process attributes are probed by launch.
    pub fn create(name: &str) -> io::Result<Self> {
        if name.is_empty()
            || name.len() > 64
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid AppContainer name",
            ));
        }
        let name = wide(OsStr::new(name))?;
        let mut sid = null_mut();
        let status = unsafe {
            CreateAppContainerProfile(
                name.as_ptr(),
                name.as_ptr(),
                name.as_ptr(),
                null_mut(),
                0,
                &mut sid,
            )
        };
        if status < 0 || sid.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("AppContainer creation failed: {status:#x}"),
            ));
        }
        let mut container = Self {
            name,
            sid,
            registry_read: null_mut(),
            run_sid: null_mut(),
            winsock: false,
            closed: false,
        };
        // Fresh random sub-authorities under the resource manager authority
        // (9), never derived from the container's profile SID: two runs that
        // share a profile still never share the SID that guards their private
        // files and processes (ADR 0031, section 1).
        let mut entropy = [0u8; RUN_SID_SUB_AUTHORITIES * 4];
        getrandom::fill(&mut entropy).map_err(io::Error::other)?;
        let run = wide(OsStr::new(&run_sid_text(&entropy)))?;
        #[link(name = "advapi32")]
        unsafe extern "system" {
            fn ConvertStringSidToSidW(text: *const u16, sid: *mut PSID) -> i32;
        }
        if unsafe { ConvertStringSidToSidW(run.as_ptr(), &mut container.run_sid) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(container)
    }

    /// Lets the container read registry keys that grant `registryRead`. Node
    /// cannot start without it (libuv aborts when Winsock fails to start), and
    /// the loader needs it for a manifest-bearing DLL such as Python's. It also
    /// grants HKCU, so a run that requests it starts under the restricted token
    /// built from `run_sid`, which HKCU does not admit; the container still has
    /// no network capability.
    pub fn allow_registry_read(&mut self) -> io::Result<()> {
        // The well-known SID Windows derives for the `registryRead` capability.
        const REGISTRY_READ: &str = "S-1-15-3-1024-1065365936-1281604716-3511738428-1654721687-432734479-3232135806-4053264122-3456934681";
        #[link(name = "advapi32")]
        unsafe extern "system" {
            fn ConvertStringSidToSidW(text: *const u16, sid: *mut PSID) -> i32;
        }
        if !self.registry_read.is_null() {
            return Ok(());
        }
        let text = wide(OsStr::new(REGISTRY_READ))?;
        if unsafe { ConvertStringSidToSidW(text.as_ptr(), &mut self.registry_read) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Starts the run as a plain AppContainer instead of LPAC. An LPAC process
    /// cannot create any socket (the AFD device admits no LPAC capability short
    /// of `internetClient`), and Python's `asyncio` imports `_overlapped`, which
    /// creates one at import. Without LPAC the process may open objects that
    /// grant ALL APPLICATION PACKAGES, but only under the restricted token
    /// `allow_registry_read` requires: the user profile and HKCU stay closed,
    /// and with no network capability every connect, send and lookup still
    /// fails. Refused unless `registryRead` (and so that token) is in place.
    pub fn allow_winsock(&mut self) -> io::Result<()> {
        if self.registry_read.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Winsock needs the restricted token of a registryRead run",
            ));
        }
        self.winsock = true;
        Ok(())
    }

    /// Whether the run starts as LPAC.
    pub(super) fn lpac(&self) -> bool {
        !self.winsock || self.registry_read.is_null()
    }

    /// Grants touch only newly-created private staging objects, never the live
    /// workspace, user profile, Guard state, executable installation or host ACLs.
    pub fn grant(&self, path: &Path, writable: bool, directory: bool) -> io::Result<()> {
        let rights = if writable {
            FILE_READ_WRITE_EXECUTE
        } else {
            FILE_READ_EXECUTE
        };
        let inherited = directory && writable;
        self.grant_rights(path, rights, inherited, directory)
    }

    /// Lets the run read and start everything that is put into the empty
    /// folder `path` from now on, and change none of it.
    pub fn grant_tree(&self, path: &Path) -> io::Result<()> {
        self.grant_rights(path, FILE_READ_EXECUTE, true, true)
    }

    /// Lets the run add to the file `path` and do nothing else with it: not
    /// read it, empty it, replace it or remove it.
    pub fn grant_append(&self, path: &Path) -> io::Result<()> {
        // What a program asks for when it opens a file to add to it: every
        // generic write right but the one to write over what is there, and
        // the one to read attributes.
        self.grant_rights(path, 0x0012_0194, false, false)
    }

    fn grant_rights(
        &self,
        path: &Path,
        rights: u32,
        inherited: bool,
        directory: bool,
    ) -> io::Result<()> {
        use std::os::windows::fs::OpenOptionsExt;
        let file = std::fs::OpenOptions::new()
            .access_mode(0x0002_0000 | 0x0004_0000 | 0x0008_0000)
            .share_mode(1 | 2)
            .custom_flags(0x0020_0000 | if directory { 0x0200_0000 } else { 0 })
            .open(path)?;
        let metadata = file.metadata()?;
        use std::os::windows::fs::MetadataExt;
        if metadata.file_attributes() & 0x400 != 0 || metadata.is_dir() != directory {
            return Err(crate::bound_fs::changed());
        }
        let handle = file.as_raw_handle() as HANDLE;
        let mut owner: PSID = null_mut();
        let mut old_descriptor: PSECURITY_DESCRIPTOR = null_mut();
        let status = unsafe {
            GetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                null_mut(),
                null_mut(),
                &mut old_descriptor,
            )
        };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        struct Local(*mut std::ffi::c_void);
        impl Drop for Local {
            fn drop(&mut self) {
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
        let _old = Local(old_descriptor);
        let mut entries: [EXPLICIT_ACCESS_W; 3] = unsafe { zeroed() };
        for (entry, (sid, rights)) in entries.iter_mut().zip([
            (owner, 0x001f_01ff),
            (self.sid, rights),
            (self.run_sid, rights),
        ]) {
            entry.grfAccessPermissions = rights;
            entry.grfAccessMode = SET_ACCESS;
            entry.grfInheritance = if inherited { 3 } else { 0 };
            entry.Trustee.pMultipleTrustee = null_mut();
            entry.Trustee.MultipleTrusteeOperation = NO_MULTIPLE_TRUSTEE;
            entry.Trustee.TrusteeForm = TRUSTEE_IS_SID;
            entry.Trustee.TrusteeType = TRUSTEE_IS_USER;
            entry.Trustee.ptstrName = sid.cast();
        }
        let mut acl: PACL = null_mut();
        let status = unsafe { SetEntriesInAclW(3, entries.as_mut_ptr(), null_mut(), &mut acl) };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        let _acl = Local(acl.cast());
        let status = unsafe {
            SetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                acl,
                null_mut(),
            )
        };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        // DACL grants alone do not permit a low-integrity AppContainer to write
        // medium-integrity user files. Only captured private objects are lowered.
        #[link(name = "advapi32")]
        unsafe extern "system" {
            fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text: *const u16,
                revision: u32,
                descriptor: *mut PSECURITY_DESCRIPTOR,
                size: *mut u32,
            ) -> i32;
            fn GetSecurityDescriptorSacl(
                descriptor: PSECURITY_DESCRIPTOR,
                present: *mut i32,
                sacl: *mut PACL,
                defaulted: *mut i32,
            ) -> i32;
        }
        let label = wide(OsStr::new(if directory {
            "S:(ML;OICI;NW;;;LW)"
        } else {
            "S:(ML;;NW;;;LW)"
        }))?;
        let mut descriptor = null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                label.as_ptr(),
                1,
                &mut descriptor,
                null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let _label = Local(descriptor);
        let mut present = 0;
        let mut defaulted = 0;
        let mut sacl = null_mut();
        if unsafe { GetSecurityDescriptorSacl(descriptor, &mut present, &mut sacl, &mut defaulted) }
            == 0
            || present == 0
            || sacl.is_null()
        {
            return Err(io::Error::last_os_error());
        }
        let status = unsafe {
            SetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                0x10,
                null_mut(),
                null_mut(),
                null_mut(),
                sacl,
            )
        };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        Ok(())
    }

    /// Lets the run read the attributes of one folder above what it was
    /// granted: Python's `pathlib` and pytest stat the parent of the folder a
    /// run works in, and a denied stat aborts them. The entry is added beside
    /// the folder's own and is not inherited, so nothing in the folder, and
    /// not its listing, opens with it.
    pub fn allow_attributes(&self, path: &Path) -> io::Result<()> {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_READ_ATTRIBUTES: u32 = 0x0080;
        let file = std::fs::OpenOptions::new()
            .access_mode(0x0002_0000 | 0x0004_0000)
            .share_mode(1 | 2)
            .custom_flags(0x0020_0000 | 0x0200_0000)
            .open(path)?;
        let metadata = file.metadata()?;
        use std::os::windows::fs::MetadataExt;
        if metadata.file_attributes() & 0x400 != 0 || !metadata.is_dir() {
            return Err(crate::bound_fs::changed());
        }
        let handle = file.as_raw_handle() as HANDLE;
        let mut dacl: PACL = null_mut();
        let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
        let status = unsafe {
            GetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut descriptor,
            )
        };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        struct Local(*mut std::ffi::c_void);
        impl Drop for Local {
            fn drop(&mut self) {
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
        let _descriptor = Local(descriptor);
        let mut entries: [EXPLICIT_ACCESS_W; 2] = unsafe { zeroed() };
        for (entry, sid) in entries.iter_mut().zip([self.sid, self.run_sid]) {
            entry.grfAccessPermissions = FILE_READ_ATTRIBUTES;
            entry.grfAccessMode = GRANT_ACCESS;
            entry.grfInheritance = 0;
            entry.Trustee.pMultipleTrustee = null_mut();
            entry.Trustee.MultipleTrusteeOperation = NO_MULTIPLE_TRUSTEE;
            entry.Trustee.TrusteeForm = TRUSTEE_IS_SID;
            entry.Trustee.TrusteeType = TRUSTEE_IS_USER;
            entry.Trustee.ptstrName = sid.cast();
        }
        let mut acl: PACL = null_mut();
        let status = unsafe { SetEntriesInAclW(2, entries.as_mut_ptr(), dacl, &mut acl) };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        let _acl = Local(acl.cast());
        let status = unsafe {
            SetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                acl,
                null_mut(),
            )
        };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        Ok(())
    }

    pub fn close(&mut self) -> io::Result<()> {
        if !self.closed {
            let status = unsafe { DeleteAppContainerProfile(self.name.as_ptr()) };
            if status < 0 {
                return Err(io::Error::other(format!(
                    "AppContainer cleanup failed: {status:#x}"
                )));
            }
            self.closed = true;
        }
        Ok(())
    }
}
impl Drop for AppContainer {
    fn drop(&mut self) {
        if !self.closed {
            unsafe {
                DeleteAppContainerProfile(self.name.as_ptr());
            }
        }
        unsafe {
            FreeSid(self.sid);
            if !self.registry_read.is_null() {
                LocalFree(self.registry_read);
            }
            if !self.run_sid.is_null() {
                LocalFree(self.run_sid);
            }
        }
    }
}

#[cfg(test)]
mod run_sid_tests {
    use super::*;

    #[test]
    fn a_run_sid_is_eight_random_sub_authorities_under_authority_nine() {
        let mut entropy = [0u8; RUN_SID_SUB_AUTHORITIES * 4];
        entropy[..4].copy_from_slice(&1u32.to_le_bytes());
        entropy[28..].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(run_sid_text(&entropy), "S-1-9-1-0-0-0-0-0-0-4294967295");
    }

    #[test]
    fn a_run_sid_is_not_derived_from_the_container_sid() {
        let name = format!("hol-guard-run-sid-{}", std::process::id());
        let container = AppContainer::create(&name).unwrap();
        let sid = sid_string(container.sid).unwrap();
        let run = sid_string(container.run_sid).unwrap();
        let derived = sid.strip_prefix("S-1-15-2-").unwrap();
        let random = run.strip_prefix("S-1-9-").unwrap();
        assert_eq!(random.split('-').count(), RUN_SID_SUB_AUTHORITIES);
        assert_ne!(random, derived);
    }
}

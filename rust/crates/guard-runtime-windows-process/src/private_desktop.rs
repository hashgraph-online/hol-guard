//! A private window station and desktop for each AppContainer launch.
//!
//! An LPAC token cannot open the session's window station, so an image that
//! links user32 (node.exe does, python.exe does not) fails to start with
//! STATUS_DLL_INIT_FAILED. The child instead gets a new window station holding
//! one desktop that only this user and the run's container SID can open, so it
//! never reaches the user's desktop, clipboard or global atoms.
//!
//! Windows lets only some callers name a window station, so creation can fail
//! on an ordinary account. The launch then refuses the run, so nothing runs
//! unprotected, but by then the review the command would have had is gone.
//! `private_desktop_available` asks the same question before a command is
//! routed to the container.
use std::ffi::OsStr;
use std::io;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock, PoisonError};

use winapi::shared::ntdef::HANDLE;
use winapi::um::minwinbase::SECURITY_ATTRIBUTES;
use winapi::um::winbase::LocalFree;
use winapi::um::winnt::PSECURITY_DESCRIPTOR;
use windows_permissions::utilities::current_process_sid;

const GENERIC_ALL: u32 = 0x1000_0000;
// Window station: enumerate, read/write attributes, clipboard, create
// desktops, global atoms and read screen; never exit windows, delete or
// rewrite the security descriptor.
const STATION_RIGHTS: u32 = 0x0002_033f;
// Desktop: every desktop-specific right plus read control.
const DESKTOP_RIGHTS: u32 = 0x0002_01ff;

// CreateDesktopW places the desktop on the calling process's window station,
// so creation briefly switches it. Serialize that switch within the process.
static SWITCH: Mutex<()> = Mutex::new(());
static SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[link(name = "user32")]
unsafe extern "system" {
    fn CreateWindowStationW(
        name: *const u16,
        flags: u32,
        access: u32,
        attributes: *mut SECURITY_ATTRIBUTES,
    ) -> HANDLE;
    fn CreateDesktopW(
        name: *const u16,
        device: *const u16,
        mode: *mut std::ffi::c_void,
        flags: u32,
        access: u32,
        attributes: *mut SECURITY_ATTRIBUTES,
    ) -> HANDLE;
    fn GetProcessWindowStation() -> HANDLE;
    fn SetProcessWindowStation(station: HANDLE) -> i32;
    fn CloseWindowStation(station: HANDLE) -> i32;
    fn CloseDesktop(desktop: HANDLE) -> i32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        text: *const u16,
        revision: u32,
        descriptor: *mut PSECURITY_DESCRIPTOR,
        size: *mut u32,
    ) -> i32;
}

struct Local(*mut std::ffi::c_void);
impl Drop for Local {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.0);
        }
    }
}

/// SIDs of the shape a launch passes, that no process carries: the probe's
/// desktop is closed before anything could open it.
const PROBE_CONTAINER: &str = "S-1-15-2-1-1-1-1-1-1-1";
const PROBE_RUN: &str = "S-1-9-1-1-1-1-1-1-1-1";

/// Whether this process can make the private desktop a contained launch
/// needs. The launch's own function is asked once per process, and what it
/// opens is closed again on every path. An error is a no.
///
/// The answer speaks for this process. A launch from a process with other
/// rights can still be refused, as before.
pub fn private_desktop_available() -> bool {
    static ANSWER: OnceLock<bool> = OnceLock::new();
    *ANSWER.get_or_init(|| PrivateDesktop::create(PROBE_CONTAINER, PROBE_RUN).is_ok())
}

pub struct PrivateDesktop {
    station: HANDLE,
    desktop: HANDLE,
    /// `station\desktop`, NUL-terminated, for `STARTUPINFO.lpDesktop`.
    path: Vec<u16>,
}

impl PrivateDesktop {
    /// A desktop only this user and the SIDs `container` and `run`, written
    /// as text, can open.
    pub fn create(container: &str, run: &str) -> io::Result<Self> {
        let user = current_process_sid()?.to_string();
        let station_name = format!(
            "HolGuard-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        );
        let station_security = descriptor(&user, container, run, STATION_RIGHTS)?;
        let desktop_security = descriptor(&user, container, run, DESKTOP_RIGHTS)?;
        let mut station_attributes = attributes(&station_security);
        let mut desktop_attributes = attributes(&desktop_security);
        let station_wide = wide(OsStr::new(&station_name))?;
        let station = unsafe {
            CreateWindowStationW(
                station_wide.as_ptr(),
                0,
                GENERIC_ALL,
                &mut station_attributes,
            )
        };
        if station.is_null() {
            return Err(io::Error::last_os_error());
        }
        let mut created = Self {
            station,
            desktop: null_mut(),
            path: wide(OsStr::new(&format!("{station_name}\\Default")))?,
        };
        let desktop_name = wide(OsStr::new("Default"))?;
        let _switch = SWITCH.lock().unwrap_or_else(PoisonError::into_inner);
        let original = unsafe { GetProcessWindowStation() };
        if original.is_null() || unsafe { SetProcessWindowStation(station) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // Dropping `created` closes the private station, and that fails while
        // the process is still standing on it. Declared after `created`, this
        // drops first and so hands the process back its own station on every
        // path out. The explicit restoration below still runs first, so its
        // error stays the one reported.
        let mut restored = Restored {
            station: original,
            done: false,
        };
        created.desktop = unsafe {
            CreateDesktopW(
                desktop_name.as_ptr(),
                null_mut(),
                null_mut(),
                0,
                GENERIC_ALL,
                &mut desktop_attributes,
            )
        };
        let desktop_error = io::Error::last_os_error();
        if unsafe { SetProcessWindowStation(original) } == 0 {
            return Err(io::Error::last_os_error());
        }
        restored.done = true;
        if created.desktop.is_null() {
            return Err(desktop_error);
        }
        Ok(created)
    }

    /// The NUL-terminated name for `STARTUPINFO.lpDesktop`, which stays valid
    /// while this desktop is held.
    pub fn startup_name(&mut self) -> *mut u16 {
        self.path.as_mut_ptr()
    }
}

/// The process's own window station, put back when creation returns early.
/// Creation switches the process onto the private station so `CreateDesktopW`
/// places the desktop there; leaving it switched would both close the user's
/// own station out of reach and keep the private one open.
struct Restored {
    station: HANDLE,
    done: bool,
}

impl Drop for Restored {
    fn drop(&mut self) {
        if !self.done {
            unsafe { SetProcessWindowStation(self.station) };
        }
    }
}

impl Drop for PrivateDesktop {
    fn drop(&mut self) {
        unsafe {
            if !self.desktop.is_null() {
                CloseDesktop(self.desktop);
            }
            CloseWindowStation(self.station);
        }
    }
}

fn attributes(descriptor: &Local) -> SECURITY_ATTRIBUTES {
    SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    }
}

/// Owner and full control for this user, the listed rights for the container
/// (an AppContainer access check needs both), nothing inherited, and a low
/// label so the low-integrity child is not denied write access.
fn descriptor(user: &str, container: &str, run: &str, rights: u32) -> io::Result<Local> {
    let text = format!(
        "O:{user}D:P(A;;GA;;;SY)(A;;GA;;;{user})(A;;{rights:#x};;;{container})(A;;{rights:#x};;;{run})S:(ML;;NW;;;LW)"
    );
    let text = wide(OsStr::new(&text))?;
    let mut descriptor = null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            text.as_ptr(),
            1,
            &mut descriptor,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(Local(descriptor))
}

fn wide(value: &OsStr) -> io::Result<Vec<u16>> {
    let mut result: Vec<u16> = value.encode_wide().collect();
    if result.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "NUL in desktop value",
        ));
    }
    result.push(0);
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The window station is one for the whole process, so a test that reads
    /// it must not run while another one switches it.
    static STATION: Mutex<()> = Mutex::new(());

    fn station() -> std::sync::MutexGuard<'static, ()> {
        STATION
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    #[test]
    fn a_probe_hands_the_process_back_its_own_window_station() {
        let _alone = station();
        let before = unsafe { GetProcessWindowStation() };
        let first = private_desktop_available();
        assert_eq!(unsafe { GetProcessWindowStation() }, before);
        assert_eq!(private_desktop_available(), first);
        assert_eq!(
            PrivateDesktop::create(PROBE_CONTAINER, PROBE_RUN).is_ok(),
            first,
            "the probe answers what a launch would find"
        );
        assert_eq!(unsafe { GetProcessWindowStation() }, before);
    }

    #[test]
    fn a_failed_creation_is_an_error_and_keeps_the_own_window_station() {
        let _alone = station();
        let before = unsafe { GetProcessWindowStation() };
        assert!(PrivateDesktop::create("not a sid", PROBE_RUN).is_err());
        assert_eq!(unsafe { GetProcessWindowStation() }, before);
    }
}

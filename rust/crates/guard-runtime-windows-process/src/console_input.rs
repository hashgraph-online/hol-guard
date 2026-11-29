//! Reading from the console without showing it, for a key typed at a prompt.

use std::io;

use winapi::shared::minwindef::DWORD;
use winapi::um::consoleapi::{GetConsoleMode, SetConsoleMode};
use winapi::um::handleapi::INVALID_HANDLE_VALUE;
use winapi::um::processenv::GetStdHandle;
use winapi::um::winbase::STD_INPUT_HANDLE;
use winapi::um::wincon::{ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT, ENABLE_PROCESSED_INPUT};
use winapi::um::winnt::HANDLE;

/// Puts the console's input mode back when the read ends, however it ends.
struct EchoRestore {
    handle: HANDLE,
    mode: DWORD,
}

impl Drop for EchoRestore {
    fn drop(&mut self) {
        // SAFETY: `handle` is the process's standard input console handle, which
        // stays open for the life of the process; the call only sets its mode.
        unsafe { SetConsoleMode(self.handle, self.mode) };
    }
}

/// Runs `read` with the standard input console's echo, line editing and Ctrl-C processing off,
/// and puts the mode back afterwards. Ctrl-C then reaches `read` as a byte, so the caller can
/// cancel through this same restore path instead of the process ending with echo still off.
///
/// Fails when standard input is not a console or its mode cannot be changed, so a caller never
/// falls back to a read that shows what is typed.
pub fn with_raw_console_input<T>(read: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    // SAFETY: GetStdHandle takes a constant selector and returns a handle the process
    // owns; it is not closed here.
    let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let mut mode: DWORD = 0;
    // SAFETY: `handle` was checked above and `mode` is a live DWORD the call writes.
    if unsafe { GetConsoleMode(handle, &mut mode) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let raw = mode & !(ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT);
    // SAFETY: `handle` is a console input handle whose mode was just read.
    if unsafe { SetConsoleMode(handle, raw) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let _restore = EchoRestore { handle, mode };
    read()
}

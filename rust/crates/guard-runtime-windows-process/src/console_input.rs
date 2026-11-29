//! Reading one line from the console without showing it, for a key typed at a prompt.

use std::io::{self, BufRead};

use winapi::shared::minwindef::DWORD;
use winapi::um::consoleapi::{GetConsoleMode, SetConsoleMode};
use winapi::um::handleapi::INVALID_HANDLE_VALUE;
use winapi::um::processenv::GetStdHandle;
use winapi::um::winbase::STD_INPUT_HANDLE;
use winapi::um::wincon::ENABLE_ECHO_INPUT;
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

/// One line from the standard input console, read with echo turned off.
///
/// Fails when standard input is not a console or its echo cannot be turned off, so a
/// caller never falls back to a read that shows what is typed.
pub fn read_hidden_console_line() -> io::Result<String> {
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
    // SAFETY: `handle` is a console input handle whose mode was just read.
    if unsafe { SetConsoleMode(handle, mode & !ENABLE_ECHO_INPUT) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let _restore = EchoRestore { handle, mode };
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    Ok(line)
}

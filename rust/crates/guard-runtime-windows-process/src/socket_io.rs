//! Ends a blocked read or write on a socket.

use std::io;
use std::net::TcpStream;
use std::os::windows::io::AsRawSocket;

use winapi::shared::ntdef::HANDLE;
use winapi::shared::winerror::ERROR_NOT_FOUND;
use winapi::um::ioapiset::CancelIoEx;

/// Cancels every call this process is blocked in on `socket`, on any thread and any duplicate of
/// it. `TcpStream::shutdown` does not wake a blocked read on Windows while the other end keeps
/// its connection open. Shut the socket down first, so that a read which has not started yet
/// returns at once.
pub fn cancel_socket_io(socket: &TcpStream) -> io::Result<()> {
    // SAFETY: a socket is a file handle, the borrow keeps it open for the call, and a null
    // OVERLAPPED asks for every pending request without passing memory.
    let cancelled = unsafe {
        CancelIoEx(
            socket.as_raw_socket() as usize as HANDLE,
            std::ptr::null_mut(),
        )
    };
    if cancelled != 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(ERROR_NOT_FOUND as i32) {
        return Ok(());
    }
    Err(error)
}

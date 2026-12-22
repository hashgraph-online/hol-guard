//! Ends a connection that another thread may be blocked on.

use std::net::{Shutdown, TcpStream};

/// Closes both directions of `socket` and wakes any thread blocked on it. On Windows a shutdown
/// alone leaves a blocked read waiting until the other end closes too, which would hold the
/// relay's only driver slot for as long as a driver keeps a dead connection open.
pub(crate) fn hang_up(socket: &TcpStream) {
    let _ = socket.shutdown(Shutdown::Both);
    #[cfg(windows)]
    let _ = guard_runtime_windows_process::cancel_socket_io(socket);
}

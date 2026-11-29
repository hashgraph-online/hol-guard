//! One line typed at the terminal with echo off, for a provider key. A terminal whose echo
//! cannot be turned off is an error, never a read that shows the key.

#[cfg(unix)]
pub(super) fn read_line() -> std::io::Result<String> {
    use std::io::BufRead;
    use std::os::fd::AsFd;

    use nix::sys::termios::{tcgetattr, tcsetattr, LocalFlags, SetArg, Termios};

    /// Puts the terminal back when the read ends, however it ends.
    struct Restore<'a> {
        stdin: &'a std::io::Stdin,
        saved: Termios,
    }

    impl Drop for Restore<'_> {
        fn drop(&mut self) {
            let _ = tcsetattr(self.stdin.as_fd(), SetArg::TCSAFLUSH, &self.saved);
        }
    }

    let stdin = std::io::stdin();
    let saved = tcgetattr(stdin.as_fd())?;
    let mut quiet = saved.clone();
    quiet.local_flags.remove(LocalFlags::ECHO);
    tcsetattr(stdin.as_fd(), SetArg::TCSAFLUSH, &quiet)?;
    let _restore = Restore {
        stdin: &stdin,
        saved,
    };
    let mut line = String::new();
    stdin.lock().read_line(&mut line)?;
    Ok(line)
}

#[cfg(windows)]
pub(super) fn read_line() -> std::io::Result<String> {
    guard_runtime_windows_process::read_hidden_console_line()
}

#[cfg(not(any(unix, windows)))]
pub(super) fn read_line() -> std::io::Result<String> {
    Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
}

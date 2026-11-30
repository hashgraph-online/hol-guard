//! One line typed at the terminal with echo off, for a provider key. A terminal whose echo
//! cannot be turned off is an error, never a read that shows the key.
//!
//! The terminal reads byte by byte with line editing and signals off, so Ctrl-C arrives as a byte
//! and cancels the read through the same path that puts the terminal back.

use std::io;

/// The line in `bytes`, up to Enter. Ctrl-C cancels with `Interrupted`, Ctrl-D on an empty line
/// ends with nothing, and Backspace removes the last character.
pub(super) fn collect(bytes: impl Iterator<Item = io::Result<u8>>) -> io::Result<String> {
    let mut line: Vec<u8> = Vec::new();
    for byte in bytes {
        match byte? {
            b'\r' | b'\n' => break,
            0x03 => return Err(io::Error::from(io::ErrorKind::Interrupted)),
            0x04 if line.is_empty() => break,
            0x08 | 0x7f => while line.pop().is_some_and(|last| last & 0xC0 == 0x80) {},
            other => line.push(other),
        }
    }
    String::from_utf8(line).map_err(|_| io::Error::from(io::ErrorKind::InvalidData))
}

#[cfg(unix)]
pub(super) fn read_line() -> std::io::Result<String> {
    use std::io::Read;
    use std::os::fd::AsFd;

    use nix::sys::termios::{
        tcgetattr, tcsetattr, LocalFlags, SetArg, SpecialCharacterIndices, Termios,
    };

    /// Puts the terminal back when the read ends, however it ends.
    struct Restore<'a> {
        stdin: &'a io::Stdin,
        saved: Termios,
    }

    impl Drop for Restore<'_> {
        fn drop(&mut self) {
            let _ = tcsetattr(self.stdin.as_fd(), SetArg::TCSAFLUSH, &self.saved);
        }
    }

    let stdin = io::stdin();
    let saved = tcgetattr(stdin.as_fd())?;
    let mut quiet = saved.clone();
    quiet
        .local_flags
        .remove(LocalFlags::ECHO | LocalFlags::ICANON | LocalFlags::ISIG);
    quiet.control_chars[SpecialCharacterIndices::VMIN as usize] = 1;
    quiet.control_chars[SpecialCharacterIndices::VTIME as usize] = 0;
    tcsetattr(stdin.as_fd(), SetArg::TCSAFLUSH, &quiet)?;
    let _restore = Restore {
        stdin: &stdin,
        saved,
    };
    collect(stdin.lock().bytes())
}

#[cfg(windows)]
pub(super) fn read_line() -> std::io::Result<String> {
    guard_runtime_windows_process::with_raw_console_input(|| {
        use std::io::Read;
        collect(io::stdin().lock().bytes())
    })
}

#[cfg(not(any(unix, windows)))]
pub(super) fn read_line() -> std::io::Result<String> {
    Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
}

#[cfg(test)]
mod tests {
    use super::collect;

    fn read(bytes: &[u8]) -> std::io::Result<String> {
        collect(bytes.iter().map(|byte| Ok(*byte)))
    }

    #[test]
    fn enter_ends_the_line_and_backspace_removes_a_whole_character() {
        assert_eq!(read(b"key-1\r").ok().as_deref(), Some("key-1"));
        assert_eq!(
            read("ab\u{e9}\x7f\x08c\n".as_bytes()).ok().as_deref(),
            Some("ac")
        );
        assert_eq!(read(b"\x04").ok().as_deref(), Some(""));
    }

    #[test]
    fn ctrl_c_cancels_the_read() {
        let error = read(b"partial\x03rest\r").err().map(|error| error.kind());
        assert_eq!(error, Some(std::io::ErrorKind::Interrupted));
    }
}

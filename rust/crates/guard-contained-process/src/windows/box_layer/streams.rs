//! The data a file or folder holds beside its content: NTFS alternate data
//! streams, and access rules of its own. The copy leaves them out and the undo
//! record does not keep them.
use super::access::own_rules;
use super::change_set::Change;
use crate::bound_fs::Directory;
use guard_undo_journal::write_ahead::State;
use std::fs::File;
use std::io;
use std::os::windows::io::AsRawHandle;
use winapi::um::minwinbase::FileStreamInfo;
use winapi::um::winbase::GetFileInformationByHandleEx;

/// Win32 `ERROR_HANDLE_EOF` and `ERROR_MORE_DATA`.
const NO_LIST: i32 = 38;
const LONGER_LIST: i32 = 234;

/// The name of a file's ordinary content.
const CONTENT: &str = "::$DATA";
/// Eight-byte units, so the list is aligned.
const LIST: usize = 512;
/// Where an entry's name starts.
const NAME: usize = 24;

/// Whether the live path `change` replaces or removes holds a named stream or
/// access rules of its own. A path that cannot be asked is an error.
pub(super) fn carries_more(live: &Directory, change: &Change) -> io::Result<bool> {
    if change.before == State::Directory {
        let folder = live.directory(&change.path)?;
        return Ok(named_stream(folder.handle())? || own_rules(folder.handle())?);
    }
    let mut found = false;
    live.read_held(&change.path, 0, |file| {
        found = named_stream(file)? || own_rules(file)?;
        Ok(false)
    })?;
    Ok(found)
}

fn named_stream(file: &File) -> io::Result<bool> {
    let mut list = [0u64; LIST];
    let size = std::mem::size_of_val(&list);
    // SAFETY: the buffer is writable for `size` bytes and the borrowed file
    // keeps the handle open.
    let read = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle().cast(),
            FileStreamInfo,
            list.as_mut_ptr().cast(),
            size as u32,
        )
    };
    if read == 0 {
        let error = io::Error::last_os_error();
        return match error.raw_os_error() {
            // A folder without streams has no list at all.
            Some(NO_LIST) => Ok(false),
            Some(LONGER_LIST) => Ok(true),
            _ => Err(error),
        };
    }
    // The next entry's offset, the name's length in bytes, two sizes and then
    // the name, each in the machine's own byte order.
    let bytes: Vec<u8> = list.iter().flat_map(|word| word.to_ne_bytes()).collect();
    let number = |at: usize| {
        let field = bytes.get(at..at + 4)?.try_into().ok()?;
        Some(u32::from_ne_bytes(field) as usize)
    };
    let (Some(next), Some(name)) = (
        number(0),
        number(4).and_then(|length| bytes.get(NAME..NAME + length)),
    ) else {
        return Err(io::ErrorKind::InvalidData.into());
    };
    let name: Vec<u16> = name
        .chunks_exact(2)
        .map(|unit| u16::from_ne_bytes([unit[0], unit[1]]))
        .collect();
    let name = String::from_utf16_lossy(&name);
    Ok(next != 0 || !name.eq_ignore_ascii_case(CONTENT))
}

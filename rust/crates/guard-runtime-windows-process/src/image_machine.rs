//! Whether a program can only run on this machine through Windows' x64
//! emulation.
//!
//! Windows on ARM runs x64 and x86 programs through an emulator that a less
//! privileged AppContainer cannot reach: such a program dies at startup with
//! `STATUS_NO_MEMORY` before it prints anything. A caller that is about to
//! start a program in a container can check first and report why instead.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

use winapi::shared::minwindef::FALSE;
use winapi::um::processthreadsapi::GetCurrentProcess;
use winapi::um::winnt::{IMAGE_FILE_MACHINE_ARM64, IMAGE_FILE_MACHINE_UNKNOWN};
use winapi::um::wow64apiset::IsWow64Process2;

/// Where a PE file stores the offset of its `PE\0\0` header.
const PE_OFFSET_AT: u64 = 0x3C;
/// A header further in than this is not a program image Windows would load.
const MAX_PE_OFFSET: u32 = 64 * 1024;

/// Return whether the program at `path` is built for another processor than
/// this ARM64 machine, so Windows would run it emulated. On any other host,
/// or a host that cannot say, it returns false.
pub fn runs_emulated(path: &Path) -> io::Result<bool> {
    if native_machine() != IMAGE_FILE_MACHINE_ARM64 {
        return Ok(false);
    }
    Ok(image_machine(path)? != IMAGE_FILE_MACHINE_ARM64)
}

fn native_machine() -> u16 {
    let mut process = IMAGE_FILE_MACHINE_UNKNOWN;
    let mut native = IMAGE_FILE_MACHINE_UNKNOWN;
    // SAFETY: the pseudo handle needs no closing and both outputs are owned.
    if unsafe { IsWow64Process2(GetCurrentProcess(), &mut process, &mut native) } == FALSE {
        return IMAGE_FILE_MACHINE_UNKNOWN;
    }
    native
}

/// The `Machine` field of the program's PE header.
fn image_machine(path: &Path) -> io::Result<u16> {
    let mut file = File::open(path)?;
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "not a Windows program image");
    let mut dos = [0u8; 2];
    file.read_exact(&mut dos)?;
    if &dos != b"MZ" {
        return Err(invalid());
    }
    file.seek(SeekFrom::Start(PE_OFFSET_AT))?;
    let mut offset = [0u8; 4];
    file.read_exact(&mut offset)?;
    let offset = u32::from_le_bytes(offset);
    if offset > MAX_PE_OFFSET {
        return Err(invalid());
    }
    file.seek(SeekFrom::Start(u64::from(offset)))?;
    let mut header = [0u8; 6];
    file.read_exact(&mut header)?;
    if &header[..4] != b"PE\0\0" {
        return Err(invalid());
    }
    Ok(u16::from_le_bytes([header[4], header[5]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_test_binary_is_never_emulated_on_its_own_machine() {
        let own = std::env::current_exe().unwrap();
        let machine = image_machine(&own).unwrap();
        assert_ne!(machine, IMAGE_FILE_MACHINE_UNKNOWN);
        if native_machine() == machine {
            assert!(!runs_emulated(&own).unwrap());
        }
    }

    #[test]
    fn a_file_that_is_not_a_program_is_refused() {
        let path = std::env::temp_dir().join(format!(
            "hol-guard-image-machine-{}.exe",
            std::process::id()
        ));
        std::fs::write(&path, b"MZ not really a program").unwrap();
        let read = image_machine(&path);
        let _ = std::fs::remove_file(&path);
        assert!(read.is_err());
    }
}

//! Pure inode/type checks shared by the live descriptor grant and old replay.
use super::plan::Result;
use std::path::Path;

pub(super) struct Evidence {
    pub mode: u32,
    pub device: u64,
    pub inode: u64,
    pub links: u64,
    pub major: u32,
    pub minor: u32,
}

pub(super) fn rights(
    path: &Path,
    mut access: u64,
    directory: Option<bool>,
    identity: Option<(u64, u64)>,
    device: bool,
    evidence: &Evidence,
    verified: bool,
) -> Result<u64> {
    if !path.is_absolute() {
        return Err("Linux access plans require absolute paths.");
    }
    let kind = evidence.mode & 0o170000;
    if device {
        let expected = match path.to_str() {
            Some("/dev/null") => 3,
            Some("/dev/random") => 8,
            Some("/dev/urandom") => 9,
            _ => return Err("Unexpected namespace device."),
        };
        if kind != 0o020000 || evidence.major != 1 || evidence.minor != expected {
            return Err("Unexpected namespace device.");
        }
    }
    // Inside the namespace root reads as an unmapped user, so ownership was
    // checked by discovery. This keeps the mode and place it relied on.
    if identity.is_some_and(|v| {
        v != (evidence.device, evidence.inode)
            // `verified`: discovery matched this file against its `RECORD`. A folder is granted
            // with everything in it, so its place and mode count however many names it has.
            || ((evidence.links != 1 || directory == Some(true))
                && !verified
                && !super::system_links::published(path, evidence.mode))
    }) {
        return Err("Linux read target changed after discovery.");
    }
    let is_directory = kind == 0o040000;
    if kind == 0o120000 || directory.is_some_and(|v| v != is_directory) {
        return Err("Linux access target changed or has an unexpected type.");
    }
    if !is_directory {
        access &= 1 | (1 << 1) | (1 << 2) | (1 << 14);
    }
    Ok(access)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(path: &str, mode: u32, identity: (u64, u64), verified: bool) -> Result<u64> {
        let evidence = Evidence {
            mode,
            device: 1,
            inode: 2,
            links: 2,
            major: 0,
            minor: 0,
        };
        rights(
            Path::new(path),
            4,
            Some(false),
            Some(identity),
            false,
            &evidence,
            verified,
        )
    }

    #[test]
    fn only_a_sealed_system_file_is_read_under_a_second_name() {
        let library = "/usr/lib/synthetic-arch/libsynthetic.so.1";
        assert_eq!(read(library, 0o100644, (1, 2), false), Ok(4));
        assert!(read(library, 0o100664, (1, 2), false).is_err());
        assert!(read(library, 0o100640, (1, 2), false).is_err());
        assert!(read(library, 0o100644, (1, 3), false).is_err());
        assert!(read("/workspace/source", 0o100644, (1, 2), false).is_err());
        let package = "/workspace/.venv/lib/python3.12/site-packages/sample/core.py";
        assert!(read(package, 0o100644, (1, 2), false).is_err());
        assert_eq!(read(package, 0o100644, (1, 2), true), Ok(4));
        assert!(read(package, 0o100644, (1, 3), true).is_err());
    }

    /// A folder rule opens everything in the folder, so the box asks again what only the
    /// folder's place and mode can say, also where a folder counts one name.
    #[test]
    fn a_whole_folder_is_read_only_where_it_was_proven_and_unchanged() {
        let folder = |path: &str, mode: u32, identity: (u64, u64), links: u64| {
            let evidence = Evidence {
                mode,
                device: 1,
                inode: 2,
                links,
                major: 0,
                minor: 0,
            };
            let access = 4 | 8;
            rights(
                Path::new(path),
                access,
                Some(true),
                Some(identity),
                false,
                &evidence,
                false,
            )
        };
        let path = "/usr/share/synthetic";
        for links in [1, 2, 9] {
            assert_eq!(folder(path, 0o040755, (1, 2), links), Ok(4 | 8));
            assert!(folder(path, 0o040755, (1, 3), links).is_err(), "replaced");
            assert!(folder(path, 0o040775, (1, 2), links).is_err(), "group");
            assert!(folder(path, 0o040757, (1, 2), links).is_err(), "others");
            assert!(folder("/opt/synthetic", 0o040755, (1, 2), links).is_err());
        }
        assert!(folder(path, 0o100644, (1, 2), 1).is_err(), "a file");
    }
}

//! Hard links that package installers create between their cache and the
//! virtual environments they install into.
//!
//! uv installs a package by hard-linking each file from its cache, so a file
//! in one environment usually has further names in the cache and in every
//! other environment that installed the same wheel. A hard link can also make
//! a private file, such as a key, readable under an innocent name. A copier
//! that must accept the first kind of file can call
//! `links_stay_in_package_stores` to tell them apart: every name has to sit in
//! a uv cache archive or inside a virtual environment's own install folders.

use std::collections::HashMap;
use std::ffi::OsString;
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::path::{Component, Path, PathBuf};

use winapi::shared::minwindef::{DWORD, FALSE};
use winapi::shared::winerror::{ERROR_HANDLE_EOF, ERROR_MORE_DATA};
use winapi::um::fileapi::{FindClose, FindFirstFileNameW, FindNextFileNameW};
use winapi::um::handleapi::INVALID_HANDLE_VALUE;

/// More names than this is not what an installer leaves behind.
const MAX_LINK_NAMES: usize = 256;
/// Folders a virtual environment installs package files into.
const ENVIRONMENT_INSTALL_FOLDERS: [&str; 4] = ["Lib", "Scripts", "Include", "share"];

/// Return whether every directory entry of the file at `path` lies inside a
/// virtual environment's install folders (`Lib`, `Scripts`, `Include`,
/// `share` beside a `pyvenv.cfg`) or inside a uv cache archive (an
/// `archive-v*` folder whose parent holds `CACHEDIR.TAG`). A file with a name
/// anywhere else is refused, so a hard link to a private file never passes.
pub fn links_stay_in_package_stores(path: &Path) -> io::Result<bool> {
    PackageStores::default().hold_every_link(path)
}

/// The same check for many files. It remembers which marker files exist, so
/// a copy of a whole environment looks each one up once.
#[derive(Default)]
pub struct PackageStores {
    markers: HashMap<PathBuf, bool>,
}

impl PackageStores {
    /// `links_stay_in_package_stores`, reusing this copy's marker lookups.
    pub fn hold_every_link(&mut self, path: &Path) -> io::Result<bool> {
        let volume = volume_prefix(path)?;
        let names = link_names(path)?;
        if names.is_empty() || names.len() > MAX_LINK_NAMES {
            return Ok(false);
        }
        Ok(names.iter().all(|name| {
            let mut full = volume.clone();
            full.push(name);
            let full = PathBuf::from(full);
            self.in_environment(&full) || self.in_uv_cache(&full)
        }))
    }

    fn marker(&mut self, path: PathBuf) -> bool {
        *self
            .markers
            .entry(path)
            .or_insert_with_key(|path| is_plain_file(path))
    }

    /// `name` is `<env>\<install folder>\...` and `<env>\pyvenv.cfg` is a file.
    fn in_environment(&mut self, name: &Path) -> bool {
        name.ancestors().skip(1).any(|folder| {
            let Some(folder_name) = folder.file_name().and_then(|n| n.to_str()) else {
                return false;
            };
            ENVIRONMENT_INSTALL_FOLDERS
                .iter()
                .any(|known| folder_name.eq_ignore_ascii_case(known))
                && folder
                    .parent()
                    .is_some_and(|environment| self.marker(environment.join("pyvenv.cfg")))
        })
    }

    /// `name` is `<cache>\archive-v<n>\...` and `<cache>\CACHEDIR.TAG` is a file.
    fn in_uv_cache(&mut self, name: &Path) -> bool {
        name.ancestors().skip(1).any(|folder| {
            let Some(folder_name) = folder.file_name().and_then(|n| n.to_str()) else {
                return false;
            };
            folder_name
                .strip_prefix("archive-v")
                .is_some_and(|version| {
                    !version.is_empty() && version.bytes().all(|b| b.is_ascii_digit())
                })
                && folder
                    .parent()
                    .is_some_and(|cache| self.marker(cache.join("CACHEDIR.TAG")))
        })
    }
}

/// The drive or share part of `path`, such as `C:` or `\\?\C:`. Link names
/// come back relative to the volume root, and every link shares one volume.
fn volume_prefix(path: &Path) -> io::Result<OsString> {
    match path.components().next() {
        Some(Component::Prefix(prefix)) => Ok(prefix.as_os_str().to_os_string()),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path must be absolute with a drive",
        )),
    }
}

/// Every directory entry of the file, relative to its volume root.
fn link_names(path: &Path) -> io::Result<Vec<OsString>> {
    let wide = super::wide_path(path)?;
    let mut names = Vec::new();
    let mut buffer = vec![0u16; 1024];
    let mut length = buffer.len() as DWORD;
    // SAFETY: `wide` is NUL-terminated and `buffer` holds `length` units.
    let mut find =
        unsafe { FindFirstFileNameW(wide.as_ptr(), 0, &mut length, buffer.as_mut_ptr()) };
    if find == INVALID_HANDLE_VALUE && last_error() == ERROR_MORE_DATA {
        buffer = vec![0u16; length as usize];
        // SAFETY: as above, with the size the first call asked for.
        find = unsafe { FindFirstFileNameW(wide.as_ptr(), 0, &mut length, buffer.as_mut_ptr()) };
    }
    if find == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let result = loop {
        names.push(OsString::from_wide(until_nul(&buffer, length)));
        if names.len() > MAX_LINK_NAMES {
            break Ok(());
        }
        length = buffer.len() as DWORD;
        // SAFETY: `find` is a live search handle and `buffer` holds `length` units.
        if unsafe { FindNextFileNameW(find, &mut length, buffer.as_mut_ptr()) } != FALSE {
            continue;
        }
        match last_error() {
            ERROR_HANDLE_EOF => break Ok(()),
            ERROR_MORE_DATA => {
                buffer = vec![0u16; length as usize];
                length = buffer.len() as DWORD;
                // SAFETY: as above, with the size the call asked for.
                if unsafe { FindNextFileNameW(find, &mut length, buffer.as_mut_ptr()) } == FALSE {
                    break Err(io::Error::last_os_error());
                }
            }
            _ => break Err(io::Error::last_os_error()),
        }
    };
    // SAFETY: `find` came from FindFirstFileNameW and is closed once.
    unsafe { FindClose(find) };
    result.map(|()| names)
}

fn until_nul(buffer: &[u16], length: DWORD) -> &[u16] {
    let end = (length as usize).min(buffer.len());
    let slice = &buffer[..end];
    match slice.iter().position(|unit| *unit == 0) {
        Some(nul) => &slice[..nul],
        None => slice,
    }
}

fn last_error() -> DWORD {
    io::Error::last_os_error().raw_os_error().unwrap_or(0) as DWORD
}

fn is_plain_file(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_file())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn scratch(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "hol-guard-package-links-{name}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        fs::canonicalize(root).unwrap()
    }

    fn environment(root: &Path, name: &str) -> PathBuf {
        let environment = root.join(name);
        fs::create_dir_all(environment.join("Lib").join("site-packages")).unwrap();
        fs::write(environment.join("pyvenv.cfg"), "home = x\n").unwrap();
        environment.join("Lib").join("site-packages")
    }

    #[test]
    fn accepts_links_shared_between_a_uv_cache_and_environments() {
        let root = scratch("shared");
        let archive = root.join("cache").join("archive-v0").join("abc");
        fs::create_dir_all(&archive).unwrap();
        fs::write(root.join("cache").join("CACHEDIR.TAG"), "Signature").unwrap();
        fs::write(archive.join("module.py"), "x = 1\n").unwrap();
        let first = environment(&root, "one").join("module.py");
        let second = environment(&root, "two").join("module.py");
        fs::hard_link(archive.join("module.py"), &first).unwrap();
        fs::hard_link(archive.join("module.py"), &second).unwrap();
        assert!(links_stay_in_package_stores(&first).unwrap());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn refuses_a_link_to_a_file_outside_package_stores() {
        let root = scratch("private");
        fs::create_dir_all(root.join("keys")).unwrap();
        fs::write(root.join("keys").join("id_key"), "secret").unwrap();
        let planted = environment(&root, "env").join("module.py");
        fs::hard_link(root.join("keys").join("id_key"), &planted).unwrap();
        assert!(!links_stay_in_package_stores(&planted).unwrap());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn refuses_a_cache_without_its_tag_or_an_environment_without_its_config() {
        let root = scratch("untagged");
        let archive = root.join("cache").join("archive-v0");
        fs::create_dir_all(&archive).unwrap();
        fs::write(archive.join("module.py"), "x = 1\n").unwrap();
        let bare = root.join("bare").join("Lib");
        fs::create_dir_all(&bare).unwrap();
        fs::hard_link(archive.join("module.py"), bare.join("module.py")).unwrap();
        assert!(!links_stay_in_package_stores(&bare.join("module.py")).unwrap());
        let _ = fs::remove_dir_all(root);
    }
}

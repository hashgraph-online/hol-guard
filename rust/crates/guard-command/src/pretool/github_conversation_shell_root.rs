//! Whether the shell that runs a `gh --body-file /tmp/...` command can hand
//! `gh.exe` a `/tmp` the candidate list cannot name.
//!
//! Git for Windows' bash is MSYS2-based and sets `MSYSTEM`, but its
//! `/etc/fstab` mounts `/tmp` as `usertemp`, the user's temporary directory,
//! which the candidate list already holds. A full MSYS2 install or Cygwin maps
//! `/tmp` to `<install root>\tmp` instead, which the list does not hold, so a
//! body file read there would never be scanned. The session's stamp carries
//! variable names and `PATH`, not values, so the shell is read from those.

use guard_contracts::GuardExecutionEnvironmentV1;
use std::path::{Path, PathBuf};

/// Variables only a Cygwin session exports.
const CYGWIN_VARIABLES: [&str; 1] = ["CYGWIN"];
/// Variables an MSYS2-based session exports: Git for Windows' bash and a full
/// MSYS2 install alike.
const MSYS_VARIABLES: [&str; 4] = ["MSYSTEM", "MSYS", "MSYSTEM_PREFIX", "MSYS2_PATH_TYPE"];
/// A mount table larger than this is not read.
const MAX_FSTAB_BYTES: u64 = 16 * 1024;
/// `PATH` entries examined.
const MAX_PATH_ENTRIES: usize = 256;

/// Whether the session's `/tmp` may be a folder the candidate list does not
/// hold. True when the session's environment is unknown, when it names a
/// Cygwin variable, or when it names an MSYS2 variable and `PATH` shows no
/// MSYS2 root, or one whose `/tmp` is not the user's temporary directory.
pub(super) fn unknown(
    environment: Option<&GuardExecutionEnvironmentV1>,
    inline_names: &[String],
) -> bool {
    let Some(environment) = environment else {
        return true;
    };
    let named = |variables: &[&str]| {
        environment
            .environment_names
            .iter()
            .chain(inline_names)
            .any(|name| {
                variables
                    .iter()
                    .any(|variable| name.eq_ignore_ascii_case(variable))
            })
    };
    if named(&CYGWIN_VARIABLES) {
        return true;
    }
    if !named(&MSYS_VARIABLES) {
        return false;
    }
    let roots = install_roots(&environment.path);
    roots.is_empty()
        || roots
            .iter()
            .any(|root| root.cygwin || !tmp_follows_user_temp(&root.path))
}

struct Root {
    path: PathBuf,
    cygwin: bool,
}

/// The MSYS2 and Cygwin install roots the session's `PATH` reaches: the
/// directory a `PATH` entry names or one of its two parents, when it holds
/// the MSYS2 or Cygwin runtime.
fn install_roots(path: &str) -> Vec<Root> {
    let mut roots: Vec<Root> = Vec::new();
    for entry in path
        .split(';')
        .filter(|entry| Path::new(entry).is_absolute())
        .take(MAX_PATH_ENTRIES)
    {
        for ancestor in Path::new(entry).ancestors().take(3) {
            let cygwin = ancestor.join("bin").join("cygwin1.dll").is_file();
            let msys = ancestor
                .join("usr")
                .join("bin")
                .join("msys-2.0.dll")
                .is_file();
            if (cygwin || msys) && !roots.iter().any(|root| root.path == ancestor) {
                roots.push(Root {
                    path: ancestor.to_path_buf(),
                    cygwin,
                });
            }
        }
    }
    roots
}

/// Whether the root's mount table maps `/tmp` to the user's temporary
/// directory (`none /tmp usertemp ...`), the way Git for Windows ships it. A
/// missing, oversized or unreadable table, or any other `/tmp` mount, is not.
fn tmp_follows_user_temp(root: &Path) -> bool {
    let table = root.join("etc").join("fstab");
    let Ok(metadata) = std::fs::metadata(&table) else {
        return false;
    };
    if !metadata.is_file() || metadata.len() > MAX_FSTAB_BYTES {
        return false;
    }
    let Ok(text) = std::fs::read_to_string(&table) else {
        return false;
    };
    text.lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .any(|line| {
            let mut fields = line.split_whitespace();
            fields.next().is_some()
                && fields.next() == Some("/tmp")
                && fields.next() == Some("usertemp")
        })
}

#[cfg(test)]
#[path = "github_conversation_shell_root_tests.rs"]
mod tests;

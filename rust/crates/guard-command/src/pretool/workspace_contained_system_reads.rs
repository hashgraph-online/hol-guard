//! System directories the workspace sandbox already reads.
//!
//! The reach check keeps a command aimed outside the workspace out of the
//! sandbox, so it gets a review instead of failing quietly there. A listing
//! of the directory the sandbox runs its programs from does not fail there:
//! each profile reads those roots so the programs it starts can load. Before
//! this, `ls /usr/local/bin; python - <<'PY'` sent the whole chain to review
//! although every step runs inside the sandbox as written.
//!
//! Only programs that read their operands and write nothing earn this. A copy,
//! move or delete aimed at the same roots is still outside: the sandbox mounts
//! them read-only, so that effect is the quiet failure the reach check exists
//! to replace with a review.

use std::path::{Component, Path};

/// Programs that only read the operands they are given and print what they
/// find. None of them writes a file or runs another program.
const READERS: &[&str] = &[
    "ls", "stat", "readlink", "realpath", "cat", "head", "tail", "wc",
];

/// Roots the Linux workspace profile binds read-only
/// (`restricted_pytest::workspace_linux::SYSTEM_ROOTS`).
#[cfg(target_os = "linux")]
const ROOTS: &[&str] = &["/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64"];

/// Roots the macOS workspace profile reads: the program roots it executes from
/// and the system roots it reads (`launch_roots::MAC_PROGRAM_ROOTS` and
/// `profiles::MAC_ROOTS`). `/usr/local/bin` is not among them there, so a
/// listing of it keeps its review on macOS.
#[cfg(target_os = "macos")]
const ROOTS: &[&str] = &[
    "/bin",
    "/usr/bin",
    "/usr/sbin",
    "/sbin",
    "/usr/lib",
    "/usr/share",
];

/// No other platform runs this sandbox profile.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
const ROOTS: &[&str] = &[];

/// Readers that open the file a final symlink names. `ls`, `stat` and
/// `readlink` describe a matched entry without opening it.
const FOLLOWERS: &[&str] = &["cat", "head", "tail", "wc", "realpath"];

/// Whether `value`, an operand of `name`, is a path the sandbox reads that a
/// reader may name. The path must be absolute and spelled without `.` or `..`
/// steps, so the root it starts with is the root it reads, and whatever part
/// of it exists must resolve inside a root too: a symlink under `/usr` that
/// points elsewhere names a directory the sandbox does not read.
pub(super) fn readable(name: &str, value: &str) -> bool {
    readable_in(name, value, ROOTS)
}

fn readable_in<R: AsRef<Path>>(name: &str, value: &str, roots: &[R]) -> bool {
    if !READERS.contains(&name) {
        return false;
    }
    let path = Path::new(value);
    if !path.is_absolute()
        || path
            .components()
            .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
        || value.contains("/./")
        || value.ends_with("/.")
    {
        return false;
    }
    let inside = |candidate: &Path| roots.iter().any(|root| candidate.starts_with(root));
    if !inside(path) {
        return false;
    }
    let glob = value.contains(['*', '?', '[']);
    if glob {
        // A pattern's matches are not known here, so only a reader that does
        // not open them may use one, and only in its last component.
        if FOLLOWERS.contains(&name)
            || path
                .parent()
                .is_none_or(|parent| parent.to_string_lossy().contains(['*', '?', '[']))
        {
            return false;
        }
    }
    let resolved_from = if glob { path.parent() } else { Some(path) };
    resolved_from.is_some_and(|start| resolves_inside(start, &inside))
}

/// Whether the longest existing ancestor of `path` (the path itself when it
/// exists) resolves inside a root. A path with no existing part fails the same
/// way in and out of the sandbox, so it stays readable.
fn resolves_inside(path: &Path, inside: &impl Fn(&Path) -> bool) -> bool {
    let mut current = Some(path);
    while let Some(candidate) = current {
        match std::fs::canonicalize(candidate) {
            Ok(resolved) => {
                let rest = path.strip_prefix(candidate).unwrap_or(Path::new(""));
                return inside(&resolved.join(rest));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                current = candidate.parent();
            }
            Err(_) => return false,
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::{readable, readable_in};

    // Only the Linux and macOS profiles read system roots; elsewhere the list is empty.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn a_reader_may_name_a_program_root_the_sandbox_reads() {
        for (name, value) in [
            ("ls", "/usr/bin"),
            ("ls", "/usr/bin/python*"),
            ("stat", "/bin/sh"),
            ("readlink", "/usr/bin/python3"),
            ("head", "/usr/share/dict/words"),
        ] {
            assert!(readable(name, value), "{name} {value}");
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    #[test]
    fn no_root_is_readable_where_the_sandbox_reads_none() {
        for (name, value) in [
            ("ls", "/usr/bin"),
            ("stat", "/bin/sh"),
            ("cat", "C:\\Windows\\win.ini"),
        ] {
            assert!(!readable(name, value), "{name} {value}");
        }
    }

    #[test]
    fn writers_and_escaping_spellings_stay_outside() {
        for (name, value) in [
            // A writer aimed at a read-only root would fail quietly.
            ("cp", "/usr/bin/python3"),
            ("rm", "/usr/bin/python3"),
            ("sed", "/usr/share/dict/words"),
            ("tee", "/usr/bin/x"),
            // A walk out of the root names another directory.
            ("cat", "/usr/bin/../../etc/shadow"),
            ("cat", "/usr/./../etc/shadow"),
            ("ls", "/usr/bin/."),
            // Not a root any profile reads, and not a path at all.
            ("cat", "/etc/shadow"),
            ("ls", "/home"),
            ("ls", "/usrx"),
            ("ls", "usr/bin"),
        ] {
            assert!(!readable(name, value), "{name} {value}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_reads_the_whole_usr_tree() {
        assert!(readable("ls", "/usr/local/bin"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_keeps_the_local_program_root_outside() {
        assert!(!readable("ls", "/usr/local/bin"));
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_under_a_root_that_points_outside_it_stays_outside() {
        let base = std::env::temp_dir().join(format!("sysreads-{}", std::process::id()));
        let root = base.join("root");
        let outside = base.join("outside");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret"), b"x").unwrap();
        std::fs::write(root.join("plain"), b"x").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("away")).unwrap();
        // Resolve the base itself so a symlinked temp directory still matches.
        let root = std::fs::canonicalize(&root).unwrap();
        let roots = [root.as_path()];
        let at = |rest: &str| root.join(rest).to_string_lossy().into_owned();
        assert!(readable_in("cat", &at("plain"), &roots));
        assert!(readable_in("ls", &at("missing/deeper"), &roots));
        assert!(readable_in("ls", &at("pl*"), &roots));
        assert!(!readable_in("cat", &at("away/secret"), &roots));
        assert!(!readable_in("ls", &at("away"), &roots));
        assert!(!readable_in("ls", &at("away/*"), &roots));
        assert!(!readable_in("cat", &at("pl*"), &roots));
        assert!(!readable_in("ls", &at("aw*/secret"), &roots));
        std::fs::remove_dir_all(base).unwrap();
    }
}

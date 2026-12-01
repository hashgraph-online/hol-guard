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

/// Readers that open the file a final symlink names.
const FOLLOWERS: &[&str] = &["cat", "head", "tail", "wc", "realpath"];

/// The most directory entries a pattern is matched against. A larger
/// directory keeps the review rather than be read in full.
const MAX_ENTRIES: usize = 4096;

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
        // The shell expands `/usr/{..,bin}` to a `..` step after this check.
        || value.contains(['{', '}'])
    {
        return false;
    }
    let inside = |candidate: &Path| roots.iter().any(|root| candidate.starts_with(root));
    if !inside(path) {
        return false;
    }
    if value.contains('[') {
        return false;
    }
    if !value.contains(['*', '?']) {
        return resolves_inside(path, &inside);
    }
    // A pattern may only be the last component, for a reader that does not
    // open what it matches. `ls` still lists a matched symlink to a directory,
    // so every entry the pattern matches must resolve inside a root too.
    let (Some(parent), Some(pattern)) = (path.parent(), path.file_name()) else {
        return false;
    };
    if FOLLOWERS.contains(&name)
        || parent.to_string_lossy().contains(['*', '?'])
        || !resolves_inside(parent, &inside)
    {
        return false;
    }
    let Ok(entries) = std::fs::read_dir(parent) else {
        // Nothing matches, so the pattern fails the same way in the sandbox.
        return !parent.exists();
    };
    let pattern = pattern.to_string_lossy();
    let mut seen = 0usize;
    for entry in entries {
        seen += 1;
        let Ok(entry) = entry else { return false };
        if seen > MAX_ENTRIES {
            return false;
        }
        // In the C locale `?` matches one byte, so a name that is not
        // ASCII may match where a character match says no: check it anyway.
        let file_name = entry.file_name();
        let name = file_name.to_string_lossy();
        if (!name.is_ascii() || matches(&pattern, &name))
            && !resolves_inside(&entry.path(), &inside)
        {
            return false;
        }
    }
    true
}

/// Whether `name` matches a shell pattern of `*` and `?`. Hidden names match
/// too, which only checks more entries than the shell expands.
fn matches(pattern: &str, name: &str) -> bool {
    let (pattern, name): (Vec<char>, Vec<char>) =
        (pattern.chars().collect(), name.chars().collect());
    let (mut p, mut n, mut star, mut mark) = (0usize, 0usize, None, 0usize);
    while n < name.len() {
        if p < pattern.len() && pattern[p] == '*' {
            star = Some(p);
            mark = n;
            p += 1;
        } else if p < pattern.len() && (pattern[p] == '?' || pattern[p] == name[n]) {
            p += 1;
            n += 1;
        } else if let Some(at) = star {
            p = at + 1;
            mark += 1;
            n = mark;
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|c| *c == '*')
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
        let base = tempfile::tempdir().unwrap();
        let base = base.path();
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
        // `ls` lists a matched symlink to a directory, so a pattern that
        // matches one leading out stays outside.
        assert!(!readable_in("ls", &at("aw*"), &roots));
        assert!(!readable_in("ls", &at("*"), &roots));
        // Under the C locale `??` matches the two bytes of `é`, so a name
        // that is not ASCII is checked whatever the character match says.
        let wide = root.join("wide");
        std::fs::create_dir_all(&wide).unwrap();
        std::os::unix::fs::symlink(&outside, wide.join("\u{e9}")).unwrap();
        assert!(!readable_in("ls", &at("wide/??"), &roots));
        assert!(!readable_in("ls", &at("[ap]*"), &roots));
        // Brace expansion would add the `..` step after this check.
        assert!(!readable_in("ls", &at("{..,plain}"), &roots));
    }

    #[test]
    fn patterns_match_like_the_shell() {
        use super::matches;
        for (pattern, name, expected) in [
            ("py*", "python3", true),
            ("*3", "python3", true),
            ("p?thon*", "python3.12", true),
            ("*", "", true),
            ("py*", "perl", false),
            ("a*b", "acb", true),
            ("a*b", "acbc", false),
            ("*escape", "*xescape", true),
            ("*b", "*b", true),
        ] {
            assert_eq!(matches(pattern, name), expected, "{pattern} {name}");
        }
    }
}

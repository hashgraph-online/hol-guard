//! Non-strict path resolution for relative managed launcher import entries.
//! Unlike compound Git inspection, this is presentation/input normalization,
//! not a Git authority check. Keep its compatibility budget local to shims.

use std::collections::HashSet;
use std::ffi::OsString;
use std::fs;
use std::path::{Component, Path, PathBuf, Prefix};

const MAX_LINKS: usize = 1024;
const MAX_COMPONENTS: usize = 16_384;

pub(super) struct Budget {
    links: usize,
    components: usize,
}

impl Default for Budget {
    fn default() -> Self {
        Self {
            links: MAX_LINKS,
            components: MAX_COMPONENTS,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum ResolveError {
    Loop,
    Limit,
    Unresolved,
}

enum Pending {
    Component(OsString),
    LeaveLink(PathBuf),
}

fn push_components(
    pending: &mut Vec<Pending>,
    path: &Path,
    budget: &mut Budget,
) -> Result<(), ResolveError> {
    for part in path.components().rev() {
        budget.components = budget
            .components
            .checked_sub(1)
            .ok_or(ResolveError::Limit)?;
        pending.push(Pending::Component(part.as_os_str().to_owned()));
    }
    Ok(())
}

// A POSIX double-slash root is distinct in pathlib. On Windows a leading
// double slash instead introduces a UNC prefix, which Path parses natively.
fn is_posix_double_slash_root(path: &Path) -> bool {
    cfg!(unix)
        && path
            .to_str()
            .is_some_and(|text| text.starts_with("//") && !text.starts_with("///"))
}

/// pathlib appends a drive-relative path when its drive agrees with cwd.
pub(super) fn relative_candidate(cwd: &Path, input: &Path) -> PathBuf {
    fn disk(component: Option<Component<'_>>) -> Option<u8> {
        match component {
            Some(Component::Prefix(prefix)) => match prefix.kind() {
                Prefix::Disk(drive) | Prefix::VerbatimDisk(drive) => Some(drive),
                _ => None,
            },
            _ => None,
        }
    }
    if !input.has_root() {
        let mut components = input.components();
        if let Some(input_drive) = disk(components.next()) {
            if disk(cwd.components().next())
                .is_some_and(|drive| drive.eq_ignore_ascii_case(&input_drive))
            {
                return cwd.join(components.as_path());
            }
        }
    }
    cwd.join(input)
}

/// Preserve missing suffixes and follow an acyclic chain within the launcher
/// request budget. A link is active only while resolving its own target, so
/// later reuse in another component of the input does not count as a loop.
pub(super) fn resolve(
    path: &Path,
    budget: &mut Budget,
    strict_link_loops: bool,
) -> Result<PathBuf, ResolveError> {
    if !path.is_absolute() || is_posix_double_slash_root(path) {
        return Err(ResolveError::Unresolved);
    }
    let mut pending = Vec::new();
    let mut resolved = PathBuf::new();
    let mut active_links: HashSet<PathBuf> = HashSet::new();
    let mut saw_loop = false;
    push_components(&mut pending, path, budget)?;
    while let Some(entry) = pending.pop() {
        let part = match entry {
            Pending::Component(part) => part,
            Pending::LeaveLink(link) => {
                active_links.remove(&link);
                continue;
            }
        };
        match Path::new(&part).components().next() {
            Some(Component::RootDir | Component::Prefix(_)) => resolved.push(&part),
            Some(Component::ParentDir) => {
                resolved.pop();
            }
            Some(Component::Normal(_)) => {
                let candidate = resolved.join(&part);
                // Pre-3.13 POSIX realpath stops filesystem lookups after a
                // cycle and makes the remaining spelling absolute lexically.
                if !use_lexical_cycle_suffix(saw_loop, strict_link_loops)
                    && fs::symlink_metadata(&candidate).is_ok_and(|metadata| metadata.is_symlink())
                {
                    if !active_links.insert(candidate.clone()) {
                        // Non-strict realpath retains the repeated link and
                        // applies the suffix, which can remove it with `..`.
                        saw_loop = true;
                        resolved = candidate;
                        continue;
                    }
                    budget.links = budget.links.checked_sub(1).ok_or(ResolveError::Limit)?;
                    let target = fs::read_link(&candidate).map_err(|_| ResolveError::Unresolved)?;
                    pending.push(Pending::LeaveLink(candidate));
                    push_components(&mut pending, &target, budget)?;
                } else {
                    resolved = candidate;
                }
            }
            Some(Component::CurDir) | None => {}
        }
    }
    if !resolved.is_absolute() {
        return Err(ResolveError::Unresolved);
    }
    // Path.resolve on Python <3.13 stats the resulting path and raises
    // only if the platform still reports a symlink loop at that path.
    if saw_loop
        && strict_link_loops
        && fs::metadata(&resolved).is_err_and(|error| is_link_loop(&error))
    {
        return Err(ResolveError::Loop);
    }
    Ok(resolved)
}

#[cfg(unix)]
fn use_lexical_cycle_suffix(saw_loop: bool, strict_link_loops: bool) -> bool {
    saw_loop && strict_link_loops
}

#[cfg(not(unix))]
fn use_lexical_cycle_suffix(_saw_loop: bool, _strict_link_loops: bool) -> bool {
    // The early-return suffix behavior belongs to POSIX realpath, not
    // Windows' separately implemented final-path resolution.
    false
}

#[cfg(unix)]
fn is_link_loop(error: &std::io::Error) -> bool {
    error.raw_os_error() == Some(libc::ELOOP)
}

#[cfg(windows)]
fn is_link_loop(error: &std::io::Error) -> bool {
    // Win32 ERROR_CANT_RESOLVE_FILENAME, checked by pathlib on older Python.
    error.raw_os_error() == Some(1921)
}

#[cfg(not(any(unix, windows)))]
fn is_link_loop(_error: &std::io::Error) -> bool {
    true
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn long_chains_keep_missing_suffixes_and_do_not_hide_loops_or_limits() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        fs::create_dir(root.join("target")).unwrap();
        for i in (0..80).rev() {
            let target = if i == 79 {
                "target".to_owned()
            } else {
                format!("link{}", i + 1)
            };
            std::os::unix::fs::symlink(target, root.join(format!("link{i}"))).unwrap();
        }
        std::os::unix::fs::symlink("loop-b", root.join("loop-a")).unwrap();
        std::os::unix::fs::symlink("loop-c", root.join("loop-b")).unwrap();
        std::os::unix::fs::symlink("loop-a", root.join("loop-c")).unwrap();
        assert_eq!(
            resolve(
                &root.join("link0/../link0/missing"),
                &mut Budget::default(),
                true
            )
            .unwrap(),
            root.join("target/missing"),
        );
        assert_eq!(
            resolve(&root.join("loop-a"), &mut Budget::default(), true),
            Err(ResolveError::Loop),
        );
        assert_eq!(
            resolve(&root.join("loop-a/missing"), &mut Budget::default(), false).unwrap(),
            root.join("loop-a/missing"),
        );
        assert_eq!(
            resolve(
                &root.join("loop-a/../target"),
                &mut Budget::default(),
                false
            )
            .unwrap(),
            root.join("target"),
        );
        fs::create_dir_all(root.join("real/deep")).unwrap();
        std::os::unix::fs::symlink("real/deep", root.join("alias")).unwrap();
        let removed_cycle = root.join("loop-a/../alias/../wanted");
        assert_eq!(
            resolve(&removed_cycle, &mut Budget::default(), true).unwrap(),
            root.join("wanted"),
        );
        assert_eq!(
            resolve(&removed_cycle, &mut Budget::default(), false).unwrap(),
            root.join("real/wanted"),
        );

        let mut limited = Budget {
            links: 40,
            components: MAX_COMPONENTS,
        };
        assert_eq!(
            resolve(&root.join("link0"), &mut limited, false),
            Err(ResolveError::Limit)
        );
        limited = Budget {
            links: MAX_LINKS,
            components: 1,
        };
        assert_eq!(
            resolve(&root.join("link0"), &mut limited, false),
            Err(ResolveError::Limit)
        );
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;

    #[test]
    fn windows_unc_prefix_and_loop_code_are_not_posix_lookalikes() {
        // Check the path grammar without looking up a network location.
        for text in ["//example.invalid/share/plugin", r"C:\workspace\plugin"] {
            let absolute = Path::new(text);
            assert!(absolute.is_absolute());
            assert!(!is_posix_double_slash_root(absolute));
        }
        let cwd = Path::new(r"C:\work");
        assert_eq!(
            relative_candidate(cwd, Path::new(r"C:src")),
            Path::new(r"C:\work\src")
        );
        assert_eq!(
            relative_candidate(cwd, Path::new(r"c:src")),
            Path::new(r"C:\work\src")
        );
        assert_eq!(relative_candidate(cwd, Path::new(r"C:")), cwd);
        assert_eq!(
            relative_candidate(cwd, Path::new(r"D:src")),
            Path::new(r"D:src")
        );
        assert_eq!(
            relative_candidate(cwd, Path::new(r"\src")),
            Path::new(r"C:\src")
        );
        assert!(!use_lexical_cycle_suffix(true, true));
        assert!(is_link_loop(&std::io::Error::from_raw_os_error(1921)));
        assert!(!is_link_loop(&std::io::Error::from_raw_os_error(2)));
        assert!(!is_link_loop(&std::io::Error::from_raw_os_error(5)));
    }
}

#[cfg(all(test, not(any(unix, windows))))]
mod other_platform_tests {
    use super::*;

    #[test]
    fn unknown_platform_does_not_ignore_a_failed_probe_after_a_detected_cycle() {
        assert!(is_link_loop(&std::io::Error::other(
            "unrecognized symlink metadata error"
        )));
    }
}

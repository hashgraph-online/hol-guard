//! Closed grammar for a `git apply` invocation that only reports whether a
//! patch would apply, or what it would change.
//!
//! `--check` stops Git before it touches the worktree, the index or any file
//! the caller named: it reads the patch, reads the files it mentions and
//! prints what would go wrong. `--stat`, `--numstat` and `--summary` turn
//! applying off the same way and only print what the patch holds. The options that write something anyway, such
//! as `--build-fake-ancestor`, `--output`, `--reject` and `--whitespace=fix`,
//! and the ones that reach beyond the patch, such as `--directory`,
//! `--unsafe-paths` and the three-way merge, keep the review.

/// `arguments` are the tokens after the `apply` subcommand.
pub(crate) fn is_check_only(arguments: &[String]) -> bool {
    patch_targets(arguments).is_some()
}

/// The patch files a proven check reads, or `None` when the invocation is no
/// proven check. Named with no patch at all, Git reads the standard input it
/// was handed, so a check names at least one file of its own.
pub(crate) fn patch_targets(arguments: &[String]) -> Option<Vec<&str>> {
    let mut checking = false;
    let mut index = 0;
    let mut patches_only = false;
    let mut patches = Vec::new();
    while let Some(argument) = arguments.get(index) {
        index += 1;
        if patches_only {
            if !patch_target(argument) {
                return None;
            }
            patches.push(argument.as_str());
            continue;
        }
        match argument.as_str() {
            "--" => patches_only = true,
            // Each of these turns `--apply` off, and `--apply` itself stays
            // outside the grammar, so none of them can write.
            "--check" | "--stat" | "--numstat" | "--summary" => checking = true,
            "-v"
            | "--verbose"
            | "-q"
            | "--quiet"
            | "--recount"
            | "--no-add"
            | "-R"
            | "--reverse"
            | "--unidiff-zero"
            | "--binary"
            | "--allow-empty"
            | "--ignore-space-change"
            | "--ignore-whitespace" => {}
            "--exclude" | "--include" => {
                if !arguments
                    .get(index)
                    .is_some_and(|value| literal_filter(value))
                {
                    return None;
                }
                index += 1;
            }
            value => {
                if let Some(pattern) = value
                    .strip_prefix("--exclude=")
                    .or_else(|| value.strip_prefix("--include="))
                {
                    if !literal_filter(pattern) {
                        return None;
                    }
                } else if let Some(mode) = value.strip_prefix("--whitespace=") {
                    // `fix` rewrites the lines it applies; the rest only
                    // decide what the check reports.
                    if !matches!(mode, "nowarn" | "warn" | "error" | "error-all") {
                        return None;
                    }
                } else if patch_target(value) {
                    patches.push(value);
                } else if !depth_option(value) {
                    return None;
                }
            }
        }
    }
    (checking && !patches.is_empty()).then_some(patches)
}

/// Git can print rejected lines, so a patch in private notes needs a
/// stronger proof than a checksum. Keep the ordinary operand screen for
/// workspace and temporary files.
pub(super) fn safe_inputs(
    arguments: &[String],
    context: super::PathContext<'_>,
    directory: &std::path::Path,
) -> bool {
    let Some(patches) = patch_targets(arguments) else {
        return false;
    };
    let Some(cwd) = directory.to_str() else {
        return false;
    };
    let routed = super::PathContext {
        cwd: Some(cwd),
        ..context
    };
    // Only the default prefix stripping maps a/name and b/name to name.
    let default_depth = !arguments
        .iter()
        .any(|arg| arg.starts_with("-p") && arg != "-p1");
    patches.iter().all(|patch| {
        super::read_paths::bounded_file_read_target(patch, context.home_dir, Some(cwd))
            || (patches.len() <= 8
                && default_depth
                && super::digest_reads::note_patch(patch, routed).is_some_and(|(path, bytes)| {
                    super::digest_check_list::closed_input(&path)
                        && patch_root(directory).is_some_and(|root| {
                            std::str::from_utf8(&bytes).is_ok_and(|text| safe_diff(text, &root))
                        })
                }))
    })
}

// Git opens the patch relative to the selected directory but resolves
// paths inside it from the worktree root, even when invoked below it.
fn patch_root(directory: &std::path::Path) -> Option<std::path::PathBuf> {
    let start = std::fs::canonicalize(directory).ok()?;
    for root in start.ancestors() {
        match root.join(".git").symlink_metadata() {
            Ok(marker) => {
                return (marker.is_dir()
                    || (marker.is_file() && super::git_routes::linked_worktree(root)))
                .then(|| root.to_owned());
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return None,
        }
    }
    None
}

// Accept ordinary text edits, additions and deletions. Git has other
// grammars for quoted paths, renames, mode changes and binary patches.
// Leave those to review instead of guessing which files Git will read.
fn safe_diff(text: &str, directory: &std::path::Path) -> bool {
    let Some(changes) = text.strip_prefix("diff --git ") else {
        return false;
    };
    if text.contains('\r')
        || changes.matches("\ndiff --git ").count() >= 128
        || super::document_holds_literal_secret(text)
        || !guard_scanner::secret_detection::scan_secret_text(text, "", "patch", None, 1)
            .findings
            .is_empty()
    {
        return false;
    }
    changes.split("\ndiff --git ").all(|part| {
        let mut lines = part.lines().peekable();
        let Some((old, new)) = lines.next().and_then(|line| line.split_once(' ')) else {
            return false;
        };
        let Some(name) = old.strip_prefix("a/") else {
            return false;
        };
        if new.strip_prefix("b/") != Some(name) || !safe_name(name, directory) {
            return false;
        }
        let mut before = old;
        let mut after = new;
        if lines
            .next_if(|s| matches!(*s, "new file mode 100644" | "new file mode 100755"))
            .is_some()
        {
            before = "/dev/null";
        } else if lines
            .next_if(|s| matches!(*s, "deleted file mode 100644" | "deleted file mode 100755"))
            .is_some()
        {
            after = "/dev/null";
        }
        if let Some(index) = lines.next_if(|line| line.starts_with("index ")) {
            let hashes = match index[6..].split_once(' ') {
                Some((pair, "100644" | "100755")) => pair,
                Some(_) => return false,
                None => &index[6..],
            };
            let hex =
                |s: &str| (4..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit());
            if !hashes
                .split_once("..")
                .is_some_and(|(a, b)| hex(a) && hex(b))
            {
                return false;
            }
        }
        lines.next().and_then(|line| line.strip_prefix("--- ")) == Some(before)
            && lines.next().and_then(|line| line.strip_prefix("+++ ")) == Some(after)
            && valid_hunks(lines)
    })
}

// A deleted line can itself start with two dashes. Only the declared
// counts distinguish that content from a second pair of file headers.
fn valid_hunks<'a>(lines: impl Iterator<Item = &'a str>) -> bool {
    let mut seen = false;
    let mut lines = lines.peekable();
    while let Some(header) = lines.next() {
        let Some((mut old, mut new)) = hunk_counts(header) else {
            return false;
        };
        seen = true;
        while old != 0 || new != 0 {
            match lines.next().and_then(|line| line.as_bytes().first()) {
                Some(b' ') if old > 0 && new > 0 => {
                    old -= 1;
                    new -= 1;
                }
                Some(b'-') if old > 0 => old -= 1,
                Some(b'+') if new > 0 => new -= 1,
                _ => return false,
            }
            lines.next_if_eq(&"\\ No newline at end of file");
        }
    }
    seen
}

fn hunk_counts(header: &str) -> Option<(u32, u32)> {
    fn count(range: &str) -> Option<u32> {
        let (start, length) = range.split_once(',').unwrap_or((range, "1"));
        if !start
            .bytes()
            .chain(length.bytes())
            .all(|b| b.is_ascii_digit())
        {
            return None;
        }
        start.parse::<u32>().ok()?;
        length.parse().ok()
    }
    let (ranges, _) = header.strip_prefix("@@ -")?.split_once(" @@")?;
    let (old, new) = ranges.split_once(" +")?;
    let counts = (count(old)?, count(new)?);
    (counts != (0, 0)).then_some(counts)
}

fn safe_name(name: &str, directory: &std::path::Path) -> bool {
    let path = std::path::Path::new(name);
    plain_path(name)
        && !name.starts_with('/')
        && !name.contains(':')
        && !name.split('/').any(|part| part.starts_with('.'))
        && !guard_secure_fs::credential_named_path(path)
        && !guard_secure_fs::credential_directory_path(path)
        && !guard_secure_fs::sensitive_external_filename(path)
        && guard_secure_fs::sensitive_path_family(path).is_none()
        && !guard_secure_fs::contains_symlink_component(&directory.join(path))
}

/// A patch the caller names as a plain file path. Git quotes the offending
/// line of whatever it was handed, so a `..` segment is not one, and neither
/// is an option this grammar does not know, including a bare `-` for standard
/// input. A glob is not one either: the shell hands Git whatever the pattern
/// happened to match, which is not the file this spelling names.
///
/// An absolute path is a plain spelling too, since agents keep a patch in the
/// temporary directory. Whether the file it names may be read is not decided
/// here: the caller sends every target through the ordinary read screen,
/// which resolves the path and refuses a link to a private file.
fn patch_target(value: &str) -> bool {
    plain_path(value)
}

/// A file the caller names as a plain path: no option, no glob, no `..`
/// segment and no empty or `.` component. Whether it may be read is decided
/// by the caller's read screen.
pub(crate) fn plain_path(value: &str) -> bool {
    let relative = value
        .strip_prefix('/')
        .or_else(|| drive_root(value))
        .unwrap_or(value);
    !value.is_empty()
        && value.len() <= 4096
        && !value.starts_with(['-', '\\'])
        && relative
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-/".contains(&byte))
        && relative
            .split('/')
            .all(|part| !matches!(part, "" | "." | ".."))
}

/// The rest of a `C:/...` path, which Git for Windows reads as absolute.
/// Only the drive letter and its colon are set aside; the rest keeps the
/// plain-path grammar, so a stream selector or another colon is still refused.
#[cfg(windows)]
fn drive_root(value: &str) -> Option<&str> {
    let bytes = value.as_bytes();
    (bytes.len() > 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'/')
        .then(|| &value[3..])
}

#[cfg(not(windows))]
fn drive_root(_value: &str) -> Option<&str> {
    None
}

/// A path the caller keeps out of, or holds the patch to. Git reads it as a
/// pattern of its own, but the shell gets the word first, so a glob here names
/// whatever the working directory happened to hold rather than the paths this
/// spelling says.
fn literal_filter(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-/".contains(&byte))
        && value
            .split('/')
            .all(|part| !matches!(part, "" | "." | ".."))
}

/// `-p<n>` and `-C<n>`, which Git reads as a count attached to the letter.
fn depth_option(value: &str) -> bool {
    value
        .strip_prefix("-p")
        .or_else(|| value.strip_prefix("-C"))
        .is_some_and(|digits| {
            !digits.is_empty()
                && digits.len() <= 2
                && digits.bytes().all(|byte| byte.is_ascii_digit())
        })
}

#[cfg(test)]
mod tests {
    use super::is_check_only;

    fn check(command: &str) -> bool {
        let words: Vec<String> = command.split_whitespace().map(str::to_owned).collect();
        is_check_only(&words)
    }

    #[test]
    fn checks_are_recognised() {
        for command in [
            "--check feature.patch",
            "--check -p1 feature.patch",
            "--check -C3 feature.patch",
            "--check --verbose feature.patch",
            "--check --stat --summary feature.patch",
            "--check --ignore-whitespace feature.patch",
            "--check --whitespace=error feature.patch",
            "--check --exclude=build feature.patch",
            "--check --include src/app.py feature.patch",
            "--check -R feature.patch",
            "--check -- patches/one.diff patches/two.diff",
            // A report that prints what the patch holds turns applying off too.
            "--stat feature.patch",
            "--numstat feature.patch",
            "--summary -p1 feature.patch",
            "--stat --numstat --summary feature.patch",
            // An absolute spelling is plain; the read screen decides the file.
            "--check /tmp/fix.patch",
            "--check /tmp/fix.patch /work/repo/src/lib/x.ts",
            "--check --verbose -- /tmp/one.diff /tmp/two.diff",
            "--stat /tmp/fix.patch",
        ] {
            assert!(check(command), "{command}");
        }
    }

    #[test]
    fn writing_and_unbounded_forms_are_not_checks() {
        for command in [
            "",
            "feature.patch",
            "--stat",
            "--stat -",
            "--stat --apply feature.patch",
            "--numstat --index feature.patch",
            "--check --index feature.patch",
            "--check --cached feature.patch",
            "--check -3 feature.patch",
            "--check --3way feature.patch",
            "--check --reject feature.patch",
            "--check --unsafe-paths feature.patch",
            "--check --directory=src feature.patch",
            "--check --build-fake-ancestor=/tmp/ancestor feature.patch",
            "--check -o /tmp/out feature.patch",
            "--check --output=/tmp/out feature.patch",
            "--check --whitespace=fix feature.patch",
            "--check --exclude",
            "--check --exclude=$(id)",
            "--check -p",
            "--check -pX",
            "--check -",
            "--check $(id)",
            "--check -- ;id",
            "--check ../../outside.patch",
            "--check /tmp/../etc/passwd",
            "--check //tmp/fix.patch",
            "--check /",
            "--check /tmp/",
            "--check /tmp/*.patch",
            "--check /tmp/fix.patch --output=/tmp/out",
            "--check ~/secret.patch",
            "--check -- patches/../../outside.patch",
            // Named with no patch, Git reads the standard input it was handed.
            "--check",
            "--check -p1",
            "--check --",
            // The shell hands Git whatever the pattern matched.
            "--check *.patch",
            "--check patches/*",
            "--check -- patches/?.diff",
            "--check --exclude=build/* feature.patch",
            "--check --include src/* feature.patch",
        ] {
            assert!(!check(command), "{command}");
        }
    }
}

//! Data files written before a Python heredoc.
//!
//! Agents often write a document and check it in one command: `cat >
//! notes/actions.md <<'EOF' … EOF`, then `python3 - <<'PY' … PY`, then `cat
//! notes/actions.md`. The program meets the script-file bar alone and beside
//! plain readers (the parent module), but the write in front of it kept the
//! whole command on review, because a write could change a module the checks
//! on the program's imports already read.
//!
//! A write that cannot be such a module leaves those checks true. Only a
//! `cat` fed by a quoted heredoc is taken, and only when it writes a relative,
//! visible, plainly spelled file with a data extension: Python never imports
//! `.md`, `.txt`, `.csv`, `.tsv` or `.json`. The file may not be reached
//! through a link, symbolic or hard, since that could be a module under
//! another name; a module that is itself a link to a data file counts as
//! unread in the import scan (`linked_modules`). One `mkdir -p` of a plain directory may stand before each
//! write. What follows the writes has to be admitted as it would be without
//! them. The program could write the same file itself, and the whole command
//! still runs in the workspace sandbox.
//!
//! An import is not the only way to run a file: `timeit`, `runpy` and many
//! others run text under any name. So the written text is held to what the
//! program's own text is held to: read as Python, it may not reach past the
//! workspace, itself or through a module it imports. Running it then does
//! nothing the program could not do in its own words. A pickle or a second
//! interpreter gives the text another meaning than Python's, so a command
//! that names one of those, or a source loader, after the writes keeps its
//! review whatever the text says.

use crate::pretool::script_content::linked_modules::DATA;
use regex::Regex;
use std::path::Path;
use std::sync::LazyLock;

/// What runs a file as code whatever its extension, or starts a program that
/// could.
static RUNS_A_FILE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"\b(?:importlib|runpy|imp|pkgutil|zipimport|run_path|run_module|\w*Loader",
        r"|load_module|exec_module|load_source|source_to_code|spec_from_file_location",
        r"|__loader__|__spec__|sys\s*\.\s*modules|runsource|runcode|InteractiveConsole",
        r"|c?[Pp]ickle|\w*[Uu]npickler|marshal|shelve|dill|cloudpickle|joblib",
        r"|\w*subprocess\w*|multiprocessing|pty|\w*[Pp]open\w*)\b",
        r"|\b(?:system|startfile|\w*spawn\w*|exec(?:l|le|lp|lpe|v|ve|vp|vpe|file)?)\s*\(",
        // The same function under another name (`run = os.system`), or looked
        // up by one (`getattr(os, 'system')`).
        r"|\.\s*(?:system|startfile|\w*spawn\w*|exec(?:l|le|lp|lpe|v|ve|vp|vpe|file)?)\b",
        r"|\b(?:getattr|__getattribute__|__dict__|vars|attrgetter|methodcaller|webbrowser)\b",
        r"|\bfrom\s+(?:os|posix)\s+import\b",
    ))
    .unwrap()
});

/// What `projected` runs after its leading `cat` heredocs, each with an
/// optional `mkdir -p`. `None` without one. The projection has lost the
/// targets, so [`after`] has to confirm them in the raw text.
pub(super) fn after_projected(projected: &str) -> Option<&str> {
    let mut rest = projected;
    while let Some(next) = without_mkdir(rest).0.strip_prefix("cat\n") {
        rest = next;
    }
    (rest.len() < projected.len()).then_some(rest)
}

/// The raw and projected text after the leading data writes of `command`, when
/// every write [`after_projected`] skips is one, seen from `root`, nothing
/// after them names a way to run a file as code, and `harmless` holds for each
/// written text, given as the command that would run it as Python.
pub(super) fn after<'a>(
    command: &'a str,
    projected: &'a str,
    root: &Path,
    harmless: impl Fn(&str) -> bool,
) -> Option<(&'a str, &'a str)> {
    let end = after_projected(projected)?;
    let (mut raw, mut shown) = (command.trim_start(), projected);
    while shown.len() > end.len() {
        let (written, directory) = without_mkdir(raw);
        let (projected_write, projected_directory) = without_mkdir(shown);
        if directory != projected_directory || !directory.is_none_or(|name| unlinked(root, name)) {
            return None;
        }
        let write = data_write(written)?;
        if !unlinked(root, write.target) || !harmless(&write.as_program()) {
            return None;
        }
        raw = write.rest;
        shown = projected_write.strip_prefix("cat\n")?;
    }
    (!may_run_a_file(raw)).then_some((raw, shown))
}

/// Whether `after`, what a command runs once it wrote a file, could run that
/// file whatever its name.
pub(in crate::pretool) fn may_run_a_file(after: &str) -> bool {
    RUNS_A_FILE.is_match(after)
}

/// `text` without a leading `mkdir -p DIR &&`, and that directory.
fn without_mkdir(text: &str) -> (&str, Option<&str>) {
    text.strip_prefix("mkdir -p ")
        .and_then(|rest| rest.split_once(" && "))
        .filter(|(directory, _)| plain_path(directory))
        .map_or((text, None), |(directory, rest)| (rest, Some(directory)))
}

/// One `cat > FILE <<'EOF'` and what follows it.
struct DataWrite<'a> {
    target: &'a str,
    /// The heredoc operator with its quoted delimiter.
    heredoc: &'a str,
    /// The written text through its delimiter line.
    text: &'a str,
    /// The command after the delimiter line.
    rest: &'a str,
}

impl DataWrite<'_> {
    /// The command that would run the written text as Python.
    fn as_program(&self) -> String {
        format!("python3 - {}\n{}", self.heredoc, self.text)
    }
}

/// The `cat > FILE <<'EOF'` that starts `text`, in either order of the two
/// redirects.
fn data_write(text: &str) -> Option<DataWrite<'_>> {
    let (line, body) = text.split_once('\n')?;
    let words: Vec<&str> = line.split_whitespace().collect();
    let (target, heredoc) = match words.as_slice() {
        ["cat", ">", target, heredoc] | ["cat", heredoc, ">", target] => (*target, *heredoc),
        _ => return None,
    };
    let quoted = heredoc.strip_prefix("<<")?;
    let delimiter = ['\'', '"']
        .iter()
        .find_map(|quote| quoted.strip_prefix(*quote)?.strip_suffix(*quote))?;
    let named = !delimiter.is_empty()
        && delimiter
            .chars()
            .all(|value| value.is_ascii_alphanumeric() || value == '_');
    let extension = Path::new(target).extension()?.to_str()?;
    if !named || !plain_path(target) || !DATA.contains(&extension) {
        return None;
    }
    let mut offset = 0;
    for row in body.split_inclusive('\n') {
        offset += row.len();
        if row.strip_suffix('\n') == Some(delimiter) {
            return Some(DataWrite {
                target,
                heredoc,
                text: &body[..offset],
                rest: &body[offset..],
            });
        }
    }
    None
}

/// A relative path the shell takes as written, with no hidden or parent part.
fn plain_path(path: &str) -> bool {
    path.split('/').all(|part| {
        !part.is_empty()
            && !part.starts_with(['.', '-'])
            && part
                .chars()
                .all(|value| value.is_ascii_alphanumeric() || "._-".contains(value))
    })
}

/// Whether nothing on the way from `root` to `path` is a link, and `path` is
/// new, a directory or a file with a single name.
fn unlinked(root: &Path, path: &str) -> bool {
    let mut current = root.to_path_buf();
    for part in path.split('/') {
        current.push(part);
        match std::fs::symlink_metadata(&current) {
            Ok(found) if found.is_dir() || (found.is_file() && one_name(&found)) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return true,
            _ => return false,
        }
    }
    true
}

#[cfg(unix)]
fn one_name(found: &std::fs::Metadata) -> bool {
    std::os::unix::fs::MetadataExt::nlink(found) == 1
}

/// The link count is not readable here, so only a new file is taken.
#[cfg(not(unix))]
fn one_name(_found: &std::fs::Metadata) -> bool {
    false
}

#[cfg(test)]
#[path = "workspace_redirects_data_writes_tests.rs"]
mod tests;

//! Which strings in a Python source name a path outside the workspace: an
//! absolute or home path, a Windows drive or network share, a relative path
//! that climbs out, or a `.git` directory.

use super::super::system_files::lexical;
use super::shell::{command_reaches, unquote};

/// Calls that read or walk the path they are given first.
const PATH_CALLS: &[&str] = &[
    "listdir",
    "scandir",
    "walk",
    "chdir",
    "Path",
    "PurePath",
    "PosixPath",
    "glob",
    "iglob",
    "open",
    "join",
    "rmtree",
    "iterdir",
    "stat",
    "lstat",
    "exists",
    "isdir",
    "access",
];

/// Absolute paths a contained program may name: the shared temporary
/// directory and the standard streams.
fn absolute_path_stays_local(path: &str) -> bool {
    let resolved = lexical(path);
    matches!(
        resolved.as_str(),
        "/tmp" | "/private/tmp" | "/dev/null" | "/dev/stdin" | "/dev/stdout" | "/dev/stderr"
    ) || resolved.starts_with("/tmp/")
        || resolved.starts_with("/private/tmp/")
}

/// Whether a relative path climbs above the directory it starts from once
/// its `..` components are applied, as `..`, `../x` and `pkg/../..` do.
fn climbs_out(path: &str) -> bool {
    let mut depth = 0usize;
    for part in path.split(['/', '\\']) {
        match part {
            "" | "." => {}
            ".." => match depth.checked_sub(1) {
                Some(up) => depth = up,
                None => return true,
            },
            _ => depth += 1,
        }
    }
    false
}

/// Whether one word of a string names a path outside the workspace or inside
/// a `.git` directory, the latter even under the temporary directory. A bare
/// `~name` counts only as the whole string, so prose such as `'~ approx'`
/// does not.
fn word_reaches(word: &str, alone: bool) -> bool {
    // Checked before shell unquoting, which would drop the backslashes.
    if word
        .split('=')
        .any(|path| windows_host_path(path) || (path.contains("..\\") && climbs_out(path)))
    {
        return true;
    }
    let word = unquote(word);
    let word = word.as_str();
    word.split(['/', '=']).any(|part| part == ".git")
        || word.split('=').any(|path| path_reaches(path, alone))
}

/// A Windows drive or network path (`C:/x`, `C:\x`, `\\host\share`,
/// `//host/share`): it names the host as an absolute path does. Backslashes
/// alone (an escape table's `"\\\\"`) name no host; see `root_alone`.
fn windows_host_path(path: &str) -> bool {
    let mut chars = path.chars();
    let (first, second, third) = (chars.next(), chars.next(), chars.next());
    (first.is_some_and(|c| c.is_ascii_alphabetic())
        && second == Some(':')
        && matches!(third, Some('/' | '\\')))
        || path
            .strip_prefix("\\\\")
            .is_some_and(|rest| !rest.trim_start_matches('\\').is_empty())
        || path.strip_prefix("//").is_some_and(|rest| {
            rest.starts_with(|c: char| c.is_ascii_alphanumeric()) && rest.contains('/')
        })
}

fn path_reaches(path: &str, alone: bool) -> bool {
    let mut chars = path.chars();
    let first = chars.next();
    let second = chars.next();
    if first == Some('/')
        && second.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
    {
        return !absolute_path_stays_local(path);
    }
    if windows_host_path(path) {
        return true;
    }
    if let Some(rest) = path.strip_prefix('~') {
        let name_end = rest
            .find(|c: char| !(c.is_alphanumeric() || c == '_' || c == '.' || c == '-'))
            .unwrap_or(rest.len());
        return rest[name_end..].starts_with('/') || (alone && name_end == rest.len());
    }
    path.contains("..") && climbs_out(path)
}

/// Whether one string value reaches past the workspace: through any shell
/// command in it that signals processes, writes Git configuration or lists
/// the root directory, or through any word that names an outside path.
pub(super) fn literal_reaches(text: &str) -> bool {
    let alone = text.split_whitespace().count() == 1;
    text.split([';', '&', '|', '\n', '(', ')', '`', '{', '}'])
        .any(command_reaches)
        || text
            .split_whitespace()
            .any(|word| word_reaches(word, alone))
}

/// A string that is only a root, `/` or a run of backslashes: it names the
/// host only when a call that reads a path is given it (`path_call_before`).
pub(super) fn root_alone(value: &str) -> bool {
    value == "/" || (!value.is_empty() && value.bytes().all(|byte| byte == b'\\'))
}

/// Whether the text before a literal ends in a call that reads or walks the
/// path it is given first, as in `os.listdir(`.
pub(super) fn path_call_before(before: &str) -> bool {
    let Some(rest) = before.trim_end().strip_suffix('(') else {
        return false;
    };
    let rest = rest.trim_end();
    let name_start = rest
        .char_indices()
        .rev()
        .take_while(|(_, c)| c.is_alphanumeric() || *c == '_')
        .last()
        .map_or(rest.len(), |(index, _)| index);
    PATH_CALLS.contains(&&rest[name_start..])
}

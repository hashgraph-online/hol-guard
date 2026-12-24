//! Paths in another project, or in a temporary folder, that a command names
//! and the sandbox may read for that one run.
//!
//! `python3 tool.py /home/me/other/data.csv` reads a file Guard lets a plain
//! `cat` open without asking. The sandbox hides it, so the same read by a
//! script used to wait for a person. Here the run is lent exactly the path the
//! command spells out: read-only, for this run, never remembered.
//!
//! The command chooses these paths, not the person, so the bounds are tighter
//! than for a path a prompt names. A path is lent only when
//!
//! - it passes the prompt-read screens: not hidden, not Guard's home, no
//!   credential name, not broad, and neither inside nor above the workspace;
//! - it is spelled as it really is, so no link moves the loan;
//! - it lies in a repository of this user below the home folder, or is a
//!   temporary folder or file of this user's own. A loose file in the home
//!   folder is in neither and keeps its review;
//! - it is not in another agent session's scratch folder;
//! - a single file has one name and holds no credential, and in a temporary
//!   folder nobody else may write to it;
//! - a folder is small enough to look through, and nothing in it is named like
//!   a credential, is a file with a second name, is a link that leads out of
//!   the folder, or is no file at all.
//!
//! The answer comes from the command's text and the files as they are, because
//! the hook and the launch ask at different times and must agree. The launch
//! asks again, so a path that changed in between is not lent.

use std::path::{Path, PathBuf};

use super::{named_reads, scratch};

/// The most paths one run is lent. Past it nothing is, so the hook never
/// counts on a path the run would then not see.
const MAX_LENT: usize = 8;
/// Longer text is lent nothing.
const MAX_TEXT: usize = 64 * 1024;
const MAX_WORDS: usize = 512;
/// The most entries the lent folders of one command hold together. Both
/// sandboxes search far more, so neither leaves out a folder lent here.
const MAX_ENTRIES: usize = 8_000;
/// The most folders one command has looked through, lent or not.
const MAX_FOLDERS: usize = 16;

/// The canonical paths `command` names that its run is lent.
pub(crate) fn lent(
    command: &str,
    workspace: &Path,
    home: Option<&Path>,
    guard_home: Option<&Path>,
) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = Vec::new();
    if command.len() > MAX_TEXT {
        return found;
    }
    let words = full_paths(command);
    if words.len() > MAX_WORDS {
        return found;
    }
    let mut entries = MAX_ENTRIES;
    let mut looked: Vec<&Path> = Vec::new();
    for word in words {
        let Some(path) = named(word) else {
            continue;
        };
        if looked.contains(&path) || found.iter().any(|root| path.starts_with(root)) {
            continue;
        }
        if path.is_dir() {
            // Looking takes the time the hook has to answer in.
            if entries == 0 || looked.len() == MAX_FOLDERS {
                return Vec::new();
            }
            looked.push(path);
        }
        if let Some(path) = lendable(path, workspace, home, guard_home) {
            if path.is_dir() && !holds_nothing_private(&path, &mut entries) {
                continue;
            }
            if !found.contains(&path) {
                found.push(path);
            }
        }
        if found.len() > MAX_LENT {
            return Vec::new();
        }
    }
    found
}

/// A lexical absence of loan candidates, not merely an empty selected
/// loan list (which can also mean a cap or a refused path).
pub(crate) fn no_command_loan_candidates(command: &str) -> bool {
    command.len() <= MAX_TEXT && full_paths(command).is_empty()
}

/// The words of `command` that start at the root. A name with a blank in it
/// is one path the word would only begin, a word that goes on from a quote or an
/// expansion does not start at the root, and one that goes on behind its end
/// names something longer, so none of them is among them. A comment names
/// nothing the command opens.
fn full_paths(command: &str) -> Vec<&str> {
    let mut words = Vec::new();
    // Quotes are read line by line. After a line that leaves one open, a `#`
    // that looks quoted may stand behind the end of that quote. This holds to
    // the end: the lone apostrophe of a heredoc's prose is no quote, and one
    // carried on from it would take every later comment for a quoted text.
    let mut left_open = false;
    for line in command.split('\n') {
        let mut quote = None;
        let mut goes_on = false;
        let mut start = None;
        for (at, c) in line.char_indices().chain([(line.len(), '\n')]) {
            if c == '#' && (quote.is_none() || left_open) && starts_a_word(&line[..at]) {
                break;
            }
            if !(c.is_whitespace() || "\"'`()[]{}<>,;=|&:".contains(c)) {
                start.get_or_insert((at, goes_on));
                goes_on = false;
                continue;
            }
            let word = start.take();
            let joined = word.is_some();
            if let Some((from, false)) = word {
                let end = Ending { line, from, at };
                if line[from..].starts_with('/') && end.is_the_words(quote, left_open) {
                    words.push(&line[from..at]);
                }
            }
            goes_on = matches!(c, ')' | ']' | '}');
            if matches!(c, '"' | '\'' | '`') {
                if quote == Some(c) {
                    quote = None;
                    goes_on = true;
                } else if quote.is_none() {
                    quote = Some(c);
                    goes_on = joined;
                }
            }
        }
        left_open |= quote.is_some();
    }
    words
}

/// Where a text that starts at the root meets a mark that may end its word.
struct Ending<'a> {
    line: &'a str,
    from: usize,
    at: usize,
}

impl Ending<'_> {
    /// Whether the word ends here. The shell joins `"/a/b"c`, `/a/b{,c}` and
    /// `"/a/b;c"` into names that `/a/b` only begins. A comma or a colon
    /// stands between the paths of a list, as in `/a/b:/c/d`.
    fn is_the_words(&self, quote: Option<char>, left_open: bool) -> bool {
        let (before, rest) = (&self.line[..self.from], &self.line[self.at..]);
        let mut rest = rest.chars();
        let Some(mark) = rest.next() else {
            return quote.is_none();
        };
        let next = rest.next();
        let ends = |marks: &str| next.is_none_or(|c| c.is_whitespace() || marks.contains(c));
        let quoted_alone = quote.is_some() && before.ends_with(['"', '\'', '`']);
        // Every name of a `{/a/b,/a/c}d` list goes on behind the list.
        let word = before.rsplit(char::is_whitespace).next().unwrap_or(before);
        if quote.is_none() && word.matches('{').count() > word.matches('}').count() {
            return false;
        }
        match mark {
            '"' | '\'' | '`' if quote.is_none() && !left_open => false,
            '"' | '\'' | '`' => ends(")]},:;|&<>") || (next.is_some() && next == quote),
            ',' | ':' => ends("/\"'`$)]}<"),
            '}' | ']' => ends(")]},:;|&<>\"'`"),
            '{' | '[' | '(' => self.line[..self.at].ends_with('/'),
            '=' => false,
            _ if mark.is_whitespace() => quote.is_none(),
            _ => !quoted_alone,
        }
    }
}

/// Whether a word would start after `before`, so a `#` there starts a comment.
fn starts_a_word(before: &str) -> bool {
    let rest = before.trim_end_matches(|c: char| c.is_whitespace() || ";|&()".contains(c));
    let escapes = rest.len() - rest.trim_end_matches('\\').len();
    // An escape takes the one character behind it into the word.
    let between = before[rest.len()..].chars().count();
    before.is_empty() || between > escapes % 2
}

/// The path `word` names: itself, or the folder a file pattern looks in.
fn named(word: &str) -> Option<&Path> {
    let whole = match word.find(['*', '?']) {
        Some(at) => &word[..word[..at].rfind('/')?],
        None => word.trim_end_matches('/'),
    };
    let plain = |c: char| c.is_alphanumeric() || "/_-.+@".contains(c);
    (whole.len() > 1 && whole.chars().all(plain)).then(|| Path::new(whole))
}

fn lendable(
    written: &Path,
    workspace: &Path,
    home: Option<&Path>,
    guard_home: Option<&Path>,
) -> Option<PathBuf> {
    let path = crate::contained_prompt_reads::admissible(written, workspace, home, guard_home)?;
    if path != named_reads::behind_root_alias(written)
        || crate::contained_box_view::another_sessions(&path)
    {
        return None;
    }
    let folder = path.is_dir();
    // A home may itself lie in a temporary folder. What it holds is judged as
    // a repository there too, on top of who can write to it.
    let below_home = home
        .and_then(|home| home.canonicalize().ok())
        .is_some_and(|home| path.starts_with(home));
    let own = if scratch::in_temporary(&path) {
        let holder = if folder { &path } else { path.parent()? };
        let judged = if folder && below_home {
            in_a_repository(&path, home?) && scratch::holds_only_own_files(&path)
        } else {
            !folder || scratch::granted(&path, workspace, home, guard_home)
        };
        scratch::own_steps(holder) && (folder || closed_to_others(&path)) && judged
    } else {
        in_a_repository(&path, home?)
    };
    (own && (folder || named_reads::plain_text_of_one_name(&path))).then_some(path)
}

/// Whether nobody but the owner of the file `path` may write to it. Many
/// programs leave files in the temporary folder that anyone can change.
fn closed_to_others(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    path.symlink_metadata()
        .is_ok_and(|metadata| metadata.permissions().mode() & 0o022 == 0)
}

/// Hidden files that only tell tools how to treat the ones beside them.
const PLAIN_HIDDEN: [&str; 5] = [
    ".DS_Store",
    ".editorconfig",
    ".gitattributes",
    ".gitignore",
    ".gitkeep",
];

/// Whether everything in `folder` could be looked at and nothing there is
/// hidden, named like a credential, a link that leads out of the folder or
/// could be a credential under a second name. A
/// repository's own `.git` may hold a password inside an address. `left` is
/// what may still be looked at.
///
/// The sandbox hides credentials by name as well. This keeps the review the
/// person is asked for when a command is pointed at a folder that holds one.
fn holds_nothing_private(folder: &Path, left: &mut usize) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(whole) = folder.canonicalize() else {
        return false;
    };
    let mut folders = vec![folder.to_path_buf()];
    while let Some(folder) = folders.pop() {
        let Ok(entries) = std::fs::read_dir(&folder) else {
            return false;
        };
        for entry in entries {
            let Some(rest) = left.checked_sub(1) else {
                return false;
            };
            *left = rest;
            let Ok((path, metadata)) =
                entry.and_then(|entry| Ok((entry.path(), entry.metadata()?)))
            else {
                return false;
            };
            let private = path.to_str().is_none_or(|text| {
                crate::credential_patterns::withholds(text)
                    || guard_secure_fs::credential_named_path(&path)
                    || is_a_key_file(text)
                    || path.file_name().is_some_and(|name| {
                        let name = name.to_string_lossy();
                        name.starts_with('.') && !PLAIN_HIDDEN.contains(&name.as_ref())
                    })
            });
            let kind = metadata.file_type();
            if private || (kind.is_file() && metadata.nlink() != 1) {
                return false;
            }
            if kind.is_dir() {
                folders.push(path);
            } else if kind.is_symlink() {
                // A search or a wildcard opens what a link stands for.
                if !path
                    .canonicalize()
                    .is_ok_and(|real| real.starts_with(&whole))
                {
                    return false;
                }
            } else if !kind.is_file() {
                return false;
            }
        }
    }
    true
}

/// Whether `path` has an ending that key stores and certificates use. The
/// files of a lent folder are not read, so the name alone decides.
fn is_a_key_file(path: &str) -> bool {
    let lowered = path.to_ascii_lowercase();
    [".jks", ".key", ".keystore", ".p12", ".pem", ".pfx"]
        .iter()
        .any(|suffix| lowered.ends_with(suffix))
}

/// Whether `path` lies in this user's repository somewhere below `home`,
/// outside the macOS folder that holds application data.
fn in_a_repository(path: &Path, home: &Path) -> bool {
    let Ok(real_home) = home.canonicalize() else {
        return false;
    };
    path.starts_with(&real_home)
        && !path.starts_with(real_home.join("Library"))
        && home.to_str().is_some_and(|home| {
            crate::pretool::contained_wrapper::sibling_project_root(path, home).is_some_and(
                |root| {
                    crate::workspace_roots::workspace_admissible(&root, Some(&real_home)).is_some()
                },
            )
        })
}

/// Whether `written`, a full path, names something in `lent` that the run can
/// read: no hidden step, no step up and no credential name on the way.
pub(crate) fn covers(lent: &[PathBuf], written: &str) -> bool {
    let path = named_reads::behind_root_alias(Path::new(written));
    let plain = path
        .components()
        .skip(1)
        .all(|part| matches!(part, std::path::Component::Normal(name) if !name.as_encoded_bytes().starts_with(b".")));
    path.is_absolute()
        && plain
        && lent.iter().any(|root| path.starts_with(root))
        && !crate::secret_path_probe::is_request_secret_path(written, None, None)
        && !guard_secure_fs::credential_named_path(&path)
        && !crate::credential_patterns::withholds(written)
}

#[cfg(test)]
#[path = "workspace_contained_lent_tests.rs"]
mod tests;

#[cfg(test)]
mod optional_review_lexical_tests {
    use super::{no_command_loan_candidates, MAX_TEXT};

    #[test]
    fn local_review_requires_bounded_text_with_no_loan_candidate() {
        assert!(no_command_loan_candidates("T=./rig; echo \"$T\""));
        assert!(!no_command_loan_candidates("T=/opt/tools/rig; echo \"$T\""));
        assert!(!no_command_loan_candidates("echo \"/tmp/synthetic\""));
        assert!(!no_command_loan_candidates(&"x".repeat(MAX_TEXT + 1)));
    }
}

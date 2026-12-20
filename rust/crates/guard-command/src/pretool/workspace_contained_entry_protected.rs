//! Protected objects keep Guard's own review when contained entry is on.
//!
//! The sandbox denies writes to Git's metadata, to a destination linked out
//! of the workspace, and to anything in the home folder, and it withholds
//! credential files from every read. A command aimed at one of those would
//! fail inside the sandbox, so the box would still protect it. That is a
//! second wall, not a replacement for Guard's stop: with the sandbox off
//! Guard reviewed each of these commands, and turning contained entry on must
//! not leave the box as the only thing standing in front of them. So a
//! command that names such an object keeps its review here:
//!
//! * a write into a repository's `.git` folder (its configuration, hooks or
//!   a worktree placed inside it), by any program but a plain reader;
//! * `cp` or `touch` onto a hard-linked or symbolically linked destination;
//! * a write to a shell startup file or an `.ssh` folder outside the
//!   workspace;
//! * a recursive content search whose folder holds a credential file the
//!   search's own ignore rules do not hide.
//!
//! Plain readers (`cat .git/HEAD`, `ls .git/hooks`) and searches over a tree
//! whose credential files are ignored still run contained.

use crate::{CanonicalCommandV1, CommandSegmentV1};
use std::path::{Path, PathBuf};

/// Programs that only read or print what they are given. A segment running
/// one of them writes only through a redirection, which is checked apart.
const READERS: &[&str] = &[
    "cat",
    "head",
    "tail",
    "less",
    "more",
    "ls",
    "stat",
    "file",
    "wc",
    "grep",
    "rg",
    "diff",
    "cmp",
    "od",
    "xxd",
    "hexdump",
    "strings",
    "shasum",
    "sha1sum",
    "sha256sum",
    "md5",
    "md5sum",
    "tree",
    "test",
    "[",
    "echo",
    "printf",
    "cd",
    "pushd",
    "popd",
    "pwd",
    "true",
    "false",
    "realpath",
    "readlink",
    "basename",
    "dirname",
];
/// Git verbs that read the repository without writing to it.
const GIT_READ_VERBS: &[&str] = &[
    "show",
    "log",
    "diff",
    "status",
    "cat-file",
    "rev-parse",
    "ls-files",
    "ls-tree",
    "check-ignore",
    "check-attr",
    "blame",
    "grep",
];
/// Files a login or interactive shell runs on its own.
const SHELL_STARTUP_FILES: &[&str] = &[
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".bash_logout",
    ".bash_aliases",
    ".profile",
    ".zshrc",
    ".zprofile",
    ".zlogin",
    ".zlogout",
    ".zshenv",
    ".kshrc",
    ".cshrc",
    ".tcshrc",
];
/// Redirections that write nothing a user could lose.
const DISCARDING: &[&str] = &[
    ">/dev/null",
    "2>/dev/null",
    "&>/dev/null",
    "2>&1",
    "1>&2",
    ">&2",
];
/// Characters that end a word when the command text is read for paths.
const WORD_BREAKS: &str = "'\"`()[]{},;|&<>=";

/// Whether the command names an object the sandbox would deny it, so Guard's
/// own review must stand in front of the sandbox.
pub(super) fn names_protected_object(
    model: &CanonicalCommandV1,
    command_text: Option<&str>,
    cwd: &Path,
    workspace: &Path,
    home: Option<&str>,
) -> bool {
    let text = command_text.unwrap_or(&model.normalized_text);
    let writes = !only_reads(model);
    (writes
        && (names_git_metadata(text)
            || names_git_metadata(&model.normalized_text)
            || names_home_startup_file(text, workspace)))
        || super::super::links::unbounded_linked_writes(model, workspace)
        || model
            .segments
            .iter()
            .any(|segment| search_reaches_credential_file(segment, cwd, home))
}

/// Whether every segment runs a plain reader, or Git with a read verb, and
/// none writes through a redirection.
fn only_reads(model: &CanonicalCommandV1) -> bool {
    model.wrapper_chain.is_empty()
        && !model.normalized_text.contains(">>")
        && model.segments.iter().all(|segment| {
            let Some(name) = segment
                .executable
                .as_deref()
                .map(super::super::super::executable_basename)
            else {
                return segment.tokens.is_empty();
            };
            !redirects_into_a_file(segment)
                && segment.wrapper_chain.is_empty()
                && (READERS.contains(&name) || (name == "git" && git_reads(&segment.arguments)))
        })
}

fn redirects_into_a_file(segment: &CommandSegmentV1) -> bool {
    segment
        .tokens
        .iter()
        .any(|token| token.contains('>') && !DISCARDING.contains(&token.as_str()))
}

/// Whether a `git` invocation's verb only reads. Global options before the
/// verb (`-C DIR`, `-c NAME=VALUE`, `--no-pager`) are stepped over.
fn git_reads(arguments: &[String]) -> bool {
    let mut words = arguments.iter();
    while let Some(word) = words.next() {
        match word.as_str() {
            "-C" | "-c" => {
                words.next();
            }
            option if option.starts_with('-') => {}
            verb => return GIT_READ_VERBS.contains(&verb),
        }
    }
    false
}

/// Whether the text names a path inside a `.git` folder, such as
/// `.git/config`, `.git/hooks/pre-commit` or `sub/.git/info/exclude`. A
/// remote ending in `.git` (`org/repo.git/`) and an exclusion glob such as
/// `'!.git/*'` are not paths into one.
fn names_git_metadata(text: &str) -> bool {
    text.match_indices(".git/").any(|(index, _)| {
        let before = text[..index].chars().next_back();
        let after = text[index + ".git/".len()..].chars().next();
        before.is_none_or(|character| {
            !(character.is_ascii_alphanumeric() || matches!(character, '_' | '-' | '.'))
        }) && after.is_some_and(|character| character.is_ascii_alphabetic())
    })
}

/// Whether the text names a shell startup file or an `.ssh` folder outside
/// the workspace: an absolute path, or one under `~` or `$HOME`.
fn names_home_startup_file(text: &str, workspace: &Path) -> bool {
    text.split(|character: char| character.is_whitespace() || WORD_BREAKS.contains(character))
        .filter(|word| {
            word.starts_with('/')
                || word.starts_with('~')
                || word.starts_with("$HOME")
                || word.starts_with("${HOME")
        })
        .filter(|word| !Path::new(word).starts_with(workspace))
        .any(|word| {
            let path = Path::new(word);
            path.file_name()
                .is_some_and(|file| SHELL_STARTUP_FILES.iter().any(|name| file == *name))
                || path
                    .components()
                    .any(|component| component.as_os_str() == ".ssh")
        })
}

/// Whether a recursive content search run from `cwd` reaches a credential
/// file. Plain `rg` honors the ignore files, so a file they hide does not
/// count; `grep -r`, and `rg` with an inclusion glob or with its ignore rules
/// switched off, reach every file. The walk starts at each folder the search
/// names inside `cwd`, or at `cwd` when it names none. Only a walk that met
/// such a file answers `true`: a tree too large to walk keeps the contained
/// route, since the
/// sandbox still withholds the credential class by path.
fn search_reaches_credential_file(
    segment: &CommandSegmentV1,
    cwd: &Path,
    home: Option<&str>,
) -> bool {
    use crate::pretool::search_scope_walk::{walk_scope_with, Ignores};
    let Some(name) = segment
        .executable
        .as_deref()
        .map(super::super::super::executable_basename)
    else {
        return false;
    };
    let ignores = match name {
        // An inclusion glob overrides the hidden and ignore rules, as do
        // the flags that switch them off, so such a search is modeled as
        // reaching every file below its folder.
        "rg" if rg_widens_reach(&segment.arguments) => Ignores::None,
        "rg" => Ignores::Ripgrep,
        "grep" | "egrep" | "fgrep" if recursive_grep(&segment.arguments) => Ignores::None,
        _ => return false,
    };
    let Some(filter) =
        crate::pretool::search_scope_filter::SearchFilter::from_input(&serde_json::Map::new())
    else {
        return false;
    };
    let Ok(cwd) = cwd.canonicalize() else {
        return false;
    };
    search_roots(&segment.arguments, &cwd).iter().any(|root| {
        // The walk stops where the hook's own deadline would leave no time
        // for the rest of the decision; a stopped walk names no blocker.
        let mut blocker: Option<PathBuf> = None;
        walk_scope_with(
            root,
            &filter,
            ignores,
            false,
            &|_, _| false,
            home,
            &mut blocker,
            crate::pretool::search_scope_budget::submission_walk_stop(),
        )
        .is_err()
            && blocker.is_some()
    })
}

/// The folders inside `cwd` a search names, or `cwd` itself when it names
/// none. Any operand that is such a folder counts, so a pattern or an
/// option's value that happens to name one only widens the walk. A named
/// file is not walked: the credential-name screen answers for it.
fn search_roots(arguments: &[String], cwd: &Path) -> Vec<PathBuf> {
    let mut named = false;
    let mut roots = Vec::new();
    for argument in arguments
        .iter()
        .filter(|argument| !argument.starts_with('-'))
    {
        let Ok(path) = cwd.join(argument).canonicalize() else {
            continue;
        };
        if !path.starts_with(cwd) {
            continue;
        }
        if path.is_dir() {
            roots.push(path);
        } else {
            named = true;
        }
    }
    if roots.is_empty() && !named {
        roots.push(cwd.to_path_buf());
    }
    roots
}

fn rg_widens_reach(arguments: &[String]) -> bool {
    arguments.iter().any(|argument| {
        matches!(argument.as_str(), "-g" | "-u" | "-uu" | "-uuu" | "-.")
            || [
                "--glob",
                "--iglob",
                "--no-ignore",
                "--hidden",
                "--unrestricted",
            ]
            .iter()
            .any(|flag| argument.starts_with(flag))
            || (argument.starts_with("-g") && !argument.starts_with("--"))
    })
}

fn recursive_grep(arguments: &[String]) -> bool {
    arguments.iter().any(|argument| {
        argument == "--recursive"
            || argument == "--dereference-recursive"
            || argument == "--directories=recurse"
            || (argument.starts_with('-')
                && !argument.starts_with("--")
                && argument.contains(['r', 'R']))
    })
}

#[cfg(all(test, unix))]
#[path = "workspace_contained_entry_protected_tests.rs"]
mod tests;

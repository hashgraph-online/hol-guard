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
//! * a browser screenshot or PDF written outside the workspace;
//! * a recursive content search whose folder holds a credential file the
//!   search's own ignore rules do not hide.
//!
//! Plain readers (`cat .git/HEAD`, `ls .git/hooks`) and searches over a tree
//! whose credential files are ignored still run contained.

use crate::{CanonicalCommandV1, CommandSegmentV1};
use std::path::{Path, PathBuf};

/// Programs that only read or print what they are given. A segment running
/// one of them writes only through a redirection, which is checked apart.
/// Readers with an output operand (`xxd -r`, `tree -o`, `file -C`) are not
/// listed.
const READERS: &[&str] = &[
    "cat",
    "head",
    "tail",
    "less",
    "more",
    "ls",
    "stat",
    "wc",
    "grep",
    "rg",
    "diff",
    "cmp",
    "od",
    "hexdump",
    "strings",
    "shasum",
    "sha1sum",
    "sha256sum",
    "md5",
    "md5sum",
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
            || crate::pretool::screen_trace::step("wc_entry_protected:124") || names_git_metadata(&model.normalized_text)
            || crate::pretool::screen_trace::step("wc_entry_protected:125") || model.segments.iter().any(copies_into_git_folder)
            || crate::pretool::screen_trace::step("wc_entry_protected:126") || names_home_startup_file(text, cwd, workspace)
            || crate::pretool::screen_trace::step("wc_entry_protected:127") || model
                .segments
                .iter()
                .any(|segment| browser_writes_outside(segment, cwd, workspace))))
        || crate::pretool::screen_trace::step("wc_entry_protected:131") || super::super::links::unbounded_linked_writes(model, workspace)
        || crate::pretool::screen_trace::step("wc_entry_protected:132") || model
            .segments
            .iter()
            .any(|segment| search_reaches_credential_file(segment, cwd, home))
}

/// Whether every segment runs a plain reader, or Git with a read verb, and
/// none writes through a redirection. A model with no segments, as a heredoc
/// leaves, says nothing about what runs, so it is not read-only.
fn only_reads(model: &CanonicalCommandV1) -> bool {
    model.wrapper_chain.is_empty()
        && !model.segments.is_empty()
        && !model.normalized_text.contains("<<")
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
/// verb (`-C DIR`, `-c NAME=VALUE`, `--no-pager`) are stepped over. A read
/// verb told to write its output to a file (`git diff --output=FILE`) or to
/// open matches in a program (`git grep -O`) is not a plain reader.
fn git_reads(arguments: &[String]) -> bool {
    if arguments.iter().any(|argument| {
        argument.starts_with("--output")
            || crate::pretool::screen_trace::step("wc_entry_protected:174") || argument.starts_with("--open-files-in-pager")
            || crate::pretool::screen_trace::step("wc_entry_protected:175") || (argument.starts_with("-O") && !argument.starts_with("--"))
    }) {
        return false;
    }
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
        }) && after.is_none_or(|character| {
            // `.git//config` and `.git/./config` name the same file as
            // `.git/config`.
            character.is_ascii_alphanumeric()
                || crate::pretool::screen_trace::step("wc_entry_protected:206") || character.is_whitespace()
                || crate::pretool::screen_trace::step("wc_entry_protected:207") || matches!(
                    character,
                    '/' | '.' | '_' | '\'' | '"' | ';' | '|' | '&' | ')'
                )
        })
    })
}

/// Whether a copy, move, install or link names a `.git` folder as its
/// destination (`cp config .git`, `mv hook sub/.git`), which writes the
/// source's name into it.
fn copies_into_git_folder(segment: &CommandSegmentV1) -> bool {
    let Some(name) = segment
        .executable
        .as_deref()
        .map(super::super::super::executable_basename)
    else {
        return false;
    };
    matches!(name, "cp" | "mv" | "install" | "ln" | "rsync")
        && segment
            .arguments
            .iter()
            .rev()
            .find(|argument| !argument.starts_with('-'))
            .is_some_and(|target| {
                Path::new(target.trim_end_matches('/')).file_name() == Some(".git".as_ref())
            })
}

/// Whether the text names a shell startup file or an `.ssh` folder outside
/// the workspace: an absolute path, one under `~` or `$HOME`, or a relative
/// one (`../.bashrc`) that leaves the workspace from `cwd`.
fn names_home_startup_file(text: &str, cwd: &Path, workspace: &Path) -> bool {
    let cwd = cwd.canonicalize().unwrap_or_else(|_| cwd.to_path_buf());
    text.split(|character: char| character.is_whitespace() || WORD_BREAKS.contains(character))
        .filter(|word| {
            let path = Path::new(word);
            path.file_name()
                .is_some_and(|file| SHELL_STARTUP_FILES.iter().any(|name| file == *name))
                || crate::pretool::screen_trace::step("wc_entry_protected:247") || path
                    .components()
                    .any(|component| component.as_os_str() == ".ssh")
        })
        .any(|word| {
            if word.starts_with('~') || word.starts_with("$HOME") || word.starts_with("${HOME") {
                crate::pretool::screen_trace::step("wc_entry_protected:253");
                return true;
            }
            !lexically_joined(&cwd, word).starts_with(workspace)
        })
}

/// Browser options that write a file at the path they are given.
const BROWSER_FILE_WRITES: &[&str] = &["--screenshot=", "--print-to-pdf="];

/// Whether a headless browser is told to write its screenshot or PDF outside
/// the workspace (`--screenshot=../shot.png`). Guard reviews these writes with
/// the sandbox off; the sandbox would only fail them.
fn browser_writes_outside(segment: &CommandSegmentV1, cwd: &Path, workspace: &Path) -> bool {
    let cwd = cwd.canonicalize().unwrap_or_else(|_| cwd.to_path_buf());
    segment.arguments.iter().any(|argument| {
        BROWSER_FILE_WRITES.iter().any(|option| {
            argument.strip_prefix(option).is_some_and(|value| {
                value.starts_with('~')
                    || crate::pretool::screen_trace::step("wc_entry_protected:271") || value.starts_with('$')
                    || crate::pretool::screen_trace::step("wc_entry_protected:272") || !lexically_joined(&cwd, value).starts_with(workspace)
            })
        })
    })
}

/// `word` resolved against `cwd` without touching the file system: `..`
/// steps up and `.` is dropped, so an absent target still resolves.
fn lexically_joined(cwd: &Path, word: &str) -> PathBuf {
    use std::path::Component;
    let mut joined = PathBuf::new();
    for component in cwd.join(word).components() {
        match component {
            Component::ParentDir => {
                joined.pop();
            }
            Component::CurDir => {}
            other => joined.push(other),
        }
    }
    joined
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
        // An inclusion glob overrides the ignore rules, as do the flags that
        // switch them off, so such a search is modeled as reaching every
        // file below its folder. `--hidden` keeps the ignore rules, and the
        // ripgrep walk already counts hidden files.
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
    let roots = search_roots(&segment.arguments, name == "rg", &cwd);
    // The sandbox withholds credentials by path, and a hard link is another
    // path to the same file, so a search that may reach one keeps the review.
    if roots
        .iter()
        .any(|root| reaches_linked_secret(root, &cwd, home, &segment.arguments, name == "rg"))
    {
        crate::pretool::screen_trace::step("wc_entry_protected:341");
        return true;
    }
    roots.iter().any(|root| {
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

/// Whether a recursive `grep` or `rg` in `model` searches a folder holding
/// another name of a credential. The sandbox withholds credentials by path,
/// and a hard link is a second path to the same file, so every route that
/// sends a search into the sandbox keeps its review for one.
pub(in crate::pretool) fn searches_a_linked_secret(
    model: &CanonicalCommandV1,
    cwd: &Path,
    home: Option<&str>,
) -> bool {
    let Ok(cwd) = cwd.canonicalize() else {
        crate::pretool::screen_trace::step("wc_entry_protected:372");
        return true;
    };
    model.segments.iter().any(|segment| {
        let rg = match segment
            .executable
            .as_deref()
            .map(super::super::super::executable_basename)
        {
            Some("rg") => true,
            Some("grep" | "egrep" | "fgrep") if recursive_grep(&segment.arguments) => false,
            _ => return false,
        };
        search_roots(&segment.arguments, rg, &cwd)
            .iter()
            .any(|root| reaches_linked_secret(root, &cwd, home, &segment.arguments, rg))
    })
}

/// The most entries the hard-link scan reads before its review stays.
const MAX_LINK_SCAN_ENTRIES: usize = 20_000;

/// Whether a file below `root` that the search may open is another name of
/// a credential. Every such file is counted, ignored or not, and a scan that
/// cannot finish answers `true`, since only a finished scan proves no such
/// name is reached. An `rg` that lists names only, or whose globs leave a
/// file out, does not open it.
#[cfg(unix)]
fn reaches_linked_secret(
    root: &Path,
    cwd: &Path,
    home: Option<&str>,
    arguments: &[String],
    rg: bool,
) -> bool {
    use std::os::unix::fs::MetadataExt;
    let stop = crate::pretool::search_scope_budget::submission_walk_stop();
    let mut pending = vec![root.to_path_buf()];
    let mut linked = std::collections::HashSet::new();
    let mut entries = 0_usize;
    while let Some(directory) = pending.pop() {
        let Ok(listing) = std::fs::read_dir(&directory) else {
            crate::pretool::screen_trace::step("wc_entry_protected:413");
            return true;
        };
        for entry in listing {
            entries += 1;
            if entries > MAX_LINK_SCAN_ENTRIES
                || crate::pretool::screen_trace::step("wc_entry_protected:418") || stop.is_some_and(|stop| std::time::Instant::now() >= stop)
            {
                crate::pretool::screen_trace::step("wc_entry_protected:420");
                return true;
            }
            let Ok(entry) = entry else {
                crate::pretool::screen_trace::step("wc_entry_protected:423");
                return true;
            };
            let Ok(kind) = entry.file_type() else {
                crate::pretool::screen_trace::step("wc_entry_protected:426");
                return true;
            };
            if kind.is_dir() {
                pending.push(entry.path());
            } else if kind.is_file() {
                let Ok(metadata) = entry.metadata() else {
                    crate::pretool::screen_trace::step("wc_entry_protected:432");
                    return true;
                };
                if metadata.nlink() >= 2
                    && (!rg || search_args::rg_opens(arguments, &entry.path(), root, cwd))
                {
                    linked.insert((metadata.dev(), metadata.ino()));
                }
            }
        }
    }
    crate::shell_secret_read_links::any_linked_secret(&linked, Some(cwd), home.map(Path::new))
}

#[cfg(not(unix))]
fn reaches_linked_secret(
    _root: &Path,
    _cwd: &Path,
    _home: Option<&str>,
    _arguments: &[String],
    _rg: bool,
) -> bool {
    false
}

/// The folders inside `cwd` a search names, or `cwd` itself when it names
/// none. Option values and the pattern are not search targets; any other
/// operand that is such a folder counts. A named file is not walked: the
/// credential-name screen answers for it.
fn search_roots(arguments: &[String], rg: bool, cwd: &Path) -> Vec<PathBuf> {
    let mut named = false;
    let mut roots = Vec::new();
    for argument in search_operands(arguments, rg) {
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

#[path = "workspace_contained_entry_search_args.rs"]
mod search_args;
use search_args::{recursive_grep, rg_widens_reach, search_operands};

#[cfg(all(test, unix))]
#[path = "workspace_contained_entry_protected_tests.rs"]
mod tests;

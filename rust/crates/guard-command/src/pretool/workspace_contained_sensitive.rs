//! A sensitive-data review the workspace sandbox can bound.
//!
//! A command can read as sensitive only because its text names a protected
//! word, such as a test script that builds `http://:password@host/`. The
//! sandbox withholds the home directory, the network and every credential
//! path (`crate::credential_patterns`), so the one place such a command could
//! still reach sensitive data is a workspace file whose name marks it as a
//! credential store and which the sandbox does not withhold, such as
//! `config/passwords.txt`. When a bounded walk proves the workspace holds no
//! such file, the review becomes a contained run.

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::CanonicalCommandV1;
use guard_contracts::{PreToolActionTypeV1, PreToolResultV1};

use super::super::PathContext;

/// The review this module may convert.
pub(super) const REASON: &str = "native_sensitive_access_review";

/// Whether `result` is a sensitive-data review whose only source is a
/// protected word in the command text: the tool input names no sensitive
/// path, URL or prompt, shows no intent to get around Guard, and the
/// command names no secret alias and no hidden-name glob.
pub(super) fn keyword_only(
    result: &PreToolResultV1,
    model: Option<&CanonicalCommandV1>,
    context: PathContext<'_>,
    payload: &Value,
) -> bool {
    raised_by_text(result, model, context, payload)
        && model.is_some_and(|model| !reaches_credentials(&model.normalized_text))
}

/// Whether `result` is such a review and `command` is proven to open no
/// credential, which leaves no walk of the workspace to make. `workspace` is
/// asked for only then, since finding it reads the disk.
pub(super) fn only_mentions(
    result: &PreToolResultV1,
    model: Option<&CanonicalCommandV1>,
    context: PathContext<'_>,
    payload: &Value,
    command: &str,
    workspace: impl FnOnce() -> Option<PathBuf>,
) -> bool {
    raised_by_text(result, model, context, payload)
        && workspace().is_some_and(|workspace| {
            super::credential_words::only_mentions(command, context, &workspace)
        })
}

/// Whether `text` spells a credential location, an environment read or a
/// pattern that selects credential files.
pub(super) fn reaches_credentials(text: &str) -> bool {
    super::super::sensitive_location_text(text)
        || reads_environment(text)
        || names_withheld_path(text)
        || names_credential_glob(text)
}

fn raised_by_text(
    result: &PreToolResultV1,
    model: Option<&CanonicalCommandV1>,
    context: PathContext<'_>,
    payload: &Value,
) -> bool {
    if result.reason_code != REASON
        || result.minimum_action != "review"
        || !result.action.sensitive_target
        || result.action.action_type != PreToolActionTypeV1::Command
    {
        return false;
    }
    let Some(model) = model else {
        return false;
    };
    super::super::generic::sensitive_only_from_command_text(payload)
        && !super::super::secret_aliases::names_secret_alias(model, context)
        && !super::super::glob_words::names_hidden_glob(model, context)
}

/// A credential read from the environment keeps its review, as
/// `environment_reads` decides, even though the sandbox drops secret-named
/// variables; so does a command that expands any variable at all.
fn reads_environment(text: &str) -> bool {
    let lowered = text.to_ascii_lowercase();
    [
        "environ",
        "getenv",
        "process.env",
        "printenv",
        "env[",
        "env.",
        "$",
    ]
    .iter()
    .any(|word| lowered.contains(word))
        || lowered
            .split(|character: char| !character.is_ascii_alphanumeric() && character != '_')
            .any(|word| word == "env" || word == "set" || word == "export")
}

/// A command that names a credential path the sandbox withholds, such as
/// `cat .env.production`, keeps its review: inside the sandbox it would only
/// fail, so the user is asked rather than the agent left to retry.
pub(super) fn names_withheld_path(text: &str) -> bool {
    let withheld: Vec<regex::Regex> = crate::credential_patterns::patterns()
        .iter()
        .filter_map(|pattern| regex::Regex::new(pattern).ok())
        .collect();
    text.split(|character: char| {
        character.is_whitespace() || "'\"`()[]{},;|&<>=".contains(character)
    })
    .map(|word| word.trim_start_matches("./"))
    .filter(|word| !word.is_empty())
    .any(|word| withheld.iter().any(|rule| rule.is_match(word)))
}

/// A pattern that selects files by a credential name, such as
/// `find examples -name "*password*" | xargs cat`, keeps its review: the
/// protected word there chooses what gets read rather than appearing as data.
fn names_credential_glob(text: &str) -> bool {
    text.split(|character: char| {
        character.is_whitespace() || "'\"`()[]{},;|&<>=".contains(character)
    })
    .filter(|word| word.contains(['*', '?']))
    .map(|word| word.replace(['*', '?'], ""))
    .any(|bare| !bare.is_empty() && guard_secure_fs::credential_named_path(Path::new(&bare)))
}

/// [`keyword_only`] for the review of a program fed on standard input, read
/// as sent: the input route runs it in the sandbox only when the program is
/// proven to open no credential, or the workspace walk also finds no
/// credential-named file the sandbox would leave readable. `walk_covers` says
/// whether that walk sees every folder the program may start in.
/// Windows has no such walk, so its review stays.
pub(crate) fn reviewed_read(
    raw: &PreToolResultV1,
    command: &str,
    context: PathContext<'_>,
    payload: &Value,
    workspace: &Path,
    walk_covers: bool,
) -> bool {
    if cfg!(windows) {
        return false;
    }
    let Ok(model) = crate::parse_command(&crate::CommandModelRequestV1 {
        command: command.to_owned(),
        dialect: "posix".to_owned(),
        transport: "shell_string".to_owned(),
        extraction_provenance: "pre-tool-generic".to_owned(),
    }) else {
        return false;
    };
    only_mentions(raw, Some(&model), context, payload, command, || {
        Some(workspace.to_path_buf())
    }) || (walk_covers
        && keyword_only(raw, Some(&model), context, payload)
        && workspace_holds_no_readable_credential_file(workspace))
}

const MAX_ENTRIES: usize = 50_000;
const WALK_BUDGET: Duration = Duration::from_secs(2);

/// Whether a bounded walk of `workspace` met no credential-named file the
/// sandbox would leave readable, no hard-linked file and no symbolic link
/// leading out of the workspace or onto such a file. An unreadable entry,
/// a non-UTF-8 name or a spent budget answers `false`, keeping the review.
pub(super) fn workspace_holds_no_readable_credential_file(workspace: &Path) -> bool {
    let Some(withheld) = crate::credential_patterns::patterns()
        .iter()
        .map(|pattern| regex::Regex::new(pattern).ok())
        .collect::<Option<Vec<_>>>()
    else {
        return false;
    };
    // A linked worktree keeps its Git data outside the workspace, where this
    // walk cannot see it.
    if crate::pretool::worktree_writes::linked_worktree_common_dir(workspace).is_some() {
        return false;
    }
    let Ok(root) = workspace.canonicalize() else {
        return false;
    };
    let started = Instant::now();
    let mut entries = 0_usize;
    let mut pending = vec![workspace.to_path_buf()];
    while let Some(directory) = pending.pop() {
        let Ok(listing) = std::fs::read_dir(&directory) else {
            return false;
        };
        for entry in listing {
            let Ok(entry) = entry else {
                return false;
            };
            entries += 1;
            if entries > MAX_ENTRIES
                || started.elapsed() > WALK_BUDGET
                || super::entry::budget::spent()
            {
                return false;
            }
            let path = entry.path();
            let (Ok(file_type), Some(relative)) = (
                entry.file_type(),
                path.strip_prefix(workspace).ok().and_then(Path::to_str),
            ) else {
                return false;
            };
            if file_type.is_symlink() && !inner_link(&path, &root, &withheld) {
                return false;
            }
            // On Unix a backslash is part of the name, and the sandbox matches
            // the name as written, so a name holding one keeps the review
            // rather than being matched as a different path. On Windows, where
            // a backslash separates folders, declining only keeps the review.
            if relative.contains('\\') {
                return false;
            }
            // `.git` is walked like any other directory: the sandbox lets a
            // program read it, so a credential-named or hard-linked file there
            // keeps the review too.
            if withheld.iter().any(|rule| rule.is_match(relative)) {
                // The macOS sandbox denies a withheld directory itself but not
                // what it holds, so a withheld directory keeps the review.
                if file_type.is_dir() {
                    return false;
                }
                continue;
            }
            if guard_secure_fs::credential_named_path(Path::new(relative))
                || (file_type.is_file() && hard_linked(&path))
            {
                return false;
            }
            if file_type.is_dir() {
                pending.push(path);
            }
        }
    }
    true
}

/// Whether a symbolic link resolves inside the workspace to an entry that is
/// neither withheld, credential-named nor hard-linked, such as the
/// `node_modules/.bin` shims every npm install creates. The walk visits the
/// target on its own, so a link to a directory adds nothing it does not see.
/// A link leaving the workspace, or one that does not resolve, keeps the
/// review: the sandbox may read through it.
fn inner_link(path: &Path, root: &Path, withheld: &[regex::Regex]) -> bool {
    let Ok(target) = path.canonicalize() else {
        return false;
    };
    let Some(relative) = target.strip_prefix(root).ok().and_then(Path::to_str) else {
        return false;
    };
    let relative = relative.replace('\\', "/");
    !relative.is_empty()
        && relative != ".git"
        && !relative.starts_with(".git/")
        && !withheld.iter().any(|rule| rule.is_match(&relative))
        && !guard_secure_fs::credential_named_path(Path::new(&relative))
        && (target.is_dir() || !hard_linked(&target))
}

/// A second name for a file can carry a withheld file's bytes under a name
/// the sandbox does not withhold, such as a hard link to `.env`.
#[cfg(unix)]
pub(super) fn hard_linked(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(path).map_or(true, |metadata| metadata.nlink() != 1)
}

#[cfg(not(unix))]
pub(super) fn hard_linked(_path: &Path) -> bool {
    true
}

#[cfg(all(test, unix))]
#[path = "workspace_contained_sensitive_tests.rs"]
mod tests;

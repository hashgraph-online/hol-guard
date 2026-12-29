//! Steps that may share a command with a temporary file it fills or reads:
//! `git show HEAD:src/a.ts | head > /tmp/a.ts`,
//! `find src -name '*.ts' | sort > /tmp/files.txt`,
//! `gh pr view 7 > /tmp/pr7.txt; git log --oneline -3`.
//!
//! The file's path is proven before the shell opens it, so no step may change
//! directory, rename a file or create a link. Each step here only prints. The
//! steps are judged one at a time, so any of them may stand beside any other,
//! and each still needs the proof it gets on its own: this module never
//! clears a command, it only says which steps leave the proven path alone.

use super::{directory_copies, plain_segments, CHAIN_PEERS, EDIT_PEERS};
use crate::github_capability_contract::GitHubCommandCapability;
use crate::github_capability_interaction::github_capability_requires_confirmation;
use crate::github_command_capabilities::classify_github_cli;
use crate::{CanonicalCommandV1, CommandSegmentV1};

/// Programs that print what they read, beside [`CHAIN_PEERS`]. A program with
/// an operand or option that names an output file (`xxd`, `tree -o`,
/// `split`, `tee`) stays out.
pub(super) const PRINTERS: &[&str] = &[
    "basename",
    "cksum",
    "column",
    "comm",
    "date",
    "df",
    "dirname",
    "du",
    "egrep",
    "fgrep",
    "fmt",
    "fold",
    "hexdump",
    "md5",
    "md5sum",
    "od",
    "paste",
    "ps",
    "pwd",
    "readlink",
    "realpath",
    "rev",
    "seq",
    "sha1sum",
    "sha256sum",
    "shasum",
    "stat",
    "tac",
    "uname",
];

/// Git subcommands that only print. None writes a file outside the
/// repository's own hidden folder, where no temporary target may sit, changes
/// directory or creates a link.
const GIT_READERS: &[&str] = &[
    "blame",
    "cat-file",
    "cherry",
    "count-objects",
    "describe",
    "diff",
    "for-each-ref",
    "grep",
    "log",
    "ls-files",
    "ls-tree",
    "merge-base",
    "name-rev",
    "rev-list",
    "rev-parse",
    "shortlog",
    "show",
    "show-ref",
    "status",
];

/// GitHub CLI reads that only print what they fetch: `gh pr view 7 --json
/// files > /tmp/pr7.json; jq -c . /tmp/pr7.json`. A command that checks out,
/// clones or downloads stays out.
const GH_READERS: &[(&str, &[&str])] = &[
    ("issue", &["list", "view"]),
    ("pr", &["checks", "diff", "list", "view"]),
    ("release", &["list", "view"]),
    ("repo", &["view"]),
    ("run", &["list", "view"]),
];

/// The actions that make `find` write, delete or run something. A value that
/// is spelled like one, as in `-name '-exec-notes'`, is told apart by
/// `find_reads::expression_writes_nothing`.
const FIND_ACTIONS: &[&str] = &["-exec", "-ok", "-delete", "-fprint", "-fls"];

/// Whether every step of `model` only prints.
pub(in crate::pretool) fn temporary_peers(model: &CanonicalCommandV1) -> bool {
    let runs = |names: &[&str]| {
        model.segments.iter().any(|segment| {
            segment
                .executable
                .as_deref()
                .is_some_and(|name| names.contains(&name))
        })
    };
    let (fetches, edits) = (runs(&["gh"]), runs(EDIT_PEERS));
    plain_segments(model, |segment, executable| match executable {
        // `git status` refreshes the index and may start the file monitor the
        // checkout names, so beside a file already proven it keeps its review.
        "git" => git_read(segment) && directory_copies::git_subcommand(segment) != Some("status"),
        "gh" => gh_read(segment),
        "find" => {
            crate::pretool::find_reads::expression_writes_nothing(&segment.arguments)
                || !segment.arguments.iter().any(|argument| {
                    FIND_ACTIONS
                        .iter()
                        .any(|action| argument.starts_with(action))
                })
        }
        // A decode is held to `base64_reads.rs`, which never admits its
        // output-file option, and is not mixed with a scratch editor.
        "base64" => !edits,
        // Beside a fetch, `sed` reads the stream or one file named by its
        // absolute path, never a program or an edited file.
        "sed" if fetches => {
            crate::pretool::segment_proof::stdin_filter_segment(segment)
                || matches!(segment.arguments.as_slice(), [quiet, script, file]
                    if quiet == "-n" && !script.starts_with('-') && file.starts_with('/'))
        }
        _ => [CHAIN_PEERS, EDIT_PEERS, PRINTERS]
            .iter()
            .any(|names| names.contains(&executable)),
    }) || tar_listing(model)
}

/// [`temporary_peers`] beside any number of `mkdir` steps, without a copy.
pub(in crate::pretool) fn peers_beside_directory_makes(model: &CanonicalCommandV1) -> bool {
    let runs = |segment: &CommandSegmentV1, name| segment.executable.as_deref() == Some(name);
    if model.segments.iter().any(|segment| runs(segment, "cp"))
        || !plain_segments(model, |_, _| true)
    {
        return false;
    }
    let mut others = model.clone();
    others.segments.retain(|segment| !runs(segment, "mkdir"));
    temporary_peers(&others)
}

/// Plain peers beside a `tar` that only lists an archive.
fn tar_listing(model: &CanonicalCommandV1) -> bool {
    use crate::pretool::archive_listing::tar_listing;
    super::plain_chain(model, tar_listing::NAMES) && tar_listing::only_lists(model)
}

/// A Git command that only prints and names no output file.
pub(in crate::pretool) fn git_read(segment: &CommandSegmentV1) -> bool {
    let Some(at) = directory_copies::git_subcommand_index(segment) else {
        return false;
    };
    let (name, rest) = (segment.arguments[at].as_str(), &segment.arguments[at + 1..]);
    let first = rest.first().map(String::as_str);
    let reads = match name {
        "branch" => crate::pretool::git_branch_listing::is_listing(rest),
        "tag" => rest.is_empty() || crate::pretool::git_tag_listing::is_listing(rest),
        "remote" => matches!(first, None | Some("-v" | "--verbose" | "get-url")),
        "worktree" => first == Some("list"),
        "stash" => matches!(first, Some("list" | "show")),
        "reflog" => first.is_none_or(|word| word == "show" || word.starts_with('-')),
        _ => GIT_READERS.contains(&name),
    };
    reads
        && !segment
            .arguments
            .iter()
            .any(|word| names_an_output_file(word))
}

/// Whether `word` is `--output`, with or without its value, or a shortened
/// spelling of it, which Git accepts: `--out=notes.txt`. A search text such as
/// `--outside` is neither.
fn names_an_output_file(word: &str) -> bool {
    let name = word.split_once('=').map_or(word, |(name, _)| name);
    word.starts_with("--output") || (name.starts_with("--ou") && "--output".starts_with(name))
}

/// Whether a Git step reads the files of a checkout, as `git grep` does.
/// Beside a folder change that is another checkout's files and settings, so
/// the chain keeps its review.
pub(super) fn reads_work_tree(model: &CanonicalCommandV1) -> bool {
    model.segments.iter().any(|segment| {
        segment.executable.as_deref() == Some("git")
            && matches!(
                directory_copies::git_subcommand(segment),
                Some("blame" | "grep")
            )
    })
}

/// `gh api ...` or one of [`GH_READERS`], named by the first two words. A call
/// that puts an option first, as in `gh -R owner/name pr view 7`, is not looked
/// into and earns nothing here.
pub(in crate::pretool) fn gh_read(segment: &CommandSegmentV1) -> bool {
    match segment.arguments.as_slice() {
        [command, ..] if command == "api" => true,
        [command, subcommand, ..] => GH_READERS
            .iter()
            .any(|(name, reads)| command == name && reads.contains(&subcommand.as_str())),
        _ => false,
    }
}

/// Whether the GitHub classifier calls this `gh` command a plain read of the
/// service. [`gh_read`] goes by the command's name, which says nothing about
/// the method or the operation `gh api` was given.
pub(super) fn gh_only_reads(segment: &CommandSegmentV1) -> bool {
    let assessment = classify_github_cli(&segment.arguments);
    assessment.capability == GitHubCommandCapability::ReadRemote
        && !github_capability_requires_confirmation(&assessment)
}

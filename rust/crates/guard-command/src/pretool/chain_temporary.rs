//! Chain-local temporary files. Agents stage scratch output in a private
//! temporary file and read, extend or copy it later in the same command:
//! `head -60 src/a.ts > /tmp/p.ts; printf 'x' >> /tmp/p.ts; cp /tmp/p.ts src/b.ts`.
//!
//! The file usually does not exist when the hook runs, so its path is proven
//! instead: the parent is a temporary root or a private temporary directory,
//! and the leaf is absent or a regular single-link file the user owns. Only
//! peers that cannot change directory, rename files or create links may share
//! such a chain, so no earlier segment can swap the leaf for a symlink before
//! a later segment opens it.

#[path = "chain_directory_copies.rs"]
mod directory_copies;
pub(super) use directory_copies::{creation_chain, mkdir_chain, removal_chain};

use crate::CanonicalCommandV1;
use std::path::{Component, Path, PathBuf};

/// Segments that print, filter or copy a file, or set a limit or a
/// file-creation mask on the shell itself. None changes directory, renames a
/// file or creates a link. `ulimit` and `umask` still need their own proof,
/// which takes only a mask that keeps group and other write bits off, so a
/// file a later step creates is never more open than it would be alone.
const CHAIN_PEERS: &[&str] = &[
    "cat", "cmp", "cp", "cut", "diff", "echo", "grep", "head", "jq", "ls", "nl", "printf", "rg",
    "sort", "tail", "tr", "true", "false", ":", "ulimit", "umask", "uniq", "wc",
];

/// Scratch editors that may also share a chain. Each segment is still proven
/// on its own: `awk` only with a print-only program, and `sed` only as a read
/// or as an inert in-place edit of one file the proof names. Neither changes
/// directory or creates a link, and an in-place edit replaces only the file
/// it was given, so no segment can swap another leaf for a symlink.
pub(super) const EDIT_PEERS: &[&str] = &["awk", "sed"];

/// Every segment is a plain peer spelled by name, with no wrapper, no
/// environment assignment and no path override.
pub(super) fn peers_only(model: &CanonicalCommandV1) -> bool {
    plain_chain(model, EDIT_PEERS)
}

/// Git subcommands that only read objects and history. None writes a file
/// outside the repository, changes directory, renames a file or creates a
/// link, so one may share a chain with a temporary file it fills or reads:
/// `git -C ../app show <rev>:src/a.ts > /tmp/a.ts && wc -l /tmp/a.ts`. A
/// working-tree command (`status`, `checkout`, `pull`) or a `--output` flag
/// stays out, and each Git segment still needs its own proof.
const GIT_OBJECT_READERS: &[&str] = &[
    "cat-file",
    "diff",
    "log",
    "ls-files",
    "ls-tree",
    "merge-base",
    "rev-list",
    "rev-parse",
    "show",
    "show-ref",
];

/// GitHub CLI reads that only print what they fetch: `gh pr view 7 --json
/// files > /tmp/pr7.json; jq -c . /tmp/pr7.json`. None writes a file, changes
/// directory, renames a file or creates a link, so one may fill or sit beside
/// a temporary file the way a Git object read does. A command that checks
/// out, clones or downloads stays out, and each `gh` segment still needs its
/// own proof.
const GH_READERS: &[(&str, &[&str])] = &[
    ("issue", &["list", "view"]),
    ("pr", &["checks", "diff", "list", "view"]),
    ("release", &["list", "view"]),
    ("repo", &["view"]),
    ("run", &["list", "view"]),
];

/// `gh api ...` or one of [`GH_READERS`]. `gh` takes no global option before
/// its command, so the first two words name it.
pub(in crate::pretool) fn gh_read(segment: &crate::CommandSegmentV1) -> bool {
    match segment.arguments.as_slice() {
        [command, ..] if command == "api" => true,
        [command, subcommand, ..] => GH_READERS
            .iter()
            .any(|(name, reads)| command == name && reads.contains(&subcommand.as_str())),
        _ => false,
    }
}

/// Plain peers beside Git object reads, GitHub CLI reads, a `tar` listing or
/// a `base64` decode. This is the guard for a temporary file a chain writes or
/// reads; [`peers_only`] stays the guard for copies and workspace writes, so
/// `cat a | base64 -d > run.sh` keeps its review. `base64` is held to
/// `base64_reads.rs`, which never admits its output-file option.
pub(super) fn temporary_peers(model: &CanonicalCommandV1) -> bool {
    peers_only(model)
        || plain_chain(model, &["base64"])
        || (plain_chain(model, super::archive_listing::tar_listing::NAMES)
            && super::archive_listing::tar_listing::only_lists(model))
        || (plain_chain(model, &["git"])
            && model.segments.iter().all(|segment| {
                segment.executable.as_deref() != Some("git")
                    || (directory_copies::git_subcommand(segment)
                        .is_some_and(|name| GIT_OBJECT_READERS.contains(&name))
                        && !segment
                            .arguments
                            .iter()
                            .any(|argument| argument.starts_with("--output")))
            }))
        || (plain_chain(model, &["gh", "sed"])
            && model
                .segments
                .iter()
                .all(|segment| match segment.executable.as_deref() {
                    Some("gh") => gh_read(segment),
                    Some("sed") => super::segment_proof::stdin_filter_segment(segment),
                    _ => true,
                }))
}

/// Like [`peers_only`], but `extra` names may also appear in the chain.
pub(super) fn plain_chain(model: &CanonicalCommandV1, extra: &[&str]) -> bool {
    model.confidence == "exact"
        && model.uncertainty_reason.is_none()
        && !model.path_overridden
        && model.wrapper_chain.is_empty()
        && model.segments.iter().all(|segment| {
            segment.wrapper_chain.is_empty()
                && segment.environment_names.is_empty()
                && !segment.path_overridden
                && segment.executable.as_deref().is_some_and(|executable| {
                    CHAIN_PEERS.contains(&executable) || extra.contains(&executable)
                })
        })
}

/// Stream filters that read input or named files and print to standard
/// output. None can run another program, create a link or rename a file.
const PIPE_FILTERS: &[&str] = &[
    "base64",
    "cat",
    "column",
    "cut",
    "egrep",
    "fgrep",
    "fmt",
    "fold",
    "grep",
    "head",
    "hexdump",
    "jq",
    "md5",
    "md5sum",
    "nl",
    "od",
    "paste",
    "rev",
    "rg",
    "sha1sum",
    "sha256sum",
    "shasum",
    "sort",
    "tail",
    "tr",
    "uniq",
    "wc",
    "xxd",
];

/// Commands that may only start the pipeline: they print text or fetched
/// content. `gh` qualifies only for `gh api`, which never touches the tree.
fn pipe_source(executable: &str, arguments: &[String]) -> bool {
    matches!(executable, "curl" | "echo" | "printf")
        || (executable == "gh" && arguments.first().is_some_and(|value| value == "api"))
}

/// One pipeline, `a | b | c`, whose last command alone carries the file
/// write. The shell opens that file while the earlier commands run, so a
/// command that creates a link could swap the leaf the target check proved.
/// Every command must be a known stream filter, and only the first may be a
/// fetch or print source. The pipeline without its redirect still has to earn
/// its own allow before the write is allowed.
pub(super) fn final_pipeline_write(model: &CanonicalCommandV1) -> bool {
    let Some(first) = model.segments.first() else {
        return false;
    };
    model.segments.len() > 1
        && model.wrapper_chain.is_empty()
        && !model.path_overridden
        && model.segments.iter().enumerate().all(|(index, segment)| {
            segment.pipeline_index == index
                && segment.execution_context == first.execution_context
                && segment.wrapper_chain.is_empty()
                && segment.environment_names.is_empty()
                && !segment.path_overridden
                && segment.executable.as_deref().is_some_and(|executable| {
                    PIPE_FILTERS.contains(&executable)
                        || (index == 0 && pipe_source(executable, &segment.arguments))
                })
        })
}

/// A single `|`: not `||`, and not `|&`, which also pipes standard error.
pub(super) fn plain_pipe(chars: &[char], index: usize) -> bool {
    chars[index] == '|'
        && !matches!(chars.get(index + 1), Some('|' | '&'))
        && (index == 0 || chars[index - 1] != '|')
}

/// The spelling the host gives a temporary path the shell wrote. Git Bash on
/// Windows keeps its temporary directory at `/tmp`, which Windows reads as
/// neither absolute nor a path in the profile's `AppData\Local\Temp` folder
/// that the temporary screens locate from the canonical home. A `/tmp/` word
/// with plain components below it is that same folder, so the screens see the
/// drive path they already admit. Every other word, and every word on other
/// hosts, is returned as written.
///
/// Git Bash mounts `/tmp` on the user's `TEMP`, so the word is read as the
/// profile folder only while this process's `TEMP` and `TMP` are that folder.
/// Otherwise the screens would prove a different file from the one the shell
/// touches, and the word stays as written, keeping its review.
#[cfg(windows)]
pub(super) fn host_temporary_spelling<'a>(
    value: &'a str,
    home_dir: Option<&str>,
) -> std::borrow::Cow<'a, str> {
    if !value.starts_with("/tmp/") || !home_dir.is_some_and(temporary_folder_is_profile_temp) {
        return std::borrow::Cow::Borrowed(value);
    }
    profile_temporary_spelling(value, home_dir)
}

/// Whether `TEMP` and `TMP` both resolve to `<home>\AppData\Local\Temp`.
#[cfg(windows)]
fn temporary_folder_is_profile_temp(home: &str) -> bool {
    let Ok(profile) = std::fs::canonicalize(
        Path::new(home.trim_end_matches(['\\', '/']))
            .join("AppData")
            .join("Local")
            .join("Temp"),
    ) else {
        return false;
    };
    ["TEMP", "TMP"].iter().all(|name| {
        std::env::var_os(name)
            .and_then(|spelled| std::fs::canonicalize(spelled).ok())
            .is_some_and(|temporary| temporary == profile)
    })
}

/// The `/tmp/...` word spelled below the profile's temporary folder.
#[cfg(windows)]
fn profile_temporary_spelling<'a>(
    value: &'a str,
    home_dir: Option<&str>,
) -> std::borrow::Cow<'a, str> {
    let Some(rest) = value.strip_prefix("/tmp/") else {
        return std::borrow::Cow::Borrowed(value);
    };
    let Some(home) = home_dir
        .map(|home| home.trim_end_matches(['\\', '/']))
        .filter(|home| Path::new(home).is_absolute())
    else {
        return std::borrow::Cow::Borrowed(value);
    };
    let parts: Vec<&str> = rest.split('/').collect();
    if parts
        .iter()
        .any(|part| part.is_empty() || matches!(*part, "." | "..") || part.contains(['\\', ':']))
    {
        return std::borrow::Cow::Borrowed(value);
    }
    std::borrow::Cow::Owned(format!(
        "{home}\\AppData\\Local\\Temp\\{}",
        parts.join("\\")
    ))
}

#[cfg(not(windows))]
pub(super) fn host_temporary_spelling<'a>(
    value: &'a str,
    _home_dir: Option<&str>,
) -> std::borrow::Cow<'a, str> {
    std::borrow::Cow::Borrowed(value)
}

/// An absolute temporary path that is absent or a regular single-link file
/// the user owns. Hidden and credential-shaped names never qualify.
pub(super) fn temporary_file_target(
    value: &str,
    home_dir: Option<&str>,
    cwd: Option<&str>,
) -> bool {
    let value = &*host_temporary_spelling(value, home_dir);
    let path = Path::new(value);
    // `Path::components` drops interior `.` parts, so screen the text too.
    path.is_absolute()
        && !value.starts_with('~')
        && !value.split(['/', '\\']).any(|part| part == ".")
        && !path.components().any(|component| match component {
            Component::Normal(part) => part.to_string_lossy().starts_with('.'),
            Component::ParentDir | Component::CurDir => true,
            _ => false,
        })
        && !super::sensitive_read_path_argument(value)
        && super::safe_writes::bounded_native_temporary_write_target(value, home_dir, cwd)
}

/// A temporary file that does not exist yet. Reading it only reports a
/// missing file. A dangling symlink is not absent.
pub(super) fn absent_temporary_read_target(
    value: &str,
    home_dir: Option<&str>,
    cwd: Option<&str>,
) -> bool {
    let value = &*host_temporary_spelling(value, home_dir);
    Path::new(value).is_absolute()
        && std::fs::symlink_metadata(value)
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        && temporary_file_target(value, home_dir, cwd)
}

/// A read of an absent temporary file relies on the chain not creating a link
/// at that path first, so it is only proven beside plain peers. `mkdir` makes
/// directories and never links, and `rm` only removes names, so either may
/// share such a chain too. A [`removal_chain`] that ends in a Git read, as in
/// `rm -f /tmp/notes.txt; git log`, adds only `touch`, which creates a plain
/// file, and Git subcommands that never write the work tree, so no peer of
/// that chain creates a link either.
pub(super) fn absent_reads_bounded(
    model: &CanonicalCommandV1,
    context: super::PathContext<'_>,
) -> bool {
    model.segments.len() == 1
        || temporary_peers(model)
        || plain_chain(model, &["awk", "mkdir", "rm", "sed"])
        || fetch_then_read(model)
        || directory_hops_bounded(model, context)
        || (model
            .segments
            .iter()
            .any(|segment| segment.executable.as_deref() == Some("git"))
            && removal_chain(model, context))
        || !model.segments.iter().any(|segment| {
            segment.arguments.iter().any(|argument| {
                absent_temporary_read_target(argument, context.home_dir, context.cwd)
            })
        })
}

/// `ls -d /tmp/build 2>&1 | head; cd ../app && git log --oneline -1`: a `cd`
/// changes only the directory later relative paths resolve against. It
/// creates no file and no link, and an absent temporary read target is always
/// an absolute path, so a hop cannot change which file that read names. The
/// chain is judged as it would be without its plain one-operand hops. Each
/// segment, the hops included, still needs its own proof.
fn directory_hops_bounded(model: &CanonicalCommandV1, context: super::PathContext<'_>) -> bool {
    let hop = |segment: &crate::CommandSegmentV1| segment.executable.as_deref() == Some("cd");
    let plain_hop = |segment: &crate::CommandSegmentV1| {
        segment.wrapper_chain.is_empty()
            && segment.environment_names.is_empty()
            && !segment.path_overridden
            && matches!(segment.arguments.as_slice(), [target] if !target.starts_with('-'))
    };
    if !model.segments.iter().any(hop) || !model.segments.iter().filter(|s| hop(s)).all(plain_hop) {
        return false;
    }
    let mut rest = model.clone();
    rest.segments.retain(|segment| !hop(segment));
    !rest.segments.is_empty() && absent_reads_bounded(&rest, context)
}

/// `gh api repos/o/r/contents/a.json --jq .content > /tmp/a.b64 && base64 -D -i
/// /tmp/a.b64`: a fetch whose saved output later peers read back. Neither
/// `gh api` nor `curl` changes directory, renames a file or creates a link, so
/// a temporary file that is absent now is still absent when a later peer opens
/// it, or is the regular file a redirect created. Only the first step may
/// fetch, and each step still needs its own proof. `base64` may decode the
/// saved file here, held to `base64_reads.rs`, which never admits its
/// output-file option; it stays out of [`CHAIN_PEERS`], so a decode is never
/// a peer of a chain that writes a workspace file.
fn fetch_then_read(model: &CanonicalCommandV1) -> bool {
    let fetches = |segment: &crate::CommandSegmentV1| match segment.executable.as_deref() {
        Some("curl") => true,
        Some("gh") => segment
            .arguments
            .first()
            .is_some_and(|value| value == "api"),
        _ => false,
    };
    model.segments.len() > 1
        && plain_chain(model, &["base64", "curl", "gh"])
        && fetches(&model.segments[0])
        && model.segments[1..]
            .iter()
            .all(|segment| !matches!(segment.executable.as_deref(), Some("curl" | "gh")))
}

/// `cp` shares a chain in two shapes, both only beside plain peers: a staged
/// temporary file copied to a relative workspace path, or a readable file
/// copied into a chain-local temporary file that later peers print or compare.
/// Reading such a copy discloses nothing a read of the source would not, and
/// `safe_copy_arguments` still holds the source to the ordinary read proof.
/// The destination still passes every check a single `cp` gets. A third
/// shape, a copy into a directory an earlier `mkdir` creates, is described in
/// `chain_directory_copies.rs`.
pub(super) fn copy_segments_allowed(
    model: &CanonicalCommandV1,
    segment: &crate::CommandSegmentV1,
    context: super::PathContext<'_>,
) -> bool {
    if model.segments.len() == 1 || directory_copies::copies_beside_mkdir(model, segment, context) {
        return true;
    }
    let (source, destination) = match segment.arguments.as_slice() {
        [source, destination] => (source, destination),
        [separator, source, destination] if separator == "--" => (source, destination),
        _ => return false,
    };
    let into_workspace = !destination.starts_with(['/', '\\', '~', '-'])
        && !destination.split(['/', '\\']).any(|part| part == "..")
        && temporary_file_target(source, context.home_dir, context.cwd);
    let into_temporary = !source.starts_with('-')
        && temporary_file_target(destination, context.home_dir, context.cwd);
    peers_only(model) && (into_workspace || into_temporary)
}

/// The scratch directories that `mkdir` segments of a chain of plain peers
/// create, spelled as the command spells them. Each is a new child of a
/// private temporary directory that passes the same screens as a new
/// temporary file, so `cp` may place files directly inside it although its
/// parent does not exist when the hook runs. `mkdir` makes real directories
/// only, and the chain has no segment that links, renames or changes
/// directory, so the proven parent is the one the copy lands in.
pub(super) fn created_scratch_directories(
    model: &CanonicalCommandV1,
    context: super::PathContext<'_>,
) -> Vec<PathBuf> {
    if model.segments.len() < 2 || !plain_chain(model, &["mkdir"]) {
        return Vec::new();
    }
    model
        .segments
        .iter()
        .filter(|segment| segment.executable.as_deref() == Some("mkdir"))
        .flat_map(|segment| segment.arguments.iter())
        .filter(|argument| !argument.starts_with('-'))
        .filter(|argument| absent_temporary_read_target(argument, context.home_dir, context.cwd))
        .filter(|argument| private_scratch_parent(argument, context.home_dir))
        .map(PathBuf::from)
        .collect()
}

/// The parent of a directory the chain creates is an existing directory the
/// user owns that no one else can write, and not the shared `/tmp` or
/// `/var/tmp` root. Another user could create the same name in a shared root
/// before the chain runs, and `mkdir -p` would accept it silently, so a copy
/// into it could follow a link the other user planted.
#[cfg(unix)]
fn private_scratch_parent(argument: &str, home_dir: Option<&str>) -> bool {
    use std::os::unix::fs::MetadataExt;

    let Some(owner) = home_dir
        .and_then(|home| std::fs::metadata(home).ok())
        .map(|metadata| metadata.uid())
    else {
        return false;
    };
    let Some(parent) = Path::new(argument)
        .parent()
        .and_then(|parent| std::fs::canonicalize(parent).ok())
    else {
        return false;
    };
    let shared = ["/tmp", "/var/tmp"]
        .iter()
        .filter_map(|root| std::fs::canonicalize(root).ok())
        .any(|root| root == parent);
    !shared
        && parent.metadata().is_ok_and(|metadata| {
            metadata.is_dir() && metadata.uid() == owner && metadata.mode() & 0o022 == 0
        })
}

#[cfg(not(unix))]
fn private_scratch_parent(_argument: &str, _home_dir: Option<&str>) -> bool {
    false
}

#[cfg(all(test, windows))]
#[path = "chain_temporary_windows_tests.rs"]
mod windows_tests;

#[cfg(test)]
#[path = "chain_temporary_sed_tests.rs"]
mod sed_tests;

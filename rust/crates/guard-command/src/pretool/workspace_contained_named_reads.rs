//! Files outside the workspace that a plain reader names.
//!
//! `cat /tmp/build.log` or `grep -n error /home/me/notes/run.txt` reads one
//! file the command spells out. The sandbox may read exactly that file,
//! read-only, so the command runs contained instead of being reviewed for
//! naming a path outside the workspace.
//!
//! The grant is narrow. Only the programs in [`READERS`] get it, and only in a
//! form the read proof accepts for a file inside a workspace, so a flag or a
//! `jq` filter the proof refuses there gets no grant here. The operand must be an
//! absolute path, spelled as the file really is, to one regular file the user
//! owns, with one name, under the account home or a temporary directory. It
//! passes the prompt-read screens (no hidden component, not Guard's home, no
//! credential name, nothing in the box's secret class) and its content must
//! be bounded text that holds no credential.
//!
//! `~/`, `$HOME/` and `${HOME}/` are read as the account home. In the box they
//! expand to a private home, so the launcher links each granted file there
//! under the same relative path.

use crate::{CanonicalCommandV1, CommandSegmentV1};
use std::borrow::Cow;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Programs that only read the files they are handed. `sort -o`, `uniq`'s
/// second operand and `find -delete` write, so none of those programs is here.
/// `sed` is, but [`granted`] takes it only beside steps that write nothing.
const READERS: &[&str] = &[
    "cat",
    "cmp",
    "cut",
    "diff",
    "egrep",
    "fgrep",
    "grep",
    "head",
    "jq",
    "md5",
    "md5sum",
    "nl",
    "rg",
    "sed",
    "sha1sum",
    "sha256sum",
    "shasum",
    "stat",
    "tail",
    "wc",
];

/// The most files one command is granted.
pub(super) const MAX_FILES: usize = 8;
/// The most bytes of one file, all of them screened for a credential.
const MAX_BYTES: u64 = 512 * 1024;

/// The canonical file the sandbox may read for `operand` of `program`, or
/// `None`. A file inside the workspace is already readable and gets `None`.
fn grantable(program: &str, operand: &str, workspace: &Path) -> Option<PathBuf> {
    if !READERS.contains(&program)
        || operand.contains(['$', '~', '`', '*', '?', '[', '{', '\\', '\n'])
    {
        return None;
    }
    let written = Path::new(operand);
    if !written.is_absolute() {
        return None;
    }
    let home = crate::workspace_roots::host_home_directory();
    let guard_home = crate::browser_guard_origin::current_guard_home();
    let canonical = crate::contained_prompt_reads::admissible(
        written,
        workspace,
        home.as_deref(),
        guard_home.as_deref(),
    )?;
    // No link anywhere on the way: a swapped link would move the grant.
    if canonical != written && canonical != behind_root_alias(written) {
        return None;
    }
    if !under_home_or_temp(&canonical, home.as_deref()) {
        return None;
    }
    plain_text_of_one_name(&canonical).then_some(canonical)
}

/// Whether the file at `canonical` is this user's, has one name, and is
/// bounded text that holds no credential.
pub(super) fn plain_text_of_one_name(canonical: &Path) -> bool {
    let Ok(metadata) = std::fs::symlink_metadata(canonical) else {
        return false;
    };
    // A second name for the file could be a credential's own.
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.uid() != nix::unistd::geteuid().as_raw()
        || metadata.len() > MAX_BYTES
    {
        return false;
    }
    guard_secure_fs::read_bounded(canonical, MAX_BYTES as usize)
        .ok()
        .and_then(|read| String::from_utf8(read.bytes.to_vec()).ok())
        .is_some_and(|text| {
            !holds_key_header(&text) && !super::super::literal_secrets::holds_literal_secret(&text)
        })
}

/// Whether any line opens a private key, however little of the key follows.
fn holds_key_header(text: &str) -> bool {
    text.lines()
        .any(|line| line.contains("-----BEGIN ") && line.contains("PRIVATE KEY"))
}

/// `segment` with each home-relative operand that earns a grant written as
/// the file it names, so the reach check reads what the shell will open.
/// `full_command` is the whole command: once it assigns or unsets `HOME`, no
/// home path in it means the account home.
pub(super) fn respelled<'a>(
    segment: Cow<'a, CommandSegmentV1>,
    program: &str,
    workspace: &Path,
    full_command: &str,
) -> Cow<'a, CommandSegmentV1> {
    // `stat` would report the launcher's link rather than the file.
    if program == "stat" || rebinds_home(full_command) {
        return segment;
    }
    let Some(home) = crate::workspace_roots::host_home_directory() else {
        return segment;
    };
    let mut spelled = segment;
    for index in 0..spelled.arguments.len() {
        let written = spelled.arguments[index].clone();
        let Some(rest) = ["~/", "$HOME/", "${HOME}/"]
            .iter()
            .find_map(|prefix| written.strip_prefix(prefix))
        else {
            continue;
        };
        let target = home.join(rest);
        let Some(target) = target.to_str() else {
            continue;
        };
        // Only a file spelled as it is, so the link stands where the shell looks.
        if grantable(program, target, workspace).is_some_and(|found| found == Path::new(target))
            && !target.contains([' ', '\t', '\'', '"'])
        {
            let segment = spelled.to_mut();
            segment.text = segment.text.replace(&written, target);
            segment.arguments[index] = target.to_owned();
        }
    }
    spelled
}

/// Whether `command` names `HOME` other than by expanding it.
fn rebinds_home(command: &str) -> bool {
    command
        .match_indices("HOME")
        .any(|(at, _)| !(command[..at].ends_with('$') || command[..at].ends_with("${")))
}

/// The operands of `segment` the sandbox may read, each as written beside the
/// file it names. All or nothing comes from the read proof: it judges the
/// segment as if the files stood in the working directory, so whatever it
/// refuses there (`tail -F`, a `jq` filter that reads the environment,
/// `rg --pre`) is refused here too.
pub(super) fn granted(
    model: &CanonicalCommandV1,
    segment: &CommandSegmentV1,
    program: &str,
    workspace: &Path,
) -> Vec<(String, PathBuf)> {
    // The read proof also admits an edit in place of a workspace file, and it
    // reads this segment alone: in `sed -n 1p LOG | sed 's/a/b/w OUT'` the
    // later step names a file to write that no reach check sees.
    if program == "sed" && !model.segments.iter().all(script_writes_nothing) {
        return Vec::new();
    }
    let found: Vec<(String, PathBuf)> = segment
        .arguments
        .iter()
        .filter_map(|argument| {
            let value = match argument.split_once('=') {
                Some((option, value)) if option.starts_with('-') => value,
                _ => argument,
            };
            grantable(program, value, workspace).map(|path| (value.to_owned(), path))
        })
        .collect();
    if found.is_empty() || !read_proof_accepts(model, segment, &found) {
        return Vec::new();
    }
    found
}

/// Whether `segment` is not a `sed` or an `awk` whose script could write a
/// file or start a program. Their scripts name such a file inside one word.
fn script_writes_nothing(segment: &CommandSegmentV1) -> bool {
    let program = segment.executable.as_deref().unwrap_or_default();
    match program.rsplit('/').next().unwrap_or_default() {
        "sed" | "gsed" => crate::pretool::safe_reads::sed_writes_nothing(&segment.arguments),
        "awk" | "gawk" | "mawk" | "nawk" => {
            crate::pretool::awk_reads::prints_only(&segment.arguments)
        }
        _ => true,
    }
}

fn read_proof_accepts(
    model: &CanonicalCommandV1,
    segment: &CommandSegmentV1,
    found: &[(String, PathBuf)],
) -> bool {
    let Some(directory) = found[0].1.parent().and_then(Path::to_str) else {
        return false;
    };
    let mut local = segment.clone();
    for (written, path) in found {
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            return false;
        };
        local.text = local.text.replace(written.as_str(), name);
        for argument in &mut local.arguments {
            *argument = argument.replace(written.as_str(), name);
        }
    }
    // Alone, so no other step counts as one that could plant the file.
    let mut alone = model.clone();
    alone.segments = vec![local.clone()];
    let home = crate::workspace_roots::host_home_directory();
    let context = crate::pretool::PathContext {
        home_dir: home.as_deref().and_then(Path::to_str),
        cwd: Some(directory),
        ..crate::pretool::PathContext::default()
    };
    crate::pretool::segment_proof::exact_safe_segment_with_context(&alone, &local, false, context)
}

/// `path` with the root links macOS keeps (`/tmp`, `/var`) resolved.
pub(super) fn behind_root_alias(path: &Path) -> PathBuf {
    if cfg!(target_os = "macos") {
        for alias in ["/tmp", "/var"] {
            if let Ok(rest) = path.strip_prefix(alias) {
                return Path::new("/private")
                    .join(alias.trim_start_matches('/'))
                    .join(rest);
            }
        }
    }
    path.to_path_buf()
}

/// Whether `path` lies under the account home, outside the macOS `Library`
/// folder that holds application data, or under a temporary directory.
fn under_home_or_temp(path: &Path, home: Option<&Path>) -> bool {
    let temporary = [
        "/tmp",
        "/private/tmp",
        "/var/folders",
        "/private/var/folders",
    ]
    .iter()
    .any(|root| path.starts_with(root));
    temporary
        || home
            .is_some_and(|home| path.starts_with(home) && !path.starts_with(home.join("Library")))
}

#[cfg(all(test, unix))]
#[path = "workspace_contained_named_reads_tests.rs"]
mod tests;

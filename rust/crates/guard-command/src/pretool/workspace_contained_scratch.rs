//! A temporary folder the sandbox may read because the command moves into it.
//!
//! `cd <temp> && python3 s.py` is ordinary agent work, and the box starts with
//! no view of the temporary directory (Linux mounts a fresh one, macOS denies
//! by default). A `cd` whose target the box cannot see must not enter it, so
//! the one folder the command moves into is granted read-only when it passes
//! every check here, and any other such `cd` keeps the command's decision.
//! The folder holds nothing another user can write, no link out of itself and
//! no second name of a file, and the box masks its credential files as in any
//! other read root. Nothing in it is writable, so the command and the script
//! it runs from there are admitted only when they are read to write nothing.

use std::path::{Component, Path, PathBuf};

use crate::contained_box_view as view;
use crate::pretool::PathContext;
use crate::{CanonicalCommandV1, CommandSegmentV1};

/// The most entries a granted folder holds, and how deep they go.
const MAX_ENTRIES: usize = 2_000;
const MAX_DEPTH: usize = 8;
/// A `cd` the box would not be able to follow, or a command in a granted
/// folder that is not read to leave it unchanged.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Unseen;

/// Where the walk over a command's segments stands.
struct Walk<'a> {
    workspace: &'a Path,
    home: Option<&'a Path>,
    text: &'a str,
    cwd: PathBuf,
    scratch: Option<PathBuf>,
    sibling: Option<PathBuf>,
    /// A move this walk cannot follow, after which `cwd` may be wrong.
    lost: bool,
}

/// Whether `text` names a command that changes the folder.
fn moves(text: &str) -> bool {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || "_-".contains(c)))
        .any(|word| matches!(word, "cd" | "pushd" | "popd"))
}

/// The folder `text` moves into that the box must be given, `None` when it
/// needs none, or [`Unseen`] when a `cd` leads where the box cannot go.
pub(crate) fn entered(
    model: &CanonicalCommandV1,
    text: &str,
    workspace: &Path,
    home: Option<&Path>,
) -> Result<Option<PathBuf>, Unseen> {
    let (walk, places, reread) = walked(model, text, workspace, home)?;
    let model = reread.as_ref().unwrap_or(model);
    let Some(root) = walk.scratch else {
        return Ok(None);
    };
    // The script a later segment names cannot be told from the folder.
    if walk.lost {
        return Err(Unseen);
    }
    let bounded = model.confidence == "exact"
        && !text.contains(['$', '`', '~'])
        && !text.contains("<<")
        && !reads::redirects_elsewhere(text, workspace)
        && !super::credential_names::names_credential_path(model, &root)
        && model
            .segments
            .iter()
            .zip(&places)
            .all(|(segment, cwd)| reads::only(segment, cwd, &root, workspace));
    bounded.then_some(Some(root)).ok_or(Unseen)
}

/// The walk over the folder changes in `text`, the folder each segment runs
/// in, and the command as read again when its redirects left it unread.
fn walked<'a>(
    model: &CanonicalCommandV1,
    text: &'a str,
    workspace: &'a Path,
    home: Option<&'a Path>,
) -> Result<(Walk<'a>, Vec<PathBuf>, Option<CanonicalCommandV1>), Unseen> {
    let mut walk = Walk {
        workspace,
        home,
        text,
        cwd: workspace.to_path_buf(),
        scratch: None,
        sibling: None,
        lost: false,
    };
    // A redirect leaves the command unread as written, with no `cd` in it to
    // follow. It is read again without its output redirects, whose targets
    // are checked on the text below.
    // A target that runs something is not blanked: what it runs would be lost.
    let runs = text.contains('`') || text.contains("$(") || text.contains(">(");
    let reread = (model.confidence != "exact" && !runs)
        .then(|| parsed(&crate::native_command_controls::without_output_redirections(text)))
        .flatten()
        .filter(|reread| reread.confidence == "exact");
    let model = reread.as_ref().unwrap_or(model);
    // Still unread: a move cannot be followed, so no folder it enters could be
    // granted. The command is held rather than boxed without that grant.
    if (model.confidence != "exact" || model.segments.is_empty()) && moves(text) {
        return Err(Unseen);
    }
    let mut places = Vec::with_capacity(model.segments.len());
    for (index, segment) in model.segments.iter().enumerate() {
        walk.step(segment, index, 0)?;
        places.push(walk.cwd.clone());
    }
    Ok((walk, places, reread))
}

/// Whether the folder the command moves into holds Guard's own state.
pub(super) fn over_guard_home(
    model: &CanonicalCommandV1,
    workspace: &Path,
    context: PathContext<'_>,
) -> bool {
    let home = context.home_dir.map(Path::new);
    entered(model, &model.normalized_text, workspace, home)
        .ok()
        .flatten()
        .is_some_and(|root| !clear_of(&root, context.guard_home.map(Path::new)))
}

/// Whether the box's plan can follow every folder change in `text`. This
/// judges the folders alone: what runs in one is still decided at the launch.
pub(crate) fn followable(text: &str, workspace: &Path, home: &Path) -> bool {
    parsed(text).is_some_and(|model| {
        walked(&model, text, workspace, Some(home))
            .is_ok_and(|(walk, ..)| walk.scratch.is_none() || !walk.lost)
    })
}

/// [`entered`] for a command not yet parsed.
pub(crate) fn root(text: &str, workspace: &Path, home: Option<&Path>) -> Option<PathBuf> {
    let model = parsed(text)?;
    entered(&model, text, workspace, home).ok().flatten()
}

fn parsed(text: &str) -> Option<CanonicalCommandV1> {
    crate::parse_command(&crate::CommandModelRequestV1 {
        command: text.to_owned(),
        dialect: "posix".into(),
        transport: "shell_string".into(),
        extraction_provenance: "pre-tool-generic".into(),
    })
    .ok()
}

impl Walk<'_> {
    fn step(&mut self, segment: &CommandSegmentV1, index: usize, depth: u8) -> Result<(), Unseen> {
        let words: Vec<&str> = segment
            .executable
            .iter()
            .chain(&segment.arguments)
            .map(String::as_str)
            .skip_while(|word| matches!(*word, "builtin" | "command" | "time" | "--" | "-p"))
            .collect();
        let Some((program, arguments)) = words.split_first() else {
            return Ok(());
        };
        let program = program.trim_start_matches(['(', '{']);
        // `popd`, `cd -` and a rotation of the directory stack go back to a
        // folder this walk does not keep.
        let bare: Vec<&str> = arguments
            .iter()
            .map(|word| word.trim_end_matches([')', '}']))
            .collect();
        let program = program
            .trim_start_matches('\\')
            .trim_end_matches([')', '}']);
        let rotates = |word: &&str| {
            word.strip_prefix(['+', '-'])
                .is_some_and(|rest| rest.bytes().all(|byte| byte.is_ascii_digit()))
        };
        if program == "popd"
            || (matches!(program, "dirs" | "pushd") && bare.iter().any(rotates))
            || (program == "cd" && bare.contains(&"-"))
            || (program == "pushd" && bare.iter().all(|word| word.starts_with('-')))
        {
            self.lost = true;
            return Ok(());
        }
        if matches!(program, "cd" | "pushd") {
            let target = arguments
                .iter()
                .find(|word| !matches!(**word, "--" | "-L" | "-P"))
                .map(|word| word.trim_end_matches([')', '}']));
            return self.change(target.ok_or(Unseen)?, index);
        }
        // A shell's own command string moves that shell.
        let shell = matches!(
            super::super::executable_basename(program),
            "sh" | "bash" | "dash" | "zsh" | "eval"
        );
        if shell && depth < 2 {
            let moves = |word: &&&str| ["cd ", "pushd", "popd"].iter().any(|m| word.contains(m));
            for inner in arguments.iter().filter(moves) {
                let model = parsed(inner).ok_or(Unseen)?;
                let outer = self.cwd.clone();
                for segment in &model.segments {
                    self.step(segment, index.max(1), depth + 1)?;
                }
                self.cwd = outer;
            }
        }
        Ok(())
    }

    fn change(&mut self, target: &str, index: usize) -> Result<(), Unseen> {
        if target == "-" || target.contains(['$', '`', '*', '?', '[']) {
            // The run's own temporary directory and repository root are in
            // the box. Anything else is followed only when the command names
            // no directory outside the workspace it could stand for.
            let inside = [
                "$(mktemp -d",
                "$(git rev-parse --show-toplevel",
                "$TMPDIR",
                "${TMPDIR",
                "$PWD",
            ]
            .iter()
            .any(|prefix| target.starts_with(prefix));
            return (inside || !self.names_an_outside_directory())
                .then_some(())
                .ok_or(Unseen);
        }
        let spelled = match (target.strip_prefix('~'), self.home) {
            (Some(rest), Some(home)) if rest.is_empty() || rest.starts_with('/') => {
                home.join(rest.trim_start_matches('/'))
            }
            (Some(_), _) => return Err(Unseen),
            (None, _) => self.cwd.join(target),
        };
        // Windows answers in its long form, which no other folder here is in.
        let path = std::fs::canonicalize(&spelled)
            .map(crate::runtime_read_paths::strip_verbatim_prefix)
            .unwrap_or_else(|_| lexical(&spelled));
        let within =
            |root: &Option<PathBuf>| root.as_deref().is_some_and(|root| path.starts_with(root));
        let known =
            path.starts_with(self.workspace) || within(&self.scratch) || within(&self.sibling);
        if !known {
            let others = view::another_sessions(&path);
            if index == 0 && !others && sibling_repository(&path, self.home) {
                // The sink roots the box in the repository a leading `cd` enters.
                self.sibling = Some(path.clone());
            } else if view::sees(&path, self.workspace, self.home) {
            } else if !others
                && self.scratch.is_none()
                && admissible(&path, self.workspace, self.home)
            {
                self.scratch = Some(path.clone());
            } else {
                return Err(Unseen);
            }
        }
        self.cwd = path;
        Ok(())
    }

    fn names_an_outside_directory(&self) -> bool {
        self.text
            .split(|c: char| c.is_whitespace() || "\"'=;&|()<>`".contains(c))
            .filter(|word| word.starts_with(['/', '~']) || word.starts_with(".."))
            .any(|word| {
                let path = match (word.strip_prefix("~"), self.home) {
                    (Some(rest), Some(home)) => home.join(rest.trim_start_matches('/')),
                    _ => self.workspace.join(word),
                };
                std::fs::canonicalize(path).is_ok_and(|path| {
                    path.is_dir()
                        && !path.starts_with(self.workspace)
                        && !view::sees(&path, self.workspace, self.home)
                })
            })
    }
}

/// `path` with its `.` and `..` steps spent, for a folder not made yet.
fn lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

/// Whether `path` lies in another repository a workspace could be rooted in.
/// One in a temporary directory must be this user's and closed to others.
fn sibling_repository(path: &Path, home: Option<&Path>) -> bool {
    let temporary = temporary_roots();
    let shared = temporary.iter().any(|root| path.starts_with(root));
    path.ancestors()
        .take_while(|directory| !temporary.iter().any(|root| directory == root))
        .any(|directory| directory.join(".git").exists())
        && (!shared || std::fs::symlink_metadata(path).is_ok_and(|metadata| owned(&metadata)))
        && rootable(path, home)
}

/// The system temporary directories, resolved. `TMPDIR` is not trusted: a
/// caller could point it at the home folder.
fn temporary_roots() -> Vec<PathBuf> {
    ["/tmp", "/var/tmp", "/var/folders"]
        .into_iter()
        .filter_map(|root| std::fs::canonicalize(root).ok())
        .collect()
}

/// Whether `root`, spelled canonically, is a temporary folder the box may be
/// given to read.
fn admissible(root: &Path, workspace: &Path, home: Option<&Path>) -> bool {
    let Some(temporary) = temporary_roots()
        .into_iter()
        .find(|temporary| root.starts_with(temporary) && root != temporary)
    else {
        return false;
    };
    let Ok(below) = root.strip_prefix(&temporary) else {
        return false;
    };
    // The macOS per-user temporary directory is three steps down.
    let shared = if temporary.ends_with("folders") { 2 } else { 0 };
    let home = home.map(|home| std::fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf()));
    let named = below.components().all(|component| {
        component
            .as_os_str()
            .to_str()
            .is_some_and(|name| !name.starts_with('.') && !name.starts_with("hol-guard"))
    });
    let Some(text) = root.to_str() else {
        return false;
    };
    if below.components().count() < if shared == 0 { 1 } else { 4 }
        || !named
        || std::fs::canonicalize(root).ok().as_deref() != Some(root)
        || workspace.starts_with(root)
        || root.starts_with(workspace)
        || home
            .as_deref()
            .is_some_and(|home| home.starts_with(root) || root.starts_with(home))
        || crate::secret_path_probe::is_request_secret_path(text, None, None)
        || crate::credential_patterns::withholds(text)
    {
        return false;
    }
    own_steps(root) && root.is_dir() && holds_only_own_files(root)
}

/// `path` with the root links macOS keeps (`/tmp`, `/var`) resolved.
pub(in crate::pretool) fn behind_root_alias(path: &Path) -> PathBuf {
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

/// Whether `path`, spelled canonically, lies below a temporary directory.
pub(in crate::pretool) fn in_temporary(path: &Path) -> bool {
    temporary_roots()
        .iter()
        .any(|root| path.starts_with(root) && path != root)
}

/// Whether every folder from the temporary directory down to `folder` is this
/// user's and closed to others' writes. The two levels macOS makes for every
/// account above a user's own temporary folder are passed over, but never
/// `folder` itself, which may be another account's.
pub(in crate::pretool) fn own_steps(folder: &Path) -> bool {
    let Some(temporary) = temporary_roots()
        .into_iter()
        .find(|temporary| folder.starts_with(temporary))
    else {
        return false;
    };
    let shared = if temporary.ends_with("folders") { 2 } else { 0 };
    let steps = folder.components().count() - temporary.components().count();
    folder
        .ancestors()
        .take(steps.saturating_sub(shared).max(steps.min(1)))
        .all(|step| std::fs::symlink_metadata(step).is_ok_and(|metadata| owned(&metadata)))
}

/// Whether the backends may grant `root`: [`admissible`], and Guard's own
/// state is nowhere in it.
pub(crate) fn granted(
    root: &Path,
    workspace: &Path,
    home: Option<&Path>,
    guard_home: Option<&Path>,
) -> bool {
    admissible(root, workspace, home) && clear_of(root, guard_home)
}

/// Whether the Guard home is neither inside `root` nor above it.
fn clear_of(root: &Path, guard_home: Option<&Path>) -> bool {
    guard_home
        .and_then(|home| std::fs::canonicalize(home).ok())
        .is_none_or(|home| !home.starts_with(root) && !root.starts_with(&home))
}

/// Every entry is this user's and closed to others' writes, every link stays
/// inside and every file has one name.
pub(super) fn holds_only_own_files(root: &Path) -> bool {
    let mut pending = vec![(root.to_path_buf(), 0usize)];
    let mut seen = 0usize;
    while let Some((directory, depth)) = pending.pop() {
        let Ok(listing) = std::fs::read_dir(&directory) else {
            return false;
        };
        for entry in listing {
            seen += 1;
            let Ok(path) = entry.map(|entry| entry.path()) else {
                return false;
            };
            let Ok(metadata) = std::fs::symlink_metadata(&path) else {
                return false;
            };
            let kind = metadata.file_type();
            let fine = if kind.is_symlink() {
                std::fs::canonicalize(&path).is_ok_and(|target| target.starts_with(root))
            } else if kind.is_dir() {
                pending.push((path, depth + 1));
                depth < MAX_DEPTH && owned(&metadata)
            } else {
                kind.is_file() && owned(&metadata) && single_name(&metadata)
            };
            if !fine || seen > MAX_ENTRIES {
                return false;
            }
        }
    }
    true
}

/// Whether the sandbox may be rooted at `path`.
#[cfg(unix)]
fn rootable(path: &Path, home: Option<&Path>) -> bool {
    crate::workspace_roots::workspace_admissible(path, home).is_some()
}

#[cfg(not(unix))]
fn rootable(_path: &Path, _home: Option<&Path>) -> bool {
    false
}

#[cfg(unix)]
fn owned(metadata: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    metadata.uid() == nix::unistd::getuid().as_raw() && metadata.mode() & 0o022 == 0
}

#[cfg(not(unix))]
fn owned(_metadata: &std::fs::Metadata) -> bool {
    false
}

#[cfg(unix)]
fn single_name(metadata: &std::fs::Metadata) -> bool {
    std::os::unix::fs::MetadataExt::nlink(metadata) == 1
}

#[cfg(not(unix))]
fn single_name(_metadata: &std::fs::Metadata) -> bool {
    false
}

#[path = "workspace_contained_scratch_reads.rs"]
mod reads;

//! The execution sink's peel, decided once, in the grammar the classifier uses.
//!
//! The sink used to recover the core command, its directory and its output
//! handling by lexing the text a second time in Python. That copy carried its
//! own sibling-repository rule, which could not read a Windows owner SID, so
//! it peeled checkouts the classifier had refused and handed the sandbox a
//! core no receipt covered. The grammar lives in `sink_peel` now, beside the
//! classifier's own, and both read the same sibling-repository rule.
use super::nested_project::nested_project;
use super::{contained_wrapper, workspace_contained, PathContext};
use crate::{parse_command, CommandModelRequestV1};
use std::path::PathBuf;

/// The sink refused the shape and runs the command whole in its sandbox, as
/// the Python peel's `ValueError` did.
pub const CONTAINED_WRAPPER_PLAN_UNSUPPORTED: &str = "native_contained_wrapper_plan_unsupported";

/// The reason for a chain with trailing Git steps outside containment.
pub const CONTAINED_PUBLISH_REASON: &str = super::generic::contained_publish::REASON_TEXT;

/// The reason a `git worktree add <checkout> && cd <checkout> && <checks>`
/// chain carries when Guard creates the checkout outside the sandbox and then
/// runs the checks in it contained. A receipt naming it stays with the sink
/// that plans the same split.
pub const CONTAINED_WORKTREE_ADD_REASON: &str =
    super::generic::contained_publish::worktree::REASON_TEXT;

/// The reason a chain carries when it writes a script to the temporary folder
/// and then runs it. The sink writes the file outside the sandbox and judges
/// the rest again.
pub const CONTAINED_WRITTEN_SCRIPT_REASON: &str =
    super::generic::contained_publish::written::REASON_TEXT;

/// A chain that writes a script and then runs it, split the way the
/// classifier split it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainedWrittenScript {
    /// The write, run outside the sandbox.
    pub write: String,
    /// What follows it, judged again once the file exists.
    pub rest: String,
}

/// The parts of `command` when it writes a script and then runs it.
pub fn contained_written_script(command: &str) -> Option<ContainedWrittenScript> {
    let parts = super::generic::contained_publish::written::split(command)?;
    Some(ContainedWrittenScript {
        write: parts.write,
        rest: parts.rest,
    })
}

/// How the sink handles the core's output.
#[derive(Debug, Clone, PartialEq)]
pub struct ContainedOutput {
    /// `head`, `tail`, `pipe` or `all`.
    pub kind: &'static str,
    /// The line count a `head`/`tail` stage keeps; zero for the other kinds.
    pub count: u32,
    /// The core ended in `2>&1`, so the sink merges stderr into stdout.
    pub merge_stderr: bool,
    /// The label a trailing `; echo "label$?"` prints before the status.
    pub status_label: Option<String>,
    /// The status label was written `${PIPESTATUS[0]}`, so it asks for the
    /// core's own status instead of the one the shell would have last read.
    pub status_from_core: bool,
    /// The label a trailing report prints when the core succeeds, from
    /// `; echo <label>` or `&& echo <label>`.
    pub success_label: Option<String>,
    /// The label a trailing report prints when the core fails, from
    /// `; echo <label>` or `|| echo <label>`.
    pub failure_label: Option<String>,
    /// Each stage of a `pipe` chain, as its program followed by arguments.
    pub stages: Vec<Vec<String>>,
    /// The scratch log a trailing `> FILE` names, which the sink writes the
    /// captured output to instead of printing it.
    pub file: Option<PathBuf>,
}

/// A `git worktree add <checkout> && cd <checkout> && <checks>` chain, split
/// the way the classifier split it.
#[derive(Debug, Clone, PartialEq)]
pub struct ContainedWorktreeAdd {
    /// The `git worktree add`, run outside the sandbox.
    pub add: String,
    /// `cd <checkout> && <checks>`, judged again once the checkout exists.
    pub entered: String,
    /// The directory the `cd` enters, resolved from the workspace. `None`
    /// when the spelling names a home the request did not declare.
    pub checkout: Option<PathBuf>,
}

/// The core the sink runs, and where.
#[derive(Debug, Clone, PartialEq)]
pub struct ContainedWrapperCore {
    pub core: String,
    pub directory: PathBuf,
    pub output: Option<ContainedOutput>,
}

/// Everything the sink asks about one command.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ContainedWrapperPlan {
    /// The peel, or `None` when nothing is wrapped.
    pub plan: Option<ContainedWrapperCore>,
    /// Set when the shape is wrapped but unsupported.
    pub refusal: Option<&'static str>,
    /// The sibling repository an absolute script runs from, when no wrapper
    /// was peeled.
    pub anchored_sibling_root: Option<PathBuf>,
    /// The sibling repository holding the directory the caller asked about,
    /// independently of the command.
    pub project_root: Option<PathBuf>,
    /// The repository inside the workspace the command enters and stays in,
    /// when the workspace only holds projects. It roots the run as a sibling
    /// repository does.
    pub nested_project: Option<PathBuf>,
    /// For `git worktree add <checkout> && cd <checkout> && <checks>`, the
    /// add, the `cd <checkout> && <checks>` that follows it, and the checkout
    /// both of them name.
    pub worktree_add: Option<ContainedWorktreeAdd>,
}

/// Peel `command` the way the sink runs it.
///
/// `workspace` is the sandbox root; `cwd` the directory the command was issued
/// from. The environment proofs are set here because the sink peels only a
/// command the classifier already admitted under the real environment, and the
/// Python peel this replaces consulted no environment at all.
pub fn contained_wrapper_plan(
    command: &str,
    workspace: &str,
    cwd: Option<&str>,
    home_dir: Option<&str>,
    project_root_query: Option<&str>,
) -> ContainedWrapperPlan {
    // The same roots the sink's own peel reads, so the directory question and
    // the peel cannot answer differently about one run.
    let project_root = project_root_query.and_then(|directory| {
        let directory = std::path::Path::new(directory);
        contained_wrapper::project_root(
            directory,
            home_dir?,
            contained_wrapper::ProjectRoots::RepositoryOrPackage,
        )
        .or_else(|| entered_scratch(command, directory, home_dir?))
    });
    let worktree_add = super::generic::contained_publish::worktree::split(command).map(|parts| {
        let checkout = super::generic::contained_publish::worktree::resolved_checkout(
            &parts.destination,
            workspace,
            home_dir,
        );
        ContainedWorktreeAdd {
            add: parts.add,
            entered: parts.entered,
            checkout,
        }
    });
    ContainedWrapperPlan {
        project_root,
        nested_project: home_dir.and_then(|home| nested_project(command, workspace.as_ref(), home)),
        worktree_add,
        ..wrapper_plan(
            command,
            workspace,
            cwd,
            home_dir,
            SINK_PEELS_RELATIVE_INSIDE,
        )
    }
}

/// Only a host with no workspace sandbox peels an `&&`-joined relative `cd`
/// that stays inside the workspace; elsewhere the sandbox runs that text
/// whole. The resident answers for the host it runs on, which is the sink's.
const SINK_PEELS_RELATIVE_INSIDE: bool = cfg!(windows);

/// The peel alone, without the standalone directory question.
fn wrapper_plan(
    command: &str,
    workspace: &str,
    cwd: Option<&str>,
    home_dir: Option<&str>,
    peels_relative_inside: bool,
) -> ContainedWrapperPlan {
    match super::sink_peel::peel(command, workspace, cwd, home_dir, peels_relative_inside) {
        Ok(Some(core)) => ContainedWrapperPlan {
            plan: Some(core),
            ..ContainedWrapperPlan::default()
        },
        Ok(None) => ContainedWrapperPlan {
            anchored_sibling_root: anchored_root(command, workspace, cwd, home_dir)
                .or_else(|| led_root(command, workspace, home_dir)),
            ..ContainedWrapperPlan::default()
        },
        Err(_) => ContainedWrapperPlan {
            refusal: Some(CONTAINED_WRAPPER_PLAN_UNSUPPORTED),
            anchored_sibling_root: refused_root(command, workspace, cwd, home_dir)
                .or_else(|| led_root(command, workspace, home_dir)),
            ..ContainedWrapperPlan::default()
        },
    }
}

/// The sibling repository one plain command's absolute script or tool names,
/// which roots the sandbox there as a `cd <root> &&` prefix would.
fn anchored_root(
    command: &str,
    workspace: &str,
    cwd: Option<&str>,
    home_dir: Option<&str>,
) -> Option<PathBuf> {
    match sibling_route(command, workspace, cwd, home_dir)? {
        (root, None) => Some(root),
        (_, Some(_)) => None,
    }
}

/// The sibling repository that roots the sandbox for text the peel refused.
///
/// A refusal means the sink runs the whole text, `cd` included, rather than a
/// core it rebuilt, so the `cd <root> && …` list that `anchored_root` leaves
/// to the peel names that root here too. Without it the sandbox would start
/// at the session workspace while the classifier judged the list against the
/// sibling root, and every step after the `cd` would be denied there.
fn refused_root(
    command: &str,
    workspace: &str,
    cwd: Option<&str>,
    home_dir: Option<&str>,
) -> Option<PathBuf> {
    sibling_route(command, workspace, cwd, home_dir).map(|(root, _)| root)
}

/// The sibling repository a leading `cd <absolute directory>` enters, for text
/// neither the peel nor the classifier's list grammar reads: a heredoc, a
/// redirect, a loop. The sink runs such text whole, so it only needs the
/// folder to start in. Contained entry judges the same text from this folder.
fn led_root(command: &str, workspace: &str, home_dir: Option<&str>) -> Option<PathBuf> {
    // Only Unix hosts have a workspace sandbox to root.
    let home = home_dir.filter(|_| cfg!(unix))?;
    let target = std::fs::canonicalize(leading_cd_target(command, home)?).ok()?;
    if !target.is_dir()
        || (target.starts_with(std::fs::canonicalize(workspace).ok()?)
            && nested_project(command, workspace.as_ref(), home).is_none())
    {
        return None;
    }
    let root = contained_wrapper::sibling_project_root(&target, home)
        .or_else(|| entered_scratch(command, &target, home))?;
    let root = std::fs::canonicalize(root).ok()?;
    // Hidden folders below home hold the state of agents and tools.
    let below = root.strip_prefix(std::fs::canonicalize(home).ok()?);
    let hidden = below.is_ok_and(|below| {
        let mut parts = below.iter();
        parts.any(|part| part.as_encoded_bytes().starts_with(b"."))
    });
    (!hidden).then_some(root)
}

#[cfg(unix)]
use super::entered_scratch::entered_scratch;

/// Only Unix hosts have a workspace sandbox to root.
#[cfg(not(unix))]
fn entered_scratch(_command: &str, _folder: &std::path::Path, _home: &str) -> Option<PathBuf> {
    None
}

/// The directory `command` enters first, when it is spelled in full: an
/// absolute path or one below `~/`, before `&&`, `||`, `;` or a new line. The
/// word is plain characters, or a quoted one the shell reads as it is written
/// (`"app/[slug]"`, `'it is $5'`). A `cd` in a pipeline or in the background
/// moves no later command, and `..` after a link is not where the text says.
pub(crate) fn leading_cd_target(command: &str, home: &str) -> Option<PathBuf> {
    leading_cd(command, home)
        .map(|(target, _)| target)
        .filter(|target| target.is_absolute())
}

/// [`leading_cd_target`], for a path below the folder the command starts in
/// too, with the text from the operator after the `cd`.
pub(crate) fn leading_cd<'a>(command: &'a str, home: &str) -> Option<(PathBuf, &'a str)> {
    let blank = [' ', '\t'];
    let rest = command
        .trim_start_matches([' ', '\t', '\n'])
        .strip_prefix("cd")?
        .strip_prefix(blank)?
        .trim_start_matches(blank);
    // Letters of any script: the shell gives none of them a meaning.
    let plain = |c: char| c.is_alphanumeric() || "_./~@+-,".contains(c);
    let (word, after, quoted) = match rest.chars().next()? {
        quote @ ('"' | '\'') => {
            let (word, after) = rest[1..].split_once(quote)?;
            // Single quotes keep every character; double quotes all but these.
            let read = |c: char| c == '\n' || (quote == '"' && "$`\\!".contains(c));
            if word.chars().any(read) {
                return None;
            }
            (word, after, true)
        }
        _ => {
            let end = rest.find(|c| !plain(c)).unwrap_or(rest.len());
            (&rest[..end], &rest[end..], false)
        }
    };
    let next = after.trim_start_matches(blank);
    if !(next.starts_with("&&")
        || next.starts_with("||")
        || next.starts_with('\n')
        || (next.starts_with(';') && !next.starts_with(";;")))
    {
        return None;
    }
    let target = match word.strip_prefix("~/") {
        Some(below) if !quoted => PathBuf::from(home).join(below.trim_start_matches('/')),
        // An option, `cd -` or another user's home is no folder by name.
        _ if word.is_empty() || word.starts_with(['-', '~', '+']) => return None,
        _ => PathBuf::from(word),
    };
    (!target
        .components()
        .any(|part| part == std::path::Component::ParentDir))
    .then_some((target, next))
}

/// `sibling_run` read for `command`, as the classifier reads it.
fn sibling_route(
    command: &str,
    workspace: &str,
    cwd: Option<&str>,
    home_dir: Option<&str>,
) -> Option<(PathBuf, Option<crate::CanonicalCommandV1>)> {
    let model = parse_command(&CommandModelRequestV1 {
        command: command.to_owned(),
        dialect: "posix".into(),
        transport: "shell_string".into(),
        extraction_provenance: "pre-tool-generic".into(),
    })
    .ok()?;
    let context = PathContext {
        home_dir,
        cwd: cwd.or(Some(workspace)),
        cdpath_unset: true,
        shell_home_matches: true,
        ..PathContext::default()
    };
    workspace_contained::sibling::sibling_run(&model, context)
}

#[cfg(test)]
#[path = "contained_wrapper_plan_filter_tests.rs"]
mod filter_tests;
#[cfg(test)]
#[path = "contained_wrapper_plan_led_tests.rs"]
mod led_tests;
#[cfg(test)]
#[path = "contained_wrapper_plan_tests.rs"]
mod tests;

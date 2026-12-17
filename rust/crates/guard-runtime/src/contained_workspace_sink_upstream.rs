//! The upstream a box run could not record (GSB-T142, ADR 0024).
//!
//! The box never writes repository configuration, so git inside it cannot
//! record a branch's upstream: `push -u` pushes and then reports it,
//! `branch --set-upstream-to` fails, and `checkout -b --track` or
//! `switch -c --track` creates the branch and then fails. ADR 0024 gives
//! the host one closed write path for exactly these two keys,
//! `branch.<name>.remote` and `branch.<name>.merge`.
//!
//! After a run whose output carries git's own "unable to write upstream
//! branch configuration", the sink reads the command Guard reviewed (never
//! the run's output) for the upstream it asked for, and records it on the
//! host only when the command is that one git call and nothing else, the
//! branch exists, the remote is one already configured with git's default
//! fetch mapping, and a tracked start point is a plain remote-tracking
//! branch of that remote. A push records only an explicit refspec, to a
//! remote with no push mapping of its own. Anything else is left as git
//! reported it, with Guard's usual note. No other key is written.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use guard_command::command_model::parse_shell_command;

use super::process;

/// The line git prints when it could not record an upstream.
const REFUSED: &[u8] = b"unable to write upstream branch configuration";

const GIT_TIMEOUT: Duration = Duration::from_secs(10);

/// Whether the run's output says git could not record an upstream.
pub(super) fn refused(outputs: &[&[u8]]) -> bool {
    outputs.iter().any(|output| {
        output
            .windows(REFUSED.len())
            .any(|window| window == REFUSED)
    })
}

/// The local branch an upstream is for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Local {
    /// The branch `HEAD` names.
    Current,
    Named(String),
    /// The branch named after the remote branch, as `checkout --track` names it.
    FromStart,
}

/// One upstream the reviewed command asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Request {
    /// Track `start`, a `<remote>/<branch>` remote-tracking branch.
    Track { local: Local, start: String },
    /// `push -u <remote> <source>[:<target>]`.
    Push {
        remote: String,
        source: String,
        target: Option<String>,
    },
}

/// The upstream `command` asks for, when it is one plain `git` call. A
/// compound command asks for none: which of its calls ran, and on which
/// branch, is not known from its text.
pub(super) fn request(command: &str) -> Option<Request> {
    git_request(&plain_git(command)?)
}

/// The arguments of `command` when it is one plain `git` call: no other
/// command, no wrapper, no environment assignment and nothing embedded.
pub(super) fn plain_git(command: &str) -> Option<Vec<String>> {
    if command.trim().is_empty() {
        return None;
    }
    let model = parse_shell_command(
        command,
        None,
        None,
        "posix",
        "shell_string",
        "contained_upstream",
        false,
    );
    let [segment] = model.segments.as_slice() else {
        return None;
    };
    let program = segment.executable.as_deref().unwrap_or_default();
    let plain = model.confidence == "exact"
        && model.embedded_commands.is_empty()
        && segment.environment_names.is_empty()
        && segment.wrapper_chain.is_empty()
        && segment.execution_context.starts_with("top:");
    if !plain || program.rsplit('/').next() != Some("git") {
        return None;
    }
    Some(segment.arguments.clone())
}

fn git_request(arguments: &[String]) -> Option<Request> {
    let (verb, rest) = arguments.split_first()?;
    match verb.as_str() {
        "checkout" => switch_request(rest, &["-b", "-B"]),
        "switch" => switch_request(rest, &["-c", "-C", "--create", "--force-create"]),
        "branch" => branch_request(rest),
        "push" => push_request(rest),
        _ => None,
    }
}

fn switch_request(arguments: &[String], create: &[&str]) -> Option<Request> {
    let (mut name, mut track, mut start) = (None, false, None);
    let mut words = arguments.iter();
    while let Some(word) = words.next() {
        match word.as_str() {
            flag if create.contains(&flag) => name = Some(words.next()?.clone()),
            "-t" | "--track" | "--track=direct" => track = true,
            "-q" | "--quiet" => {}
            flag if flag.starts_with('-') => return None,
            operand if start.is_none() => start = Some(operand.to_owned()),
            _ => return None,
        }
    }
    let local = match name {
        Some(name) => Local::Named(name),
        None if track => Local::FromStart,
        None => return None,
    };
    Some(Request::Track {
        local,
        start: start?,
    })
}

fn branch_request(arguments: &[String]) -> Option<Request> {
    let (mut upstream, mut operands) = (None, Vec::new());
    let mut words = arguments.iter();
    while let Some(word) = words.next() {
        match word.as_str() {
            "-u" | "--set-upstream-to" => upstream = Some(words.next()?.clone()),
            "-t" | "--track" | "--track=direct" | "-q" | "--quiet" => {}
            flag => {
                if let Some(value) = flag.strip_prefix("--set-upstream-to=") {
                    upstream = Some(value.to_owned());
                } else if flag.starts_with('-') {
                    return None;
                } else {
                    operands.push(flag.to_owned());
                }
            }
        }
    }
    match (upstream, operands.as_slice()) {
        (Some(start), []) => Some(Request::Track {
            local: Local::Current,
            start,
        }),
        (Some(start), [name]) => Some(Request::Track {
            local: Local::Named(name.clone()),
            start,
        }),
        (None, [name, start]) => Some(Request::Track {
            local: Local::Named(name.clone()),
            start: start.clone(),
        }),
        _ => None,
    }
}

fn push_request(arguments: &[String]) -> Option<Request> {
    let (mut upstream, mut operands) = (false, Vec::new());
    for word in arguments {
        match word.as_str() {
            "-u" | "--set-upstream" => upstream = true,
            "-q"
            | "--quiet"
            | "-v"
            | "--verbose"
            | "-f"
            | "--force"
            | "--no-verify"
            | "--force-with-lease"
            | "--force-if-includes" => {}
            flag if flag.starts_with("--force-with-lease=") => {}
            flag if flag.starts_with('-') => return None,
            operand => operands.push(operand),
        }
    }
    if !upstream {
        return None;
    }
    // Without a refspec the target comes from push.default and push
    // mappings; only an explicit refspec says where the branch went.
    match operands.as_slice() {
        [remote, refspec] => {
            let refspec = refspec.strip_prefix('+').unwrap_or(refspec);
            let (source, target) = match refspec.split_once(':') {
                Some((source, target)) => (source, Some(target.to_owned())),
                None => (refspec, None),
            };
            if source.is_empty() {
                return None;
            }
            Some(Request::Push {
                remote: (*remote).to_owned(),
                source: source.to_owned(),
                target,
            })
        }
        _ => None,
    }
}

/// Git on the host, in the workspace: an exit code and standard output.
pub(super) trait Git {
    fn run(&self, arguments: &[&str]) -> Option<(i32, String)>;

    fn succeeds(&self, arguments: &[&str]) -> bool {
        matches!(self.run(arguments), Some((0, _)))
    }
}

/// An upstream to record: the branch, its remote and the ref it merges.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Upstream {
    pub(super) branch: String,
    pub(super) remote: String,
    pub(super) merge: String,
}

/// What `request` resolves to on the host, when every check passes.
pub(super) fn resolve(git: &dyn Git, request: &Request) -> Option<Upstream> {
    let remotes = git.run(&["remote"]).filter(|(code, _)| *code == 0)?.1;
    // A remote name is printed in the note, so one with a control
    // character is never resolved.
    let remotes: Vec<&str> = remotes
        .lines()
        .map(str::trim)
        .filter(|remote| !remote.chars().any(char::is_control))
        .collect();
    let (local, remote, remote_branch) = match request {
        Request::Track { local, start } => {
            let (remote, branch) = remotes
                .iter()
                .filter_map(|remote| {
                    let branch = start.strip_prefix(remote)?.strip_prefix('/')?;
                    Some((*remote, branch))
                })
                .max_by_key(|(remote, _)| remote.len())?;
            let tracking = format!("refs/remotes/{start}");
            if !valid_ref(git, &tracking)
                || !git.succeeds(&["show-ref", "--verify", "--quiet", &tracking])
                || git.succeeds(&["symbolic-ref", "--quiet", &tracking])
                || !default_fetch(git, remote)
            {
                return None;
            }
            let local = match local {
                Local::FromStart => Local::Named(branch.to_owned()),
                other => other.clone(),
            };
            (local, remote.to_owned(), branch.to_owned())
        }
        Request::Push {
            remote,
            source,
            target,
        } => {
            let push_key = format!("remote.{remote}.push");
            if !remotes.contains(&remote.as_str()) || !effective(git, &push_key)?.is_empty() {
                return None;
            }
            let local = match source.as_str() {
                "HEAD" => Local::Current,
                source => Local::Named(head_name(source)?.to_owned()),
            };
            let target = match (target.as_deref(), &local) {
                (Some(target), _) => head_name(target)?.to_owned(),
                (None, Local::Named(name)) => name.clone(),
                (None, _) => current(git)?,
            };
            (local, remote.clone(), target)
        }
    };
    let branch = match local {
        Local::Named(name) => name,
        _ => current(git)?,
    };
    let merge = format!("refs/heads/{remote_branch}");
    let local_ref = format!("refs/heads/{branch}");
    if !valid_ref(git, &merge)
        || !valid_ref(git, &local_ref)
        || !git.succeeds(&["show-ref", "--verify", "--quiet", &local_ref])
    {
        return None;
    }
    Some(Upstream {
        branch,
        remote,
        merge,
    })
}

/// Record `upstream`'s two keys in the repository's own configuration:
/// both or, restoring the first, neither. A key that already holds more
/// than one value is left alone.
pub(super) fn record(git: &dyn Git, upstream: &Upstream) -> bool {
    let remote_key = format!("branch.{}.remote", upstream.branch);
    let merge_key = format!("branch.{}.merge", upstream.branch);
    let (Some(before), Some(merges)) = (unshadowed(git, &remote_key), unshadowed(git, &merge_key))
    else {
        return false;
    };
    if before.len() > 1 || merges.len() > 1 {
        return false;
    }
    if !git.succeeds(&["config", "--local", &remote_key, &upstream.remote]) {
        return false;
    }
    if git.succeeds(&["config", "--local", &merge_key, &upstream.merge]) {
        return true;
    }
    match before.first() {
        Some(value) => git.succeeds(&["config", "--local", &remote_key, value]),
        None => git.succeeds(&["config", "--local", "--unset", &remote_key]),
    };
    false
}

/// The local values of `key`; `None` when git could not read them.
pub(super) fn values(git: &dyn Git, key: &str) -> Option<Vec<String>> {
    read(git, &["config", "--local", "--null", "--get-all", key])
}

/// The local values of `key` when they are also the values git acts on,
/// so a write to the repository's own file is the one git reads back;
/// `None` when a worktree's file or an include shadows them, or when git
/// could not read them.
pub(super) fn unshadowed(git: &dyn Git, key: &str) -> Option<Vec<String>> {
    let local = values(git, key)?;
    (effective(git, key)? == local).then_some(local)
}

/// The values of `key` git itself acts on, from the repository's own file,
/// a worktree's file and their includes; `None` when git could not read
/// them. The host's git reads no system or global configuration.
fn effective(git: &dyn Git, key: &str) -> Option<Vec<String>> {
    read(git, &["config", "--null", "--get-all", key])
}

/// Each value of a `--null` read whole, carriage returns and line breaks
/// included.
fn read(git: &dyn Git, arguments: &[&str]) -> Option<Vec<String>> {
    match git.run(arguments)? {
        (0, text) => Some(
            text.strip_suffix('\0')?
                .split('\0')
                .map(str::to_owned)
                .collect(),
        ),
        (1, _) => Some(Vec::new()),
        _ => None,
    }
}

/// Whether `remote` fetches with git's default mapping, the only one under
/// which `<remote>/<branch>` tracks the remote's `<branch>`.
fn default_fetch(git: &dyn Git, remote: &str) -> bool {
    effective(git, &format!("remote.{remote}.fetch"))
        == Some(vec![format!("+refs/heads/*:refs/remotes/{remote}/*")])
}

fn head_name(name: &str) -> Option<&str> {
    let name = name.strip_prefix("refs/heads/").unwrap_or(name);
    (!name.starts_with("refs/") && !name.is_empty()).then_some(name)
}

/// The branch `HEAD` is on, from its full ref: the short form can name a
/// different branch when a tag shares the name.
fn current(git: &dyn Git) -> Option<String> {
    let (code, name) = git.run(&["symbolic-ref", "--quiet", "HEAD"])?;
    let name = name.trim().strip_prefix("refs/heads/")?;
    (code == 0 && !name.is_empty()).then(|| name.to_owned())
}

fn valid_ref(git: &dyn Git, name: &str) -> bool {
    !name.contains("..") && git.succeeds(&["check-ref-format", name])
}

/// The host's trusted git, with no system or global configuration.
pub(super) struct HostGit<'a> {
    git: PathBuf,
    workspace: &'a Path,
    scratch: &'a Path,
}

impl<'a> HostGit<'a> {
    /// The trusted git for `workspace`, with `scratch` as its home.
    pub(super) fn new(workspace: &'a Path, scratch: &'a Path) -> Option<Self> {
        Some(Self {
            git: super::runner::trusted_git(workspace)?,
            workspace,
            scratch,
        })
    }
}

impl Git for HostGit<'_> {
    fn run(&self, arguments: &[&str]) -> Option<(i32, String)> {
        let mut command = vec![self.git.to_string_lossy().into_owned()];
        command.extend(arguments.iter().map(|word| (*word).to_owned()));
        let environment = BTreeMap::from([
            ("PATH".to_owned(), "/usr/bin:/bin".to_owned()),
            (
                "HOME".to_owned(),
                self.scratch.to_string_lossy().into_owned(),
            ),
            ("GIT_CONFIG_NOSYSTEM".to_owned(), "1".to_owned()),
            ("GIT_CONFIG_GLOBAL".to_owned(), "/dev/null".to_owned()),
            ("GIT_TERMINAL_PROMPT".to_owned(), "0".to_owned()),
        ]);
        let completed = process::run_captured(
            &command,
            &environment,
            self.workspace,
            self.scratch,
            GIT_TIMEOUT,
        )?;
        Some((
            completed.code,
            String::from_utf8_lossy(&completed.stdout).into_owned(),
        ))
    }
}

/// Record on the host the upstream `command` asked for and say so, or
/// print the denial note the run held back.
pub(super) fn record_refused(
    command: &str,
    workspace: &Path,
    scratch: &Path,
    output: &super::output::Shaping,
    held: Option<&str>,
) {
    let recorded = request(command).and_then(|request| {
        let git = HostGit::new(workspace, scratch)?;
        let upstream = resolve(&git, &request)?;
        record(&git, &upstream).then_some(upstream)
    });
    match (recorded, held) {
        (Some(upstream), _) => output.err(note(&upstream).as_bytes()),
        (None, Some(held)) => output.err(format!("\n[HOL Guard] {held}\n").as_bytes()),
        (None, None) => {}
    }
}

pub(super) fn note(upstream: &Upstream) -> String {
    format!(
        "\n[HOL Guard] Recorded the upstream of branch {} ({} {}) on the host, because the sandbox never writes repository configuration; git's error about it can be ignored.\n",
        upstream.branch, upstream.remote, upstream.merge
    )
}

#[cfg(test)]
#[path = "contained_workspace_sink_upstream_tests.rs"]
mod tests;

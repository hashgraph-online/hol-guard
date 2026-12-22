//! General workspace containment for confidently parsed local commands.
//!
//! A command no narrower profile claims runs inside the macOS workspace
//! sandbox (no network, no home, credentials denied, `.git` execution config
//! and agent/editor paths write-denied) instead of becoming a review prompt.
//! The sandbox, not this classifier, is the security boundary; this module only
//! refuses shapes whose effect the sandbox cannot bound.
use super::PathContext;
use crate::native_command_controls::CompiledNativeCommandControls;
use crate::CanonicalCommandV1;
use guard_contracts::{GuardExecutionEnvironmentV1, PreToolActionTypeV1, PreToolResultV1};
use serde_json::Value;
use std::path::Path;

#[cfg(unix)]
use crate::restricted_pytest::linux_workspace_sandbox_available;
#[cfg(unix)]
use crate::workspace_roots::workspace_admissible;

/// The workspace sandbox runs on macOS and Linux; Windows never admits a workspace.
#[cfg(not(unix))]
fn workspace_admissible(_cwd: &Path, _home: Option<&Path>) -> Option<std::path::PathBuf> {
    None
}
#[cfg(not(unix))]
fn linux_workspace_sandbox_available() -> bool {
    false
}

pub(crate) const REASON: &str = "native_workspace_containment_required";
/// A generic review left in place because the sandbox could not run the
/// program; the local CLI it launches can be set up on this device instead.
pub(crate) const OUTSIDE_ROOTS_REASON: &str =
    "native_workspace_containment_executable_outside_roots";
#[cfg(unix)]
pub(crate) const PROFILE: &str = "workspace-contained-v1";

#[path = "workspace_contained_cd.rs"]
mod cd;
#[path = "workspace_contained_chmod.rs"]
mod chmod;
#[path = "workspace_contained_climb_cd.rs"]
pub(in crate::pretool) mod climb_cd;
#[path = "workspace_contained_compiled.rs"]
mod compiled;
#[path = "workspace_contained_credential_names.rs"]
mod credential_names;
#[path = "workspace_contained_cwd.rs"]
mod cwd;
#[path = "workspace_contained_entry.rs"]
pub(crate) mod entry;
#[path = "workspace_contained_environment_reads.rs"]
pub(crate) mod environment_reads;
#[path = "workspace_contained_find_delete.rs"]
mod find_delete;
#[path = "workspace_contained_git.rs"]
mod git_metadata;
#[path = "workspace_contained_home_cd.rs"]
pub(super) mod home_cd;
#[path = "workspace_contained_home_exec.rs"]
pub(super) mod home_exec;
#[path = "workspace_git_keeps_work.rs"]
mod keeps_work;
#[path = "workspace_contained_kill.rs"]
pub(super) mod kill;
#[path = "workspace_contained_launch.rs"]
mod launch;
#[path = "workspace_contained_links.rs"]
pub(in crate::pretool) mod links;
#[path = "workspace_contained_login.rs"]
mod login;
#[path = "workspace_contained_lookups.rs"]
mod lookups;
#[cfg(unix)]
#[path = "workspace_contained_named_reads.rs"]
mod named_reads;
#[path = "workspace_contained_scratch.rs"]
pub(crate) mod scratch;
#[cfg(not(unix))]
mod named_reads {
    use crate::CommandSegmentV1;
    use std::borrow::Cow;
    use std::path::{Path, PathBuf};
    pub(super) const MAX_FILES: usize = 0;
    pub(super) fn granted(
        _: &crate::CanonicalCommandV1,
        _: &CommandSegmentV1,
        _: &str,
        _: &Path,
    ) -> Vec<(String, PathBuf)> {
        Vec::new()
    }
    pub(super) fn respelled<'a>(
        segment: Cow<'a, CommandSegmentV1>,
        _: &str,
        _: &Path,
        _: &str,
    ) -> Cow<'a, CommandSegmentV1> {
        segment
    }
}
#[path = "workspace_contained_package.rs"]
pub(super) mod package;
#[path = "workspace_contained_python.rs"]
mod python;
#[path = "workspace_contained_reach.rs"]
mod reach;
#[path = "workspace_git_remote_listing.rs"]
pub(super) mod remote_listing;
#[path = "workspace_contained_removal.rs"]
mod removal;
#[path = "workspace_contained_runner.rs"]
pub(super) mod runner;
#[path = "workspace_contained_script.rs"]
mod script;
#[path = "workspace_contained_script_data.rs"]
mod script_data;
pub(crate) use script::with_session_home;
pub(crate) use script_data::script_inputs;
#[path = "workspace_contained_search_widening.rs"]
mod search_widening;
#[path = "workspace_contained_sed.rs"]
mod sed;
#[path = "workspace_contained_sensitive.rs"]
pub(crate) mod sensitive;
#[path = "workspace_contained_settings.rs"]
mod settings;
#[path = "workspace_contained_sibling.rs"]
pub(super) mod sibling;
#[path = "workspace_contained_started.rs"]
mod started;
pub(super) use started::WRAPPERS;
#[path = "workspace_contained_status.rs"]
mod status;
#[path = "workspace_contained_vendored.rs"]
mod vendored;
#[path = "workspace_contained_windows_chain.rs"]
mod windows_chain_gate;
use windows_chain_gate::windows_chain;
#[cfg(test)]
#[path = "workspace_contained_windows_content_tests.rs"]
mod windows_content_tests;

pub(super) use keeps_work::{created_branch_name, keeping_arguments};
pub(in crate::pretool) use reach::first_stage_status;
pub(super) use reach::PRIVATE_TEMP_WITH_FALLBACK;
pub(super) use reach::{private_temp_expansions_only, rebinds_private_temp};
pub(super) use settings::{carry_settings, settings_carry_admits};

/// Clients whose only purpose is the network the sandbox withholds.
const NETWORK_CLIENTS: &[&str] = &[
    "curl", "wget", "nc", "ncat", "netcat", "socat", "ssh", "scp", "sftp", "ftp", "tftp", "telnet",
    "rsync", "nmap", "aria2c", "http", "https", "xh",
];

// Privilege and permission changes. This is an exclusion, not an allowlist.
const PRIVILEGE_DENY: &[&str] = &[
    "sudo",
    "doas",
    "su",
    "login",
    "chmod",
    "chown",
    "chgrp",
    "chflags",
    "xattr",
    "setfacl",
    "launchctl",
    "crontab",
    "at",
    "security",
    "osascript",
    "open",
    "defaults",
    "dscl",
    "spctl",
    "csrutil",
    "kill",
    "killall",
    "pkill",
];
// The sandbox cannot undo losing work, committed or not, so these stay at
// review. A note and a replacement ref are work the repository keeps and
// nothing else holds: the sandbox writes inside the same worktree, so
// containing a write to either would hide it rather than hold it back.
const UNRECOVERABLE_RULES: &[&str] = &[
    "command.git.hard-reset",
    "command.git.force-clean",
    "command.git.clean",
    "command.git.reset",
    "command.git.local-branch-delete",
    "command.git.stash",
    "command.git.checkout",
    "command.git.restore",
    "command.git.switch",
    "command.git.unsafe-read",
    "command.git.reflog",
    "command.git.tag",
    "command.git.notes",
    "command.git.replace",
];
// Remote changes: with no network, containing them only hides a consent prompt.
const REMOTE_RULES: &[&str] = &["command.git.force-push", "command.git.remote-branch-delete"];
const CONTAINABLE_RISKS: &[&str] = &["local_secret_read", "destructive_shell"];
const EXTENSION_REVIEW: &str = "native_command_extension_review";
/// What the sandbox executes for one authorized command.
pub(crate) struct Shape {
    /// Arguments for a trusted `git init`, run before the sandbox starts
    /// because `git init` always rewrites the write-denied `.git/config`.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub bootstrap: Option<Vec<String>>,
    /// Text run before `git init`, which runs only if it succeeds (`&&`).
    pub prefix: Option<String>,
    /// Text for `sh -c`; `None` runs the original bytes unchanged.
    pub remainder: Option<String>,
    /// Character span of the `git init` segment in the classified text.
    pub init_span: Option<(usize, usize)>,
    /// Canonical scripts outside the workspace the sandbox may read, each
    /// only as that one file.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub read_files: Vec<std::path::PathBuf>,
}

/// Shell-state builtins: before `git init` they run in a separate shell.
pub(super) const SHELL_STATE: &[&str] = &[
    "cd", "pushd", "popd", "export", "unset", "set", "shopt", "source", ".", "alias", "unalias",
    "declare", "typeset", "local", "readonly", "eval", "exec", "umask", "trap", "ulimit", "hash",
    "shift", "read", "getopts", "builtin", "enable", "exit", "return", "function",
];

fn branch_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('-')
        && !name.contains("..")
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '/' | '-'))
}

/// The canonical arguments of a `git init` creating a repository in the current
/// directory, or None for any other form (template, git dir, target, unknown options).
pub(crate) fn init_arguments(arguments: &[String]) -> Option<Vec<String>> {
    let mut result = Vec::new();
    let mut index = 0;
    while index < arguments.len() {
        match arguments[index].as_str() {
            "-q" | "--quiet" => result.push("-q".to_owned()),
            "." => {}
            "-b" => {
                index += 1;
                let name = arguments.get(index).filter(|name| branch_name(name))?;
                result.extend(["-b".to_owned(), name.clone()]);
            }
            value => {
                let name = value
                    .strip_prefix("--initial-branch=")
                    .filter(|name| branch_name(name))?;
                result.extend(["-b".to_owned(), name.to_owned()]);
            }
        }
        index += 1;
    }
    Some(result)
}

/// Shape checks shared by classification and the launch plan. `original`,
/// the exact text to run, is needed only to slice off a bootstrapped `git init`.
pub(crate) fn command_shape(
    model: &CanonicalCommandV1,
    workspace: &Path,
    original: Option<&str>,
) -> Option<Shape> {
    if model.confidence != "exact"
        || crate::pretool::screen_trace::step("wc:275") || model.path_overridden
        || crate::pretool::screen_trace::step("wc:276") || !model.wrapper_chain.is_empty()
        || crate::pretool::screen_trace::step("wc:277") || model.segments.is_empty()
        || crate::pretool::screen_trace::step("wc:278") || !cd::stand_ins_only_entered(model)
    {
        crate::pretool::screen_trace::step("wc:280");
        return None;
    }
    let mut bootstrap = None;
    let mut read_files = Vec::new();
    let mut named = Vec::new();
    if links::unbounded_linked_writes(model, workspace) {
        crate::pretool::screen_trace::step("wc:286");
        return None;
    }
    let linked = super::worktree_writes::linked_worktree_common_dir(workspace).is_some();
    let temp_fixed = !reach::rebinds_private_temp(&model.normalized_text);
    // `~` is the private home the launcher seeds only while nothing rebinds it.
    let home_fixed = !model.normalized_text.contains("HOME");
    // How far under the workspace root each segment's shell stands, so a
    // relative path may spend that many parent steps and stay inside.
    let below = cwd::depths(model, workspace);
    // A chain that enters a directory, works and climbs back spends a parent
    // step no single operand can be read as staying inside. The walk reads
    // the whole chain, so where it proves every move lands in the workspace,
    // an operand it accounted for is as bounded as one that never climbed.
    let walked_inside = cwd::moves_stay_inside(model, workspace);
    for (index, segment) in model.segments.iter().enumerate() {
        // A bare private assignment starts no program, and neither does one
        // that keeps the last exit status (`status=$?`), a number.
        if segment.executable.is_none()
            && (cd::assigns_private(model, segment) || status::kept(segment).is_some())
        {
            continue;
        }
        let executable = segment.executable.as_deref()?;
        if executable.contains('$')
            || crate::pretool::screen_trace::step("wc:310") || !segment.wrapper_chain.is_empty()
            || crate::pretool::screen_trace::step("wc:311") || segment.path_overridden
            // Redirecting Git's repository or configuration roots would move
            // the write-denied paths this profile relies on.
            || crate::pretool::screen_trace::step("wc:314") || segment
                .environment_names
                .iter()
                .any(|name| name.to_ascii_uppercase().starts_with("GIT_"))
            // A directory search path would send a bare relative `cd` operand
            // somewhere other than the directory the shape reads it as.
            || crate::pretool::screen_trace::step("wc:320") || cd::sets_search_path(segment)
        {
            crate::pretool::screen_trace::step("wc:322");
            return None;
        }
        let name = super::executable_basename(executable);
        if !sed::segment_without_execution(name, &segment.arguments) {
            crate::pretool::screen_trace::step("wc:326");
            return None;
        }
        if sed::xargs_edit_unbounded(
            &model.segments,
            index,
            workspace,
            below.get(index).copied().unwrap_or(0),
        ) {
            crate::pretool::screen_trace::step("wc:334");
            return None;
        }
        // A scratch script outside the workspace is read as that one file,
        // and so is the message file a commit reads with `-F`.
        let script = script::outside_script(segment, workspace)
            .or_else(|| script::outside_message_file(segment, workspace));
        // The sandbox has no network, so a network client would only fail,
        // and it reaches no directory outside the workspace.
        // `rsync -a src/ build/` is a local copy written the way build
        // scripts write it, not a transfer. Only that shape leaves the
        // exclusion; `reaches_outside` still holds its operands to the
        // workspace.
        let moves = matches!(name, "cd" | "pushd");
        // A move the walk joined is bounded by the walk, not by the parent
        // steps the shallowest shell could spend. The reach check reads the
        // operand as a path, and after a `;` the shallowest shell is the one
        // whose descent failed — the shell the move climbs out of and that
        // runs nothing afterwards. Hand the operand to the reach check as
        // already accounted for, so everything else about the segment, a
        // redirect target above all, is still read from that shell.
        //
        // Only the bare spelling earns that, because only the bare spelling is
        // what the walk followed: `./cd` is a program in the workspace that
        // happens to carry the builtin's name, and the walk never moved for it.
        // And Git's metadata stays refused wherever it stands, since the reach
        // check denies it to every program but `git` and an accounted operand
        // would carry it straight past that refusal.
        let walked_move = matches!(executable, "cd" | "pushd")
            && walked_inside
            && matches!(segment.arguments.as_slice(),
                [target] if cd::walked(target) && !names_git_metadata(target));
        let data = match &script {
            Some((operand, _)) => script_data::data_files(segment, operand, workspace),
            None => Vec::new(),
        };
        let accounted: Vec<&str> = (script.iter().map(|(operand, _)| operand.as_str()))
            .chain(walked_move.then(|| segment.arguments[0].as_str()))
            .chain(data.iter().map(|(operand, _)| operand.as_str()))
            .collect();
        let spelled = named_reads::respelled(
            status::spelled(model, index),
            name,
            workspace,
            &model.normalized_text,
        );
        // One decision for the reach check and the grant. A command that
        // launches an outside script is granted no named file.
        let granted = if script.is_none() {
            named_reads::granted(model, &spelled, name, workspace)
        } else {
            Vec::new()
        };
        if (NETWORK_CLIENTS.contains(&name)
            && !(name == "rsync" && super::rsync_local::local_copy_segment(segment)))
            || crate::pretool::screen_trace::step("wc:388") || reach::reaches_outside(
                &spelled,
                name,
                workspace,
                &reach::Settled {
                    temp_fixed,
                    home_fixed,
                    granted: &accounted,
                    granted_reads: &granted,
                },
                below.get(index).copied().unwrap_or(0),
            )
            || crate::pretool::screen_trace::step("wc:400") || (moves
                && !matches!(segment.arguments.as_slice(),
                    [target] if cd::bounded(target, workspace, temp_fixed)
                        || crate::pretool::screen_trace::step("wc:403") || (walked_inside && cd::walked(target))))
        {
            crate::pretool::screen_trace::step("wc:405");
            return None;
        }
        if let Some((_, path)) = script {
            // One script only: a second grant would let the first read it.
            if read_files.first().is_some_and(|first| *first != path) {
                crate::pretool::screen_trace::step("wc:410");
                return None;
            }
            if !read_files.contains(&path) {
                read_files.push(path);
            }
        }
        for (_, path) in data {
            if !read_files.contains(&path) {
                read_files.push(path);
            }
        }
        named.extend(granted.into_iter().map(|(_, path)| path));
        if PRIVILEGE_DENY.contains(&name)
            && !(name == "chmod" && chmod::plain_mode(&segment.arguments))
            && !(name == "kill"
                // An expansion stands for a number by the time the arguments
                // are read, so `kill -0 $((-1))` would reach this form as the
                // pid `1` while the shell signals every process the user can
                // reach. The operands these two forms admit are read from the
                // words the caller wrote, so a segment carrying an expansion
                // is not one of them.
                && !segment.text.contains('$')
                && (kill::jobs_only(&segment.arguments) || kill::liveness_only(&segment.arguments)))
        {
            crate::pretool::screen_trace::step("wc:434");
            return None;
        }
        // A linked worktree's grant covers the index, `HEAD`, merge state and
        // the shared refs and objects, not the rebase, sequencer or bisect
        // state, so Git that writes it keeps its review there.
        if name == "git" && linked && git_metadata::writes_linked_admin_state(&segment.arguments) {
            crate::pretool::screen_trace::step("wc:440");
            return None;
        }
        if name == "git" && git_metadata::writes_denied_metadata(&segment.arguments) {
            crate::pretool::screen_trace::step("wc:443");
            return None;
        }
        if name == "git" && git_metadata::initializes(&segment.arguments) {
            if bootstrap.is_some() || segment.arguments.first().map(String::as_str) != Some("init")
            {
                crate::pretool::screen_trace::step("wc:448");
                return None;
            }
            // An existing `.git` is never re-initialized: that is a config write.
            if std::fs::symlink_metadata(workspace.join(".git")).is_ok() {
                crate::pretool::screen_trace::step("wc:452");
                return None;
            }
            bootstrap = Some((index, init_arguments(&segment.arguments[1..])?));
        }
    }
    // A granted script could read whatever else the run may read, so a named
    // file is granted only to a command that launches no outside script.
    if !named.is_empty() {
        named.sort();
        named.dedup();
        if !read_files.is_empty() || named.len() > named_reads::MAX_FILES {
            crate::pretool::screen_trace::step("wc:463");
            return None;
        }
        read_files = named;
    }
    let Some((init, arguments)) = bootstrap else {
        return Some(Shape {
            bootstrap: None,
            prefix: None,
            remainder: None,
            init_span: None,
            read_files,
        });
    };
    if model.segments[..init].iter().any(|segment| {
        segment
            .executable
            .as_deref()
            .is_none_or(|value| SHELL_STATE.contains(&super::executable_basename(value)))
    }) {
        crate::pretool::screen_trace::step("wc:482");
        return None;
    }
    let text = original?;
    if text.trim() != model.normalized_text || model.normalized_text != model.normalized_text.trim()
    {
        crate::pretool::screen_trace::step("wc:487");
        return None;
    }
    let span = &model.segments[init].span;
    let (prefix, remainder) = split_at_init(&model.normalized_text, span.start, span.end)?;
    Some(Shape {
        bootstrap: Some(arguments),
        prefix,
        remainder: Some(remainder),
        init_span: Some((span.start, span.end)),
        read_files,
    })
}

/// The text before and after the `git init` segment at character span
/// `start..end`. Only `&&` may precede it, so a failed prefix still stops it;
/// only an unconditional sequence may follow it, so the rest can run alone.
pub(crate) fn split_at_init(
    text: &str,
    start: usize,
    end: usize,
) -> Option<(Option<String>, String)> {
    let head: String = text.chars().take(start).collect();
    let head = head.trim();
    let prefix = if head.is_empty() {
        None
    } else {
        let prefix = head.strip_suffix("&&")?.trim();
        if prefix.is_empty() || prefix.ends_with(['&', '|', ';']) {
            crate::pretool::screen_trace::step("wc:515");
            return None;
        }
        Some(prefix.to_owned())
    };
    let tail: String = text.chars().skip(end).collect();
    let tail = tail.trim_start_matches([' ', '\t']);
    let rest = if tail.is_empty() {
        ""
    } else {
        tail.strip_prefix("&&")
            .or_else(|| tail.strip_prefix(';'))
            .or_else(|| tail.strip_prefix('\n'))?
    };
    Some((prefix, rest.trim().to_owned()))
}

/// Whether `target` names Git's metadata directory, which belongs to `git`
/// alone wherever it stands. The reach check refuses it to every other
/// program, so a move that names it is never already accounted for.
fn names_git_metadata(target: &str) -> bool {
    Path::new(target)
        .components()
        .any(|component| component.as_os_str() == ".git")
}

fn extensions_contain(
    result: &PreToolResultV1,
    controls: &CompiledNativeCommandControls,
    model: &CanonicalCommandV1,
    package: bool,
) -> bool {
    // Without the loaded extension program there is no risk evidence: keep review.
    let Some(extensions) = result.command_extensions.as_ref() else {
        return false;
    };
    extensions.binding.uncertainty_count == removal::accepted_uncertainty(extensions, model)
        && extensions.evaluation_error.is_none()
        // A package-firewall permission marks package-manager use (or a Bun
        // image evaluating code), not a proven risk; a disabled one blocked.
        && extensions.permission_observations.iter().all(|observation| {
            (package || super::restricted_test_commands::bun_inline_eval(model))
                && observation.mcp_tool.is_none()
                && crate::package_extension_ids::PACKAGE_EXTENSIONS.contains(&observation.extension_id.as_str())
                && observation.uncertainty_reasons.is_empty()
        })
        && extensions.observations.iter().all(|observation| {
            (observation.uncertainty_reasons.is_empty() || removal::accepted(observation, model))
                && (!UNRECOVERABLE_RULES.contains(&observation.rule_id.as_str())
                    || crate::pretool::screen_trace::step("wc:563") || keeps_work::keeps_work(observation, model))
                && !REMOTE_RULES.contains(&observation.rule_id.as_str())
                // A remote listing prints `.git/config` and never dials out,
                // so the rule's network risk does not apply to it.
                && (remote_listing::lists_remotes(observation, model)
                    || crate::pretool::screen_trace::step("wc:568") || controls
                        .rule_risk_classes(&observation.rule_id)
                        .is_some_and(|classes| {
                            classes
                                .iter()
                                .all(|class| CONTAINABLE_RISKS.contains(&class.as_str()))
                        }))
        })
}

/// Whether this host runs the workspace sandbox for this harness hook: macOS
/// Seatbelt, or a Linux bubblewrap that passed the overlay probe.
///
/// Grok and Qoder apply a `PreToolUse` `updatedInput` on an allow, so their
/// hooks reach the sink the same way Claude Code and ZCode do, as does Devin
/// for its `exec` tool (ADR 0028). Muse is absent
/// on purpose: it applies `updatedInput` only from an `onFailure` correction,
/// so a requirement it cannot route would record a contained run it ran
/// uncontained.
pub(super) fn host_eligible(harness: &str, event: &str, payload: &Value) -> bool {
    event == "PreToolUse"
        && (matches!(
            harness,
            "omp"
                | "oh-my-pi"
                | "pi"
                | "zcode"
                | "claude-code"
                | "codex"
                | "grok"
                | "qoder"
                | "devin"
        ) || cursor_shell_route(harness, payload)
            || crate::pretool::screen_trace::step("wc:601") || opencode_plugin_route(harness, payload))
        && sandbox_available()
}

/// Whether an OpenCode call can be rewritten into the contained sink.
/// OpenCode runs the original command unless Guard's plugin replaces it, so
/// only a `bash` call the plugin marks as one it rewrites qualifies, and the
/// sink's own receipt-only check of the call it saved. A plugin from an older
/// release sets no mark, so its calls keep their review.
pub(crate) fn opencode_plugin_route(harness: &str, payload: &Value) -> bool {
    let flag = |name: &str| payload.get(name).and_then(Value::as_bool) == Some(true);
    let bash = payload.get("tool_name").and_then(Value::as_str) == Some("bash");
    harness == "opencode"
        && ((bash && flag("guard_applies_updated_input")) || flag("guard_containment_receipt_only"))
}

/// Whether a Cursor call can be rewritten into the contained sink. Cursor
/// rewrites a shell call only from its `preToolUse` hook for `Shell`, which
/// carries no `cursor_source_hook_event` and which Guard's hook names with
/// `cursor_route_probe`; the sink then re-authorizes the call
/// it saved with the receipt-only flag. `beforeShellExecution` cannot rewrite,
/// so there the same command keeps its review.
pub(crate) fn cursor_shell_route(harness: &str, payload: &Value) -> bool {
    let probe = payload.get("tool_name").and_then(Value::as_str) == Some("Shell")
        && payload.get("cursor_source_hook_event").is_none()
        && payload.get("cursor_route_probe").and_then(Value::as_bool) == Some(true);
    let receipt = payload
        .get("guard_containment_receipt_only")
        .and_then(Value::as_bool)
        == Some(true);
    harness == "cursor" && (probe || receipt)
}

pub(super) fn sandbox_available() -> bool {
    !super::in_process_scope::active()
        && (cfg!(target_os = "macos") || linux_workspace_sandbox_available())
}

/// Whether a redirect in `command` names a path outside `workspace`, other
/// than a file it feeds an outside script, which `fed` lists.
pub(super) fn redirect_leaves(command: &str, workspace: &Path, fed: &[&str]) -> bool {
    reach::redirect_targets(command)
        .any(|target| !fed.contains(&target) && reach::outside(target, "", workspace))
}

/// The workspace the sandbox would confine for this session, if any.
pub(super) fn admitted_workspace(context: PathContext<'_>) -> Option<std::path::PathBuf> {
    workspace_admissible(Path::new(context.cwd?), context.home_dir.map(Path::new))
}

/// The directory the sandbox runs a program in, whose absolute spelling a
/// fed Python program may use for the working directory. Windows plans its
/// own sandbox root (`windows_workspace`), which `admitted_workspace` does not
/// see.
pub(super) fn sandbox_directory(context: PathContext<'_>) -> Option<std::path::PathBuf> {
    if cfg!(windows) {
        return super::windows_workspace::admitted_root(Path::new(context.cwd?), context.home_dir);
    }
    admitted_workspace(context)
}

/// Convert a generic review into a workspace sandbox requirement when every
/// condition holds. `pre_floor` is the reason and action before the Git
/// execution-context floor ran.
#[allow(clippy::too_many_arguments)]
pub(super) fn convert(
    result: &mut PreToolResultV1,
    pre_floor: &(String, String),
    model: Option<&CanonicalCommandV1>,
    controls: Option<&CompiledNativeCommandControls>,
    context: PathContext<'_>,
    execution_environment: Option<&GuardExecutionEnvironmentV1>,
    harness: &str,
    event: &str,
    payload: &Value,
    command_text: Option<&str>,
) {
    let keyword_only = sensitive::keyword_only(result, model, context, payload);
    if !(host_eligible(harness, event, payload) || windows_eligible(harness, event))
        || crate::pretool::screen_trace::step("wc:680") || !matches!(
            result.action.action_type,
            PreToolActionTypeV1::Command | PreToolActionTypeV1::Package
        )
        // The sandbox's allowlisted environment holds no secret, so a program
        // that only reads its own environment no longer counts as sensitive.
        || crate::pretool::screen_trace::step("wc:686") || (result.action.sensitive_target
            && !environment_reads::only_environment_reads(command_text)
            && !keyword_only)
        // A spelled-out key, token or password is already in the transcript,
        // and the sandbox still lets the command write it into the workspace.
        || crate::pretool::screen_trace::step("wc:691") || model.is_some_and(|model| super::literal_secrets::holds_literal_secret(&model.normalized_text))
        // A printed Social Security number lands in the transcript whether
        // or not the sandbox runs the print.
        || crate::pretool::screen_trace::step("wc:694") || model.is_some_and(|model| super::literal_ssn_echo::echoes_ssn(&model.normalized_text))
        // A bare Go environment dump, or a compiler-dependent named setting,
        // can launch a configured compiler. Containment does not replace the
        // explicit review required by these commands.
        || crate::pretool::screen_trace::step("wc:698") || model.is_some_and(|model| {
            model.segments.iter().any(|segment| {
                segment.executable.as_deref().map(super::executable_basename) == Some("go")
                    && super::go_toolchain::env_requires_approval_even_when_contained(
                        &segment.arguments,
                    )
            })
        })
        // The sandbox writes anywhere in the workspace, so a hook overwritten
        // with a do-nothing script, or renamed away, stays switched off once
        // the contained run ends; signed commits need the user's real keyring.
        || crate::pretool::screen_trace::step("wc:709") || model.is_some_and(|model| {
            super::hook_neutering::neuters_git_hooks(&model.normalized_text)
                || crate::pretool::screen_trace::step("wc:711") || super::git_local_writes::forms::commit_needs_keyring(
                    model,
                    context,
                    execution_environment,
                )
        })
    {
        crate::pretool::screen_trace::step("wc:718");
        return;
    }
    let package = result.action.action_type == PreToolActionTypeV1::Package;
    let floor_reason = if package {
        "native_package_review"
    } else {
        "native_command_review_required"
    };
    // An extension rule can raise an otherwise allowed command such as
    // `rm notes.txt` to review; `extensions_contain` still requires every
    // matched rule to carry only risks the sandbox bounds.
    let reviewable =
        |reason: &str| reason == floor_reason || (!package && reason == EXTENSION_REVIEW);
    // A sensitive-data review raised only by a protected word in the command
    // text: the sandbox withholds every credential path and the home folder,
    // so it can stand in for the review once the workspace walk below finds
    // no credential-named file the sandbox would leave readable.
    let sensitive_review = !package && keyword_only;
    // A program whose only sensitive word is its own environment is reviewed
    // as a sensitive read on the host; the sandbox's environment holds no
    // secret, so that review is one the sandbox can stand in for.
    let environment_only = result.reason_code == "native_sensitive_access_review"
        && result.action.sensitive_target
        && environment_reads::only_environment_reads(command_text);
    let generic = (reviewable(result.reason_code.as_str()) || environment_only || sensitive_review)
        && result.minimum_action == "review";
    // The Git floor existed because unsandboxed helpers could run; inside the
    // sandbox the configuration is write-denied and helpers stay contained.
    let git_floor = result.reason_code == "native_git_execution_context_review"
        && pre_floor.1 == "review"
        && (reviewable(pre_floor.0.as_str()) || pre_floor.0 == "native_git_helper_context_review");
    if !generic && !git_floor {
        crate::pretool::screen_trace::step("wc:750");
        return;
    }
    let (Some(model), Some(controls), Some(cwd)) = (model, controls, context.cwd) else {
        crate::pretool::screen_trace::step("wc:753");
        return;
    };
    if cfg!(windows) && sensitive_review {
        // The Windows planner has no workspace walk to bound the read.
        crate::pretool::screen_trace::step("wc:757");
        return;
    }
    if cfg!(windows) {
        // Windows runs no shell in its sandbox: only the command lists the
        // planner reads into steps are admitted, and Git steps keep their
        // review.
        if generic && !git_floor {
            windows_chain(
                result,
                model,
                controls,
                context,
                cwd,
                command_text,
                execution_environment,
                package,
            );
        }
        crate::pretool::screen_trace::step("wc:775");
        return;
    }
    let (launch_context, sent_text) = (context, command_text);
    // The sink expands a leading `cd ~/<dir>` itself and runs the rest from
    // the directory it reaches, so the checks below see that directory.
    // A leading `cd ../<dir>` climb is resolved by the sink the same way.
    let home = home_cd::as_absolute_cd(model, context)
        .or_else(|| climb_cd::as_absolute_climb(model, context));
    let model = home.as_ref().map_or(model, |list| &list.model);
    let command_text = home
        .as_ref()
        .map_or(command_text, |list| Some(list.text.as_str()));
    // The sink expands a `~/<dir>/<program>` launcher the same way, and the
    // session PATH grants its directory as an executable root either way.
    let launcher = home_exec::as_absolute_program(model, context);
    let model = launcher.as_ref().map_or(model, |list| &list.model);
    let command_text = launcher
        .as_ref()
        .map_or(command_text, |list| Some(list.text.as_str()));
    // The home spelling and the directory it expands to are the same command
    // written two ways, so the screens that answer for what the agent issued
    // answer for the expanded spelling too. The package projection below is a
    // different list the sink synthesizes, which those screens never read.
    let issued = model;
    let projected = super::contained_wrapper::package_dir::as_cd_list(model, context);
    let model = projected.as_ref().map_or(model, |list| &list.model);
    let command_text = projected
        .as_ref()
        .map_or(command_text, |list| Some(list.text.as_str()));
    // After `cd <sibling root> &&` the sink runs the rest from that root, so
    // the rest is checked with the root as its workspace and working directory.
    // One command after a `cd` elsewhere in a sibling runs whole from its root.
    let sibling = sibling::sibling_run(model, context);
    let root = match &sibling {
        Some((root, _)) => root.to_str(),
        None => Some(cwd),
    };
    let Some(root) = root else {
        crate::pretool::screen_trace::step("wc:813");
        return;
    };
    let Some(workspace) = workspace_admissible(Path::new(root), context.home_dir.map(Path::new))
    else {
        crate::pretool::screen_trace::step("wc:817");
        return;
    };
    let rest = sibling.as_ref().and_then(|(_, rest)| rest.as_ref());
    let shaped = rest.unwrap_or(model);
    let context = PathContext {
        cwd: Some(root),
        ..context
    };
    // A home skill script is found under the session's home, not the runtime's.
    let _home = script::SessionHome::enter(context.home_dir);
    // `npx vite` with vite installed runs `node_modules/.bin/vite`. `npx` and
    // `bunx` arrive as commands rather than package actions, so a runner is
    // held to every package check below whichever way it arrived.
    // A runner fetching its tool goes to the broker only when no inherited
    // npm setting can move the registry it reads.
    // A user `.npmrc` or `bunfig.toml` in the home folder can do the same.
    let fetches = super::package_broker::judges_fetches()
        && context.npm_config_inert
        && runner::user_registry_config_absent(context.home_dir);
    let runners = runner::installed_tools(shaped, &workspace, fetches);
    let package = package || runners.is_some();
    // A package-firewall permission records which manager ran. It is evidence
    // the command is a manager's, not that the work it does leaves the
    // workspace, so a manager running a local verb answers for the
    // observation too. A command with no manager in it proves nothing about
    // the permission, so it keeps the admission it has.
    let local_work = package::local_package_work(shaped, runners.is_some(), &workspace);
    let manager_work = local_work && package::names_a_manager(shaped);
    if !extensions_contain(result, controls, issued, package || manager_work)
        || crate::pretool::screen_trace::step("wc:846") || (package && !local_work)
    {
        crate::pretool::screen_trace::step("wc:848");
        return;
    }
    // Installs, one-shot executions and lockfile syncs stay with supply-chain
    // admission even when the verb check above missed their spelling.
    if package
        && command_text.is_none_or(|text| {
            crate::package_intent_parser::parse_package_intent(
                text,
                Some(&workspace),
                context.home_dir.map(Path::new),
                None,
                None,
            )
            .is_some_and(|intent| {
                !runners
                    .as_deref()
                    .is_some_and(|tools| runner::intent_only_runs(&intent, tools))
            })
        })
    {
        crate::pretool::screen_trace::step("wc:868");
        return;
    }
    if super::workspace_git_environment::session_git_variables(execution_environment)
        .and_then(|variables| {
            super::workspace_git_config::workspace_write_denials(
                &workspace,
                context.home_dir.map(Path::new),
                &variables,
            )
        })
        .is_none()
        || command_shape(shaped, &workspace, command_text.filter(|_| rest.is_none())).is_none()
        // The same screen the entry route takes for a word only the shell knows.
        || crate::pretool::screen_trace::step("wc:881") || entry::unread_text_keeps_review(
            issued,
            command_text.unwrap_or(&issued.normalized_text),
            &workspace,
            context.home_dir.map(Path::new),
        )
        // The sandbox's fresh shell has none of the session's definitions.
        || crate::pretool::screen_trace::step("wc:888") || lookups::looks_up_session_definitions(
            issued,
            execution_environment.map(|environment| environment.path.as_str()),
        )
        // The sandbox does not withhold every file the read review holds.
        || crate::pretool::screen_trace::step("wc:893") || search_widening::widens_past_ignore_rules(issued, Path::new(cwd))
        || crate::pretool::screen_trace::step("wc:894") || search_widening::widens_past_ignore_rules(shaped, Path::new(root))
        || crate::pretool::screen_trace::step("wc:895") || credential_names::names_credential_path(issued, Path::new(cwd))
        || crate::pretool::screen_trace::step("wc:896") || credential_names::names_credential_path(shaped, Path::new(root))
        || crate::pretool::screen_trace::step("wc:897") || entry::searches_a_linked_secret(issued, Path::new(cwd), context.home_dir)
        || crate::pretool::screen_trace::step("wc:898") || entry::searches_a_linked_secret(shaped, Path::new(root), context.home_dir)
        // Both sandboxes run a merge, so both keep the review when the hook
        // it would start cannot be withheld there.
        || crate::pretool::screen_trace::step("wc:901") || super::post_merge_hook::keeps_review(shaped, &workspace)
        // Nor where a commit would meet a hook the box cannot read.
        || crate::pretool::screen_trace::step("wc:903") || super::post_merge_hook::shared_commit_keeps_review(issued, Path::new(cwd), &workspace)
        // Nor where a checkout would start a hook the box cannot refuse.
        || crate::pretool::screen_trace::step("wc:905") || super::post_merge_hook::unnameable_hook_keeps_review(
            issued,
            Path::new(cwd),
            &workspace,
        )
        // Nor would the box see links carried into Git's data in a folder.
        || crate::pretool::screen_trace::step("wc:911") || super::git_data_moves::keeps_review(issued, Path::new(cwd), &workspace)
        // Nor does a box run where it would skip a gating hook.
        || crate::pretool::screen_trace::step("wc:913") || !super::post_merge_hook::box_serves_hooks(&workspace)
        || crate::pretool::screen_trace::step("wc:914") || removal::destroys_workspace(result, issued, &workspace)
        || crate::pretool::screen_trace::step("wc:915") || removal::loses_work(result, issued, context, execution_environment)
        || crate::pretool::screen_trace::step("wc:916") || find_delete::leaves_workspace(issued, Path::new(cwd), &workspace)
        || crate::pretool::screen_trace::step("wc:917") || removal::rsync_replaces_work(issued, sent_text, context, execution_environment)
        // Nor may a wrapper word hide the command those screens would hold.
        || crate::pretool::screen_trace::step("wc:919") || started::keeps_review(shaped, &workspace, context, execution_environment)
        // Nor would it undo a write over a file the command moved aside.
        || crate::pretool::screen_trace::step("wc:921") || entry::overwrites_what_it_moved(
            command_text.unwrap_or(&issued.normalized_text),
            Path::new(cwd),
        )
        // Nor may a program start the hook an add typed here is held for.
        || crate::pretool::screen_trace::step("wc:926") || entry::program_adds_hooked_worktree(issued, launch_context, execution_environment)
    {
        crate::pretool::screen_trace::step("wc:928");
        return;
    }
    // Last, so a check above that keeps the review keeps its own reason. A
    // run the egress broker serves reaches the network only through it.
    if !super::script_content::carries_network(issued, sent_text, harness, launch_context)
        && super::script_content::keeps_network_review(result, issued, sent_text, launch_context)
    {
        crate::pretool::screen_trace::step("wc:935");
        return;
    }
    if super::script_content::keeps_system_file_review(result, issued, sent_text, launch_context) {
        crate::pretool::screen_trace::step("wc:938");
        return;
    }
    if super::script_content::keeps_destructive_git_review(
        result,
        issued,
        sent_text,
        launch_context,
    ) {
        crate::pretool::screen_trace::step("wc:946");
        return;
    }
    if sensitive_review && !sensitive::workspace_holds_no_readable_credential_file(&workspace) {
        crate::pretool::screen_trace::step("wc:949");
        return;
    }
    if launch::outside(shaped, &workspace, context, execution_environment) {
        // Nothing marks a generic review as unrecognised any more plainly, so
        // only that one is renamed; any other reason already says more.
        if result.reason_code == floor_reason && !package {
            result.reason_code = OUTSIDE_ROOTS_REASON.into();
            result.reason = concat!(
                "HOL Guard's workspace sandbox cannot run this program, ",
                "so it was not started there.",
            )
            .into();
        }
        crate::pretool::screen_trace::step("wc:962");
        return;
    }
    mark_contained(result);
    if sensitive_review {
        // The sandbox, not a review, now bounds the access, so the policy
        // layer must not raise its secret-read setting for this run.
        result.action.sensitive_target = false;
    }
}

/// Whether every package-manager word in this command is a local runner the
/// Windows planner already resolved to an installed entry: `bun <entry>`, or
/// `npx`/`bunx`/`pnpm exec` of a bin the workspace's `node_modules` holds.
/// The chain plans every segment or none, and the planner refuses installs,
/// registry fetches (`npx -y`, `--package`) and uninstalled names, so such a
/// segment reaches here only as a run of a file already in the workspace.
fn runs_planned_local_entry(
    model: &CanonicalCommandV1,
    chain: &super::windows_workspace::Chain,
) -> bool {
    let entry_runs = chain
        .steps
        .iter()
        .filter(|step| {
            matches!(
                &step.action,
                super::windows_workspace::Action::Run(run)
                    if matches!(
                        run.program,
                        super::windows_workspace::Program::Bun { .. }
                            | super::windows_workspace::Program::Node { .. }
                    )
            )
        })
        .count();
    let manager_segments = model
        .segments
        .iter()
        .filter(|segment| {
            segment
                .executable
                .as_deref()
                .map(super::executable_basename)
                .is_some_and(|name| {
                    matches!(name, "bun" | "bunx" | "npm" | "npx" | "pnpm" | "yarn")
                })
        })
        .collect::<Vec<_>>();
    !manager_segments.is_empty()
        && manager_segments.len() <= entry_runs
        && manager_segments.iter().all(|segment| {
            segment.wrapper_chain.is_empty()
                && match segment
                    .executable
                    .as_deref()
                    .map(super::executable_basename)
                {
                    Some("bun" | "npx" | "bunx") => true,
                    Some("pnpm") => segment.arguments.first().map(String::as_str) == Some("exec"),
                    _ => false,
                }
        })
}

/// Whether every package manager the command names is a `go build|test|vet`
/// the Windows planner read as a run of a module the workspace holds. Go
/// marks itself a package manager to the extensions; the sandbox runs it with
/// no network, no module proxy and no toolchain download, and the planner
/// admits only modules that need no other module, so the run fetches nothing.
fn runs_planned_go(model: &CanonicalCommandV1, chain: &super::windows_workspace::Chain) -> bool {
    let go_runs = chain
        .steps
        .iter()
        .filter(|step| {
            matches!(
                &step.action,
                super::windows_workspace::Action::Run(run)
                    if matches!(run.program, super::windows_workspace::Program::Go)
            )
        })
        .count();
    let managers = model
        .segments
        .iter()
        .filter(|segment| {
            segment
                .executable
                .as_deref()
                .map(super::executable_basename)
                .is_some_and(|name| package::manager_program(&name.to_ascii_lowercase()))
        })
        .collect::<Vec<_>>();
    !managers.is_empty()
        && managers.len() <= go_runs
        && managers.iter().all(|segment| {
            segment.wrapper_chain.is_empty()
                && segment
                    .executable
                    .as_deref()
                    .map(super::executable_basename)
                    .is_some_and(|name| name.eq_ignore_ascii_case("go"))
        })
}

/// Whether Windows runs the workspace sandbox for this harness hook: the
/// harnesses whose rewritten command reaches the sink on a Windows shell.
pub(super) fn windows_eligible(harness: &str, event: &str) -> bool {
    cfg!(windows)
        && event == "PreToolUse"
        && matches!(harness, "claude-code" | "codex" | "omp" | "oh-my-pi" | "pi")
        && !super::in_process_scope::active()
}

/// Whether the Windows planner reads `command`, settings included, and none
/// of the chain gate's content checks keep its review. The command without
/// its settings already passed the whole gate.
fn windows_settings_admitted(
    projected: &PreToolResultV1,
    command: &str,
    context: PathContext<'_>,
) -> bool {
    let Some(cwd) = context.cwd else {
        return false;
    };
    let Some(chain) = super::windows_workspace::split(command, Path::new(cwd), context.home_dir)
    else {
        return false;
    };
    let Ok(model) = crate::parse_command(&crate::CommandModelRequestV1 {
        command: command.to_owned(),
        dialect: "posix".to_owned(),
        transport: "shell_string".to_owned(),
        extraction_provenance: "pre-tool-generic".to_owned(),
    }) else {
        return false;
    };
    let mut scratch = projected.clone();
    !credential_names::names_credential_path(&model, &chain.root)
        && !windows_content_keeps_review(&mut scratch, &model, command, context)
        && !windows_python_steps_keep_review(&mut scratch, &model, &chain, context)
        && !windows_pytest_steps_keep_review(&model, &chain)
}

/// Whether a command the Windows planner reads still keeps its review for
/// what its program does: it reaches the network, a system file or the
/// checkout's Git machinery, or is Python fed on standard input that reaches
/// past the workspace. The sandbox leaves those open, as on other hosts.
fn windows_content_keeps_review(
    result: &mut PreToolResultV1,
    model: &CanonicalCommandV1,
    text: &str,
    context: PathContext<'_>,
) -> bool {
    let sent = Some(text);
    super::script_content::keeps_network_review(result, model, sent, context)
        || crate::pretool::screen_trace::step("wc:1117") || super::script_content::keeps_system_file_review(result, model, sent, context)
        || crate::pretool::screen_trace::step("wc:1118") || super::script_content::keeps_destructive_git_review(result, model, sent, context)
        || crate::pretool::screen_trace::step("wc:1119") || super::script_content::fed::text_needs_withheld(text, context)
}

/// [`windows_content_keeps_review`] for each Python program the chain runs,
/// read as a bare heredoc: a `timeout` or settings in front of the
/// interpreter must not hide what the program does.
fn windows_python_steps_keep_review(
    result: &mut PreToolResultV1,
    model: &CanonicalCommandV1,
    chain: &super::windows_workspace::Chain,
    context: PathContext<'_>,
) -> bool {
    const END: &str = "HOL_GUARD_PY_END";
    chain.steps.iter().any(|step| {
        let super::windows_workspace::Action::Run(run) = &step.action else {
            return false;
        };
        let super::windows_workspace::Program::Python { source, .. } = &run.program else {
            return false;
        };
        // The bare heredoc is judged from the session directory, which is
        // where its imports resolve only when the step runs at the root. A
        // step moved elsewhere keeps its review rather than be judged against
        // the wrong folder.
        if source.lines().any(|line| line.trim() == END) || run.cwd != chain.root {
            crate::pretool::screen_trace::step("wc:1144");
            return true;
        }
        let bare = format!("python3 - <<'{END}'\n{source}\n{END}");
        let Ok(bare_model) = crate::parse_command(&crate::CommandModelRequestV1 {
            command: bare.clone(),
            dialect: model.dialect.clone(),
            transport: model.transport.clone(),
            extraction_provenance: model.extraction_provenance.clone(),
        }) else {
            crate::pretool::screen_trace::step("wc:1153");
            return true;
        };
        windows_content_keeps_review(result, &bare_model, &bare, context)
    })
}

/// Whether a pytest step of a Windows chain keeps its review: each one must
/// be, read as a command of its own, the pytest run the read-only pytest
/// route delegates, so the sink's pytest planner is the one that decides
/// which interpreter it starts and whether the profile contains it.
fn windows_pytest_steps_keep_review(
    model: &CanonicalCommandV1,
    chain: &super::windows_workspace::Chain,
) -> bool {
    chain.steps.iter().any(|step| {
        let super::windows_workspace::Action::Run(run) = &step.action else {
            return false;
        };
        let super::windows_workspace::Program::Pytest { launcher, .. } = &run.program else {
            return false;
        };
        // A bounded `| head -N` or `| tail -N` only trims what the pytest run
        // prints; the run itself is the one the check below reads. A report
        // label, a stage or a log file adds more than the run, and a
        // redirect writes a file the check cannot see.
        let bounded_output = run.output.as_ref().is_none_or(|output| {
            matches!(output.kind, "head" | "tail")
                && output.status_label.is_none()
                && output.success_label.is_none()
                && output.failure_label.is_none()
                && output.stages.is_empty()
                && output.file.is_none()
        });
        if !bounded_output || run.redirect.is_some() {
            crate::pretool::screen_trace::step("wc:1187");
            return true;
        }
        let words: Vec<String> = std::iter::once(launcher.clone())
            .chain(run.arguments.iter().cloned())
            .collect();
        let Ok(alone) = crate::parse_command(&crate::CommandModelRequestV1 {
            command: crate::command_launcher_floors::shlex_join(&words),
            dialect: model.dialect.clone(),
            transport: model.transport.clone(),
            extraction_provenance: model.extraction_provenance.clone(),
        }) else {
            crate::pretool::screen_trace::step("wc:1198");
            return true;
        };
        !super::restricted_test_commands::requires_pytest_containment(&alone)
    })
}

pub(crate) fn mark_contained(result: &mut PreToolResultV1) {
    result.minimum_action = "sandbox-required".into();
    result.policy_action = "sandbox-required".into();
    result.decision = "deny".into();
    result.explicitly_benign = false;
    result.reason_code = REASON.into();
    result.reason = concat!(
        "HOL Guard runs this command in a protected workspace sandbox ",
        "(no network, no home access, no PTY or Docker socket). Every program it ",
        "starts, including children of an interpreter, runs contained and can write ",
        "only the workspace, $TMPDIR and a private scratch $HOME; only commands ",
        "Guard proves safe run ",
        "directly, outside the sandbox.",
    )
    .into();
}

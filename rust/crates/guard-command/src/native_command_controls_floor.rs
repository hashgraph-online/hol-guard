use std::collections::BTreeSet;
use std::sync::OnceLock;
use std::time::Instant;

use guard_contracts::{NativeCommandPermissionObservationV1, PreToolResultV1};
use regex::Regex;

use crate::native_command_program::{NativeCommandProgram, ProgramRule};
use crate::CanonicalCommandV1;

/// A docker listing or container start the native proof admits carries no
/// container-runtime observation, so a disabled container-runtime extension,
/// or one that depends on it, still blocks the command here.
pub(super) fn proof_owner_disabled(
    blocked_extensions: &BTreeSet<String>,
    command: Option<&CanonicalCommandV1>,
    context: crate::pretool::PathContext<'_>,
) -> bool {
    blocked_extensions.contains("command.container-runtime")
        && command.is_some_and(|command| {
            command.segments.iter().any(|segment| {
                crate::pretool::docker_reads::proven_segment(command, segment, context)
            })
        })
}

pub(super) fn rule_floor(rule: &ProgramRule, required: bool) -> &'static str {
    if rule.is_compatibility_attribution_only() {
        return "allow";
    }
    if required {
        return if rule.severity == "critical" {
            "block"
        } else {
            "review"
        };
    }
    match rule.default_mode.as_str() {
        "disabled" => "allow",
        "monitor" => "warn",
        "review" | "required" => "review",
        _ => "block",
    }
}

/// Whether the packaged catalog lets `permission_id` proceed while the user
/// has not set it: enabled by default with an `allow` baseline floor.
pub(super) fn baseline_allows(program: &NativeCommandProgram, permission_id: &str) -> bool {
    program.permission_baseline_allows(permission_id)
}

pub(super) fn rank(action: &str) -> u8 {
    match action {
        "allow" => 0,
        "warn" => 1,
        "review" => 2,
        "require-reapproval" => 3,
        "sandbox-required" => 4,
        _ => 5,
    }
}

/// The reason code for a batch that carries an evaluation error. A check
/// that ran out of time says so plainly, so an operator reading a log or a
/// CI failure can tell a busy machine from a command Guard cannot model.
pub(super) fn evaluation_error_reason(deadline_expired: bool) -> &'static str {
    if deadline_expired {
        "native_command_extension_evaluation_timed_out"
    } else {
        "native_command_extension_evaluation_failed"
    }
}

pub(crate) fn strengthen(result: &mut PreToolResultV1, action: &str, reason: &str) {
    if rank(action) > rank(&result.minimum_action) {
        result.minimum_action = action.to_owned();
        result.policy_action = action.to_owned();
        result.decision = if matches!(action, "allow" | "warn") {
            "allow"
        } else {
            "deny"
        }
        .to_owned();
        result.explicitly_benign = action == "allow";
        result.reason_code = reason.to_owned();
        result.reason = match reason {
            "native_command_extension_evaluation_failed" => {
                "HOL Guard could not match this command to the installed extension controls, so it stays blocked. A command that runs a script or another program (such as `bash script.sh`, `env`, `xargs`, `node -e` or a `$(...)` that runs one) cannot be matched. Run the program directly, or use a built-in tool. If an ordinary command keeps getting this, ask the user to run `hol-guard doctor`."
            }
            "native_command_extension_evaluation_timed_out" => TIMED_OUT_REVIEW_REASON,
            "native_command_extension_uncertain" => {
                "HOL Guard could not rule out a protected action in this command, such as a write to a harness, shell or credential file, or a program, loop or heredoc Guard cannot read ahead of time. Running each step directly, or using a built-in tool for an ordinary file read, usually avoids it."
            }
            _ => "HOL Guard requires the native command extension policy before this action can execute.",
        }
        .to_owned();
    }
}

/// A command already heading for a review keeps that action when the check
/// runs out of time, so `strengthen` never rewrites its prose. The agent
/// still has to learn the check did not run, because the way out differs:
/// wait and run the same command again rather than rewrite it. The timeout
/// explanation therefore wins a tie at review, and a stronger floor, such as
/// an administrator disable, is never reached here.
pub(crate) fn explain_timed_out_review(result: &mut PreToolResultV1, timed_out: bool) {
    if timed_out && result.minimum_action == "review" {
        result.reason_code = "native_command_extension_evaluation_timed_out".to_owned();
        result.reason = TIMED_OUT_REVIEW_REASON.to_owned();
    }
}

/// An extension check that ran out of time is not a command Guard cannot
/// match, so the agent is told to try again rather than to rewrite it.
pub(super) fn explain_expired_deadline(result: &mut PreToolResultV1, deadline: Option<Instant>) {
    if result.reason_code == "native_command_extension_evaluation_failed"
        && deadline.is_some_and(|limit| Instant::now() >= limit)
    {
        result.reason = EXPIRED_DEADLINE_REASON.to_owned();
    }
}

/// A Rust proof that would have settled a plain review can lose the race with
/// its probe budget after the Git configuration check and the extension
/// controls both finished in time. The review it leaves then names a rule the
/// command matched, which reads like Guard's answer rather than a check that
/// did not finish, and the hook treats it as final instead of handing the
/// command to the daemon's longer budget. When the caller reports that the
/// probe budget ran out, such a review is reported as the timeout it is, so
/// the hook retries it there and the agent is told to run the command again
/// rather than wait on an approval. Only a plain review changes; a stronger
/// floor, or a review with a reason of its own, keeps its answer.
pub(crate) fn explain_expired_proof(result: &mut PreToolResultV1, probe_budget_spent: bool) {
    let plain_review = matches!(
        result.reason_code.as_str(),
        "native_command_extension_review" | "native_command_review_required"
    );
    explain_timed_out_review(result, plain_review && probe_budget_spent);
}

/// A shell carrying its script under a login, interactive or alias-changing
/// option, or any `zsh`, runs code this text does not hold, so Guard keeps
/// the block. The agent is told which options did that and offered the plain
/// `bash -c` spelling, but only when `matches` shows Guard evaluates that
/// spelling of the same script, so the recovery it names is one that works.
pub(super) fn explain_startup_shell(
    result: &mut PreToolResultV1,
    command: Option<&CanonicalCommandV1>,
    matches: impl FnOnce(&CanonicalCommandV1) -> bool,
) {
    if result.reason_code != "native_command_extension_evaluation_failed" {
        return;
    }
    let Some(command) = command else {
        return;
    };
    let Some(text) = crate::parser_wrappers::refused_inline_shell(&command.normalized_text) else {
        return;
    };
    let probe = crate::parse_command(&crate::CommandModelRequestV1 {
        command: text,
        dialect: command.dialect.clone(),
        transport: command.transport.clone(),
        extraction_provenance: command.extraction_provenance.clone(),
    });
    if probe.is_ok_and(|probe| matches(&probe)) {
        result.reason = STARTUP_SHELL_REASON.to_owned();
    }
}

/// A redirect into a startup file, hidden or launch folder or credential name
/// in the home folder names a path the shell expands when the command runs,
/// so Guard cannot match it and keeps the block, inside a loop as well as on
/// its own. A plain home target reviews instead; see
/// `native_command_unmodeled_home`. The agent is told about that redirect rather than
/// about a script it never ran, but only when the redirect is what stopped
/// the match: `matches` evaluates the same command with each home redirect
/// pointed at a project file, and a command that still fails that way, such
/// as an unread script launch, keeps the original reason.
pub(super) fn explain_home_redirect(
    result: &mut PreToolResultV1,
    command: Option<&CanonicalCommandV1>,
    matches: impl FnOnce(&CanonicalCommandV1) -> bool,
) {
    explain_redirect(
        result,
        command,
        matches,
        project_home_target,
        HOME_REDIRECT_REASON,
    );
}

/// A redirect into a path that starts with another shell variable, such as
/// `> "$TMPDIR/out.txt"`, is no more knowable before the command runs than
/// one into the home folder, so Guard keeps the same block. The agent is told
/// the variable is the problem, and that spelling the path out works, rather
/// than about a script it never ran. As with the home folder, the message
/// changes only when that redirect is what stopped the match.
pub(super) fn explain_variable_redirect(
    result: &mut PreToolResultV1,
    command: Option<&CanonicalCommandV1>,
    matches: impl FnOnce(&CanonicalCommandV1) -> bool,
) {
    explain_redirect(
        result,
        command,
        matches,
        project_variable_target,
        VARIABLE_REDIRECT_REASON,
    );
}

/// Replace a "could not be evaluated" reason with `reason` when the command
/// matches once every redirect that `project` recognises points at the
/// project. The verdict itself never changes; only the message does.
fn explain_redirect(
    result: &mut PreToolResultV1,
    command: Option<&CanonicalCommandV1>,
    matches: impl FnOnce(&CanonicalCommandV1) -> bool,
    project: fn(&str) -> Option<String>,
    reason: &str,
) {
    if result.reason_code != "native_command_extension_evaluation_failed" {
        return;
    }
    let Some(command) = command else {
        return;
    };
    let Some(text) = with_redirects_projected(&command.normalized_text, project) else {
        return;
    };
    let probe = crate::parse_command(&crate::CommandModelRequestV1 {
        command: text,
        dialect: command.dialect.clone(),
        transport: command.transport.clone(),
        extraction_provenance: command.extraction_provenance.clone(),
    });
    if probe.is_ok_and(|probe| matches(&probe)) {
        result.reason = reason.to_owned();
    }
}

/// The command with every output redirect that `project` recognises pointed
/// at the project instead, or `None` when it has no such redirect. The
/// shell-aware redirect scan skips quoted text and heredoc bodies, so a
/// `> ~/notes` that is only an argument's words is not a redirect. Only the
/// recognised prefix is replaced, so the rest of the target, such as a
/// `$(...)` that fails evaluation on its own, stays in the probe.
fn with_redirects_projected(text: &str, project: fn(&str) -> Option<String>) -> Option<String> {
    let heredocs = crate::shell_structure::extract_heredocs(text);
    let masked = crate::shell_structure::mask_complete_heredocs(text, &heredocs);
    let redirects = crate::command_structure::extract_command_redirects(&masked, &heredocs);
    let mut chars: Vec<char> = text.chars().collect();
    let mut found = false;
    for redirect in redirects.iter().rev() {
        if !redirect.operator.contains('>') {
            continue;
        }
        let span: String = chars[redirect.start..redirect.end].iter().collect();
        let Some(rest) = span.strip_prefix(redirect.operator.as_str()) else {
            continue;
        };
        let target = rest.trim_start();
        let Some(projected) = project(target) else {
            continue;
        };
        let replacement = format!(
            "{}{}{projected}",
            redirect.operator,
            &rest[..rest.len() - target.len()]
        );
        chars
            .splice(redirect.start..redirect.end, replacement.chars())
            .for_each(drop);
        found = true;
    }
    found.then(|| chars.into_iter().collect())
}

/// The redirect target as written with its home prefix replaced by the
/// project folder, or `None` when the shell would not expand it to the home
/// folder: single quotes keep every character literal, and double quotes keep
/// `~` literal while still expanding `$HOME`.
fn project_home_target(target: &str) -> Option<String> {
    static HOME: OnceLock<Regex> = OnceLock::new();
    let (quote, inner) = match target.strip_prefix('"') {
        Some(inner) => ("\"", inner),
        None if target.starts_with('\'') => return None,
        None => ("", target),
    };
    let captures = HOME
        .get_or_init(|| {
            Regex::new(r#"^(?:(~)|\$HOME|\$\{HOME\})(?:/|"|$)"#)
                .expect("bounded home redirect target")
        })
        .captures(inner)?;
    if !quote.is_empty() && captures.get(1).is_some() {
        return None;
    }
    let prefix = if captures.get(1).is_some() {
        1
    } else if inner.starts_with("${") {
        7
    } else {
        5
    };
    let rest = &inner[prefix..];
    let path = if rest.is_empty() || rest == "\"" {
        format!("./guard-home-redirect.out{rest}")
    } else {
        format!(".{rest}")
    };
    Some(format!("{quote}{path}"))
}

/// The redirect target with a leading shell variable other than `HOME`
/// replaced by the project folder, or `None` when it does not start with
/// one. Single quotes keep `$` literal; double quotes still expand it. A
/// name ends at its closing brace or at the first character a name cannot
/// hold, so `${OUT}.json` and `$OUT.json` keep their suffix.
fn project_variable_target(target: &str) -> Option<String> {
    static VARIABLE: OnceLock<Regex> = OnceLock::new();
    let (quote, inner) = match target.strip_prefix('"') {
        Some(inner) => ("\"", inner),
        None if target.starts_with('\'') => return None,
        None => ("", target),
    };
    let captures = VARIABLE
        .get_or_init(|| {
            Regex::new(r"^\$(?:([A-Za-z_][A-Za-z0-9_]*)|\{([A-Za-z_][A-Za-z0-9_]*)\})")
                .expect("bounded variable redirect target")
        })
        .captures(inner)?;
    let (name, end) = match (captures.get(1), captures.get(2)) {
        (Some(bare), _) => (bare.as_str(), bare.end()),
        (None, Some(braced)) => (braced.as_str(), braced.end() + 1),
        (None, None) => return None,
    };
    if name == "HOME" {
        return None;
    }
    let rest = &inner[end..];
    let path = if rest.starts_with('/') {
        format!(".{rest}")
    } else {
        format!("./guard-variable-redirect.out{rest}")
    };
    Some(format!("{quote}{path}"))
}

pub(super) const VARIABLE_REDIRECT_REASON: &str = "HOL Guard could not match this command to the installed extension controls, so it stays blocked. It writes to a path that starts with a shell variable (such as `$TMPDIR`), which the shell only works out when the command runs. Spell the path out in full, inside the project or a temporary folder, or use the built-in write tool.";

pub(super) const HOME_REDIRECT_REASON: &str = "HOL Guard could not match this command to the installed extension controls, so it stays blocked. It writes to a path under the home folder (`~` or `$HOME`), which the shell only works out when the command runs. Write the output inside the project or a temporary folder instead, or use the built-in edit tool for a file in the home folder.";

pub(super) const STARTUP_SHELL_REASON: &str = "HOL Guard blocked this because the shell options run code that is not in the command text: startup files (`-l`, `-i`, `--login`, `--rcfile`, or any `zsh`) or modes that change how the script's words are read (`--posix`, `-O expand_aliases`, `-O nullglob`, `-a`, `-k`). Guard cannot review that code, so this cannot be approved. Run the script's commands directly, or as `bash -c '...'` with no other options; Guard reviews those the usual way.";

/// A check that ran out of time inspected nothing, so Guard asks rather
/// than deciding for the user. The card keeps Allow once and Always allow.
pub(crate) const TIMED_OUT_REVIEW_REASON: &str = "HOL Guard ran out of time checking this command against the installed extension controls, so it has not inspected the command and is asking you instead of deciding for you. This is usually temporary while the machine is busy, and running the same command again in a moment normally clears it. If it keeps happening, run each chained step as its own command, or run `hol-guard doctor`.";

pub(super) const EXPIRED_DEADLINE_REASON: &str = "HOL Guard ran out of time checking this command against the installed extension controls, so it stays blocked. This is usually temporary while the machine is busy: run the same command again in a moment. If it keeps happening, run each chained step as its own command, or ask the user to run `hol-guard doctor`.";

/// Tell the user how to restore protection when an unhealthy local authority,
/// not an administrator lockdown, is what blocks every command. Acknowledging
/// a degraded authority keeps the block, so only recovery is suggested.
pub(super) fn add_authority_repair_hint(
    result: &mut PreToolResultV1,
    health: &str,
    global_lockdown: bool,
) {
    if global_lockdown || result.reason_code != "native_command_control_authority_block" {
        return;
    }
    if !matches!(
        health,
        "degraded-unacknowledged" | "degraded-acknowledged" | "tampered" | "recovery-required"
    ) {
        return;
    }
    result.reason.push_str(
        " Run `hol-guard command controls recover-authority` in a terminal to restore protection.",
    );
}

impl super::CompiledNativeCommandControls {
    /// Segments an enabled GitHub permission-only owner (a proven read, a
    /// static pull-request proposal or a routine review-thread resolution)
    /// covers. A permission the user has not set keeps its packaged baseline,
    /// so an `allow` baseline counts until the user disables it. A segment is
    /// covered only when every GitHub permission it needs is enabled, so
    /// `gh auth status` needs both its local and remote reads.
    pub(crate) fn github_granted_segments(
        &self,
        observations: &[NativeCommandPermissionObservationV1],
    ) -> BTreeSet<usize> {
        let (mut granted, mut withheld) = (BTreeSet::new(), BTreeSet::new());
        for item in observations {
            let id = &item.permission_id;
            if item.mcp_tool.is_some() || !id.starts_with("command.github.permission.") {
                continue;
            }
            let target = if self.github_permission_granted(item) {
                &mut granted
            } else {
                &mut withheld
            };
            target.extend(item.matcher_evidence.iter().map(|e| e.segment_index));
        }
        granted.difference(&withheld).copied().collect()
    }

    fn github_permission_granted(&self, item: &NativeCommandPermissionObservationV1) -> bool {
        let id = item.permission_id.as_str();
        item.uncertainty_reasons.is_empty()
            && (self.explicitly_enabled_permissions.contains(id)
                || (!self.blocked_permissions.contains(id) && baseline_allows(&self.program, id)))
    }

    /// Whether every GitHub permission among `observations` is granted.
    pub(crate) fn github_permissions_granted(
        &self,
        observations: &[NativeCommandPermissionObservationV1],
    ) -> bool {
        observations
            .iter()
            .filter(|item| item.permission_id.starts_with("command.github.permission."))
            .all(|item| self.github_permission_granted(item))
    }
}

#[cfg(test)]
#[path = "native_command_startup_shell_tests.rs"]
mod startup_shell_tests;

#[cfg(test)]
#[path = "native_command_variable_redirect_tests.rs"]
mod variable_redirect_tests;

#[cfg(test)]
mod expired_proof_tests {
    use super::{explain_expired_proof, TIMED_OUT_REVIEW_REASON};
    use guard_contracts::PreToolResultV1;

    fn review(reason_code: &str, minimum_action: &str) -> PreToolResultV1 {
        let mut result = crate::pretool::evaluate_pre_tool_envelope(
            "omp",
            "PreToolUse",
            &serde_json::json!({"tool_name":"bash","tool_input":{"command":"git push"}}),
        );
        result.minimum_action = minimum_action.into();
        result.policy_action = minimum_action.into();
        result.reason_code = reason_code.into();
        result.reason = "matched rule".into();
        result
    }

    #[test]
    fn a_plain_review_left_by_a_spent_probe_budget_is_reported_as_a_timeout() {
        for reason in [
            "native_command_extension_review",
            "native_command_review_required",
        ] {
            let mut result = review(reason, "review");
            explain_expired_proof(&mut result, true);
            assert_eq!(
                result.reason_code,
                "native_command_extension_evaluation_timed_out"
            );
            assert_eq!(result.reason, TIMED_OUT_REVIEW_REASON);
            assert_eq!(result.minimum_action, "review");
        }
    }

    #[test]
    fn a_review_with_time_left_keeps_its_reason() {
        let mut result = review("native_command_extension_review", "review");
        explain_expired_proof(&mut result, false);
        assert_eq!(result.reason_code, "native_command_extension_review");
        assert_eq!(result.reason, "matched rule");
    }

    #[test]
    fn a_stronger_floor_or_a_reason_of_its_own_is_never_relabelled() {
        for (reason, action) in [
            ("native_command_extension_review", "block"),
            ("native_command_extension_review", "require-reapproval"),
            ("native_command_permission_disabled", "block"),
            ("native_git_helper_context_review", "review"),
            ("native_command_extension_uncertain", "review"),
        ] {
            let mut result = review(reason, action);
            explain_expired_proof(&mut result, true);
            assert_eq!(result.reason_code, reason, "{reason} at {action}");
            assert_eq!(result.minimum_action, action);
        }
    }
}

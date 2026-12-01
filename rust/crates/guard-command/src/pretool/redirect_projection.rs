//! Plain file redirects stop the shell parser from modelling a command at
//! all. This projection removes only literal-path output redirects and quoted
//! heredoc bodies fed to `cat`, so the command that actually executes keeps
//! every intrinsic and extension floor of its own. Any other redirect form,
//! and any projection that does not parse exactly, keeps the fail-closed path.

use crate::CommandModelRequestV1;
use guard_contracts::PreToolResultV1;
use targets::{
    bounded_write, plan_note_output_target, relative_saved_reads, safe_output_target,
    sibling_heredoc_target,
};

#[path = "redirect_git_chain.rs"]
pub(super) mod git_chain;
#[path = "redirect_input.rs"]
mod input;
#[path = "redirect_leading_chain.rs"]
mod leading_chain;
#[path = "redirect_stdin.rs"]
mod stdin;
pub(super) use stdin::{heredoc_records_commit_message, heredoc_segment, skip_bodies};
#[path = "redirect_targets.rs"]
mod targets;

#[derive(Debug, PartialEq, Eq)]
pub(super) struct RedirectProjection {
    pub(super) command: String,
    pub(super) writes_file: bool,
    /// Every file the redirects write passes the check a file-edit tool's
    /// write gets.
    pub(super) bounded_writes: bool,
    /// The files written beside local Git writes when [`git_chain::admits`]
    /// takes a chain; `None` for every other projection.
    pub(super) git_chain: Option<Vec<String>>,
    /// Every file written is a scratch file, where a network read's body
    /// may be saved.
    pub(super) scratch_writes: bool,
    /// [`crate::pretool::git_init_chain::admits`] took the chain, so only
    /// that proof may allow it: the targets were checked in the working
    /// directory, and a write after the `cd` lands in the new repository.
    init_chain: bool,
    /// The literal targets the removed redirects write.
    written: Vec<String>,
    /// Every redirect removed was an inert sink: a descriptor copy (`2>&1`)
    /// or a write to `/dev/null`. No file is opened and no standard input is
    /// supplied, so the projected text runs exactly the programs the raw text
    /// runs.
    pub(super) inert_sinks: bool,
    /// A plain `< path` was spelled as `cat path | cmd`, at the top level or
    /// inside a substitution, and nothing is written.
    pub(super) reads_input: bool,
    /// The execution sink peels the command's only file redirect, a trailing
    /// write to a scratch log, and writes that file itself, so the core runs
    /// contained and the redirect never reaches the sandbox.
    pub(super) sink_log: bool,
}

impl RedirectProjection {
    /// `text` with each later read of a written file below the working
    /// directory spelled relative, as [`project`] spells it.
    pub(super) fn relative_reads(&self, text: String, cwd: Option<&str>) -> String {
        relative_saved_reads(text, &self.written, cwd)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Quote {
    None,
    Single,
    Double,
}

const MAX_HEREDOC_DELIMITER: usize = 64;

/// The shell's successful no-op. It stands in for a command the projection
/// has nothing left to parse for, so the redirect it carries is still read
/// as the write it is.
const NO_OP: &str = "true";

pub(super) fn project(
    raw: &str,
    context: super::super::PathContext<'_>,
) -> Option<RedirectProjection> {
    // `$(cmd < path)` reads like `$(cat path | cmd)`; see [`substituted_input`].
    let substituted = super::substituted_input::rewrite(raw);
    let text = substituted.as_deref().unwrap_or(raw);
    let chars: Vec<char> = text.chars().collect();
    // `[[ a < b ]]` compares two words and opens nothing.
    let compares = crate::shell_conditional::comparison_positions(text);
    let mut out = String::with_capacity(raw.len());
    let mut quote = Quote::None;
    let mut escaped = false;
    let mut heredocs: Vec<(String, bool)> = Vec::new();
    let mut saw_stdin_data = false;
    // A here-string word may still expand a variable; a quoted heredoc body
    // is the literal bytes between its lines.
    let mut saw_here_string = false;
    // Whether a separator came after the literal standard input, so which
    // command the shell hands those bytes to is no longer in the text.
    let mut stdin_separated = false;
    // The single file a plain `< path` redirect reads, and where the command
    // it feeds starts in `out`.
    let mut input_source: Option<(String, usize)> = None;
    let mut input_site = input::InputSite::new();
    let mut removed = substituted.is_some();
    let mut targets: Vec<String> = Vec::new();
    let mut bounded_writes = true;
    let mut temporary_writes = true;
    let mut scratch_writes = true;
    // Whether a separator, group or substitution came before a file write,
    // so another step could run before the shell opens the file.
    let mut separated = false;
    let mut late_write = false;
    // Set once the text is not one pipeline whose last command alone writes.
    let mut beyond_pipeline = false;
    let mut index = 0usize;
    while index < chars.len() {
        let current = chars[index];
        if escaped {
            escaped = false;
            out.push(current);
            index += 1;
            continue;
        }
        match quote {
            Quote::Single => {
                if current == '\'' {
                    quote = Quote::None;
                }
                out.push(current);
                index += 1;
                continue;
            }
            Quote::Double => {
                if current == '"' {
                    quote = Quote::None;
                } else if current == '\\' {
                    escaped = true;
                }
                let opens = substitution(&chars, index);
                separated |= opens;
                if opens {
                    input_site.opaque();
                }
                beyond_pipeline |= opens;
                out.push(current);
                index += 1;
                continue;
            }
            Quote::None => {}
        }
        // The newline that opens a heredoc body ends a command the operator
        // already belongs to, so it separates nothing the operator has not
        // already reached. `&>` is a redirect rather than a separator.
        let opens_a_heredoc_body = current == '\n' && !heredocs.is_empty();
        let separates = !opens_a_heredoc_body
            && (matches!(current, ';' | '|' | '\n' | '(' | ')' | '{' | '}')
                || (current == '&' && chars.get(index + 1) != Some(&'>'))
                || substitution(&chars, index));
        separated |= separates;
        if separates {
            input_site.separator(&chars, index, &out);
        }
        stdin_separated |= saw_stdin_data && separates;
        beyond_pipeline |= separates
            && (!targets.is_empty() || !super::super::chain_temporary::plain_pipe(&chars, index));
        match current {
            '<' | '>' if compares.contains(&index) => {}
            '\'' => quote = Quote::Single,
            '"' => quote = Quote::Double,
            '\\' => escaped = true,
            '\n' if !heredocs.is_empty() => {
                out.push('\n');
                index = skip_heredoc_bodies(&chars, index + 1, &mut heredocs)?;
                // The newline closing the last body is consumed with it, and
                // it ends the command the shell handed those bytes to. Text
                // after it is another command, so which segment reads standard
                // input is no longer in the projected text, and a redirect
                // further on is no longer the leading write of the chain.
                if chars[index..].iter().any(|value| !value.is_whitespace()) {
                    separated = true;
                    stdin_separated = true;
                    beyond_pipeline = true;
                }
                continue;
            }
            '>' => {
                let written = targets.len();
                index = remove_output_redirect(
                    &chars,
                    index,
                    &mut out,
                    context,
                    &mut targets,
                    &mut bounded_writes,
                    &mut temporary_writes,
                )?;
                late_write |= separated && targets.len() > written;
                removed = true;
                continue;
            }
            '<' if chars.get(index + 1) == Some(&'<') && chars.get(index + 2) == Some(&'<') => {
                index = stdin::remove_here_string(&chars, index, &mut out)?;
                saw_stdin_data = true;
                saw_here_string = true;
                removed = true;
                continue;
            }
            '<' if chars.get(index + 1) == Some(&'<') => {
                heredoc_segment(&out)?;
                index = remove_quoted_heredoc(&chars, index, &mut out, &mut heredocs)?;
                saw_stdin_data = true;
                removed = true;
                continue;
            }
            '<' => {
                let site = (&input_site, separated, saw_stdin_data);
                index = input::remove(&chars, index, &mut out, site, &mut input_source)?;
                removed = true;
                continue;
            }
            _ => {}
        }
        out.push(current);
        index += 1;
    }
    if !removed || quote != Quote::None || escaped || !heredocs.is_empty() {
        return None;
    }
    let writes_file = !targets.is_empty();
    let command = out.trim().to_owned();
    // Only kept descriptor copies (`2>&1`, `2>/dev/null`) were seen. The
    // parser models those, and the command as written already gets the full
    // evaluation with every control, so a join with an uncontrolled raw
    // evaluation could only lose a proven allow or a configured denial.
    // A copy glued to a separator (`;2>&1`) is the same command as the
    // spaced form. Reparsing the spaced form would name the redirect as the
    // program and review an interpreter the raw text still fails closed on.
    if same_command_aside_from_descriptor_spacing(raw, &command) {
        return None;
    }
    // A redirect with no command word runs no program: the shell opens the
    // file it names and stops, which is the create or truncate `: > log`
    // spells with a no-op in front. Removing the redirect leaves nothing to
    // parse, so stand that no-op in its place and let the target check and
    // the sandbox decide the write exactly as they decide the spelled form.
    let command = if command.is_empty() {
        NO_OP.to_owned()
    } else {
        command
    };
    // `cmd < file` is `cat file | cmd`; see [`input`].
    let command = match &input_source {
        Some((source, at)) => input::splice(&out, command, source, *at)?,
        None => command,
    };
    let command = relative_saved_reads(command, &targets, context.cwd);
    let model = projected_model(&command)?;
    // An earlier segment could create a symlink before the shell opens a
    // target, so a chain may only write absolute temp files beside peers. A
    // single leading `cd` cannot move an absolute target; see
    // `chain_temporary_cd`.
    let temporary_chain =
        temporary_writes && super::super::chain_temporary_cd::temporary_peers_after_cd(&model);
    let chain = writes_file && model.segments.len() != 1 && !temporary_chain;
    let leading_write = chain && bounded_writes && !late_write && leading_chain::admits(&model);
    // Plain peers cannot change directory, rename a file or create a link,
    // so a write that follows one still opens the file the target check
    // proved: `cp /tmp/a.ts /tmp/b.ts && cat /tmp/a.ts > src/c.ts`.
    let peer_write = chain && bounded_writes && super::super::chain_temporary::peers_only(&model);
    // `gh api ... | base64 -d > /tmp/a.json` saves a pipeline's output the
    // way the same redirect on one command does. See `final_pipeline_write`.
    let pipe_write = chain
        && bounded_writes
        && temporary_writes
        && !beyond_pipeline
        && super::super::chain_temporary::final_pipeline_write(&model);
    scratch_writes &= targets.iter().all(|target| {
        crate::pretool::curl_reads::output_targets::scratch_output_target(target, context)
    });
    let git_chain =
        (chain && bounded_writes && git_chain::admits(&model, &targets)).then(|| targets.clone());
    let init_chain =
        chain && bounded_writes && crate::pretool::git_init_chain::admits(&model, &targets);
    if model.confidence != "exact"
        || model.uncertainty_reason.is_some()
        || model.segments.is_empty()
        || (chain
            && git_chain.is_none()
            && !leading_write
            && !init_chain
            && !peer_write
            && !pipe_write)
    {
        return None;
    }
    // A heredoc body and a here-string word are both stdin, so the command
    // has to be one that reads them as data rather than running them.
    if saw_stdin_data && !stdin::reads_data(&model, stdin_separated) {
        return None;
    }
    // Literal standard input leaves a bare `cat` that copies those bytes to
    // the redirect. A quoted heredoc body is literal text, so `cat > f <<'EOF'`
    // writes exactly what a file-write tool would, and the target check above
    // is the whole proof: a no-op stands in for the command. That holds on
    // hosts with no workspace sandbox to run the `cat` in, such as Windows. A
    // here-string word may expand a variable, so it keeps the sandbox route
    // except for a plan note in the harness home or a repository beside the
    // session's directory, which lie outside that sandbox.
    let command = if saw_stdin_data
        && stdin::is_bare_cat(&model)
        && bounded_writes
        && writes_file
        && targets.iter().all(|target| {
            !saw_here_string
                || plan_note_output_target(target, context)
                || sibling_heredoc_target(target, context)
        }) {
        NO_OP.to_owned()
    } else {
        command
    };
    Some(RedirectProjection {
        command,
        inert_sinks: !writes_file
            && !saw_stdin_data
            && input_source.is_none()
            && substituted.is_none(),
        reads_input: !writes_file && (input_source.is_some() || substituted.is_some()),
        writes_file,
        bounded_writes,
        git_chain,
        scratch_writes,
        init_chain,
        written: targets,
        sink_log: false,
    })
}

/// The command model of the projected text, reading the shell control flow
/// the parser does not model on its own.
///
/// `if cmd >/dev/null; then ...; fi` projects to an `if` the parser calls
/// compound shell, so the structural checks below would lose the command
/// they are meant to read and the projection would fail closed on a command
/// the flattened list allows. The envelope runs the same rewrite when it
/// evaluates the projected text, so flattening here only decides what those
/// checks see; the text this projection returns is still the one the shell
/// runs.
fn projected_model(command: &str) -> Option<crate::CanonicalCommandV1> {
    let parse = |text: &str| {
        crate::parse_command(&CommandModelRequestV1 {
            command: text.to_owned(),
            dialect: "posix".to_owned(),
            transport: "shell_string".to_owned(),
            extraction_provenance: "pre-tool-generic".to_owned(),
        })
        .ok()
    };
    let mut text = command.to_owned();
    let mut model = parse(&text)?;
    let mut rounds = 0usize;
    while (model.confidence != "exact" || model.uncertainty_reason.is_some())
        && rounds < super::super::MAX_REWRITE_ROUNDS
    {
        text = super::super::rewritten_command_list(&text)?;
        model = parse(&text)?;
        rounds += 1;
    }
    Some(model)
}

/// `$(` or a backquote: a command substitution runs before the redirect
/// that follows it opens its file.
fn substitution(chars: &[char], index: usize) -> bool {
    chars[index] == '`' || (chars[index] == '$' && chars.get(index + 1) == Some(&'('))
}

/// Keep the projected command's floors and raise them by any independent
/// floor of the raw command. The raw text's generic "unparsed command"
/// review is the only floor the projection discharges, except that a file
/// write still requires review unless its target passes the same check as a
/// file-edit tool's write and the command itself is allowed.
fn redirect_disqualifies_containment(reason: &str) -> bool {
    // A file redirect is a shell effect. Pytest and inline-eval profiles and
    // the proofs of Git's own writes are only valid for the exact command, so
    // the projection must not inherit them.
    // A network read's body is remote content, never a reviewed workspace edit.
    // The macOS read-only profiles split the raw text into the program's
    // arguments, so a redirect would reach the program instead of the shell.
    package_profile(reason)
        || matches!(
            reason,
            "native_git_readonly_containment_required"
                | "native_pytest_readonly_containment_required"
                | "native_python_eval_readonly_containment_required"
                | "native_node_eval_readonly_containment_required"
                | "native_bun_eval_readonly_containment_required"
                | "native_workspace_containment_required"
                | crate::pretool::git_config_reads::writes::REASON
                | crate::pretool::git_init_target::REASON
                | crate::pretool::curl_reads::NETWORK_READ_REASON
        )
}

/// The macOS package and Node tool profiles. A redirect disqualifies them; the
/// workspace sandbox may still take the command once its runner gate passes.
pub(super) fn package_profile(reason: &str) -> bool {
    matches!(
        reason,
        "native_package_test_readonly_containment_required"
            | "native_vitest_readonly_containment_required"
            | "native_node_tool_readonly_containment_required"
            | "native_node_test_readonly_containment_required"
            | "native_node_build_output_containment_required"
    )
}

/// The read-only profiles a plain output redirect disqualifies and the
/// workspace sandbox may take in their place. The package and Node tool
/// profiles run a project's own tool; the pytest profile runs the suite the
/// same workspace holds, and a chain as short as `pytest -q && echo done`
/// already reaches the sandbox, because two segments earn no profile of their
/// own. The single command belongs there for the same reason.
pub(super) fn redirected_profile(reason: &str) -> bool {
    package_profile(reason) || reason == "native_pytest_readonly_containment_required"
}

pub(super) fn join(
    mut projected: PreToolResultV1,
    raw: PreToolResultV1,
    projection: &RedirectProjection,
) -> PreToolResultV1 {
    let (writes_file, bounded_writes) = (projection.writes_file, projection.bounded_writes);
    // Stripping a benign descriptor copy must not replace an allow the raw
    // command already earned. A file write still goes through the floors below.
    if !writes_file
        && raw.decision == "allow"
        && matches!(raw.minimum_action.as_str(), "allow" | "warn")
    {
        return raw;
    }
    // A network read's body may still be saved to a scratch file, which no
    // tool loads on its own.
    let scratch_body = projection.scratch_writes
        && projected.reason_code == crate::pretool::curl_reads::NETWORK_READ_REASON;
    let other_proof =
        projection.init_chain && projected.reason_code != crate::pretool::git_init_chain::REASON;
    // A scratch log the sink writes itself leaves the core's own sandbox
    // route intact: the redirect is peeled before anything runs.
    let sink_log = projection.sink_log
        && projected.minimum_action == "sandbox-required"
        && !projected.action.sensitive_target
        && !raw.action.sensitive_target
        && !other_proof;
    if writes_file
        && !scratch_body
        && !sink_log
        && (other_proof || redirect_disqualifies_containment(&projected.reason_code))
    {
        write_review(&mut projected);
        projected.explicitly_benign = false;
    }
    projected.action.sensitive_target |= raw.action.sensitive_target;
    projected.action.bounded &= raw.action.bounded;
    // The raw text's sandbox route is the fallback for a write the parser
    // could not bound. Once the projection has bounded every target, it
    // discharges that route the same way it discharges the generic review.
    let contained_fallback =
        bounded_writes && raw.reason_code == "native_workspace_containment_required";
    // Removing an inert sink -- `2>&1`, `2>/dev/null`, `>/dev/null` -- leaves
    // the same programs with the same arguments and opens no file, so the
    // projection is the whole command. The raw pass beside it is evaluated
    // without the caller's command extensions and fails closed on the redirect
    // text the parser leaves in place, so letting it outrank the projection
    // cost a Git step the Allow it keeps when the quiet redirect is absent.
    if raw.reason_code != "native_command_review_required"
        && raw.reason_code != "native_command_extension_evaluation_failed"
        && !contained_fallback
        && !projection.inert_sinks
        && rank(&raw.minimum_action) > rank(&projected.minimum_action)
    {
        projected.minimum_action = raw.minimum_action;
        projected.policy_action = raw.policy_action;
        projected.decision = raw.decision;
        projected.reason_code = raw.reason_code;
        projected.reason = raw.reason;
        // The raw text can earn a read-only profile on its own, which the
        // redirect disqualifies too; its workspace sandbox route stays.
        let profile = &projected.reason_code;
        if writes_file
            && (package_profile(profile) || profile.ends_with("_readonly_containment_required"))
        {
            write_review(&mut projected);
        }
    }
    // `echo done > notes.txt` is the same edit an agent's own write tool makes.
    let bounded = bounded_writes
        && projected.minimum_action == "allow"
        && projected.decision == "allow"
        && !projected.action.sensitive_target;
    if writes_file && !bounded && rank(&projected.minimum_action) < rank("review") {
        write_review(&mut projected);
    }
    projected.explicitly_benign &=
        projected.minimum_action == "allow" && !projected.action.sensitive_target;
    projected
}

fn write_review(result: &mut PreToolResultV1) {
    result.minimum_action = "review".into();
    result.policy_action = "review".into();
    result.decision = "deny".into();
    result.reason_code = "native_command_redirect_write_review".into();
    result.reason =
        "HOL Guard requires review because this command writes its output to a file.".into();
}

fn rank(action: &str) -> u8 {
    match action {
        "allow" => 0,
        "warn" => 1,
        "review" => 2,
        "require-reapproval" => 3,
        "sandbox-required" => 4,
        _ => 5,
    }
}

/// `2>&1` and `2>/dev/null` glued to `;`, `|`, or `&` name the same command
/// as the form with a space. Other redirects stay in the comparison, so
/// removing `> out` beside a kept copy still counts as a change.
fn same_command_aside_from_descriptor_spacing(raw: &str, command: &str) -> bool {
    spaced_descriptor_copies(raw)
        .split_whitespace()
        .eq(spaced_descriptor_copies(command).split_whitespace())
}

fn spaced_descriptor_copies(text: &str) -> String {
    const COPIES: &[&str] = &["2>&1", "2>/dev/null"];
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len() + 4);
    let mut index = 0usize;
    while index < chars.len() {
        if matches!(chars[index], ';' | '|' | '&') {
            if let Some(copy) = COPIES.iter().copied().find(|copy| {
                chars[index + 1..]
                    .iter()
                    .copied()
                    .take(copy.chars().count())
                    .eq(copy.chars())
            }) {
                out.push(chars[index]);
                out.push(' ');
                out.push_str(copy);
                index += 1 + copy.chars().count();
                continue;
            }
        }
        out.push(chars[index]);
        index += 1;
    }
    out
}

fn remove_output_redirect(
    chars: &[char],
    start: usize,
    out: &mut String,
    context: super::super::PathContext<'_>,
    targets: &mut Vec<String>,
    bounded_writes: &mut bool,
    temporary_writes: &mut bool,
) -> Option<usize> {
    let mut index = start + 1;
    let descriptor = trailing_word(out).to_owned();
    let duplicate = chars.get(index) == Some(&'&');
    match descriptor.as_str() {
        "" => {}
        "1" | "2" | "&" => {
            out.truncate(out.len() - 1);
        }
        _ if descriptor.chars().all(|value| value.is_ascii_digit()) => return None,
        _ => {}
    }
    if duplicate {
        // Only stderr-to-stdout is a bounded descriptor copy.
        if descriptor != "2"
            || chars.get(index + 1) != Some(&'1')
            || !boundary(chars.get(index + 2))
        {
            return None;
        }
        out.push_str(" 2>&1");
        return Some(index + 2);
    }
    if chars.get(index) == Some(&'>') {
        index += 1;
    }
    if matches!(chars.get(index), Some('|' | '(' | '>' | '<' | '&')) {
        return None;
    }
    while matches!(chars.get(index), Some(' ' | '\t')) {
        index += 1;
    }
    let target_start = index;
    while chars
        .get(index)
        .is_some_and(|value| !value.is_whitespace() && !matches!(value, ';' | '|' | '&' | ')'))
    {
        index += 1;
    }
    let target: String = chars[target_start..index].iter().collect();
    if target == "/dev/null" {
        // Stderr-to-null is part of the read-only proof. Dropping it makes a
        // benign pipeline look like an unproven command.
        if descriptor == "2" {
            out.push_str("2>/dev/null");
        }
        out.push(' ');
        return Some(index);
    }
    if !safe_output_target(&target, context) {
        return None;
    }
    *bounded_writes &= bounded_write(&target, context);
    *temporary_writes &= super::super::chain_temporary::temporary_file_target(
        &target,
        context.home_dir,
        context.cwd,
    );
    targets.push(target);
    out.push(' ');
    Some(index)
}

pub(super) fn remove_quoted_heredoc(
    chars: &[char],
    start: usize,
    out: &mut String,
    heredocs: &mut Vec<(String, bool)>,
) -> Option<usize> {
    if chars.get(start + 1) != Some(&'<') || chars.get(start + 2) == Some(&'<') {
        return None;
    }
    if !trailing_word(out).is_empty() {
        return None;
    }
    let mut index = start + 2;
    let strip_tabs = chars.get(index) == Some(&'-');
    if strip_tabs {
        index += 1;
    }
    while matches!(chars.get(index), Some(' ' | '\t')) {
        index += 1;
    }
    // An unquoted delimiter expands `$(...)` inside the body.
    let delimiter_quote = *chars
        .get(index)
        .filter(|value| matches!(value, '\'' | '"'))?;
    index += 1;
    let delimiter_start = index;
    while chars
        .get(index)
        .is_some_and(|value| value.is_ascii_alphanumeric() || *value == '_')
    {
        index += 1;
    }
    let delimiter: String = chars[delimiter_start..index].iter().collect();
    if delimiter.is_empty()
        || delimiter.len() > MAX_HEREDOC_DELIMITER
        || chars.get(index) != Some(&delimiter_quote)
        || !boundary(chars.get(index + 1))
    {
        return None;
    }
    heredocs.push((delimiter, strip_tabs));
    out.push(' ');
    Some(index + 1)
}

pub(super) fn skip_heredoc_bodies(
    chars: &[char],
    mut index: usize,
    heredocs: &mut Vec<(String, bool)>,
) -> Option<usize> {
    for (delimiter, strip_tabs) in heredocs.drain(..) {
        loop {
            if index >= chars.len() {
                return None;
            }
            let end = chars[index..]
                .iter()
                .position(|value| *value == '\n')
                .map_or(chars.len(), |offset| index + offset);
            let line: String = chars[index..end].iter().collect();
            let line = if strip_tabs {
                line.trim_start_matches('\t')
            } else {
                line.as_str()
            };
            let matched = line == delimiter;
            index = end + 1;
            if matched {
                break;
            }
        }
    }
    Some(index.min(chars.len()))
}

pub(super) fn trailing_word(out: &str) -> &str {
    let start = out
        .rfind(|value: char| value.is_whitespace() || matches!(value, ';' | '|'))
        .map_or(0, |position| position + 1);
    &out[start..]
}

pub(super) fn boundary(value: Option<&char>) -> bool {
    value.is_none_or(|value| value.is_whitespace() || matches!(value, ';' | '|' | '&' | '<' | '>'))
}

#[cfg(test)]
#[path = "redirect_projection_tests.rs"]
mod tests;

#[cfg(all(test, unix))]
#[path = "redirect_scratch_tests.rs"]
mod scratch_tests;

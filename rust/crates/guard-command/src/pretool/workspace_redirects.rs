//! Redirects inside the workspace sandbox.
//!
//! The ordinary redirect projection removes a write only from a single
//! segment and only to a bounded, non-hidden target, because outside a
//! sandbox an earlier segment could retarget the write through `cd` or a
//! symlink. Inside `workspace-contained-v1` the kernel confines every write
//! and read, so compound commands whose redirects name literal paths may run
//! there too. This projection removes those redirects so the command that
//! remains can be classified exactly. It never decides by itself: the
//! projected command must still earn the workspace profile, and the raw text
//! is what runs.

use std::path::Path;
use std::time::Instant;

use crate::pretool::workspace_contained::environment_reads;
use guard_contracts::{GuardExecutionEnvironmentV1, PreToolResultV1};
use serde_json::Value;

use super::redirect_projection::{
    boundary, heredoc_segment, remove_quoted_heredoc, skip_bodies, trailing_word,
};
use crate::native_command_controls::{
    python_stdin, without_local_pythonpath, CompiledNativeCommandControls,
};
use crate::pretool::workspace_contained::Shape;
use crate::CommandModelRequestV1;

/// What the removed redirects name.
#[derive(Default)]
struct Named {
    /// Any file other than `/dev/null`, read or written.
    files: bool,
    /// Those the command writes.
    written: Vec<String>,
}

impl Named {
    /// Whether the command writes a file host tools act on.
    fn writes_a_host_trigger(&self) -> bool {
        use crate::pretool::workspace_contained::host_triggers::is_host_trigger;
        self.written.iter().any(|target| is_host_trigger(target))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Quote {
    None,
    Single,
    Double,
}

/// The command with every literal-path redirect, descriptor copy and quoted
/// `cat` heredoc removed, for the workspace sandbox's own shape of `raw`. A
/// quoted heredoc may also carry the message of a `git commit -F -`, or feed
/// `python3` or `python3 -` a program that meets the bar a script file in the
/// workspace meets (`redirect_stdin`); the projection keeps the interpreter,
/// so every control still sees it. A program the workspace holds as a file
/// may be fed its data the same way (`input::takes_data`). `None` when nothing was removed or any
/// redirect has another form: process substitution, a computed or
/// home-relative target, a descriptor above 2, a herestring, or a heredoc fed
/// to anything else.
///
/// A program fed to Python after plain readers or a `cd` is projected only
/// where `contained`, which routes it to the sandbox, took its lead: readers
/// exactly as `raw` runs them, or a `cd` to `workspace` or a folder in it.
pub(crate) fn project_for_workspace(raw: &str, workspace: &Path) -> Option<String> {
    let (projected, _, _, entered) = project_scan(raw, Some(workspace))?;
    (!entered || readers::lead_runs_in(&projected, raw, workspace)).then_some(projected)
}

/// [`project_for_workspace`] with no Python program after a lead taken, as
/// every route but `contained` reads it.
#[cfg(test)]
pub(crate) fn project(raw: &str) -> Option<String> {
    project_scan(raw, None).and_then(|(projected, _, _, entered)| (!entered).then_some(projected))
}

/// The projection of `raw` with no Python program after a lead, and whether
/// any removed redirect names a file other than `/dev/null`, which no link in
/// the workspace can retarget.
pub(crate) fn project_naming_files(raw: &str) -> Option<(String, bool)> {
    project_scan(raw, None)
        .and_then(|(projected, _, named, entered)| (!entered).then_some((projected, named.files)))
}

/// The projection of `raw` with, for each byte of the projection, the index of the raw
/// character it came from. Bytes the projection inserts take the index of the
/// redirect they replace.
pub(crate) fn project_mapped(raw: &str) -> Option<(String, Vec<usize>)> {
    project_scan(raw, None).map(|(projected, map, _, _)| (projected, map))
}

/// The last field: Python after a leading `cd` or readers, which only `contained` takes.
fn project_scan(raw: &str, workspace: Option<&Path>) -> Option<(String, Vec<usize>, Named, bool)> {
    let chars: Vec<char> = raw.chars().collect();
    let mut out = String::with_capacity(raw.len());
    let mut map: Vec<usize> = Vec::with_capacity(raw.len());
    let mut heredocs: Vec<(String, bool)> = Vec::new();
    // Whether each pending heredoc feeds Python its program.
    let mut programs: Vec<bool> = Vec::new();
    // Whether a program fed to Python needs the script-file bar.
    let mut wide = false;
    let (mut quote, mut escaped, mut removed) = (Quote::None, false, false);
    let mut named = Named::default();
    let mut index = 0usize;
    let mut origin = 0usize;
    while index < chars.len() {
        // Bytes kept from earlier iterations are never rewritten, so only
        // the ones the last iteration appended need an origin.
        map.truncate(out.len());
        map.resize(out.len(), origin);
        origin = index;
        let current = chars[index];
        if escaped {
            escaped = false;
            out.push(current);
            index += 1;
            continue;
        }
        match quote {
            Quote::Single => {
                quote = if current == '\'' { Quote::None } else { quote };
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
                out.push(current);
                index += 1;
                continue;
            }
            Quote::None => {}
        }
        match current {
            '\'' => quote = Quote::Single,
            '"' => quote = Quote::Double,
            '\\' => escaped = true,
            '\n' if !heredocs.is_empty() => {
                out.push('\n');
                index = skip_bodies(
                    &chars,
                    index + 1,
                    &mut heredocs,
                    &mut programs,
                    &mut wide,
                    workspace,
                )?;
                continue;
            }
            '<' if chars.get(index + 1) == Some(&'<') => {
                // A heredoc is stdin. `cat` treats it as data and `git commit
                // -F -` records it as the message, exactly as the decision's
                // own projection reads both; Python runs it, so its body is
                // checked once it is read.
                let segment = heredoc_segment(&out)?.trim();
                // A local `PYTHONPATH` only widens the import path inside
                // the workspace, as the `-c` spelling with it already runs.
                let program = python_stdin(without_local_pythonpath(segment, workspace));
                wide |= program && !segment.ends_with(" -");
                if segment != "cat" && !program && !input::takes_data(segment, workspace) {
                    return None;
                }
                index = remove_quoted_heredoc(&chars, index, &mut out, &mut heredocs)?;
                programs.push(program);
                index = rejoin(&chars, index, &mut out);
                removed = true;
                continue;
            }
            '<' | '>' => {
                index = remove_redirect(&chars, index, &mut out, &mut named)?;
                index = rejoin(&chars, index, &mut out);
                removed = true;
                continue;
            }
            _ => {}
        }
        out.push(current);
        index += 1;
    }
    map.truncate(out.len());
    map.resize(out.len(), origin);
    if !removed || quote != Quote::None || escaped || !heredocs.is_empty() {
        return None;
    }
    let lead = out.len() - out.trim_start().len();
    let projected = out.trim();
    // The `&` that backgrounds the whole command is read off here too.
    // Backgrounding starts exactly the programs the foreground text names, and
    // the sandbox runs the raw bytes either way. Keeping the `&` left the
    // projection unmodelled, which cost a redirect beside it this route.
    let projected = crate::pretool::script_content::foreground_job(projected).unwrap_or(projected);
    let entered = wide && !crate::pretool::script_content::fed::python_alone(projected, workspace);
    if entered && !readers::python_after_lead(projected, workspace) {
        return None;
    }
    let map = map[lead..lead + projected.len()].to_vec();
    Some((projected.to_owned(), map, named, entered))
}

/// The shape the projected command earns, with a bootstrapped `git init`
/// sliced from the raw bytes that will run. `None` when the init segment
/// itself carried a redirect, so the raw text cannot be split the same way.
pub(crate) fn contained_shape(raw: &str, projected: &str, workspace: &Path) -> Option<Shape> {
    // Projected the way `contained` projected it, so a fed program that
    // names the workspace by its absolute path projects the same here.
    let (mapped, map, named, _) = project_scan(raw, Some(workspace))?;
    // The projection no longer names the files the command writes.
    if mapped != projected || named.writes_a_host_trigger() {
        return None;
    }
    let model = crate::parse_command(&CommandModelRequestV1 {
        command: projected.to_owned(),
        dialect: "posix".into(),
        transport: "shell_string".into(),
        extraction_provenance: "pre-tool-generic".into(),
    })
    .ok()?;
    let mut shape = crate::pretool::command_shape(&model, workspace, Some(projected))?;
    // Stripping the redirects drops the files they feed an outside script;
    // the sandbox reads them as the raw text does.
    for (_, path) in crate::pretool::workspace_contained::script_inputs(raw, projected, workspace) {
        if !shape.read_files.contains(&path) {
            shape.read_files.push(path);
        }
    }
    let Some((start, end)) = shape.init_span else {
        return Some(shape);
    };
    let origin = |position: usize| {
        let byte = projected.char_indices().nth(position)?.0;
        map.get(byte).copied()
    };
    let (raw_start, raw_end) = (origin(start)?, origin(end.checked_sub(1)?)? + 1);
    let raw_chars: Vec<char> = raw.chars().collect();
    let init: String = raw_chars.get(raw_start..raw_end)?.iter().collect();
    let expected: String = projected.chars().skip(start).take(end - start).collect();
    if init != expected {
        return None;
    }
    let (prefix, rest) =
        crate::pretool::workspace_contained::split_at_init(raw, raw_start, raw_end)?;
    if shape.prefix.is_some() != prefix.is_some()
        || shape.remainder.as_ref().is_some_and(String::is_empty) != rest.is_empty()
    {
        return None;
    }
    shape.prefix = prefix;
    shape.remainder = Some(rest);
    Some(shape)
}

/// Leaves one space where a redirect was, so the projection keeps the
/// spacing the parser normalizes to.
fn rejoin(chars: &[char], mut index: usize, out: &mut String) -> usize {
    // An escaped space is part of a word; dropping it could join lines.
    while out.ends_with([' ', '\t']) && !out[..out.len() - 1].ends_with('\\') {
        out.pop();
    }
    while matches!(chars.get(index), Some(' ' | '\t')) {
        index += 1;
    }
    if !out.is_empty() && chars.get(index).is_some_and(|value| *value != '\n') {
        out.push(' ');
    }
    index
}

/// A compound command whose redirects all name literal paths runs in the
/// workspace sandbox when the command without them earns that profile and
/// the raw text targets nothing sensitive. The sandbox confines the files the
/// redirects open, which the single-segment projection cannot prove.
/// [`contained`] adds the folder a leading `cd` enters.
///
/// `boxed` sends a command there too that would run directly in this folder,
/// for a caller whose whole command does not.
#[allow(clippy::too_many_arguments)]
fn contained_here(
    harness: &str,
    event: &str,
    payload: &Value,
    command: &str,
    controls: Option<&CompiledNativeCommandControls>,
    deadline: Option<Instant>,
    context: crate::pretool::PathContext<'_>,
    execution_environment: Option<&GuardExecutionEnvironmentV1>,
    boxed: bool,
) -> Option<PreToolResultV1> {
    if !crate::pretool::workspace_contained::host_eligible(harness, event, payload) {
        return None;
    }
    // A command the bounded-write projection takes runs directly instead: a
    // single command, or a chain whose only write is its first step's,
    // followed by plain readers. One it declines, such as a write to
    // `.tool-versions`, or a chain beside local Git writes, runs here.
    // The sandbox runs in the admitted workspace, so a fed program may name it
    // by its absolute path as well as by a relative one.
    let admitted = crate::pretool::workspace_contained::sandbox_directory(context);
    let (stripped, _, named, entered) = project_scan(command, admitted.as_deref())?;
    // The sandbox would only deny a write to a file host tools act on, so it
    // keeps a review a person can approve.
    if named.writes_a_host_trigger() {
        return None;
    }
    if entered && !readers::lead_admitted(&stripped, command, context) {
        return None;
    }
    // Removing an input redirect drops the program it feeds, so a program
    // that needs the network or a credential store, itself or through a
    // local module it imports, or opens a system file the sandbox still lets
    // it read, or reaches past the workspace in a way the sandbox does not
    // take away, keeps the review of the text as sent.
    // The scans read no wrapper, so a Python program behind `timeout` is
    // scanned as it reads without one, too.
    let peeled = crate::native_command_controls::without_python_timeouts(command);
    let withheld = |text: &str| {
        crate::pretool::script_content::fed::text_needs_withheld(text, context)
            || crate::pretool::script_content::text_names_system_file(text, context)
            || crate::pretool::script_content::text_spells_destructive_git(text, context)
            || crate::pretool::literal_secrets::holds_literal_secret(text)
            || crate::pretool::hook_neutering::neuters_git_hooks(text)
    };
    if withheld(command) || (peeled != command && withheld(&peeled)) {
        return None;
    }
    let direct = super::redirect_projection::project(command, context);
    if direct.as_ref().is_some_and(|projection| {
        input::spelled_read_allowed(
            harness,
            event,
            payload,
            command,
            projection,
            controls,
            deadline,
            context,
            execution_environment,
        )
    }) {
        return None;
    }
    // A later read of a written file spelled from the root names what the
    // projection's relative spelling names, so both earn the same floor.
    let projected_text = match &direct {
        Some(projection) => projection.relative_reads(stripped.clone(), context.cwd),
        None => stripped.clone(),
    };
    let projected_payload =
        super::command_rewrite::payload_with_command(payload, command, &projected_text);
    let projected = {
        // The projected text names no file it writes, and the checks ahead of
        // the sandbox judge those as well.
        let _written =
            crate::pretool::workspace_contained::entry::judge_as_written(command, &named.written);
        super::evaluate_envelope(
            harness,
            event,
            &projected_payload,
            controls,
            deadline,
            context,
            execution_environment,
            false,
        )
    };
    let workspace = admitted?;
    // The projected text no longer shows a second input.
    if crate::pretool::workspace_contained::entry::piped_and_redirected_names_keep_review(
        command,
        &workspace,
        context.home_dir.map(Path::new),
    ) {
        return None;
    }
    // A redirect aimed outside the workspace is not workspace work: the
    // sandbox would only refuse the write, so it keeps its review.
    // A file fed to an outside script is read-granted by its shape, and a
    // file the command also writes is never one of them.
    let inputs = crate::pretool::workspace_contained::script_inputs(command, &stripped, &workspace);
    let fed: Vec<&str> = inputs.iter().map(|(operand, _)| operand.as_str()).collect();
    if crate::pretool::workspace_contained::redirect_leaves(command, &workspace, &fed) {
        return None;
    }
    // A projection that earns a plain allow runs in the sandbox too: the
    // redirects still need its confinement, and the command needs nothing
    // the sandbox withholds when it stays offline.
    let single = boxed || direct.is_none();
    let runs_directly = !boxed
        && direct
            .is_some_and(|projection| projection.bounded_writes && projection.git_chain.is_none());
    // File-free redirects need no sandbox, so keep the extension Allow.
    let allowed = projected.minimum_action == "allow"
        && !projected.action.sensitive_target
        && !runs_directly
        && named.files
        && stays_offline(&projected_text, single);
    // The workspace route handles redirects that disqualify narrower profiles.
    // Bounded output filters peel `2>&1` themselves and retain their profile.
    let home = context.home_dir.map(Path::new);
    let narrower = super::redirect_projection::redirected_profile(&projected.reason_code)
        && projected.minimum_action == "sandbox-required"
        && !projected.action.sensitive_target
        && !narrower_sink_runs(command, context)
        && crate::pretool::workspace_contained::runner::runners_admitted(
            &stripped, &workspace, home,
        )
        && crate::pretool::workspace_git_environment::session_git_variables(execution_environment)
            .and_then(|variables| {
                crate::pretool::workspace_git_config::workspace_write_denials(
                    &workspace, home, &variables,
                )
            })
            .is_some();
    // The user may still approve a run only a file it writes over holds back.
    let asks = crate::pretool::workspace_contained::entry::written_over::asks(&projected);
    if projected.reason_code != crate::pretool::workspace_contained::REASON
        && !allowed
        && !narrower
        && !asks
    {
        return None;
    }
    // The sandbox runs the command as written, so its shape is the stripped text's.
    contained_shape(command, &stripped, &workspace)?;
    let reviewed_payload = readers::reviewed_payload(payload, command, &stripped, entered);
    let raw = super::evaluate_envelope(
        harness,
        event,
        &reviewed_payload,
        None,
        deadline,
        context,
        execution_environment,
        false,
    );
    // On macOS the raw text can earn the same narrower profile on its own.
    let raw_reviewed = readers::reviewed_alone(&raw.reason_code, entered)
        || (narrower && raw.reason_code == projected.reason_code);
    let environment_only = environment_reads::reviewed_read(&raw, command);
    // A program whose only sensitive mark is a protected word in its text,
    // such as a test building `http://:password@host/`, runs in the sandbox,
    // which withholds every credential path, once the workspace holds no
    // credential-named file the sandbox would leave readable. The walk covers
    // the admitted workspace only, so a program run after a `cd` elsewhere,
    // whose files the walk never saw, keeps its review.
    let keyword_only = !environment_only
        && !entered
        && crate::pretool::workspace_contained::sensitive::reviewed_read(
            &raw,
            command,
            context,
            &reviewed_payload,
            &workspace,
        );
    if (raw.action.sensitive_target || !raw_reviewed) && !environment_only && !keyword_only {
        return None;
    }
    let mut projected = projected;
    if allowed || narrower {
        crate::pretool::workspace_contained::mark_contained(&mut projected);
    }
    Some(projected)
}

/// An allowed command still works in the sandbox when it reaches no
/// network, unlike GitHub and registry queries or Git remote operations.
/// A single command counts only when `single` says the bounded-write
/// projection will not run it directly.
fn stays_offline(projected: &str, single: bool) -> bool {
    let Ok(model) = crate::parse_command(&CommandModelRequestV1 {
        command: projected.to_owned(),
        dialect: "posix".into(),
        transport: "shell_string".into(),
        extraction_provenance: "pre-tool-generic".into(),
    }) else {
        return false;
    };
    (model.segments.len() > 1 || (single && model.segments.len() == 1))
        && !model.segments.iter().any(|segment| {
            let Some(executable) = segment.executable.as_deref() else {
                return true;
            };
            let any = |verbs: &[&str]| {
                segment
                    .arguments
                    .iter()
                    .any(|argument| verbs.contains(&argument.as_str()))
            };
            match crate::pretool::executable_basename(executable) {
                "gh" | "curl" | "kubectl" => true,
                // `git remote -v` and `git remote get-url` print the
                // configuration; only the other remote verbs dial out.
                "git" => {
                    any(&[
                        "fetch",
                        "pull",
                        "push",
                        "ls-remote",
                        "clone",
                        "remote",
                        "submodule",
                    ]) && !crate::pretool::workspace_contained::remote_listing::listing(
                        &segment.arguments,
                    )
                }
                "npm" | "pnpm" | "yarn" | "bun" => any(&[
                    "view", "info", "show", "v", "outdated", "search", "ping", "whoami", "audit",
                ]),
                _ => false,
            }
        })
}

/// Whether the narrower read-only sink runs `raw` as issued: its only
/// redirect is the `2>&1` it peels from the core (`contained_core`).
fn narrower_sink_runs(raw: &str, context: crate::pretool::PathContext<'_>) -> bool {
    crate::parse_command(&CommandModelRequestV1 {
        command: raw.to_owned(),
        dialect: "posix".into(),
        transport: "shell_string".into(),
        extraction_provenance: "pre-tool-generic".into(),
    })
    .ok()
    .is_some_and(|model| {
        crate::pretool::contained_wrapper::contained_core(&model, context).is_some()
            && crate::pretool::contained_wrapper::sink_peels_leading_cd(&model, context)
    })
}

fn remove_redirect(
    chars: &[char],
    start: usize,
    out: &mut String,
    named: &mut Named,
) -> Option<usize> {
    let input = chars[start] == '<';
    let mut index = start + 1;
    let descriptor = trailing_word(out).to_owned();
    let merged_streams = !input && descriptor == "&";
    match descriptor.as_str() {
        "" => {}
        "1" | "2" if !input => out.truncate(out.len() - 1),
        "0" if input => out.truncate(out.len() - 1),
        _ if descriptor.chars().all(|value| value.is_ascii_digit()) => return None,
        // `&>` sends both streams to the file. POSIX `sh` reads it as the
        // job separator followed by a redirect, which writes the same file
        // after starting the same program, so both readings name the same
        // write and the spelling decides with `> f 2>&1`.
        "&" if !input => out.truncate(out.len() - 1),
        _ if descriptor.ends_with('&') => return None,
        _ => {}
    }
    if chars.get(index) == Some(&'&') {
        // A descriptor copy between stdout and stderr moves no file data.
        // The `)` that closes a subshell ends the copy as a blank does:
        // `(npm test 2>&1 || true)` copies the descriptor inside the group.
        let after = chars.get(index + 2);
        if input
            || !matches!(chars.get(index + 1), Some('1' | '2'))
            || !(boundary(after) || after == Some(&')'))
        {
            return None;
        }
        out.push(' ');
        return Some(index + 2);
    }
    if !input && matches!(chars.get(index), Some('>' | '|')) {
        index += 1;
    }
    if matches!(chars.get(index), Some('|' | '(' | '>' | '<' | '&')) {
        return None;
    }
    while matches!(chars.get(index), Some(' ' | '\t')) {
        index += 1;
    }
    let target_start = index;
    while chars.get(index).is_some_and(|value| {
        !value.is_whitespace() && !matches!(value, ';' | '|' | '&' | ')' | '(' | '<' | '>')
    }) {
        index += 1;
    }
    let target: String = chars[target_start..index].iter().collect();
    if !literal_target(&target) {
        return None;
    }
    if merged_streams {
        // The two readings of `&>` only name the same work while the
        // redirect ends its segment. A word after the target is an argument
        // to the same program in `bash` and the start of a second command in
        // POSIX `sh`, which runs it after backgrounding the first. The
        // sandbox runs the raw bytes, so a projection that modelled only the
        // `bash` reading would hand the classifier a command the other shell
        // never runs and hide the one it does.
        let mut after = index;
        while matches!(chars.get(after), Some(' ' | '\t')) {
            after += 1;
        }
        if !matches!(chars.get(after), None | Some(';' | '|' | '&' | '\n' | ')')) {
            return None;
        }
    }
    if target != "/dev/null" {
        named.files = true;
        if !input {
            named.written.push(target);
        }
    }
    out.push(' ');
    Some(index)
}

/// A path the shell opens exactly as written: no expansion, glob, quote or
/// home prefix. The sandbox decides whether it may be written.
fn literal_target(target: &str) -> bool {
    !target.is_empty()
        && target.len() <= 4096
        && !target.starts_with(['-', '~'])
        && target
            .chars()
            .all(|value| value.is_ascii_alphanumeric() || "._-/+@%,=:".contains(value))
}

#[path = "workspace_redirects_cd.rs"]
mod cd;
#[path = "workspace_redirects_input.rs"]
mod input;
#[cfg(unix)]
#[path = "workspace_redirects_project.rs"]
mod project;
#[path = "workspace_redirects_readers.rs"]
mod readers;
#[path = "workspace_redirects_subfolder.rs"]
mod subfolder;
pub(super) use subfolder::contained;
#[cfg(test)]
#[path = "workspace_redirects_tests.rs"]
mod tests;

//! The hook's half of the unread screen, which can ask for the decision the
//! parts of a command get by themselves.

use super::harm::quotes::another_reading;
use super::{parse, parsed_in_full, unread, Call};
use crate::native_command_controls::CompiledNativeCommandControls;
use crate::CanonicalCommandV1;
use guard_contracts::PreToolResultV1;
use std::path::Path;

/// Whether the words of a command not read in full keep its decision: they
/// name a credential file, a program one of them feeds is held by the script
/// screens, or the parts written out as one command would not run without a
/// review.
pub(super) fn keeps_review(
    result: &PreToolResultV1,
    call: &Call<'_>,
    model: &CanonicalCommandV1,
    controls: &CompiledNativeCommandControls,
    cwd: &Path,
) -> bool {
    let issued = call.command_text.unwrap_or(&model.normalized_text);
    written_keeps_review(result, call, model, controls, cwd, issued)
        || another_reading(issued, |model, text| {
            let call = Call {
                command_text: Some(text),
                ..*call
            };
            written_keeps_review(result, &call, model, controls, cwd, issued)
        })
}

/// `issued` is the text the call's payload holds.
fn written_keeps_review(
    result: &PreToolResultV1,
    call: &Call<'_>,
    model: &CanonicalCommandV1,
    controls: &CompiledNativeCommandControls,
    cwd: &Path,
    issued: &str,
) -> bool {
    if unread::read_in_full(model) {
        return false;
    }
    let text = call.command_text.unwrap_or(&model.normalized_text);
    let reading = unread::read(text);
    reading.words.iter().any(|word| names_credential(word, cwd))
        || reading
            .fed
            .iter()
            .any(|fed| held_as_script(result, call, fed))
        || reading
            .parts
            .as_deref()
            .is_some_and(|parts| !runs_alone(call, controls, issued, parts, reading.named))
}

/// A word, or the value it assigns, that names a credential file. A part only
/// the shell knows leaves the rest of the name to judge.
fn names_credential(word: &str, cwd: &Path) -> bool {
    let value = word.split_once('=').map_or(word, |(_, value)| value);
    let hidden = unread::shown(value);
    if hidden.is_none() && !value.starts_with('~') {
        return super::super::credential_names::credential_operand(value, cwd);
    }
    let shown = hidden.as_deref().unwrap_or(value);
    value.contains('/') && guard_secure_fs::credential_named_path(Path::new(shown))
}

fn held_as_script(result: &PreToolResultV1, call: &Call<'_>, fed: &str) -> bool {
    use crate::pretool::script_content as scripts;
    let Some(model) = parse(fed) else {
        return true;
    };
    // The screens write their reason into a result; this one is thrown away.
    let mut scratch = result.clone();
    [
        scripts::keeps_network_review,
        scripts::keeps_system_file_review,
        scripts::keeps_destructive_git_review,
    ]
    .iter()
    .any(|screen| screen(&mut scratch, &model, Some(fed), call.context))
}

/// Whether `parts`, sent as the command of this same call, runs without a
/// review: allowed, or in the sandbox.
fn runs_alone(
    call: &Call<'_>,
    controls: &CompiledNativeCommandControls,
    text: &str,
    parts: &str,
    named: bool,
) -> bool {
    // One the parser does not read in full is left to the lists.
    if parsed_in_full(parts).is_none() {
        return !named;
    }
    // The payload still holds a first `cd` into the folder the box starts in.
    // The parts are sent behind that same step, so their paths are read there.
    let folder = call
        .context
        .cwd
        .and_then(|cwd| std::fs::canonicalize(cwd).ok());
    let home = call.context.home_dir.map(Path::new);
    let whole = (call.payload.pointer("/tool_input/command"))
        .and_then(serde_json::Value::as_str)
        .filter(|whole| {
            folder.as_deref().is_some_and(|folder| {
                super::launch_folder::without_entering(whole, folder, home) == Some(text)
            })
        });
    let step = whole.and_then(|whole| whole.strip_suffix(text));
    let (text, parts) = match (whole, step) {
        (Some(whole), Some(step)) => (whole, format!("{step}{parts}")),
        _ => (text, parts.to_owned()),
    };
    let mut payload =
        crate::pretool::generic::command_rewrite::payload_with_command(call.payload, text, &parts);
    if payload == *call.payload {
        return text == parts;
    }
    // The call's directory was already entered, so it is not entered again.
    if let Some(input) = payload
        .get_mut("tool_input")
        .and_then(serde_json::Value::as_object_mut)
        .filter(|_| call.harness == "omp")
    {
        input.remove("cwd");
    }
    let result = crate::pretool::generic::evaluate_pre_tool_envelope_with_execution_context(
        call.harness,
        call.event,
        &payload,
        Some(controls),
        super::budget::within(call.deadline),
        call.context,
        call.execution_environment,
    );
    matches!(
        result.minimum_action.as_str(),
        "allow" | "warn" | "sandbox-required"
    )
}

//! A script written to the temporary folder and then run.
//!
//! Native authority answers this chain with the workspace sandbox and the
//! written-script reason only when the write passes as a command of its own
//! and the rest would run contained with the program in the file's place.
//! The box cannot write that folder and can lend only a file that exists, so
//! the sink proves the write again and runs it on the host, then asks about
//! the rest once more against the real file: it runs on the host when it
//! passes on its own, and otherwise takes the contained route, which judges
//! it again. Nothing in the script runs unless that answer holds.

use guard_command::pretool::contained_written_script;

use super::*;

const UNSPLIT: &str = "Guard could not split this command again; nothing ran.";
const WRITE_UNPROVEN: &str = "Guard could not prove the script's write again; nothing ran.";

/// The write creates its folders and file closed to other accounts, whatever
/// the session's mask is, because the box takes no script others can change.
const CLOSED_TO_OTHERS: &str = "umask go-w";

/// Run the chain `first` authorized for `payload` from `workspace`.
pub(super) fn run(
    payload: &Map<String, Value>,
    workspace: &Path,
    authority: &Authority<'_>,
    first: &Map<String, Value>,
    signals: &process::Signals,
) -> Outcome<i32> {
    let command = payload
        .get("tool_input")
        .and_then(|input| input.get("command"))
        .and_then(Value::as_str)
        .ok_or_else(|| Failure::invalid("Invalid workspace sandbox request."))?;
    let parts = contained_written_script(command).ok_or_else(|| Failure::invalid(UNSPLIT))?;
    let ask = |asked: &Map<String, Value>| {
        split::settled(|| authority.authorize(asked), std::thread::sleep)
    };
    // The chain must still carry the receipt it was routed here with.
    if !ask(payload).is_some_and(|again| same_chain(&again, first)) {
        return Err(Failure::invalid(
            "The command evidence changed before launch.",
        ));
    }
    let write = wrapper::with_text(payload, &parts.write);
    if !ask(&write).as_ref().is_some_and(split::proven) {
        return Err(Failure::invalid(WRITE_UNPROVEN));
    }
    let exit_code = split::run_on_host(
        &format!("{CLOSED_TO_OTHERS}\n{}", parts.write),
        "Writing the script",
        workspace,
        &[],
        signals,
    )?;
    // A write that failed leaves what stood there before, which nothing here
    // has judged, so the rest does not run even where the shell would go on.
    if exit_code != 0 {
        return Ok(exit_code);
    }
    let rest = wrapper::with_text(payload, &parts.rest);
    ask(&rest)
        .ok_or_else(|| Failure::unauthorized_at("written_chain_authorize"))
        .and_then(|answer| {
            if split::proven(&answer) {
                split::run_on_host(
                    &parts.rest,
                    "The rest of the command",
                    workspace,
                    &[],
                    signals,
                )
            } else {
                wrapper::contained(&rest, workspace, authority, &answer, signals)
            }
        })
        .map_err(|failure| after_the_write(failure, &parts.rest))
}

/// `failure` of `rest`, which came after the script was written. Every refused
/// authorization comes before `rest` starts, so only then is it safe to say
/// that `rest` can be run again: after anything else it may have run in part.
fn after_the_write(failure: Failure, rest: &str) -> Failure {
    let written = if failure.reason == AUTHORIZATION_FAILED {
        format!(
            "The script was written first; run `{rest}` as a command of its own to retry the rest."
        )
    } else {
        "The script was written first.".to_owned()
    };
    Failure {
        message: format!("{} {written}", failure.message),
        ..failure
    }
}

#[cfg(test)]
#[path = "contained_workspace_sink_written_tests.rs"]
mod tests;

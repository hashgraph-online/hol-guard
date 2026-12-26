//! Input redirects ahead of the workspace sandbox.
//!
//! The workspace route judges the text with every redirect removed, so
//! `wc -l < out.log` became a bare `wc -l` that reads standard input with
//! no file named, which only the sandbox bounds, and the read went to the
//! sandbox while `cat out.log | wc -l` was allowed outright. The input
//! projection spells the redirect as that pipe. When the spelled text earns
//! a plain allow and touches nothing sensitive, the redirect projection
//! decides the command itself and the sandbox is not needed. Anything else,
//! such as `python3 < x.py`, keeps the workspace route it had.
//!
//! A quoted heredoc may also feed data to a program of the project:
//! `go run ./cmd/balance total <<'EOF'`. Agents try a command-line tool on a few
//! typed lines that way. The same bytes from `printf … |` or `< rows.csv`
//! already run in the sandbox with the program's own source judged, so the
//! heredoc spelling earns no more than they do.

use super::super::redirect_projection::RedirectProjection;
use guard_contracts::GuardExecutionEnvironmentV1;
use serde_json::Value;
use std::path::Path;
use std::time::Instant;

use crate::native_command_controls::CompiledNativeCommandControls;

/// A path the shell opens exactly as written: no expansion, glob, quote or
/// home prefix. The sandbox decides whether it may be written.
pub(super) fn literal_target(target: &str) -> bool {
    !target.is_empty()
        && target.len() <= 4096
        && !target.starts_with(['-', '~'])
        && target
            .chars()
            .all(|value| value.is_ascii_alphanumeric() || "._-/+@%,=:".contains(value))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn spelled_read_allowed(
    harness: &str,
    event: &str,
    payload: &Value,
    command: &str,
    projection: &RedirectProjection,
    controls: Option<&CompiledNativeCommandControls>,
    deadline: Option<Instant>,
    context: crate::pretool::PathContext<'_>,
    execution_environment: Option<&GuardExecutionEnvironmentV1>,
) -> bool {
    if !projection.reads_input {
        return false;
    }
    let spelled_payload =
        super::super::command_rewrite::payload_with_command(payload, command, &projection.command);
    let spelled = super::super::evaluate_envelope(
        harness,
        event,
        &spelled_payload,
        controls,
        deadline,
        context,
        execution_environment,
        false,
    );
    spelled.minimum_action == "allow"
        && spelled.decision == "allow"
        && !spelled.action.sensitive_target
}

/// Whether a quoted heredoc fed to `segment` is data: the message of a
/// `git commit -F -`, or, for the sandbox route of `workspace`, the input of
/// a program the command names as a file of the project.
pub(super) fn takes_data(segment: &str, workspace: Option<&Path>) -> bool {
    super::super::redirect_projection::heredoc_records_commit_message(segment)
        || (workspace.is_some() && runs_project_file(segment))
}

/// Whether `segment` runs one file or Go package of the project, named by a
/// plain relative path right after the interpreter. The program is then that
/// file, and standard input is only what it reads. With no file, with `-`, or
/// with an option first (`-c`, `-i`, `-m code`, `-r`), the interpreter itself
/// may run its input, so none of those is taken, and no shell is either.
fn runs_project_file(segment: &str) -> bool {
    let Ok(model) = crate::parse_command(&crate::CommandModelRequestV1 {
        command: segment.to_owned(),
        dialect: "posix".into(),
        transport: "shell_string".into(),
        extraction_provenance: "pre-tool-generic".into(),
    }) else {
        return false;
    };
    let [only] = model.segments.as_slice() else {
        return false;
    };
    if model.confidence != "exact"
        || model.uncertainty_reason.is_some()
        || model.path_overridden
        || only.path_overridden
        || !model.wrapper_chain.is_empty()
        || !only.wrapper_chain.is_empty()
        || !only.environment_names.is_empty()
    {
        return false;
    }
    let words: Vec<&str> = only.arguments.iter().map(String::as_str).collect();
    match (only.executable.as_deref(), words.as_slice()) {
        (Some("python" | "python3"), [file, ..]) => project_path(file, &[".py"]),
        (Some("node"), [file, ..]) => project_path(file, &[".js", ".mjs", ".cjs"]),
        (Some("go"), ["run", package, ..]) => {
            project_path(package, &[".go"])
                || (package.starts_with("./") && project_path(package, &[""]))
        }
        _ => false,
    }
}

/// A plain relative path that stays below the folder it starts in and ends
/// with one of `endings`.
fn project_path(word: &str, endings: &[&str]) -> bool {
    !word.starts_with(['-', '/'])
        && word.split('/').all(|part| part != "..")
        && word
            .chars()
            .all(|value| value.is_ascii_alphanumeric() || "._-/".contains(value))
        && endings.iter().any(|ending| word.ends_with(ending))
}

#[cfg(test)]
mod tests {
    use super::takes_data;
    use std::path::Path;

    #[test]
    fn a_heredoc_is_data_only_for_a_program_named_by_a_project_file() {
        let workspace = Some(Path::new("/work"));
        for segment in [
            "go run ./cmd/balance total",
            "go run main.go",
            "python3 tools/cli.py --sum",
            "python cli.py",
            "node ./bin/cli.mjs a",
            "git commit -F -",
        ] {
            assert!(takes_data(segment, workspace), "{segment}");
        }
        for segment in [
            "bash",
            "bash run.sh",
            "sh -s",
            "python3 -i cli.py",
            "python3 -m code",
            "python3 -c 'exec(input())'",
            "python3 /tmp/cli.py",
            "python3 ../cli.py",
            "python3 $FILE.py",
            "node",
            "node -",
            "node -r ./hook.js",
            "node -i",
            "go run -exec sh ./cmd",
            "go run example.com/tool@latest",
            "go run ./../other",
            "PYTHONSTARTUP=x.py python3 cli.py",
            "env python3 cli.py",
            "xargs rm",
            "psql",
            "git apply",
        ] {
            assert!(!takes_data(segment, workspace), "{segment}");
        }
        // Only the sandbox route takes program input.
        assert!(!takes_data("python3 cli.py", None));
    }
}

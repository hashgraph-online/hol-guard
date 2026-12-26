//! Whether a command that moved into a granted folder is read to write
//! nothing: the folder is read-only in the box, so a write there would fail.

use std::path::Path;

use crate::CommandSegmentV1;

use super::super::super::script_content::{self, Language};
use super::super::{credential_names, script, NETWORK_CLIENTS};

/// Scripts this large are not read whole, so they are not run from there.
const MAX_SCRIPT_BYTES: usize = 256 * 1024;
/// Programs that only read their operands.
const READERS: &[&str] = &[
    "basename", "cat", "cut", "date", "diff", "dirname", "du", "echo", "false", "file", "find",
    "grep", "head", "jq", "ls", "nl", "printf", "pwd", "rg", "sleep", "sort", "stat", "tail",
    "test", "tr", "true", "uniq", "wc",
];
/// Whether `text` redirects anywhere but a file descriptor, `/dev/null` or a
/// file of the workspace. The granted folder is the working directory and is
/// read-only, so a relative target would fail there.
pub(super) fn redirects_elsewhere(text: &str, workspace: &Path) -> bool {
    text.split('>').skip(1).any(|after| {
        // The second `>` of `>>` and the `|` of `>|` belong to the operator.
        if after.is_empty() {
            return false;
        }
        let target = after.trim_start_matches(['|', ' ', '\t']);
        let target = target
            .split(|c: char| c.is_whitespace() || ";|<()".contains(c))
            .next()
            .unwrap_or_default()
            .trim_matches(['"', '\'']);
        let descriptor = target.strip_prefix('&').is_some_and(|number| {
            !number.is_empty()
                && number
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || byte == b'-')
        });
        let inside = !target.contains(['$', '`', '*', '?', '&'])
            && !target.split('/').any(|part| part == "..")
            && Path::new(target).starts_with(workspace);
        !(descriptor || target == "/dev/null" || inside)
    })
}

/// Whether `segment`, run from `cwd` with the granted folder `root` read-only,
/// is read to write nothing.
pub(super) fn only(segment: &CommandSegmentV1, cwd: &Path, root: &Path, workspace: &Path) -> bool {
    let Some(program) = segment.executable.as_deref() else {
        return false;
    };
    if !segment.environment_names.is_empty()
        || !segment.wrapper_chain.is_empty()
        || segment.path_overridden
    {
        return false;
    }
    match program {
        "cd" | "pushd" | "popd" => true,
        name if READERS.contains(&name) => listed_reader(segment, name),
        _ => clean_script(segment, cwd, root, workspace),
    }
}

/// Whether `segment` runs a shell, Python or Node script, in the granted
/// folder or the workspace, that #10675's content screens pass and that is
/// read to write no file.
fn clean_script(segment: &CommandSegmentV1, cwd: &Path, root: &Path, workspace: &Path) -> bool {
    let shell = matches!(segment.executable.as_deref(), Some("sh" | "bash" | "dash"));
    let launched = if shell {
        script::shell_operand(segment).map(|operand| (None, operand))
    } else {
        script_content::launched_script(segment)
            .map(|(language, operand)| (Some(language), operand))
    };
    let Some((language, operand)) = launched else {
        return false;
    };
    let extensions: &[&str] = match language {
        None => &["sh", "bash"],
        Some(Language::Python) => &["py"],
        Some(Language::Node) => &["js", "cjs", "mjs"],
    };
    let spelled = cwd.join(operand);
    let Ok(canonical) = std::fs::canonicalize(&spelled) else {
        return false;
    };
    let plain = spelled
        .extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| extensions.contains(&extension))
        && (canonical.starts_with(root) || canonical.starts_with(workspace))
        && std::fs::symlink_metadata(&spelled).is_ok_and(|m| m.file_type().is_file())
        && canonical.to_str().is_some_and(|path| {
            !crate::secret_path_probe::is_request_secret_path(path, Some(workspace), None)
        });
    if !plain {
        return false;
    }
    let Ok(read) = guard_secure_fs::read_bounded(&canonical, MAX_SCRIPT_BYTES) else {
        return false;
    };
    let Ok(text) = std::str::from_utf8(&read.bytes) else {
        return false;
    };
    match language {
        None => {
            script_content::fed::shell_source_clean(text, NETWORK_CLIENTS)
                && !credential_names::script_patterns_reach_credential(text, root)
                && !redirects_elsewhere(text, workspace)
                && shell_reads_only(text)
        }
        Some(language) => {
            script_content::clean_within(language, &canonical, workspace)
                && proven::reads_only(language, text)
                && !(language == Language::Python && proven::shadowed(&canonical, text))
        }
    }
}

/// Whether every command of a shell script is one known to only read.
fn shell_reads_only(text: &str) -> bool {
    if ["$(", "`", "<<", "<(", ">("]
        .iter()
        .any(|form| text.contains(form))
    {
        return false;
    }
    let body: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    body.iter().all(|line| {
        // A continued line is read with the next, not alone.
        !line.ends_with('\\')
            && super::parsed(line).is_some_and(|model| {
                model.confidence == "exact"
                    && !model.path_overridden
                    && !model.segments.is_empty()
                    && model.segments.iter().all(reader)
            })
    })
}

/// Whether one command of a script only reads.
fn reader(segment: &CommandSegmentV1) -> bool {
    let Some(program) = segment.executable.as_deref() else {
        return false;
    };
    if !segment.environment_names.is_empty() || !segment.wrapper_chain.is_empty() {
        return false;
    }
    match program {
        "cd" | "set" | "exit" | ":" => true,
        // Printing a line range, the one use of `sed` that is plainly a read.
        "sed" => {
            matches!(segment.arguments.as_slice(), [quiet, range, ..]
            if quiet == "-n" && range.strip_suffix('p').is_some_and(|lines| {
                lines.bytes().all(|byte| byte.is_ascii_digit() || byte == b',')
            })) && segment
                .arguments
                .iter()
                .skip(2)
                .all(|file| !file.starts_with('-'))
        }
        _ => listed_reader(segment, program),
    }
}

/// Whether `program` is in [`READERS`] and given no option that writes or runs.
fn listed_reader(segment: &CommandSegmentV1, program: &str) -> bool {
    let has = |flags: &[&str]| {
        segment
            .arguments
            .iter()
            .any(|argument| flags.iter().any(|flag| argument.starts_with(flag)))
    };
    match program {
        "find" => !has(&["-delete", "-exec", "-ok", "-fprint", "-fls"]),
        "sort" => !sort_writes(&segment.arguments),
        "file" => !segment
            .arguments
            .iter()
            .any(|argument| argument.starts_with("--comp") || short_option(argument, 'C')),
        // Each of these starts another program.
        "rg" => {
            !has(&["--pre", "--hostname-bin", "--search-zip"])
                && !segment
                    .arguments
                    .iter()
                    .any(|argument| short_option(argument, 'z'))
        }
        "uniq" => {
            segment
                .arguments
                .iter()
                .filter(|argument| *argument == "-" || !argument.starts_with('-'))
                .count()
                <= 1
        }
        name => READERS.contains(&name),
    }
}

/// Whether `argument` is a cluster of short options holding `flag`.
fn short_option(argument: &str, flag: char) -> bool {
    argument.starts_with('-') && !argument.starts_with("--") && argument.contains(flag)
}

/// Whether `sort` is told to write a file or run a program, in a cluster or
/// an abbreviated long option.
fn sort_writes(arguments: &[String]) -> bool {
    arguments.iter().any(|argument| {
        let long = argument
            .strip_prefix("--")
            .map(|long| long.split('=').next().unwrap_or_default());
        short_option(argument, 'o')
            || long.is_some_and(|name| {
                !name.is_empty()
                    && ["output", "compress-program"]
                        .iter()
                        .any(|option| option.starts_with(name))
            })
    })
}

#[path = "workspace_contained_scratch_proven.rs"]
mod proven;

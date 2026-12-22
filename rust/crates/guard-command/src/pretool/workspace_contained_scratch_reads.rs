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
/// Words with which a shell script changes files.
const SHELL_WRITERS: &[&str] = &[
    "chmod", "cp", "dd", "install", "ln", "mkdir", "mktemp", "mv", "rm", "rmdir", "rsync", "tar",
    "tee", "touch", "truncate", "unzip",
];
/// Calls with which a Python or Node script changes files.
const CODE_WRITERS: &[&str] = &[
    "appendFile",
    "createWriteStream",
    "makedirs",
    "mkdir",
    "os.remove",
    "os.rename",
    "rmtree",
    "shutil.",
    "touch(",
    "unlink",
    "writeFile",
    "write_bytes",
    "write_text",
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
    let has = |flags: &[&str]| {
        segment
            .arguments
            .iter()
            .any(|argument| flags.iter().any(|flag| argument.starts_with(flag)))
    };
    match program {
        "cd" | "pushd" | "popd" => true,
        "find" => !has(&["-delete", "-exec", "-ok", "-fprint", "-fls"]),
        "sort" => !has(&["-o", "--output", "--compress-program"]),
        "rg" => !has(&["--pre", "--hostname-bin"]),
        "uniq" => {
            segment
                .arguments
                .iter()
                .filter(|argument| !argument.starts_with('-'))
                .count()
                <= 1
        }
        name if READERS.contains(&name) => true,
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
                && !text.contains("sed -i")
                && !text
                    .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
                    .any(|word| SHELL_WRITERS.contains(&word))
        }
        Some(language) => {
            script_content::clean_within(language, &canonical, workspace)
                && !CODE_WRITERS.iter().any(|call| text.contains(call))
                && !text.lines().any(opens_for_writing)
        }
    }
}

fn opens_for_writing(line: &str) -> bool {
    line.contains("open(")
        && [
            "'w", "\"w", "'a", "\"a", "'x", "\"x", "'r+", "\"r+", "mode=",
        ]
        .iter()
        .any(|mode| line.contains(mode))
}

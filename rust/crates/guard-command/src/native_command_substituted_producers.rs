//! Whether every substitution a substituted launch holds only reads.
//!
//! `bash tools/run.sh $(git rev-parse HEAD)` is read as the launch with the
//! argument typed out, and the script it runs is read from disk before the
//! command starts. A substitution runs first, so one that writes
//! (`$(cp payload.txt tools/run.sh; date +%s)`) could replace that script
//! with text this scan never read. Only a pipeline of programs that print
//! what they read and write nothing is accepted, so the script that runs is
//! the one that was read.

/// Programs that print what they read or compute and write no file. Each is
/// matched as the first word of a pipeline stage, by its exact name.
const READERS: &[&str] = &[
    "basename",
    "cat",
    "cut",
    "date",
    "dirname",
    "echo",
    "expr",
    "grep",
    "head",
    "id",
    "jq",
    "ls",
    "printf",
    "pwd",
    "readlink",
    "realpath",
    "seq",
    "sha1sum",
    "sha256sum",
    "shasum",
    "stat",
    "tail",
    "tr",
    "uname",
    "wc",
    "whoami",
    "awk",
];

/// Git verbs that only print what the repository holds.
const GIT_READS: &[&str] = &["describe", "log", "merge-base", "rev-list", "rev-parse"];

/// Option prefixes that make a reader write a file, run a helper or set the
/// clock: `git log --output=f`, `git log -p` (a configured diff helper),
/// `date -s`, `awk -f prog.awk`.
const WRITING_OPTIONS: &[(&str, &[&str])] = &[
    (
        "git",
        &[
            "--output",
            "--ext-diff",
            "--textconv",
            "-p",
            "--patch",
            "-u",
            "--exec",
        ],
    ),
    ("date", &["-s", "--set"]),
    ("awk", &["-f", "--file", "-i", "--include", "-l", "--load"]),
];

/// Whether each `$(...)` and `<(...)` in `text` is a pipeline of readers.
/// Arithmetic `$((...))` prints a number and runs nothing.
pub(super) fn substitutions_only_read(text: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    let (mut single, mut double, mut escaped) = (false, false, false);
    let mut index = 0;
    while index < chars.len() {
        let character = chars[index];
        if single {
            single = character != '\'';
        } else if escaped {
            escaped = false;
        } else if character == '\\' {
            escaped = true;
        } else if character == '\'' && !double {
            single = true;
        } else if character == '"' {
            double = !double;
        } else if matches!(character, '$' | '<') && chars.get(index + 1) == Some(&'(') {
            if character == '$' && chars.get(index + 2) == Some(&'(') {
                index += 3;
                continue;
            }
            let Some(close) = super::substitution::closing_parenthesis(&chars, index + 2) else {
                return false;
            };
            let body: String = chars[index + 2..close].iter().collect();
            if !body_only_reads(&body) {
                return false;
            }
            index = close + 1;
            continue;
        } else if character == '`' {
            return false;
        }
        index += 1;
    }
    true
}

fn body_only_reads(body: &str) -> bool {
    let quieted = super::redirections::without_discarded_output(body);
    if quieted.contains(['>', ';', '&', '\n', '`', '(', ')']) {
        return false;
    }
    quieted.split('|').all(stage_only_reads)
}

fn stage_only_reads(stage: &str) -> bool {
    let words: Vec<&str> = stage.split_whitespace().collect();
    let Some((&program, arguments)) = words.split_first() else {
        return false;
    };
    let reads = match program {
        "git" => arguments
            .first()
            .is_some_and(|verb| GIT_READS.contains(verb)),
        "awk" => !stage.contains("system") && !stage.contains("getline"),
        _ => READERS.contains(&program),
    };
    let writes = WRITING_OPTIONS
        .iter()
        .filter(|(name, _)| *name == program)
        .flat_map(|(_, options)| options.iter())
        .any(|option| {
            arguments.iter().any(|word| {
                // A quote the shell drops still spells the option, and a
                // short option may carry its value glued on (`-sNOW`).
                let word = word.trim_start_matches(['\'', '"']);
                word.starts_with(option) && (option.starts_with("--") || !word.starts_with("--"))
            })
        });
    reads && !writes
}

#[cfg(test)]
#[path = "native_command_substituted_producers_tests.rs"]
mod tests;

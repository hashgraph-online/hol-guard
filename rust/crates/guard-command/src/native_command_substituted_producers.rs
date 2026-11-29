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

/// Git options that only choose which commits or names are printed and how.
/// Every other option is refused: many turn on a diff (`-p`, `-U0`, `--stat`,
/// `-G`), which can run a configured diff or textconv helper, and some write
/// a file (`--output`) or refresh the index (`describe --dirty`).
const GIT_PRINT_FLAGS: &[&str] = &[
    "-n",
    "-q",
    "-s",
    "--abbrev-commit",
    "--abbrev-ref",
    "--absolute-git-dir",
    "--all",
    "--always",
    "--count",
    "--date-order",
    "--decorate",
    "--exact-match",
    "--first-parent",
    "--git-common-dir",
    "--git-dir",
    "--is-bare-repository",
    "--is-inside-git-dir",
    "--is-inside-work-tree",
    "--long",
    "--merges",
    "--no-color",
    "--no-decorate",
    "--no-merges",
    "--no-patch",
    "--oneline",
    "--quiet",
    "--reverse",
    "--short",
    "--show-cdup",
    "--show-prefix",
    "--show-toplevel",
    "--symbolic-full-name",
    "--tags",
    "--topo-order",
    "--verify",
];

/// Git options that carry a value and still only shape what is printed.
const GIT_PRINT_VALUES: &[&str] = &[
    "--abbrev=",
    "--after=",
    "--author=",
    "--before=",
    "--committer=",
    "--date=",
    "--format=",
    "--grep=",
    "--max-count=",
    "--pretty=",
    "--short=",
    "--since=",
    "--skip=",
    "--until=",
];

/// Option prefixes that make a reader write a file, run a helper or set the
/// clock: `date -s`, `awk -f prog.awk`, gawk's `-E prog.awk`, which load a
/// program this check never reads, and gawk's `-o`, `-p` and `-d`, which
/// write a file.
const WRITING_OPTIONS: &[(&str, &[&str])] = &[
    ("date", &["-s", "--set"]),
    (
        "awk",
        &[
            "-f",
            "--file",
            "-i",
            "--include",
            "-l",
            "--load",
            "-E",
            "--exec",
            "-o",
            "--pretty-print",
            "-p",
            "--profile",
            "-d",
            "--dump-variables",
            "-D",
            "--debug",
        ],
    ),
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
        "git" => arguments.split_first().is_some_and(|(verb, options)| {
            GIT_READS.contains(verb) && options.iter().all(|word| git_option_only_prints(word))
        }),
        // `@include "prog.awk"` and `@load` pull in program text this check
        // never reads.
        "awk" => !stage.contains("system") && !stage.contains("getline") && !stage.contains('@'),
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

/// Whether a word after a git read verb is a revision or name, or an option
/// that only shapes what is printed. A quote the shell drops still spells
/// the option.
fn git_option_only_prints(word: &str) -> bool {
    // An expansion spells its option only when the substitution runs, so
    // `"$flags"` may arrive as `--output=FILE`. A `%G` placeholder makes git
    // verify a signature, running the verifier its settings name.
    if word.contains(['$', '`']) || word.contains("%G") {
        return false;
    }
    let word = word.trim_start_matches(['\'', '"']);
    if !word.starts_with('-') {
        return true;
    }
    // `-1` limits the count.
    (word.len() > 1 && word[1..].bytes().all(|byte| byte.is_ascii_digit()))
        || GIT_PRINT_FLAGS.contains(&word.trim_end_matches(['\'', '"']))
        || GIT_PRINT_VALUES
            .iter()
            .any(|prefix| word.starts_with(prefix))
}

#[cfg(test)]
#[path = "native_command_substituted_producers_tests.rs"]
mod tests;

//! The words of a launch an interpreter could load as a program.
//!
//! A redirect that writes a file the rest of the text runs keeps the launch
//! blocked, because the program it runs was never in the text. Reading the
//! output back is not running it: `python3 gen.py > out.json && jq . out.json`
//! prints what the run wrote, and `python3 gen.py > out.json && python3
//! check.py out.json` hands it to a script this scan reads, as data. Both
//! blocked outright, with no approval left to give them, while the same run
//! and the same read each reached review.
//!
//! Only two stage shapes are taken apart. A plain reader, such as `cat`,
//! `tail` or `jq`, never runs an operand, so only its own name counts. An
//! interpreter whose first operand is its script, such as `python3 check.py
//! out.json`, loads that script and passes the rest as arguments, so its name,
//! the flags before the script and the script itself count. A pipeline holds
//! only stages of those shapes, so no stage reads another's output as a
//! program. Any other stage, a group, a substitution or a backtick leaves
//! every word of the text counting, as before.

use super::split_unquoted;

/// Whether the written file is plain output, such as a log, that no
/// interpreter resolves as a module when it is named without its extension.
pub(in super::super) fn inert_output(name: &str) -> bool {
    name.rsplit_once('.').is_some_and(|(stem, extension)| {
        !stem.is_empty()
            && matches!(
                extension,
                "log" | "txt" | "out" | "err" | "csv" | "tsv" | "md"
            )
    })
}

/// A file name before its first `.`, or the whole name when that is empty.
pub(super) fn stem(name: &str) -> &str {
    match name.split('.').next() {
        Some(stem) if !stem.is_empty() => stem,
        _ => name,
    }
}

/// Programs that read their operands as data and never run one of them.
/// `sort --compress-program` and `rg --pre` run a program they are given,
/// so neither is here.
const DATA_READERS: &[&str] = &[
    "cat", "head", "tail", "wc", "grep", "egrep", "fgrep", "jq", "cut", "uniq", "diff", "cmp",
    "ls", "stat", "du", "nl", "tr", "echo", "printf",
];

/// Interpreters whose first operand is the script they run, with the flags
/// that may stand before it and take no value.
const INTERPRETERS: &[(&str, &[&str])] = &[
    ("python", PYTHON_FLAGS),
    ("python3", PYTHON_FLAGS),
    ("node", &[]),
    ("ruby", &["-w"]),
    ("perl", &["-w"]),
    ("bash", SHELL_FLAGS),
    ("sh", SHELL_FLAGS),
    ("dash", SHELL_FLAGS),
    ("zsh", SHELL_FLAGS),
];

const PYTHON_FLAGS: &[&str] = &["-u", "-B", "-E", "-s", "-S", "-I", "-O", "-q"];
const SHELL_FLAGS: &[&str] = &["-e", "-x", "-u", "-v"];

/// The words of `bare`, the text without its redirects, that could name a
/// file run as a program, each split at `=` the way the caller splits the
/// whole text. `None` when the text holds a group, a substitution, a
/// backtick or an open quote, so every word counts.
pub(super) fn loadable_words(bare: &str) -> Option<Vec<&str>> {
    // A substitution inside double quotes is not split out below, so any
    // `$(` or backtick at all keeps every word.
    if bare.contains("$(") || bare.contains('`') {
        return None;
    }
    let grouped = split_unquoted(bare, |character| {
        matches!(character, '(' | ')' | '{' | '}' | '`')
    })?;
    if grouped.len() > 1 {
        return None;
    }
    let mut loadable = Vec::new();
    for pipeline in pipelines(bare)? {
        let mut stages = Vec::new();
        for stage in pipeline {
            let words: Vec<&str> = split_unquoted(stage, char::is_whitespace)?
                .into_iter()
                .filter(|word| !word.is_empty())
                .collect();
            if !words.is_empty() {
                stages.push(words);
            }
        }
        let shaped: Option<Vec<&[&str]>> =
            stages.iter().map(|words| loadable_prefix(words)).collect();
        match shaped {
            Some(prefixes) => loadable.extend(prefixes.into_iter().flatten().copied()),
            None => loadable.extend(stages.iter().flatten().copied()),
        }
    }
    let mut split = Vec::new();
    for word in loadable {
        split.extend(split_unquoted(word, |character| character == '=')?);
    }
    Some(split)
}

/// The leading words of one stage that could name a program it loads, or
/// `None` when the stage is neither a plain reader nor an interpreter with a
/// leading script.
pub(super) fn loadable_prefix<'a, 'b>(words: &'b [&'a str]) -> Option<&'b [&'a str]> {
    let program = *words.first()?;
    let name = program.rsplit('/').next().unwrap_or(program);
    if DATA_READERS.contains(&name) {
        return Some(&words[..1]);
    }
    let (_, flags) = INTERPRETERS.iter().find(|(known, _)| *known == name)?;
    let script = words[1..].iter().position(|word| !flags.contains(word))? + 1;
    let operand = words[script];
    // A device or descriptor path such as `/dev/stdin` or `/proc/self/fd/0`
    // runs whatever reaches the interpreter's input, so every word of the
    // stage keeps counting.
    let reads_input = operand.starts_with("/dev/") || operand.starts_with("/proc/");
    (!operand.starts_with(['-', '+']) && !reads_input).then(|| &words[..=script])
}

/// The pipelines of the text, each as its stages. `;`, `&`, `&&`, `||` and a
/// newline end a pipeline, and a lone `|` ends a stage. `None` when a quote
/// is left open.
fn pipelines(bare: &str) -> Option<Vec<Vec<&str>>> {
    let mut pipelines = Vec::new();
    for list in split_unquoted(bare, |character| matches!(character, ';' | '&' | '\n'))? {
        let mut pipeline = Vec::new();
        for stage in split_unquoted(list, |character| character == '|')? {
            // `a || b` splits into `a`, an empty stage and `b`: the empty
            // stage marks a list separator, not a pipe.
            if stage.trim().is_empty() {
                if !pipeline.is_empty() {
                    pipelines.push(std::mem::take(&mut pipeline));
                }
                continue;
            }
            pipeline.push(stage);
        }
        if !pipeline.is_empty() {
            pipelines.push(pipeline);
        }
    }
    Some(pipelines)
}

#[cfg(test)]
mod tests {
    use super::loadable_words;

    #[test]
    fn readers_and_script_arguments_name_nothing_loaded() {
        for (bare, expected) in [
            (
                "python3 gen.py && jq . out.json",
                vec!["python3", "gen.py", "jq"],
            ),
            (
                "python3 gen.py && python3 check.py out.json",
                vec!["python3", "gen.py", "python3", "check.py"],
            ),
            (
                "sh build.sh; tail -20 build.log",
                vec!["sh", "build.sh", "tail"],
            ),
            (
                "python3 -u run.py x | grep -v y",
                vec!["python3", "-u", "run.py", "grep"],
            ),
            ("bash run.sh || cat run.log", vec!["bash", "run.sh", "cat"]),
            (
                "cd /w && python3 a.py b",
                vec!["cd", "/w", "python3", "a.py"],
            ),
        ] {
            assert_eq!(loadable_words(bare), Some(expected), "{bare}");
        }
    }

    #[test]
    fn unknown_stages_and_shapes_keep_every_word() {
        for (bare, expected) in [
            ("cat out.js | node", vec!["cat", "out.js", "node"]),
            (
                "python3 -m out && cat x",
                vec!["python3", "-m", "out", "cat"],
            ),
            (
                "node -r ./out.js main.js",
                vec!["node", "-r", "./out.js", "main.js"],
            ),
            (
                "env python3 a.py out",
                vec!["env", "python3", "a.py", "out"],
            ),
            ("xargs sh < list", vec!["xargs", "sh", "<", "list"]),
            (
                "jq . out.json | python3 run.py",
                vec!["jq", "python3", "run.py"],
            ),
            ("grep --file=out x", vec!["grep"]),
            ("x --file=out", vec!["x", "--file", "out"]),
        ] {
            assert_eq!(loadable_words(bare), Some(expected), "{bare}");
        }
        for bare in [
            "bash `cat out`",
            "bash $(cat out)",
            "( cat out ) | sh",
            "python3 run.py \"$(cat out)\"",
            "python3 run.py \"`cat out`\"",
            "{ cat out; } | sh",
            "echo 'open",
        ] {
            assert_eq!(loadable_words(bare), None, "{bare}");
        }
    }
}

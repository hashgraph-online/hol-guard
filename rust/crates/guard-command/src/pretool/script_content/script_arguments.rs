//! Whether a script a substituted launch runs keeps its argument an argument.
//!
//! `bash tools/merge.sh $(git rev-parse HEAD)` hands the printed word to the
//! script as `$1`. The script's own words name every program the launch can
//! run only while that word stays data. A script that runs it as a program
//! (`"$1"`, `command "$1"`, `env "$1"`, `xargs`, `trap "$1" EXIT`), as code
//! (`sh -c "$1"`, `python3 -c "$1"`, `exec(sys.argv[1])`), through arithmetic
//! that evaluates text (`(( n ))`, `[[ $n -eq 0 ]]`, `${a[$n]}`), through a
//! variable that changes how a later program is found or started (`PATH`,
//! `PS4`, `IFS`), or by handing control to another file, runs text this
//! command does not hold, so it is not read and the launch keeps its failure.
//!
//! The screens are word lists, not a parser: a script they refuse keeps the
//! launch's earlier evaluation failure, never a looser decision.

#[path = "script_arguments_runners.rs"]
mod runners;

/// Words that read or run another file's text in this shell, or replace it.
const HANDOFFS: &[&str] = &["source", ".", "eval", "exec"];

/// Files another interpreter runs. A word naming one hands control to text
/// this command does not hold.
const SCRIPT_EXTENSIONS: &[&str] = &[
    ".sh", ".bash", ".zsh", ".ksh", ".py", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".rb",
    ".pl", ".pm", ".php", ".lua", ".tcl", ".awk",
];

/// Shell text that evaluates a value as an expression or a name: arithmetic
/// reads `a[$(cmd)]` inside a value as a command, `${!name}` reads the
/// variable a value names, and `${name@P}` expands a value as a prompt.
const EVALUATING: &[&str] = &["((", "$[", "${!", "@P}"];

/// `[[` compares these operands as arithmetic, which evaluates a value.
const ARITHMETIC_TESTS: &[&str] = &["-eq", "-ne", "-lt", "-le", "-gt", "-ge"];

/// `-v a[$1]` and `-R name` test a variable whose subscript is arithmetic.
const NAME_TESTS: &[&str] = &["-v", "-R"];

/// Builtins that store a value under a name a later word gives, or give a
/// variable an attribute (`-i` evaluates, `-n` names another variable).
const DECLARERS: &[&str] = &["declare", "typeset", "local", "readonly", "export", "read"];

/// Words that open a command but are not its program.
const RESERVED: &[&str] = &[
    "!", "if", "then", "else", "elif", "fi", "do", "done", "while", "until", "for", "in", "case",
    "esac", "select", "function", "{", "}",
];

/// Whether a shell script can run a program its own words do not name.
pub(super) fn shell_script_runs_unnamed_programs(text: &str) -> bool {
    // A label such as `--help)` is read only in a script that opens a `case`.
    let labels = text.split_whitespace().any(|word| word == "case");
    // A whole-line comment, the `#!` line among them, runs nothing. Inside a
    // multi-line string the same line is text, and a quote on it can close the
    // string and go on to run a command, so a `#` line is skipped only when no
    // string is open where it starts. Heredoc bodies are not followed: with a
    // heredoc or an ANSI-C `$'` string, a `#` line is skipped only when it
    // holds nothing that could expand or close a quote.
    let heredoc = text.contains("<<") || text.contains("$'");
    let mut open = None;
    text.lines().any(|line| {
        let comment = line.trim_start().starts_with('#');
        if heredoc {
            return (!comment || line.contains(['$', '`', '"', '\'', '\\']))
                && shell_line_runs_unnamed_programs(line, labels);
        }
        if comment && open.is_none() {
            return false;
        }
        open = quote_open_after(line, open);
        shell_line_runs_unnamed_programs(line, labels)
    })
}

/// The quote still open after `line`, given the one open before it. Outside
/// a quote, a `#` that starts a word ends the line as a comment.
fn quote_open_after(line: &str, mut open: Option<char>) -> Option<char> {
    let mut chars = line.chars();
    let mut previous = ' ';
    while let Some(character) = chars.next() {
        match open {
            Some('\'') => {
                if character == '\'' {
                    open = None;
                }
            }
            Some(quote) => {
                if character == '\\' {
                    chars.next();
                } else if character == quote {
                    open = None;
                }
            }
            None if character == '\\' => {
                chars.next();
            }
            None if character == '#' && previous.is_whitespace() => break,
            None if matches!(character, '"' | '\'') => open = Some(character),
            None => {}
        }
        previous = character;
    }
    open
}

fn shell_line_runs_unnamed_programs(line: &str, labels: bool) -> bool {
    let mut words = line
        .split(|character: char| {
            character.is_whitespace() || matches!(character, ';' | '&' | '|' | '(' | ')' | '`')
        })
        .filter(|word| !word.is_empty());
    let arithmetic_test = line.contains("[[")
        && line
            .split_whitespace()
            .any(|word| ARITHMETIC_TESTS.contains(&word));
    // `test -"v" x` and `test -\v x` test a name: quotes drop anywhere, and an
    // ANSI-C or locale string (`$'-v'`, `$'\x2dv'`) can spell any operator.
    let tests: Vec<String> = line
        .split(|c: char| c.is_whitespace() || ";&|()`".contains(c))
        .map(|word| word.replace(['"', '\'', '\\'], ""))
        .collect();
    let name_test = tests.iter().any(|w| matches!(&**w, "[[" | "[" | "test"))
        && (tests.iter().any(|w| NAME_TESTS.contains(&&**w))
            || line.contains("$'")
            || line.contains("$\""));
    if arithmetic_test
        || name_test
        || EVALUATING.iter().any(|marker| line.contains(marker))
        || subscripted_expansion(line)
        || substring_expansion(line)
        || braced_substitution(line)
        || words.any(|word| {
            HANDOFFS.contains(&word)
                || word.contains('/')
                || SCRIPT_EXTENSIONS
                    .iter()
                    .any(|extension| word.ends_with(extension))
                || shapes_the_shell(word)
        })
    {
        return true;
    }
    let commands = if labels {
        without_case_label(line)
    } else {
        line
    };
    // `2>&1` and `&>log` are redirections, not a background `&`.
    without_braced_expansions(commands)
        .replace("&>", ">")
        .replace(">&", ">")
        .replace("<&", "<")
        .split([';', '&', '|', '(', ')', '{', '}', '`'])
        .any(command_runs_unnamed_program)
}

/// The line after a leading case label such as `--help)` or `a|b)`: a
/// pattern, not a program. A label holding an expansion or a parenthesis is
/// left in place, so a `"$1")` closing a subshell is still read.
fn without_case_label(line: &str) -> &str {
    let trimmed = line.trim_start();
    let Some(close) = trimmed.find(')') else {
        return line;
    };
    let label = &trimmed[..close];
    if label.is_empty()
        || label.contains(char::is_whitespace)
        || label.contains(['(', '$', '`', '\\'])
    {
        return line;
    }
    &trimmed[close + 1..]
}

/// The line with each `${...}` written as `$_`, so the braces of an
/// expansion are not read as a group's.
fn without_braced_expansions(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        out.push_str("$_");
        match rest[start..].find('}') {
            Some(close) => rest = &rest[start + close + 1..],
            None => return out,
        }
    }
    out.push_str(rest);
    out
}

/// Whether one simple command's program is a value, a pattern, a runner, or
/// a builtin that stores a value under a name the value chooses.
fn command_runs_unnamed_program(command: &str) -> bool {
    // `case "$1" in` tests a value; the labels after it are read on their own.
    if command.split_whitespace().next() == Some("case") {
        return false;
    }
    // A redirection may come before the program (`>out "$1" --version`), and
    // a detached one (`> out`) takes the next word as its target.
    let mut target = false;
    let mut words = command.split_whitespace().skip_while(|word| {
        if std::mem::take(&mut target) {
            return true;
        }
        if let Some(operator) = redirection(word) {
            target = operator;
            return true;
        }
        RESERVED.contains(word) || assignment_name(word).is_some()
    });
    let Some(program) = words.next() else {
        return false;
    };
    // An expansion or quote anywhere in the program word, as in `ba$1`, lets
    // a value choose the program.
    if program.contains(['$', '"', '\'', '\\']) {
        return true;
    }
    let rest: Vec<&str> = words.collect();
    let dynamic = |word: &&str| word.starts_with(['$', '"', '\'']);
    runners::is_runner(program)
        || rest.iter().any(|word| selects_a_helper(program, word))
        // A pattern in program position runs whatever file it matches. The test
        // keywords `[` and `[[` are not patterns; their arithmetic operators are
        // refused line by line before this.
        || (!matches!(program, "[" | "[[") && program.contains(['*', '?', '[']))
        // `printf -v name` stores the output under a name a later word may give.
        || (program == "printf" && rest.iter().any(|word| word.starts_with("-v")))
        || (program == "read" && rest.iter().any(|word| word.contains('$')))
        || (DECLARERS.contains(&program)
            && program != "read"
            && rest
                .iter()
                .any(|word| word.starts_with(['-', '+']) || dynamic(word)))
}

/// Whether a word is a redirection, and whether it leaves its target to the
/// next word: `>out` and `2>&1` hold theirs, `>` and `2>>` do not. A `-`
/// belongs to the operator only in the `<<-` heredoc; in `2>&-` or `<&-` it
/// closes the descriptor and takes no word after it.
fn redirection(word: &str) -> Option<bool> {
    let operator = word.trim_start_matches(|character: char| character.is_ascii_digit());
    let operator = operator.strip_prefix('&').unwrap_or(operator);
    if !operator.starts_with(['<', '>']) {
        return None;
    }
    let target = operator.trim_start_matches(['<', '>', '&', '|']);
    let target = if operator.starts_with("<<-") {
        target.strip_prefix('-').unwrap_or(target)
    } else {
        target
    };
    Some(target.is_empty())
}

/// Options that name a helper program the tool starts on its own, such as
/// `rg --pre ./worker`. The helper is named by the option's value, never in
/// program position, so the script's own words would not show it.
const HELPER_OPTIONS: &[&str] = &[
    "--pre",
    "--to-command",
    "--use-compress-program",
    "--checkpoint-action",
    "--info-script",
    "--new-volume-script",
    "--rsh",
    "--rsync-path",
    "--exec",
    "-exec",
    "-execdir",
    "-ok",
    "-okdir",
    "--command",
    "--pager",
    "--editor",
    "--diff-program",
    "--unzip-command",
    "--compress-program",
];

/// Short options that name a helper for one program.
const HELPER_SHORT_OPTIONS: &[(&str, &str)] = &[
    ("tar", "-I"),
    ("tar", "-F"),
    ("rsync", "-e"),
    ("zip", "-TT"),
    ("git", "-c"),
];

fn selects_a_helper(program: &str, word: &str) -> bool {
    // The shell drops every quote, so `"--pre"` and `--"pre"=x` spell the
    // option as `--pre` does.
    let word = word.replace(['\'', '"'], "");
    let word = word.as_str();
    HELPER_OPTIONS.iter().any(|option| {
        word == *option
            || word
                .strip_prefix(option)
                .is_some_and(|rest| rest.starts_with('='))
    }) || HELPER_SHORT_OPTIONS
        .iter()
        .any(|(name, option)| *name == program && word.starts_with(option))
}

/// The variable name a `name=value` word assigns, if it is one.
fn assignment_name(word: &str) -> Option<&str> {
    let (name, _) = word.split_once('=')?;
    let name = name.strip_suffix('+').unwrap_or(name);
    let first = name.chars().next()?;
    let named = (first.is_ascii_alphabetic() || first == '_')
        && name.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '_' | '[' | ']' | '$' | '"')
        });
    named.then_some(name)
}

/// Whether a word assigns a variable the shell or a program it starts reads
/// on its own (`PATH`, `IFS`, `PS4`, `BASH_ENV`, `GIT_SSH_COMMAND`, ...), or
/// an array element, whose subscript is arithmetic. Such names are written in
/// capitals; a script's own working values are not.
fn shapes_the_shell(word: &str) -> bool {
    assignment_name(word).is_some_and(|name| {
        name.contains('[') || !name.chars().any(|character| character.is_ascii_lowercase())
    })
}

/// Whether the line expands `${name[...]}`: an indexed array's subscript is
/// arithmetic, which runs a command a value spells.
fn subscripted_expansion(line: &str) -> bool {
    line.match_indices("${").any(|(start, _)| {
        let rest = &line[start + 2..];
        rest.find('}')
            .is_some_and(|close| rest[..close].contains('['))
    })
}

/// Whether `${x:offset:length}` uses more than literal numbers: both are
/// arithmetic. `${x:-y}`, `${x:=y}`, `${x:+y}` and `${x:?y}` are defaults.
fn substring_expansion(line: &str) -> bool {
    line.match_indices("${").any(|(start, _)| {
        let rest = &line[start + 2..];
        let body = rest.find('}').map_or(rest, |close| &rest[..close]);
        body.split_once(':').is_some_and(|(_, after)| {
            !after.starts_with(['-', '=', '+', '?'])
                && !after.chars().all(|character| {
                    character.is_ascii_digit() || matches!(character, ' ' | '-' | ':')
                })
        })
    })
}

/// Whether a `${...}` holds a command or process substitution, as a default
/// (`${x:-$("$1")}`) does. The program check reads the line with each
/// expansion masked, so a command inside one would go unread.
fn braced_substitution(line: &str) -> bool {
    line.match_indices("${").any(|(start, _)| {
        let rest = &line[start + 2..];
        let body = rest.find('}').map_or(rest, |close| &rest[..close]);
        body.contains("$(") || body.contains("<(") || body.contains(">(") || body.contains('`')
    })
}

/// Names that let a Python or Node program run code, a program or a module
/// a value names, or reach one by name. Read as whole identifiers.
const DYNAMIC_NAMES: &[&str] = &[
    // Python.
    "exec",
    "execv",
    "execve",
    "execvp",
    "execvpe",
    "execl",
    "execle",
    "execlp",
    "execlpe",
    "eval",
    "system",
    "popen",
    "Popen",
    "subprocess",
    "spawn",
    "spawnl",
    "spawnle",
    "spawnlp",
    "spawnlpe",
    "spawnv",
    "spawnve",
    "spawnvp",
    "spawnvpe",
    "posix_spawn",
    "posix_spawnp",
    "fork",
    "forkpty",
    "startfile",
    "__import__",
    "importlib",
    "import_module",
    "runpy",
    "run_path",
    "run_module",
    "pty",
    "getattr",
    "setattr",
    "delattr",
    "globals",
    "locals",
    "vars",
    "__dict__",
    "ctypes",
    "cffi",
    "pickle",
    "marshal",
    "shelve",
    "dill",
    "cloudpickle",
    "fire",
    "multiprocessing",
    "create_subprocess_exec",
    "create_subprocess_shell",
    "pexpect",
    "plumbum",
    "webbrowser",
    "__builtins__",
    "builtins",
    // Standard modules that compile and run a code string, or import a
    // module or file a value names.
    "compile",
    "codeop",
    "timeit",
    "cProfile",
    "profile",
    "pdb",
    "trace",
    "Trace",
    "InteractiveConsole",
    "InteractiveInterpreter",
    "runsource",
    "runcode",
    "doctest",
    "unittest",
    "pytest",
    "pkgutil",
    "resolve_name",
    // Node.
    "Function",
    "child_process",
    "execSync",
    "execFile",
    "execFileSync",
    "spawnSync",
    "vm",
    "worker_threads",
    "Worker",
    "dlopen",
    "binding",
    "_load",
    "_compile",
    "createRequire",
    "globalThis",
    "mainModule",
];

/// Whether a Python or Node program, or one of its local imports, can run
/// code, a program or a module that a value it receives names.
pub(super) fn program_runs_its_arguments(sources: &[String]) -> bool {
    sources.iter().any(|source| {
        // Python folds a compatibility spelling of an identifier to its plain
        // form (NFKC), so a fullwidth `ｅｘｅｃ` is `exec`. Fold the source the
        // same way before reading its words.
        let source: std::borrow::Cow<'_, str> = if source.is_ascii() {
            source.as_str().into()
        } else {
            unicode_normalization::UnicodeNormalization::nfkc(source.as_str())
                .collect::<String>()
                .into()
        };
        let source = source.as_ref();
        source
            .split(|character: char| !(character.is_ascii_alphanumeric() || character == '_'))
            .any(|word| DYNAMIC_NAMES.contains(&word))
            || dynamic_load(source, "require(")
            || dynamic_load(source, "import(")
    })
}

/// Whether a `require(` or `import(` call loads a module named by anything
/// other than a string literal.
fn dynamic_load(source: &str, call: &str) -> bool {
    source.match_indices(call).any(|(start, _)| {
        !source[start + call.len()..]
            .trim_start()
            .starts_with(['\'', '"'])
    })
}

#[cfg(test)]
#[path = "script_arguments_tests.rs"]
mod tests;

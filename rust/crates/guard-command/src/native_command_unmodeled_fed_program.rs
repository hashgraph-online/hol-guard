//! Which program a heredoc feeds when that program is not a bare `cat` or
//! `python3`.
//!
//! `python3 - "$T" <<'EOF'` and `ssh web-1 'bash -s' <<'EOF'` review when they
//! stand alone. A setting, a second command or a loop around them moved the
//! heredoc away from the start of the text, where the readers that know these
//! forms look, and the command blocked outright with no approval left to give.
//! The body stays in the command text either way, so its words still name every
//! program an extension owns.

use super::super::compound::past_reserved_words;
use super::super::prefix::behind_launcher_prefix;
use super::super::stdin_python::heredoc_python;
use super::shell_pieces;

/// Programs that take a heredoc as data, or hand it to another machine or
/// container. None of them runs it as this user on this machine. A local
/// shell and `sudo` are left out on purpose: the checks that stop those
/// outright read the start of the text.
const FED_PROGRAMS: &[&str] = &[
    "cat", "docker", "gh", "git", "glab", "grep", "jq", "kubectl", "patch", "podman", "psql",
    "sort", "sqlite3", "ssh", "tee", "tr", "uniq", "wc",
];

/// What the fed command reads as once its heredoc is taken out.
pub(super) enum Fed {
    /// Python running the body as its program, written as the operands it is
    /// handed behind `true`.
    Python(String),
    /// Another interpreter doing the same, written the same way.
    Program(String),
    /// A program that takes the body as data.
    Data,
}

/// Reads the simple command in front of a heredoc, or `None` when this reader
/// does not know what the program does with it.
pub(super) fn fed_program(command: &str) -> Option<Fed> {
    let program = past_reserved_words(command)?;
    let reserved = &command[..command.len() - program.len()];
    let program = behind_launcher_prefix(program).unwrap_or(program);
    // Outside quotes any run of blanks separates two words as one does. A
    // shell counts only spaces and tabs as blanks.
    let words = || program.split([' ', '\t']).filter(|word| !word.is_empty());
    let spaced =
        (!program.contains(['\'', '"', '\\'])).then(|| words().collect::<Vec<_>>().join(" "));
    let program = spaced.as_deref().unwrap_or(program);
    if shell_pieces(program)?.iter().any(|(_, operator)| *operator) {
        return None;
    }
    if let Some(operands) = python_operands(program) {
        return Some(Fed::Python(format!("{reserved}true{operands}")));
    }
    if let Some(operands) = script_operands(program) {
        return Some(Fed::Program(format!("{reserved}true{operands}")));
    }
    let name = program.split([' ', '\t']).find(|word| !word.is_empty())?;
    (FED_PROGRAMS.contains(&name) && !substitutes(program)).then_some(Fed::Data)
}

/// Whether an interpreter runs a heredoc of `text` after code an inherited
/// setting can make it load first, which no body shows: `NODE_OPTIONS`,
/// `PERL5OPT` or `RUBYOPT`. Bun also preloads what a project's `bunfig.toml`
/// names, which no setting here proves absent.
pub(in super::super) fn loads_unseen_code_first(
    text: &str,
    context: crate::pretool::PathContext<'_>,
) -> bool {
    (!context.npm_config_inert && feeds(text, "node"))
        || (!context.perl_environment_inert && feeds(text, "perl"))
        || (!context.gem_config_absent && feeds(text, "ruby"))
        || feeds(text, "bun")
}

fn feeds(text: &str, program: &str) -> bool {
    text.lines()
        .filter_map(|line| line.split_once("<<"))
        .any(|(before, _)| {
            before
                .split([' ', '\t', ';', '&', '|', '('])
                .any(|word| word == program)
        })
}

/// Whether the shell runs a substitution while it builds the words of
/// `program`. Inside single quotes the text is literal and goes to the program
/// as written; everywhere else the output picks what the program is told to do.
fn substitutes(program: &str) -> bool {
    let (mut single, mut double, mut escaped) = (false, false, false);
    for (at, character) in program.char_indices() {
        if std::mem::take(&mut escaped) {
            continue;
        }
        match character {
            '\'' if !double => single = !single,
            _ if single => {}
            '\\' => escaped = true,
            '"' => double = !double,
            '`' => return true,
            '$' | '<' | '>' if program[at + 1..].starts_with('(') => return true,
            _ => {}
        }
    }
    false
}

/// The operands after `-` when `program` is Python reading its program from
/// standard input: with a version in its name, from the project's virtual
/// environment, or with operands of its own. They reach the program as
/// `sys.argv`, never as options of the interpreter.
fn python_operands(program: &str) -> Option<&str> {
    let (name, rest) = program.split_at(program.find(' ').unwrap_or(program.len()));
    let bare = [".venv/bin/", "./.venv/bin/", "venv/bin/", "./venv/bin/"]
        .iter()
        .find_map(|directory| name.strip_prefix(directory))
        .unwrap_or(name);
    let version = bare.strip_prefix("python")?;
    if !version
        .chars()
        .all(|character| character.is_ascii_digit() || character == '.')
    {
        return None;
    }
    let end = rest
        .match_indices(" -")
        .map(|(at, found)| at + found.len())
        .find(|end| rest[*end..].is_empty() || rest[*end..].starts_with(' '))
        .unwrap_or(rest.len());
    let (flags, operands) = rest.split_at(end);
    heredoc_python(&format!("python3{flags}")).then_some(operands)
}

/// The operands after `-` when `program` is another interpreter told by that
/// word to read its program from standard input, or a bare `node`, which reads
/// it there too. An option in front could load a module (`node -r x -`,
/// `perl -MX -`), so only the module type Node is told to assume may stand
/// there. A path-named interpreter is a program of the user's own.
fn script_operands(program: &str) -> Option<&str> {
    let launches = [
        "node --input-type=module -",
        "node --input-type=commonjs -",
        "node -",
        "bun run -",
        "bun -",
        "deno run -",
        "ruby -",
        "perl -",
    ];
    if program == "node" {
        return Some("");
    }
    launches
        .iter()
        .find_map(|launch| program.strip_prefix(launch))
        .filter(|operands| operands.is_empty() || operands.starts_with(' '))
}

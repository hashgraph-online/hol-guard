//! Telling a test run from other shell commands.

/// Words before the program that is run.
const WRAPPERS: [&str; 19] = [
    "!", "bunx", "command", "do", "else", "env", "exec", "hatch", "if", "nice", "npx", "pipenv",
    "poetry", "sudo", "then", "time", "timeout", "uv", "while",
];

/// Options with which a test tool only lists, builds or explains.
const RUNS_NOTHING: [&str; 10] = [
    "--co",
    "--collect-only",
    "--fixtures",
    "--help",
    "--list",
    "--listTests",
    "--markers",
    "--no-run",
    "--setup-plan",
    "--version",
];

/// Whether `command` runs tests. Naming a test tool, as a search does, is
/// not enough.
pub(super) fn runs_tests(command: &str) -> bool {
    simple_commands(command)
        .iter()
        .any(|words| program_runs_tests(words))
}

fn program_runs_tests(words: &[String]) -> bool {
    let Some((program, rest)) = words.split_first() else {
        return false;
    };
    let tool = program.rsplit('/').next().unwrap_or(program);
    if WRAPPERS.contains(&tool) {
        return program_runs_tests(wrapped(tool, rest));
    }
    if is_assignment(program) {
        return program_runs_tests(rest);
    }
    if rest
        .iter()
        .any(|word| RUNS_NOTHING.contains(&word.as_str()))
    {
        return false;
    }
    let first = rest
        .iter()
        .position(|word| !word.starts_with(['-', '+']))
        .map_or(&[][..], |at| &rest[at..]);
    let argument = first.first().map_or("", String::as_str);
    match tool {
        "vitest" => argument != "list",
        "pytest" | "unittest" | "jest" => true,
        "cargo" if argument == "nextest" => {
            let action = first[1..].iter().find(|word| !word.starts_with('-'));
            action.is_some_and(|action| matches!(action.as_str(), "run" | "r"))
        }
        "go" => argument == "test" && !rest.iter().any(|word| word == "-c" || word == "-list"),
        "cargo" => argument == "test",
        "npm" | "pnpm" | "yarn" | "bun" => match argument {
            "test" | "vitest" | "jest" => true,
            "run" => first
                .get(1)
                .is_some_and(|script| script == "test" || script.starts_with("test:")),
            "exec" | "dlx" | "x" => program_runs_tests(&first[1..]),
            _ => false,
        },
        "node" => {
            rest.iter().any(|word| word == "--test")
                || matches!(argument.rsplit('/').next(), Some("jest" | "vitest"))
        }
        _ if tool.starts_with("python") || tool == "coverage" => {
            let module = rest.iter().position(|word| word == "-m");
            if let Some(module) = module.and_then(|at| rest.get(at + 1)) {
                return matches!(module.as_str(), "pytest" | "unittest");
            }
            let script = argument.rsplit('/').next().unwrap_or(argument);
            script.ends_with(".py") && (script.contains("test") || script.contains("check"))
        }
        _ => false,
    }
}

/// What `wrapper` runs: its options, their values and a time limit come first.
fn wrapped<'a>(wrapper: &str, words: &'a [String]) -> &'a [String] {
    let takes_value = |option: &str| match wrapper {
        "env" => matches!(option, "-C" | "--chdir" | "-u" | "--unset"),
        "hatch" => matches!(option, "-e" | "--env" | "-p" | "--project"),
        "nice" => matches!(option, "-n" | "--adjustment"),
        "npx" | "bunx" => matches!(option, "-p" | "--package"),
        "poetry" => matches!(option, "-C" | "--directory" | "-P" | "--project"),
        "sudo" => matches!(
            option,
            "-u" | "--user" | "-g" | "--group" | "-D" | "--chdir"
        ),
        "time" => matches!(option, "-f" | "--format" | "-o" | "--output"),
        "timeout" => matches!(option, "-k" | "--kill-after" | "-s" | "--signal"),
        "uv" => matches!(
            option,
            "--directory"
                | "--env-file"
                | "--extra"
                | "--group"
                | "--package"
                | "--project"
                | "--python"
                | "--with"
                | "--with-editable"
                | "--with-requirements"
                | "-p"
        ),
        _ => false,
    };
    let mut at = 0;
    while let Some(word) = words.get(at) {
        at += match word.as_str() {
            option if takes_value(option) => 2,
            "run" => 1,
            other if other.starts_with(['-', '+']) || other.starts_with(char::is_numeric) => 1,
            _ => break,
        };
    }
    words.get(at..).unwrap_or_default()
}

fn is_assignment(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

/// A here-document whose text starts on the next line.
struct HereDocument {
    end: String,
    /// `<<-`: tabs may stand before the end mark.
    tabs: bool,
}

/// Reads what follows `<<`: the document, unless it is a here-string, and the
/// rest of the line.
fn here_document(rest: &str) -> (Option<HereDocument>, &str) {
    if let Some(rest) = rest.strip_prefix('<') {
        return (None, rest);
    }
    let (tabs, rest) = match rest.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, rest),
    };
    let rest = rest.trim_start_matches([' ', '\t']);
    let quoted = ['\'', '"']
        .into_iter()
        .find_map(|quote| rest.strip_prefix(quote)?.split_once(quote));
    let (end, rest) = quoted.unwrap_or_else(|| {
        let ends = |c: char| c.is_whitespace() || ";|&()<>".contains(c);
        rest.split_at(rest.find(ends).unwrap_or(rest.len()))
    });
    let end = end.replace('\\', "");
    (
        (!end.is_empty()).then_some(HereDocument { end, tabs }),
        rest,
    )
}

/// `text` after the here-documents it starts with. One without an end mark
/// was something else, such as a shift in arithmetic.
fn past_here_documents<'a>(mut text: &'a str, documents: &mut Vec<HereDocument>) -> &'a str {
    for document in documents.drain(..) {
        let mut size = 0;
        for line in text.split_inclusive('\n') {
            size += line.len();
            let line = line.trim_end_matches(['\r', '\n']);
            let line = if document.tabs {
                line.trim_start_matches('\t')
            } else {
                line
            };
            if line == document.end {
                text = &text[size..];
                break;
            }
        }
    }
    text
}

/// The words of each command in a line. Quoted text stays in its word, and
/// the text of a here-document is left out.
fn simple_commands(line: &str) -> Vec<Vec<String>> {
    let mut commands = vec![Vec::new()];
    let mut word = String::new();
    let mut quote = None;
    let mut documents = Vec::new();
    let mut characters = line.chars();
    while let Some(character) = characters.next() {
        match (quote, character) {
            (Some(open), _) if open == character => quote = None,
            (None, '\'' | '"') => quote = Some(character),
            (None | Some('"'), '\\') => {
                // A backslash before a line end joins the two lines.
                word.extend(characters.next().filter(|next| *next != '\n'));
            }
            (Some(_), _) => word.push(character),
            (None, '<') if characters.as_str().starts_with('<') => {
                let (document, rest) = here_document(&characters.as_str()[1..]);
                documents.extend(document);
                characters = rest.chars();
            }
            (None, _) if character.is_whitespace() || ";|&()".contains(character) => {
                let ends = character == '\n' || !character.is_whitespace();
                if !word.is_empty() {
                    if let Some(words) = commands.last_mut() {
                        words.push(std::mem::take(&mut word));
                    }
                }
                if ends {
                    commands.push(Vec::new());
                }
                if character == '\n' {
                    characters = past_here_documents(characters.as_str(), &mut documents).chars();
                }
            }
            (None, _) => word.push(character),
        }
    }
    if let Some(words) = commands.last_mut().filter(|_| !word.is_empty()) {
        words.push(word);
    }
    commands
}

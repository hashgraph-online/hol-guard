//! Whether inline code, or code fed on standard input, may run in contained
//! entry. Readable Python with no reach past the sandbox, no write, delete or
//! child process may. Anything these screens give no answer for does not.

use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;

use super::{
    assess_programs, host_reach, in_any_spelling, launch, structure, Fed, Findings, Language,
    Program, Stdin,
};
use crate::pretool::PathContext;
use crate::CanonicalCommandV1;

/// A path that writes a whole file.
static PYTHON_WRITES: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bwrite_(text|bytes)\b").expect("static pattern"));
/// A file or directory removed, moved or linked, or a program started. The
/// reach screen leaves these to the sandbox.
static PYTHON_CHANGES: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"\.(unlink|rmdir|touch|chmod|symlink_to|hardlink_to)\s*\(",
        r"|\b(os|shutil)\s*\.\s*(remove|unlink|rmdir|removedirs|rename|renames|replace|truncate|",
        r"rmtree|move|copy\w*|chmod|chown|symlink|link|system|popen|kill\w*|fork\w*|exec\w*|",
        r"spawn\w*|posix_spawn\w*)\b|\bfrom\s+(os|shutil)\s+import\b|\bimport\s+(os|shutil)\s+as\b",
        r"|\b(subprocess|multiprocessing|pty|getattr|importlib|__import__|__builtins__|",
        r"__getattribute__|globals)\b",
        // One argument is a path's move; text replacement takes two.
        r"|\.(replace|rename)\s*\(\s*[^,()=]*(\([^()]*\))?[^,()=]*\)",
        // `open` under another name, text run as code, and archives.
        r"|[=(,:\[]\s*((io|builtins)\.)?open\s*($|[,)\]\n;])",
        r"|(^|[^.\w])(exec|eval|compile)\b",
        r"|\.extract(all)?\s*\(|\b(unpack|make)_archive\b",
        r#"|\bZipFile\s*\([^)]*,\s*(mode\s*=\s*)?["'][wax]"#,
    ))
    .expect("static pattern")
});
static OPEN_CALL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?P<method>(?:\b(?P<receiver>\w+)|\))\s*\.\s*)?\bopen\s*\(")
        .expect("static pattern")
});
/// Interpreters whose code no screen reads.
const UNREAD_INTERPRETERS: [&str; 5] = ["ruby", "perl", "php", "lua", "osascript"];

#[path = "entry_node.rs"]
mod entry_node;
#[path = "entry_stdin.rs"]
mod entry_stdin;
#[path = "entry_harm_late_import.rs"]
mod late_import;
pub(in crate::pretool) use late_import::runs_what_it_changed;
#[path = "entry_lent_reads.rs"]
mod lent_reads;
#[path = "entry_harm_renamed.rs"]
mod renamed;
pub(in crate::pretool) use entry_stdin::{is_interpreter, runs_standard_input};

const SHELLS: [&str; 9] = [
    "ash", "bash", "csh", "dash", "fish", "ksh", "sh", "tcsh", "zsh",
];

pub(in crate::pretool) fn keeps_unsafe_inline_code(
    model: &CanonicalCommandV1,
    command_text: Option<&str>,
    context: PathContext<'_>,
) -> bool {
    let holds = |model: &CanonicalCommandV1| {
        unreadable(model, context)
            || assess_programs(model, context, false)
                .iter()
                .any(|found| program_holds(found, context))
    };
    in_any_spelling(model, command_text, &holds)
}

/// Whether Python code the command spells out may change files under a name
/// [`keeps_unsafe_inline_code`] does not read. Asked only when the command
/// has entered another project: in the session's own, its sandbox decides.
pub(in crate::pretool) fn changes_by_another_name(
    model: &CanonicalCommandV1,
    command_text: Option<&str>,
    context: PathContext<'_>,
) -> bool {
    let finds = |model: &CanonicalCommandV1| {
        assess_programs(model, context, false).iter().any(|found| {
            found.language == Some(Language::Python)
                && found
                    .sources
                    .first()
                    .is_some_and(|program| renamed::changes_by_another_name(program))
        })
    };
    in_any_spelling(model, command_text, &finds)
}

/// Whether the command runs one program from its standard input, and every
/// character of it was read as the interpreter reads it and none of it is
/// held. A local module may be part of it only when the folder it comes from
/// is known after a `cd`, and is then read the same way.
pub(in crate::pretool) fn reads_fed_code_in_full(
    model: &CanonicalCommandV1,
    context: PathContext<'_>,
) -> bool {
    // The model itself holds no segments when it could not read the heredoc.
    let Some((_, segments)) = structure(model, context) else {
        return false;
    };
    if unreadable(model, context) {
        return false;
    }
    let programs = assess_programs(model, context, false);
    let [found] = programs.as_slice() else {
        return false;
    };
    // A step reader that followed the `cd` found the folder the modules come
    // from, and nothing before the program can change them there.
    if found.sources.len() != 1
        && (super::fed_folder::held().is_none()
            || found.sources.iter().any(|source| writes(source))
            || holds_beyond_writes_here(found, context))
    {
        return false;
    }
    // The Node screen only knows names, so Node code keeps its review here.
    found.language == Some(Language::Python)
        && found.complete
        && !found.sources.is_empty()
        && found.sources.iter().all(|source| reads_as_shown(source))
        && !program_holds(found, context)
        && segments.iter().enumerate().all(|(position, segment)| {
            segment
                .tokens
                .iter()
                .chain(&segment.executable)
                .filter(|word| word.contains('/') && is_an_interpreter(Path::new(word)))
                .all(|program| leads_to_an_installed_interpreter(program, position == 0, context))
        })
}

fn is_an_interpreter(program: &Path) -> bool {
    program
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.starts_with("python"))
}

/// Whether `program`, named like an interpreter by its path, is one that was
/// installed. A file of the workspace or of a temporary folder may take the
/// code for something else, and so may one that cannot be looked at. The link
/// a virtual environment holds leads to a real one. A relative path is only
/// followed from the folder the command starts in.
fn leads_to_an_installed_interpreter(
    program: &str,
    starts_there: bool,
    context: PathContext<'_>,
) -> bool {
    use super::super::workspace_contained::{sandbox_directory, scratch};
    let (Some(workspace), Some(cwd)) = (sandbox_directory(context), context.cwd) else {
        return false;
    };
    if !program.starts_with('/') && !starts_there {
        return false;
    }
    let workspace = workspace.canonicalize().unwrap_or(workspace);
    Path::new(cwd)
        .join(program)
        .canonicalize()
        .is_ok_and(|real| {
            is_an_interpreter(&real)
                && !real.starts_with(&workspace)
                && !scratch::in_temporary(&real)
        })
}

/// Whether an interpreter splits and decodes `program` as the screens do. It
/// folds a full-width `ｅｘｅｃ` to `exec`, takes a comment for the encoding of
/// the rest, and ends lines in more places than a newline.
fn reads_as_shown(program: &str) -> bool {
    program
        .bytes()
        .all(|byte| matches!(byte, b'\n' | b'\t' | b' '..=b'~'))
        && !super::python_path_entries::prose::other_encoding(program)
        && !program.contains("<!--")
        && !program.contains("-->")
}

/// Whether an interpreter is given code in the command or on its standard
/// input. A script file it names is judged where every script file is.
fn takes_code(segment: &crate::CommandSegmentV1) -> bool {
    match launch::launched_program(segment) {
        Some((_, Program::Script(_), _)) => return false,
        Some(_) => return true,
        None => {}
    }
    let name = segment
        .executable
        .as_deref()
        .map(crate::executable_basename);
    let name = name.unwrap_or_default().to_ascii_lowercase();
    let words: Vec<&str> = segment.arguments.iter().map(String::as_str).collect();
    is_interpreter(&name)
        && (runs_standard_input(&name, &words) || words.iter().any(|word| runs_text(&name, word)))
}

fn unreadable(model: &CanonicalCommandV1, context: PathContext<'_>) -> bool {
    let Some((text, segments)) = structure(model, context) else {
        // Without a checked home and folder no program is read, so code given
        // to an interpreter or a shell keeps its review.
        return model.confidence == "exact" && model.segments.iter().any(takes_code);
    };
    let stdin = Stdin::new(&text);
    segments.iter().enumerate().any(|(index, segment)| {
        let Some(executable) = segment.executable.as_deref() else {
            return false;
        };
        let name = crate::executable_basename(executable).to_ascii_lowercase();
        let arguments = &segment.arguments;
        let inline_flag = arguments.iter().any(|word| runs_text(&name, word));
        let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
        let fed = runs_standard_input(&name, &words);
        if is_interpreter(&name)
            && UNREAD_INTERPRETERS
                .iter()
                .any(|interpreter| name.starts_with(interpreter))
        {
            return inline_flag || fed;
        }
        // A shell fed by a pipe or a redirection runs text nothing reads.
        if SHELLS.contains(&name.as_str()) {
            return fed;
        }
        !entry_stdin::prints_and_ends(&name, &words)
            && matches!(
                launch::launched_program(segment),
                Some((_, Program::Stdin, _))
            )
            && !matches!(
                stdin.source(&segments, index),
                Some(Fed::Text(_) | Fed::File(_))
            )
    })
}

/// Whether an interpreter flag runs text or edits files in place. In `perl`
/// and `ruby` it may sit in a cluster such as `-lane` or `-pi`.
fn runs_text(interpreter: &str, word: &str) -> bool {
    let Some(flags) = word.strip_prefix('-') else {
        return false;
    };
    if flags.starts_with(['e', 'E', 'c', 'r']) {
        return true;
    }
    if interpreter.starts_with("php") {
        return flags.starts_with(['B', 'R']);
    }
    if !(interpreter.starts_with("perl") || interpreter.starts_with("ruby")) {
        return false;
    }
    flags
        .chars()
        // What follows a letter that takes a value is that value.
        .take_while(|letter| !"-CDFIMdm".contains(*letter))
        .any(|letter| matches!(letter, 'e' | 'E' | 'i'))
}

/// Whether an `open` call may write: its mode is not a literal that only
/// reads, or its arguments cannot be split.
fn opens_to_write(program: &str) -> bool {
    OPEN_CALL.captures_iter(program).any(|found| {
        let Some(whole) = found.get(0) else {
            return true;
        };
        // A path's own `open` takes the mode first.
        let module = found.name("receiver").is_some_and(|name| {
            ["io", "gzip", "bz2", "lzma", "codecs", "os", "tarfile"].contains(&name.as_str())
        });
        let position = usize::from(found.name("method").is_none() || module);
        let Some(arguments) = call_arguments(&program[whole.end()..]) else {
            return true;
        };
        arguments.iter().enumerate().any(|(index, argument)| {
            if argument.starts_with('*') {
                return true;
            }
            match argument.split_once('=') {
                Some((key, value)) if key.trim() == "mode" => !reads_only(value.trim()),
                Some((key, _)) if key.trim().chars().all(|c| c.is_alphanumeric() || c == '_') => {
                    key.trim() == "opener"
                }
                _ => index == position && !reads_only(argument),
            }
        })
    })
}

fn reads_only(mode: &str) -> bool {
    let inner = mode.trim_matches(['"', '\'']);
    inner.len() + 2 == mode.len() && !inner.is_empty() && inner.chars().all(|c| "rbt".contains(c))
}

/// The arguments of a call, given the text after its `(`.
fn call_arguments(text: &str) -> Option<Vec<&str>> {
    let (mut depth, mut start, mut quote, mut escaped) = (0usize, 0, None, false);
    let mut arguments = Vec::new();
    for (at, c) in text.char_indices() {
        if escaped {
            escaped = false;
        } else if let Some(open) = quote {
            escaped = c == '\\';
            if c == open {
                quote = None;
            }
        } else {
            match c {
                '\'' | '"' => quote = Some(c),
                '(' | '[' | '{' => depth += 1,
                ')' if depth == 0 => {
                    arguments.push(text[start..at].trim());
                    arguments.retain(|argument| !argument.is_empty());
                    return Some(arguments);
                }
                ')' | ']' | '}' => depth = depth.checked_sub(1)?,
                ',' if depth == 0 => {
                    arguments.push(text[start..at].trim());
                    start = at + 1;
                }
                _ => {}
            }
        }
    }
    None
}

/// Whether Python folds a letter of `program` to a plain one, as it does a
/// full-width `ｅｘｅｃ` to `exec`, so a screen misses the name.
fn spells_ascii_otherwise(program: &str) -> bool {
    program
        .chars()
        .filter(|character| !character.is_ascii())
        .any(|character| {
            unicode_normalization::UnicodeNormalization::nfkc(std::iter::once(character)).any(
                |folded| folded == '_' || character.is_alphabetic() && folded.is_ascii_alphabetic(),
            )
        })
}

fn writes(program: &str) -> bool {
    PYTHON_WRITES.is_match(program) || opens_to_write(program)
}

fn program_holds(found: &Findings, context: PathContext<'_>) -> bool {
    holds_beyond_writes(found, context)
        || found.language == Some(Language::Python)
            && found.sources.first().is_some_and(|program| writes(program))
}

/// [`holds_beyond_writes`] for a program in another project than the
/// session's. The modules it imports are held to what it is held to itself.
/// When any of them writes, none may name a place past the project, not even
/// one a program that only reads may name: a folder its run is lent, or the
/// shared temporary directory.
pub(super) fn holds_beyond_writes_here(found: &Findings, context: PathContext<'_>) -> bool {
    if holds_beyond_writes(found, context) {
        return true;
    }
    if found.language != Some(Language::Python) {
        return false;
    }
    let sources = &found.sources;
    if sources.iter().any(|source| {
        PYTHON_CHANGES.is_match(source)
            || renamed::changes_by_another_name(source)
            || spells_ascii_otherwise(source)
    }) {
        return true;
    }
    let workspace = super::super::workspace_contained::sandbox_directory(context);
    let graph = host_reach::Graph::of(sources).within(workspace.as_deref());
    sources.iter().any(|source| writes(source))
        && (sources
            .first()
            .is_some_and(|program| host_reach::python_reaches_host(program, &graph))
            || sources.iter().any(|source| {
                host_reach::names_shared_temporary(source)
                    || renamed::names_temporary_folder(source)
            }))
}

/// [`program_holds`] for a program that may also write files.
fn holds_beyond_writes(found: &Findings, context: PathContext<'_>) -> bool {
    if found.names_network || found.credential_store || !found.complete {
        return true;
    }
    let Some(program) = found.sources.first() else {
        return true;
    };
    match found.language {
        Some(Language::Python) => {
            let workspace = super::super::workspace_contained::sandbox_directory(context);
            let graph = host_reach::Graph::of(&found.sources).within(workspace.as_deref());
            spells_ascii_otherwise(program)
                || host_reach::python_reaches_host(&lent_reads::as_local(program), &graph)
                || PYTHON_CHANGES.is_match(program)
                || found.sources[1..].iter().any(|source| {
                    host_reach::python_reaches_host_beyond_library_text(source, &graph)
                })
        }
        Some(Language::Node) => entry_node::does_more_than_compute(program),
        None => true,
    }
}

//! Writes to the files host tools act on without being asked.
//!
//! `.gitattributes` names the filter, diff and merge drivers the developer's
//! own Git runs on the next checkout, and editor folders such as `.vscode`
//! hold tasks the editor starts. The sandbox denies these writes, but that is
//! a second wall: a command that spells one keeps Guard's own review, which a
//! person can approve, instead of a run that can only fail.
//!
//! Only writes the text shows are read here: a redirection's target, and the
//! operands of a program that writes the files it is given. A command that
//! reads such a file, or stages it with `git add`, is not one.

use crate::host_trigger_catalog::{workspace_directories, workspace_files};
use crate::{CanonicalCommandV1, CommandSegmentV1};
use std::path::Path;

/// Which of a program's operands it writes.
enum Writes {
    All,
    /// The first one: `patch` reads its patch from the second.
    First,
    /// All, but the first is the script when no option gives one.
    AfterScript,
    /// The last one, or the folder an option names.
    Destination,
}

/// What a program does with the value of an option.
#[derive(Clone, Copy, PartialEq)]
enum Value {
    /// Only read, whether it is the rest of the word or the next word.
    Read,
    /// Read, and it is the script an editor runs.
    Script,
    /// A file or folder the program writes.
    Written,
    /// The folder every operand is put in.
    Folder,
    /// The rest of the word, if anything. The next word is an operand, though
    /// on some systems it is the value.
    Attached,
}
use Value::{Attached, Folder, Read, Script, Written};

/// An option that takes a value: its letter, `-` where it has none, its long
/// name, empty where it has none, and what happens to the value.
type Options = &'static [(char, &'static str, Value)];

const COPY: Options = &[
    ('t', "target-directory", Folder),
    ('S', "", Attached),
    ('-', "suffix", Read),
];
const INSTALL: Options = &[
    ('t', "target-directory", Folder),
    ('S', "", Attached),
    ('-', "suffix", Read),
    ('m', "mode", Read),
    ('o', "owner", Read),
    ('g', "group", Read),
    ('B', "", Read),
    ('f', "", Read),
];
const RSYNC: Options = &[
    ('e', "rsh", Read),
    ('f', "filter", Read),
    ('-', "exclude", Read),
    ('-', "include", Read),
    ('-', "exclude-from", Read),
    ('-', "include-from", Read),
    ('-', "files-from", Read),
    ('-', "log-file", Written),
    ('B', "block-size", Read),
    ('M', "remote-option", Read),
    ('T', "temp-dir", Written),
    ('@', "modify-window", Read),
];
const TOUCH: Options = &[
    ('r', "reference", Read),
    ('d', "date", Read),
    ('t', "time", Read),
    ('A', "", Read),
];
const TRUNCATE: Options = &[('r', "reference", Read), ('s', "size", Read)];
const SHRED: Options = &[
    ('n', "iterations", Read),
    ('s', "size", Read),
    ('-', "random-source", Read),
];
const PATCH: Options = &[
    ('i', "input", Read),
    ('o', "output", Written),
    ('r', "reject-file", Written),
    ('d', "directory", Written),
    ('p', "strip", Read),
    ('F', "fuzz", Read),
    ('g', "get", Read),
    ('D', "ifdef", Read),
    ('B', "prefix", Read),
    ('Y', "basename-prefix", Read),
    ('z', "suffix", Read),
    ('V', "version-control", Read),
    ('x', "debug", Read),
];
const SED: Options = &[
    ('e', "expression", Script),
    ('f', "file", Script),
    ('i', "in-place", Attached),
];
const PERL: Options = &[
    ('e', "", Script),
    ('E', "", Script),
    ('i', "", Attached),
    ('I', "", Attached),
    ('m', "", Attached),
    ('M', "", Attached),
    ('F', "", Attached),
    ('C', "", Attached),
    ('D', "", Attached),
    ('d', "", Attached),
    ('x', "", Attached),
    ('V', "", Attached),
];

/// The programs that write the files they are given, and how each reads its
/// words.
fn writer(name: &str) -> Option<(Writes, Options)> {
    Some(match name {
        "tee" | "rm" | "unlink" | "ed" | "ex" => (Writes::All, &[]),
        "mv" => (Writes::All, COPY),
        "touch" => (Writes::All, TOUCH),
        "truncate" => (Writes::All, TRUNCATE),
        "shred" => (Writes::All, SHRED),
        "patch" => (Writes::First, PATCH),
        "cp" | "ln" => (Writes::Destination, COPY),
        "install" => (Writes::Destination, INSTALL),
        "rsync" => (Writes::Destination, RSYNC),
        "sed" | "gsed" => (Writes::AfterScript, SED),
        "perl" => (Writes::AfterScript, PERL),
        _ => return None,
    })
}

/// An operand, and whether it may instead be the value of the option before it:
/// a long one that is not listed, or one that systems disagree on.
type Operand<'a> = (&'a str, bool);

/// The words of `arguments` that are operands, and the values of the options
/// that `options` lists.
fn read_words<'a>(
    arguments: &'a [String],
    options: Options,
) -> (Vec<Operand<'a>>, Vec<(Value, &'a str)>) {
    let (mut operands, mut values) = (Vec::new(), Vec::new());
    let mut unsure = false;
    let mut words = arguments.iter().map(String::as_str);
    while let Some(word) = words.next() {
        if word == "--" {
            operands.extend(words.map(|word| (word, false)));
            break;
        }
        let after_unsure = std::mem::take(&mut unsure);
        let (kind, attached) = if let Some(long) = word.strip_prefix("--") {
            let (name, value) = match long.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (long, None),
            };
            // GNU programs take any clear start of a long name.
            let named = (options.iter())
                .find(|(_, long, _)| *long == name)
                .or_else(|| {
                    (options.iter()).find(|(_, long, _)| !name.is_empty() && long.starts_with(name))
                });
            let Some((_, _, kind)) = named else {
                unsure = value.is_none();
                continue;
            };
            (*kind, value)
        } else if let Some(letters) = word.strip_prefix('-').filter(|rest| !rest.is_empty()) {
            // Flags may stand before the one letter that takes a value.
            let found = letters.char_indices().find_map(|(at, letter)| {
                let (_, _, kind) =
                    (options.iter()).find(|(short, _, _)| *short == letter && letter != '-')?;
                Some((*kind, &letters[at + letter.len_utf8()..]))
            });
            let Some((kind, rest)) = found else { continue };
            (kind, (!rest.is_empty()).then_some(rest))
        } else {
            operands.push((word, after_unsure));
            continue;
        };
        if kind == Attached {
            unsure = attached.is_none();
        } else if let Some(value) = attached.or_else(|| words.next()) {
            values.push((kind, value));
        }
    }
    operands.retain(|(operand, _)| !operand.is_empty());
    (operands, values)
}

/// Whether `path` is a host-trigger file or lies in a host-trigger folder.
/// Names are compared without case, since a file system may ignore it. An
/// unreadable catalog answers yes, as the box profile refuses to start then.
pub(in crate::pretool) fn is_host_trigger(path: &str) -> bool {
    let (Some(files), Some(directories)) = (workspace_files(), workspace_directories()) else {
        return true;
    };
    let named =
        |part: &str, names: &[&str]| names.iter().any(|name| part.eq_ignore_ascii_case(name));
    let unquoted: String = path
        .chars()
        .filter(|character| !matches!(character, '\'' | '"' | '\\'))
        .collect();
    let parts: Vec<&str> = unquoted
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".")
        .collect();
    parts.last().is_some_and(|last| named(last, &files))
        || parts.iter().any(|part| named(part, &directories))
}

/// Whether step `index` hands a host-trigger path to a program that writes it.
/// `base` is the folder the command starts in.
fn step_writes(segments: &[CommandSegmentV1], index: usize, base: &Path) -> bool {
    let segment = &segments[index];
    let Some(name) = segment
        .executable
        .as_deref()
        .map(super::super::executable_basename)
    else {
        return false;
    };
    let arguments = &segment.arguments;
    if name == "dd" {
        return arguments
            .iter()
            .any(|argument| argument.strip_prefix("of=").is_some_and(is_host_trigger));
    }
    let Some((writes, options)) = writer(name) else {
        return false;
    };
    let (operands, values) = read_words(arguments, options);
    if values
        .iter()
        .any(|(kind, value)| matches!(kind, Written | Folder) && is_host_trigger(value))
    {
        return true;
    }
    let any = |paths: &[Operand]| paths.iter().any(|(path, _)| is_host_trigger(path));
    let given = |kind: Value| values.iter().any(|(value, _)| *value == kind);
    match writes {
        Writes::All => any(&operands),
        Writes::First => {
            let sure = operands.iter().position(|(_, unsure)| !unsure);
            any(&operands[..sure.map_or(operands.len(), |first| first + 1)])
        }
        Writes::AfterScript => {
            let script = usize::from(!given(Script)).min(operands.len());
            edits_in_place(arguments) && any(&operands[script..])
        }
        Writes::Destination => {
            // A file put in a folder keeps its own name there, so
            // `cp templates/.gitattributes docs` writes one as well.
            let keeps_a_name = |sources: &[Operand]| {
                (sources.iter()).any(|(path, _)| is_host_trigger(last_part(path)))
            };
            if given(Folder) {
                return keeps_a_name(&operands);
            }
            let mut left = operands.as_slice();
            while let Some(((destination, unsure), sources)) = left.split_last() {
                if is_host_trigger(destination)
                    || (keeps_a_name(sources)
                        && (sources.len() > 1 || may_be_a_folder(destination, index, base)))
                {
                    return true;
                }
                if !unsure {
                    break;
                }
                // It may be a value, and the operand before it the destination.
                left = sources;
            }
            false
        }
    }
}

/// Whether `path` is, or may be, a folder once step `index` runs. Only the
/// first step finds the folders as they are now: an earlier one may make the
/// folder or move the shell.
fn may_be_a_folder(path: &str, index: usize, base: &Path) -> bool {
    index > 0
        || path.ends_with('/')
        || path.contains(['$', '`', '*', '?', '[', '{', '~'])
        || base.join(path).is_dir()
}

/// Whether a step of the command writes a host-trigger file it names.
pub(super) fn steps_write(model: &CanonicalCommandV1, base: &Path) -> bool {
    (0..model.segments.len()).any(|index| step_writes(&model.segments, index, base))
}

fn last_part(path: &str) -> &str {
    path.trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or(path)
}

/// `-i`, `-i.bak`, `-pi`, `-ni` or `--in-place`.
fn edits_in_place(arguments: &[String]) -> bool {
    arguments.iter().any(|argument| {
        argument.starts_with("--in-place")
            || argument.strip_prefix('-').is_some_and(|flags| {
                !flags.starts_with('-')
                    && flags
                        .chars()
                        .take_while(char::is_ascii_alphabetic)
                        .any(|flag| flag == 'i')
            })
    })
}

/// Whether the command writes a host-trigger file by a redirection its text
/// spells or by a program it runs. `text` is the command as issued, and `base`
/// the folder it starts in.
pub(super) fn writes(model: &CanonicalCommandV1, text: &str, base: &Path) -> bool {
    steps_write(model, base)
        || opens_a_host_trigger(text)
        || opens_a_host_trigger(&model.normalized_text)
}

/// Whether the word after a `>`, `>>`, `>|` or `&>` names a host-trigger file.
///
/// This is not `reach::redirect_targets`, which splits at every space, quoted
/// or not, and also returns the files `<` only reads. The word is read both to
/// the first separator and to the end of its quoting, since a `>` may stand
/// inside a quoted program, whose closing quote would otherwise start a new
/// one. A `>` that is no redirection can only keep a review.
fn opens_a_host_trigger(text: &str) -> bool {
    text.match_indices('>').any(|(index, _)| {
        let rest = text[index + 1..].trim_start_matches(['>', '|', '!', '&', ' ', '\t']);
        is_host_trigger(word(rest, false)) || is_host_trigger(word(rest, true))
    })
}

/// The first word of `text`, with its quotes and escapes followed or not.
fn word(text: &str, quoting: bool) -> &str {
    let (mut quote, mut escaped) = (None, false);
    let end = text.find(|character: char| {
        if escaped {
            escaped = false;
        } else if quoting && character == '\\' && quote != Some('\'') {
            escaped = true;
        } else if let Some(open) = quote {
            quote = (character != open).then_some(open);
        } else if quoting && matches!(character, '\'' | '"') {
            quote = Some(character);
        } else {
            return character.is_whitespace()
                || matches!(character, ';' | '|' | '&' | '<' | '>' | '(' | ')');
        }
        false
    });
    &text[..end.unwrap_or(text.len())]
}

#[cfg(all(test, unix))]
#[path = "workspace_contained_host_triggers_tests.rs"]
mod tests;

//! Text a command only writes out: the words `echo` or `printf` prints, and
//! the title, body or notes `gh` sends with a pull request, issue or release.
//! None of these programs opens a word it is given here, so a credential word
//! in one (`echo "rotate the signing secret"`, `gh pr create --title "redact
//! the token field"`) describes something and reads nothing. The
//! whole-command screen sets that text aside the way it sets aside a search
//! pattern or a commit message; every other token, redirect targets and
//! `--body-file` paths included, still meets it.
//!
//! Printed text can still become a path or a program when something reads it
//! back, so `echo` and `printf` text is set aside only when what it writes
//! stays data:
//!
//! - every later stage of its pipeline is a plain filter that treats its input
//!   as lines of text (`wc`, `head`, `grep`, …), never as file names or code
//!   (`xargs`, `sh`, `sed e`, `--files0-from=-`);
//! - a write to a file happens only when that pipeline is the whole command,
//!   so no later step of the same command can read the file back as a list of
//!   paths or a script. The parser does not model a file redirect, so such a
//!   command is read with its literal-path redirects projected out
//!   ([`redirected_command_rest`]), and every target the projection removed
//!   still meets the screen;
//! - `printf -v`, which stores the text in a shell variable a later step can
//!   expand, keeps its screen.
//!
//! Only a literal word is set aside. A word holding `$`, a backtick, a glob or
//! a brace can expand into a command, a variable or file names when the shell
//! reads it, and a word holding `<` or `>` is a redirect the shell opens, so
//! each stays under the screen.

use crate::{CanonicalCommandV1, CommandSegmentV1};

/// Shell text that makes a word more than the literal text it spells.
const EXPANDABLE: [char; 9] = ['$', '`', '{', '}', '*', '?', '[', '<', '>'];

/// Later pipeline stages that read their input as lines of data. None of them
/// opens or runs a line it is handed, apart from the `--files0-from` reader
/// and the `sort -o` writer [`data_consumer`] refuses.
const DATA_FILTERS: [&str; 14] = [
    "cat", "column", "cut", "egrep", "fgrep", "fold", "grep", "head", "nl", "rg", "sort", "tail",
    "tr", "wc",
];

/// One segment's tokens with its literal printed or posted text left out, or
/// `None` when the segment writes no such text.
pub(super) fn segment_without_text(model: &CanonicalCommandV1, index: usize) -> Option<String> {
    let segment = model.segments.get(index)?;
    if !plain_segment(segment) {
        return None;
    }
    let executable = super::executable_basename(segment.executable.as_deref()?);
    let positions = match executable {
        "echo" | "printf" => output_positions(model, index, executable == "printf")?,
        "gh" => gh_text_positions(&segment.arguments)?,
        _ => return None,
    };
    if positions.is_empty() {
        return None;
    }
    let mut words = vec![segment.executable.as_deref()?];
    words.extend(
        segment
            .arguments
            .iter()
            .enumerate()
            .filter(|(position, _)| !positions.contains(position))
            .map(|(_, word)| word.as_str()),
    );
    Some(words.join(" "))
}

/// The screened text of a command whose file redirects keep the parser from
/// modelling it: the command with those redirects projected out and its
/// printed or posted text set aside, followed by every character the
/// projection removed, so each redirect target still meets the screen.
///
/// When a removed redirect names a file, the command must be a single
/// pipeline. Otherwise a later step could read that file back as a list of
/// paths or as a script. `None` when there is no projection, the projected
/// command is not modelled exactly, or nothing was set aside.
pub(super) fn redirected_command_rest(command: &str) -> Option<String> {
    use super::generic::workspace_redirects::{project_mapped, project_naming_files};
    let (projected, names_files) = project_naming_files(command)?;
    let (_, map) = project_mapped(command)?;
    let kept: std::collections::HashSet<usize> = map.into_iter().collect();
    let removed: String = command
        .chars()
        .enumerate()
        .map(|(index, character)| {
            if kept.contains(&index) {
                ' '
            } else {
                character
            }
        })
        .collect();
    let model = super::parse_command(&crate::CommandModelRequestV1 {
        command: projected,
        dialect: "posix".to_owned(),
        transport: "shell_string".to_owned(),
        extraction_provenance: "guard-shell".to_owned(),
    })
    .ok()?;
    if model.confidence != "exact" || model.segments.is_empty() || !model.wrapper_chain.is_empty() {
        return None;
    }
    let single_pipeline = model.segments.iter().enumerate().all(|(index, segment)| {
        segment.pipeline_index == index
            && segment.execution_context == model.segments[0].execution_context
    });
    if names_files && !single_pipeline {
        return None;
    }
    // The projection removed the redirect, so the saved text is screened here:
    // a printed word that spells a path keeps the raw signal.
    if names_files && model.segments.iter().any(prints_a_path) {
        return None;
    }
    let rest = super::search_pattern_text::command_without_patterns(&model)?;
    Some(format!("{rest} {removed}"))
}

/// The argument positions of an `echo` or `printf` segment whose literal text
/// stays data. `None` when anything can read the text back.
fn output_positions(model: &CanonicalCommandV1, index: usize, printf: bool) -> Option<Vec<usize>> {
    let segment = &model.segments[index];
    if !plain_segment(segment) || segment.pipeline_index != 0 {
        return None;
    }
    if printf && segment.arguments.iter().any(|word| word.starts_with("-v")) {
        return None;
    }
    let mut stage = index;
    let mut writes_file = false;
    for later in &model.segments[index + 1..] {
        if later.execution_context != segment.execution_context
            || later.pipeline_index != model.segments[stage].pipeline_index + 1
        {
            break;
        }
        if !data_consumer(later) {
            return None;
        }
        writes_file |= has_redirect(later);
        stage += 1;
    }
    writes_file |= has_redirect(segment);
    if writes_file && model.segments.len() != stage + 1 - index {
        return None;
    }
    let mut positions = literal_positions(&segment.arguments);
    // A saved list of paths or a saved script can be read back by a later
    // command that names no credential, so a word that spells a path keeps
    // its screen when the text lands in a file.
    if writes_file {
        positions.retain(|position| !spells_a_path(&segment.arguments[*position]));
    }
    Some(positions)
}

/// Whether an `echo` or `printf` segment prints a word that spells a path.
fn prints_a_path(segment: &CommandSegmentV1) -> bool {
    segment.executable.as_deref().is_some_and(|executable| {
        matches!(super::executable_basename(executable), "echo" | "printf")
    }) && segment
        .arguments
        .iter()
        .any(|word| saves_a_sensitive_path(word))
}

/// A printed word that could name a file and that the keyword screen flags.
/// Setting aside any other word changes nothing the screen would see.
fn saves_a_sensitive_path(text: &str) -> bool {
    spells_a_path(text) && super::sensitive_command(text)
}

/// Whether printed text could name a file. A single word could be a bare
/// relative name such as `credentials`, and a word holding a `/`, `.` or `_`
/// or starting with `~` spells one, as `~/.aws/credentials`, `cat .env`,
/// `id_rsa` and `keys/id_rsa` do. Only multi-word prose without such a word
/// is set aside.
fn spells_a_path(text: &str) -> bool {
    let mut words = text.split_whitespace();
    words.clone().nth(1).is_none()
        || names_bare_files(text)
        || words.any(|word| word.contains(['/', '.', '_']) || word.starts_with('~'))
}

/// Programs that open the files their operands name, as the first word of a
/// saved line a later shell could run.
const FILE_OPENERS: [&str; 22] = [
    ".", "awk", "base64", "bash", "cat", "cp", "curl", "gpg", "grep", "head", "less", "more", "mv",
    "openssl", "rsync", "scp", "sed", "sh", "source", "ssh", "tail", "xargs",
];

/// Whether saved text reads as a command or a list of names rather than
/// prose: `cat secrets` or `true && cat secrets` saved as a script, or
/// `secret password` saved as a list `xargs` splits into two file names. In
/// any of these shapes a credential word standing alone can be a bare relative
/// file name, so it keeps the screen.
///
/// Text is read as a command when any word is a program that opens files or a
/// shell operator, wherever it stands and whether or not it is joined to the
/// words around it, and as a list when it is two words or
/// fewer or spans more than one line (a real line break or `printf`'s `\n`).
/// Single-line prose with neither, such as `secret scan: 3 findings`, stays
/// text.
fn names_bare_files(text: &str) -> bool {
    let words: Vec<&str> = text.split_whitespace().collect();
    if !words.iter().any(|word| super::sensitive_command(word)) {
        return false;
    }
    let lines = text
        .replace("\\n", "\n")
        .lines()
        .filter(|line| !line.trim().is_empty())
        .count();
    words.len() <= 2
        || lines > 1
        || words.iter().any(|word| {
            // The shell splits `all;cat`, `a&&cat` or `(cat` at the operator
            // as it would split the spaced form.
            SHELL_OPERATORS.contains(word)
                || word.contains(OPERATOR_CHARACTERS)
                || word
                    .split(OPERATOR_CHARACTERS)
                    .any(|piece| FILE_OPENERS.contains(&super::executable_basename(piece)))
        })
}

/// Characters that end a word as a control operator, joined or not.
const OPERATOR_CHARACTERS: [char; 5] = [';', '&', '|', '(', ')'];

/// Words that join or redirect the steps of a saved script.
const SHELL_OPERATORS: [&str; 7] = ["&&", "||", ";", "|", "<", ">", ">>"];

/// A top-level segment the parser read as one program and its own words:
/// no wrapper, no environment assignment, no rewritten `PATH`.
fn plain_segment(segment: &CommandSegmentV1) -> bool {
    segment.execution_context.starts_with("top:")
        && segment.wrapper_chain.is_empty()
        && segment.environment_names.is_empty()
        && !segment.path_overridden
        && segment.tokens.len() == segment.arguments.len() + 1
}

/// A later pipeline stage that reads what it is handed as lines of data.
fn data_consumer(segment: &CommandSegmentV1) -> bool {
    plain_segment(segment)
        && segment.executable.as_deref().is_some_and(|executable| {
            DATA_FILTERS.contains(&super::executable_basename(executable))
        })
        && !segment
            .arguments
            .iter()
            .any(|word| word.contains("files0") || word.starts_with("--pre"))
        && !writes_output_file(segment)
}

/// Whether a `sort` stage writes its lines to a file (`-o FILE`, a short
/// cluster holding `o`, or `--output`). That file can be read back by a later
/// step as paths or a script, and the redirect rule never sees it.
fn writes_output_file(segment: &CommandSegmentV1) -> bool {
    segment
        .executable
        .as_deref()
        .is_some_and(|executable| super::executable_basename(executable) == "sort")
        && segment.arguments.iter().any(|word| {
            word.starts_with("--o")
                || (word.starts_with('-') && !word.starts_with("--") && word.contains('o'))
        })
}

/// Whether a segment's words hold a redirect. The model keeps a redirect
/// operator and its target among the arguments.
fn has_redirect(segment: &CommandSegmentV1) -> bool {
    segment
        .arguments
        .iter()
        .any(|word| word.contains(['<', '>']))
}

/// The positions of literal words, leaving every redirect operator and the
/// target that follows it in view.
fn literal_positions(arguments: &[String]) -> Vec<usize> {
    let mut positions = Vec::new();
    let mut after_operator = false;
    for (position, word) in arguments.iter().enumerate() {
        let operator = !word.is_empty()
            && word.contains(['<', '>'])
            && word
                .chars()
                .all(|character| "0123456789<>&|".contains(character));
        if !after_operator
            && !word.contains(EXPANDABLE)
            && !names_a_value(word)
            && !names_sensitive_path(word)
        {
            positions.push(position);
        }
        after_operator = operator;
    }
    positions
}

/// A credential location or path-shaped credential word remains screened.
/// Printed paths can become input to a later invocation even when the current
/// pipeline only prints or writes data. Ordinary credential-related prose is
/// still eligible for the literal-text exemption.
pub(crate) fn names_sensitive_path(word: &str) -> bool {
    super::sensitive_location_text(word)
        || word.split_whitespace().any(|part| {
            part.trim_end_matches('.').contains(['/', '\\', '.'])
                && (super::sensitive_command(part) || super::sensitive_read_path_argument(part))
        })
}

/// `gh` subcommands whose title, body and notes values are text sent to
/// GitHub, with the short flags that carry them.
fn gh_text_flags(arguments: &[String]) -> Option<&'static [&'static str]> {
    let mut words = arguments.iter().map(String::as_str);
    match (words.next()?, words.next()?) {
        ("pr", "create" | "edit" | "comment" | "review" | "merge" | "close")
        | ("issue", "create" | "edit" | "comment" | "close") => Some(&["-t", "-b"]),
        ("release", "create" | "edit") => Some(&["-t", "-n"]),
        _ => None,
    }
}

/// Positions in a `gh` segment's arguments that hold a literal title, body,
/// subject, comment or notes value. `None` when the segment is not such a
/// `gh` command or a value could expand.
fn gh_text_positions(arguments: &[String]) -> Option<Vec<usize>> {
    let short_flags = gh_text_flags(arguments)?;
    let review = arguments[0] == "pr" && arguments[1] == "review";
    let close = arguments[1] == "close";
    // `(position, attached)`: `attached` marks a `--flag=TEXT` word.
    let mut positions: Vec<(usize, bool)> = Vec::new();
    // Whether the word before is a flag of unknown arity. Its value may be
    // the next word, so a `-t` there could be a file name rather than a flag,
    // and the word after it a path `gh` reads.
    let mut after_unknown_flag = false;
    let mut index = 2;
    while let Some(word) = arguments.get(index) {
        let word = word.as_str();
        if word == "--" {
            break;
        }
        // The review comment flag is a switch, not a text value. Only
        // close commands take a value for --comment.
        let long = matches!(word, "--title" | "--body" | "--notes" | "--subject")
            || (close && word == "--comment");
        let attached = TEXT_FLAG_PREFIXES
            .iter()
            .any(|prefix| word.starts_with(prefix) && (*prefix != "--comment=" || close));
        let review_switch = review && matches!(word, "--comment" | "-c");
        if review_switch && after_unknown_flag {
            return None;
        }
        if (long || short_flags.contains(&word) || attached) && after_unknown_flag {
            return None;
        }
        if long || short_flags.contains(&word) {
            if index + 1 < arguments.len() {
                positions.push((index + 1, false));
            }
            after_unknown_flag = false;
            index += 2;
            continue;
        }
        if attached {
            positions.push((index, true));
        }
        after_unknown_flag = !attached
            && word.starts_with('-')
            && !word.contains('=')
            && !GH_SWITCHES.contains(&word)
            && !review_switch;
        index += 1;
    }
    if positions
        .iter()
        .any(|(position, _)| arguments[*position].contains(EXPANDABLE))
    {
        return None;
    }
    // The flag of a `--body=TEXT` word is not part of the text it sends. A
    // separate value is all text, even one spelled `--name=value`.
    positions.retain(|(position, attached)| {
        let word = arguments[*position].as_str();
        let text = if *attached {
            word.split_once('=').map_or(word, |(_, text)| text)
        } else {
            word
        };
        !names_a_value(text)
    });
    Some(
        positions
            .into_iter()
            .map(|(position, _)| position)
            .collect(),
    )
}

/// The attached `--flag=TEXT` spellings of the text flags.
const TEXT_FLAG_PREFIXES: &[&str] = &[
    "--title=",
    "--body=",
    "--notes=",
    "--subject=",
    "--comment=",
];

/// Long `gh pr`, `gh issue` and `gh release` flags that take no value, so the
/// word after one is never its value.
const GH_SWITCHES: &[&str] = &[
    "--admin",
    "--approve",
    "--auto",
    "--create-if-none",
    "--delete-branch",
    "--disable-auto",
    "--draft",
    "--dry-run",
    "--edit-last",
    "--fill",
    "--fill-first",
    "--fill-verbose",
    "--generate-notes",
    "--latest",
    "--merge",
    "--no-maintainer-edit",
    "--prerelease",
    "--rebase",
    "--request-changes",
    "--squash",
    "--verify-tag",
    "--web",
    "--yes",
];

/// Whether text spells a `name=value` or `name:value` pair. Text sent to a
/// file or to GitHub that pairs a name with a value can carry the value of a
/// credential, so such a word keeps its screen. A rule of `=` signs with no
/// name before them (`== reset flow ==`) and prose such as `flow: done` pair
/// nothing.
fn names_a_value(text: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    chars.windows(3).any(|window| {
        (window[0].is_alphanumeric() || window[0] == '_')
            && matches!(window[1], '=' | ':')
            && !window[2].is_whitespace()
            && !matches!(window[2], '=' | ':')
    })
}

#[cfg(test)]
#[path = "literal_text_args_tests.rs"]
mod tests;

//! A command that reads as sensitive only because its Python program mentions
//! a protected word, such as `token = "secret"` in a script that edits a
//! source file.
//!
//! The program is proven to open only files its source spells out
//! (`python_filter::spelled`), and each of those is checked on disk: inside
//! the workspace, not named or linked as a credential. It imports nothing
//! that reads the environment. The rest of the command, read without the
//! program, must then name nothing sensitive and must be made of plain steps
//! that open no file whose name the program could have printed or written.
//! Such a command is no more sensitive than the same one without the word.
//! Anything else keeps the review.

use std::path::{Component, Path, PathBuf};

use super::super::python_filter;
use super::super::PathContext;
use crate::{CanonicalCommandV1, CommandSegmentV1};

/// Steps that may stand beside the program. None runs another program, takes
/// file names from its input or changes what a later step means.
const PLAIN_STEPS: &[&str] = &[
    ":", "cat", "cut", "echo", "false", "grep", "head", "ls", "mkdir", "printf", "sort", "tail",
    "test", "tr", "true", "uniq", "wc",
];

/// The most programs one command may hold.
const MAX_STEPS: usize = 8;

/// The word standing in for the `index`th program fed on standard input.
fn fed_marker(index: usize) -> String {
    format!("{FED_MARKER}{index}")
}

const FED_MARKER: &str = "guard-fed-program-";

/// The word standing in for a program given after `-c`.
const INLINE_MARKER: &str = "guard-inline-program";

/// Whether every Python program of `command` is proven to open only plain
/// workspace files and the rest of `command` names nothing sensitive.
/// `context.cwd` is where the command starts and `workspace` the folder the
/// sandbox leaves readable.
pub(super) fn only_mentions(command: &str, context: PathContext<'_>, workspace: &Path) -> bool {
    // Windows has no check for a second name of a file, so its review stays.
    // A command that spells a marker itself could pass a file off as a program.
    if cfg!(windows)
        || !context.python_environment_inert
        || command.contains(FED_MARKER)
        || command.contains(INLINE_MARKER)
    {
        return false;
    }
    let Some((rest, programs)) = without_programs(command) else {
        return false;
    };
    let (Some(model), Ok(root)) = (parse(&rest), workspace.canonicalize()) else {
        return false;
    };
    if !rest_is_plain(&rest, &model, context) || !runs_only(&model, programs.len(), context) {
        return false;
    }
    let Some(folders) = folders(&model, context, &root) else {
        return false;
    };
    names_plain_files(&model, &folders, &root)
        && folders.iter().all(|folder| {
            python_filter::no_standard_module_beside(folder)
                && !python_filter::links_a_standard_module(folder)
        })
        && programs
            .iter()
            .all(|program| opens_plain_files(program, &folders, &root))
}

fn parse(command: &str) -> Option<CanonicalCommandV1> {
    crate::parse_command(&crate::CommandModelRequestV1 {
        command: command.to_owned(),
        dialect: "posix".to_owned(),
        transport: "shell_string".to_owned(),
        extraction_provenance: "pre-tool-generic".to_owned(),
    })
    .ok()
}

/// `command` with a marker for each Python program, and those programs.
fn without_programs(command: &str) -> Option<(String, Vec<String>)> {
    let (mut rest, mut programs) = without_fed_programs(command)?;
    let inline: Vec<String> = parse(&rest)?
        .segments
        .iter()
        .filter(|segment| is_python(segment))
        .filter_map(|segment| python_filter::inline_source(&segment.arguments))
        .map(str::to_owned)
        .collect();
    for program in inline {
        // A `$`, backquote or backslash could make the shell pass on another
        // program than the text shows.
        if program.contains(['$', '`', '\\']) {
            return None;
        }
        let quoted: Vec<String> = ['\'', '"']
            .iter()
            .filter(|quote| !program.contains(**quote))
            .map(|quote| format!("{quote}{program}{quote}"))
            .filter(|quoted| rest.contains(quoted.as_str()))
            .collect();
        let [quoted] = quoted.as_slice() else {
            return None;
        };
        if rest.matches(quoted.as_str()).count() != 1 {
            return None;
        }
        rest = rest.replace(quoted.as_str(), INLINE_MARKER);
        programs.push(program);
    }
    (!programs.is_empty() && programs.len() <= MAX_STEPS).then_some((rest, programs))
}

/// `command` with each heredoc replaced by a word where its operator stood.
/// The body stays the program only when that word reaches a Python that reads
/// its standard input, which [`runs_only`] checks.
fn without_fed_programs(command: &str) -> Option<(String, Vec<String>)> {
    let heredocs = crate::shell_structure::extract_heredocs(command);
    if heredocs.len() > MAX_STEPS {
        return None;
    }
    let characters: Vec<char> = command.chars().collect();
    let mut rest = String::new();
    let mut programs = Vec::new();
    let mut at = 0;
    for (index, heredoc) in heredocs.iter().enumerate() {
        // A digit there would name another input than standard input. Two
        // heredocs on one line are not told apart.
        let spaced = heredoc
            .operator_start
            .checked_sub(1)
            .and_then(|before| characters.get(before))
            .is_some_and(|before| matches!(before, ' ' | '\t'));
        if !heredoc.quoted || heredoc.strip_tabs || !spaced || heredoc.operator_start < at {
            return None;
        }
        // An unclosed body has no closing line for the shell to stop at.
        let closing: String = characters
            .get(heredoc.body_end..heredoc.end)?
            .iter()
            .collect();
        if closing.trim_end_matches('\n') != heredoc.delimiter {
            return None;
        }
        rest.extend(characters.get(at..heredoc.operator_start)?);
        rest.push_str(&fed_marker(index));
        rest.extend(characters.get(heredoc.declaration_end..heredoc.body_start)?);
        programs.push(heredoc.body.clone());
        at = heredoc.end;
    }
    rest.extend(characters.get(at..)?);
    Some((rest, programs))
}

/// The rest expands nothing, writes no file but `/dev/null`, and passes every
/// screen the whole command was held to.
fn rest_is_plain(rest: &str, model: &CanonicalCommandV1, context: PathContext<'_>) -> bool {
    !rest.contains(['$', '`', '(', ')', '{', '}', '<', '\\', '~', '*', '?', '['])
        && writes_no_file(rest)
        && model.confidence == "exact"
        && !model.path_overridden
        && model.wrapper_chain.is_empty()
        && !super::super::search_pattern_text::command_sensitive(model, rest, context.cwd)
        && !super::sensitive::reaches_credentials(rest)
        && !super::super::secret_aliases::names_secret_alias(model, context)
        && !super::super::secret_aliases::names_hard_linked_secret(model, context)
        && !super::super::glob_words::names_hidden_glob(model, context)
}

/// Every `>` discards its output or joins the two output streams.
fn writes_no_file(rest: &str) -> bool {
    rest.split('>').skip(1).all(|after| {
        let word: String = after
            .trim_start_matches([' ', '\t'])
            .chars()
            .take_while(|c| !c.is_whitespace() && !";|)".contains(*c))
            .collect();
        matches!(word.as_str(), "/dev/null" | "&1" | "&2")
    })
}

fn is_python(segment: &CommandSegmentV1) -> bool {
    segment
        .executable
        .as_deref()
        .map(super::super::executable_basename)
        .is_some_and(|name| matches!(name, "python" | "python3"))
}

/// Every step is one of the `programs` proven here, a leading `cd` or a plain
/// step, and each program is run exactly once.
fn runs_only(model: &CanonicalCommandV1, programs: usize, context: PathContext<'_>) -> bool {
    let mut fed = Vec::new();
    let mut run = 0;
    let mut entering = true;
    for segment in &model.segments {
        let Some(executable) = segment.executable.as_deref() else {
            return false;
        };
        if !segment.environment_names.is_empty()
            || !segment.wrapper_chain.is_empty()
            || segment.path_overridden
        {
            return false;
        }
        if executable == "cd" && entering {
            continue;
        }
        entering = false;
        if is_python(segment) {
            if !python_filter::interpreter_outside_workspace(segment, context) {
                return false;
            }
            if python_filter::inline_source(&segment.arguments) == Some(INLINE_MARKER) {
                run += 1;
                continue;
            }
            let Some(marker) = fed_program(&segment.arguments) else {
                return false;
            };
            if fed.contains(&marker) {
                return false;
            }
            fed.push(marker);
            run += 1;
        } else if !PLAIN_STEPS.contains(&executable) || reaches_more_files(segment) {
            return false;
        }
    }
    run == programs
}

/// The marker of the program a Python launch reads from standard input: only
/// plain switches and `-` stand before it.
fn fed_program(arguments: &[String]) -> Option<&str> {
    let mut before = arguments.iter().map(String::as_str).skip_while(|argument| {
        argument
            .strip_prefix('-')
            .is_some_and(|flags| !flags.is_empty() && flags.chars().all(|c| "IEPSsBuq".contains(c)))
    });
    let first = before.next()?;
    let marker = if first == "-" { before.next()? } else { first };
    let known = (0..MAX_STEPS).any(|index| fed_marker(index) == marker);
    // The program could treat later words as names it was given, though it
    // can open none of them.
    (known && before.next().is_none()).then_some(marker)
}

/// Options that open every file a list names, walk a whole folder, start a
/// helper or write a second file, by the prefixes their long forms may be cut
/// to: `sort --files0-from=names`, `grep -r`, `sort -o out`. `printf` and
/// `test` run inside the shell and can change which program a later step runs.
fn reaches_more_files(segment: &CommandSegmentV1) -> bool {
    let (short, long): (&[char], &[&str]) = match segment.executable.as_deref() {
        Some("sort") => (&['o', 'T'], &["--f", "--o", "--c", "--t", "--ra"]),
        Some("printf") => return !prints_words(&segment.arguments),
        Some("test") => return !asks_about_files_or_words(&segment.arguments),
        Some("wc") => (&[], &["--f"]),
        Some("grep") => (
            &['r', 'R', 'f', 'd', 'D'],
            &["--r", "--d", "--f", "--i", "--e"],
        ),
        // `uniq` writes to its second operand.
        Some("uniq") => return segment.arguments.iter().any(|word| !word.starts_with('-')),
        _ => return false,
    };
    segment.arguments.iter().any(|argument| {
        if argument.starts_with("--") {
            long.iter().any(|option| argument.starts_with(option))
        } else {
            argument.starts_with('-') && argument.contains(short)
        }
    })
}

/// Whether `printf` only writes its words out. `-v PATH` and `%n` store into a
/// variable, and zsh works out a number, `%d` or a `*` width, as arithmetic:
/// `printf '%d' PATH=1` sets `PATH`.
fn prints_words(arguments: &[String]) -> bool {
    let Some(format) = arguments.first().filter(|first| !first.starts_with('-')) else {
        return false;
    };
    let mut characters = format.chars();
    while let Some(character) = characters.next() {
        if character == '%' && !matches!(characters.next(), Some('s' | '%')) {
            return false;
        }
    }
    true
}

/// Whether `test` only looks at a file or compares words. zsh works out the
/// number of `-t` as arithmetic, so `test -t PATH=1` sets `PATH`.
fn asks_about_files_or_words(arguments: &[String]) -> bool {
    const KNOWN: [&str; 12] = [
        "-L", "-d", "-e", "-f", "-h", "-n", "-p", "-r", "-s", "-w", "-x", "-z",
    ];
    arguments
        .iter()
        .all(|word| !word.starts_with('-') || KNOWN.contains(&word.as_str()))
}

/// The real folders the command may be in when a program starts: where it
/// begins, and the place one leading `cd` leads to. A `cd` that fails or runs
/// in a pipe leaves the program in the first folder, so both count. A second
/// `cd` could start from either, so it keeps the review.
fn folders(
    model: &CanonicalCommandV1,
    context: PathContext<'_>,
    root: &Path,
) -> Option<Vec<PathBuf>> {
    let mut folders = vec![Path::new(context.cwd?).canonicalize().ok()?];
    if !folders[0].starts_with(root) {
        return None;
    }
    for segment in &model.segments {
        if segment.executable.as_deref() != Some("cd") {
            break;
        }
        let [target] = segment.arguments.as_slice() else {
            return None;
        };
        // A search path could send a word to another folder, even `.github`:
        // only `/` and a whole leading `.` component are exempt.
        let searched =
            !context.cdpath_unset && !target.starts_with('/') && !target.starts_with("./");
        // `-` and `+1` name earlier folders.
        if folders.len() > 1 || searched || target.starts_with(['-', '+']) || target.is_empty() {
            return None;
        }
        let entered = plain_file(target, folders.last()?, root)?;
        if !entered.is_dir() {
            return None;
        }
        folders.push(entered);
    }
    Some(folders)
}

/// Every word of a plain step that names an entry of the disk names a plain
/// one, so no step reads a credential through a second name. The value of a
/// long option, `--name=value`, can name one too.
fn names_plain_files(model: &CanonicalCommandV1, folders: &[PathBuf], root: &Path) -> bool {
    model
        .segments
        .iter()
        .filter(|segment| !is_python(segment) && segment.executable.as_deref() != Some("cd"))
        .flat_map(|segment| &segment.arguments)
        .flat_map(|word| {
            let value = word
                .strip_prefix('-')
                .and_then(|option| option.split_once('='))
                .map(|(_, value)| value);
            [Some(word.as_str()), value].into_iter().flatten()
        })
        .filter(|word| !word.is_empty())
        .all(|word| {
            folders.iter().all(|folder| {
                folder.join(word).symlink_metadata().is_err()
                    || plain_file(word, folder, root).is_some()
            })
        })
}

/// Whether `program` opens only plain files of the workspace, from whichever
/// of `folders` it starts in, and holds no string that names a credential.
fn opens_plain_files(program: &str, folders: &[PathBuf], root: &Path) -> bool {
    let Some(spelled) = python_filter::spelled(program) else {
        return false;
    };
    let names_none = |literal: &String| !names_a_credential(literal, folders);
    spelled.literals.iter().all(names_none)
        && spelled.paths.iter().all(|path| {
            folders.iter().all(|folder| {
                plain_file(path, folder, root).is_some_and(|real| {
                    // A module written here could run on a later import.
                    !folders.iter().any(|start| {
                        real.strip_prefix(start)
                            .is_ok_and(python_filter::names_a_standard_module)
                    })
                })
            })
        })
}

/// Whether a word of `literal` is spelled as a credential path, or is a bare
/// protected word that names an entry of one of `folders`.
fn names_a_credential(literal: &str, folders: &[PathBuf]) -> bool {
    super::super::sensitive_location_text(literal)
        || super::sensitive::names_withheld_path(literal)
        || literal
            .split(|c: char| c.is_whitespace() || "'\"`()[]{},;|&<>=\\".contains(c))
            .map(|word| word.trim_end_matches(['.', ':']))
            .filter(|word| !word.is_empty())
            .any(|word| {
                guard_secure_fs::credential_named_path(Path::new(word))
                    && (word.contains(['/', '.'])
                        || folders
                            .iter()
                            .any(|folder| folder.join(word).symlink_metadata().is_ok()))
            })
}

/// The real path `spelled` names from `folder`, when it is an entry of the
/// workspace `root` that neither its spelling nor its real name marks as a
/// credential, and no second name could carry a credential's bytes. A file
/// that does not exist yet is judged by the folder that would hold it. A path
/// that goes through a link keeps the review: a chain of links can pass a
/// credential name that neither end shows.
fn plain_file(spelled: &str, folder: &Path, root: &Path) -> Option<PathBuf> {
    let path = folder.join(spelled);
    if spelled.is_empty()
        || spelled.contains(['\0', '\n', '\\'])
        || path.components().any(|part| part == Component::ParentDir)
    {
        return None;
    }
    let real = match path.symlink_metadata() {
        Ok(_) => path.canonicalize().ok()?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut existing = path.parent()?;
            while existing.symlink_metadata().is_err() {
                existing = existing.parent()?;
            }
            let held = path.strip_prefix(existing).ok()?.to_path_buf();
            existing.canonicalize().ok()?.join(held)
        }
        Err(_) => return None,
    };
    let inside = real.strip_prefix(root).ok()?.to_str()?;
    let plain = |name: &str| {
        !super::sensitive::names_withheld_path(name)
            && !super::super::sensitive_location_text(name)
            && !guard_secure_fs::credential_named_path(Path::new(name))
    };
    (plain(spelled)
        && plain(inside)
        && follows_no_link(&path, &real, root)
        && (!real.is_file() || !super::sensitive::hard_linked(&real))
        // A device, socket or pipe is no workspace file.
        && (real.is_file() || real.is_dir() || !real.exists()))
    .then_some(real)
}

/// Whether `path` reaches `real` without a link below the workspace `root`.
/// The workspace itself may be named through one, as `/tmp` names
/// `/private/tmp` on macOS.
fn follows_no_link(path: &Path, real: &Path, root: &Path) -> bool {
    let ancestors: Vec<&Path> = path.ancestors().collect();
    ancestors
        .into_iter()
        .rev()
        .find(|ancestor| ancestor.canonicalize().is_ok_and(|found| found == root))
        .and_then(|start| path.strip_prefix(start).ok())
        .is_some_and(|rest| root.join(rest).components().eq(real.components()))
}

#[cfg(all(test, unix))]
#[path = "workspace_contained_credential_words_tests.rs"]
mod tests;

#[cfg(all(test, unix))]
#[path = "workspace_contained_credential_words_cd_tests.rs"]
mod cd_tests;

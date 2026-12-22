//! A script the command writes from a heredoc and runs straight after.
//!
//! `cat > /tmp/w/g.py <<'PY' ... PY` followed by `python3 /tmp/w/g.py` runs
//! the program spelled between the delimiters. That text is part of the
//! command, so its words already count toward the owners, and approving the
//! command approves that exact program. The file did not exist yet when Guard
//! read the command, so the launch looked like a script nobody had opened and
//! blocked outright, with no approval left to give it, while the same write
//! alone, and the same launch alone, each reached review.
use std::path::{Component, Path, PathBuf};

use crate::pretool::PathContext;

/// Interpreters whose first operand is the program file they run.
const SCRIPT_INTERPRETERS: &[&str] = &["python", "python3", "node", "ruby", "perl", "bash", "sh"];

/// Separators after which the next step runs only once the one before it has
/// run: a newline, `;` and `&&`. A pipe, a background job, `||` or a group
/// lets the launch start before, or without, the write.
const SEQUENTIAL: &[&str] = &["\n", ";", "&&"];

/// One simple command of the text, with heredoc bodies removed.
struct Step {
    words: Vec<String>,
    /// The literal path this step writes from a heredoc that expands nothing.
    writes: Option<String>,
    /// The separator between the step before and this one.
    joined_by: String,
    /// Whether a `!` inverts the step's status, so a step after `&&` runs
    /// when it failed.
    negated: bool,
}

/// Whether every script file the text launches through an interpreter is one
/// the step right before the launch wrote from a heredoc that expands nothing,
/// to a literal path, either joined by `&&` or where no file stood when the
/// command was read.
///
/// After a newline or `;`, a file that already stood there could keep its old
/// contents if the write failed, and that text is not in the command, so it
/// keeps the failure. So
/// does any other step between the write and the launch, which could replace
/// the file, and a launch this reader cannot pick the file out of.
pub(super) fn runs_only_scripts_it_wrote(text: &str, context: PathContext<'_>) -> bool {
    let Some(steps) = steps(text) else {
        return false;
    };
    // Any `cd` word counts, not only a leading one: `builtin cd`,
    // `command cd`, `time cd` and `DIR=x cd` change directory too.
    let moves = steps.iter().any(|step| {
        step.words
            .iter()
            .any(|word| matches!(word.as_str(), "cd" | "pushd" | "popd"))
    });
    let mut launched = false;
    for (index, step) in steps.iter().enumerate() {
        let piece = step.words.join(" ");
        if !super::prefix::interpreter_launch_reads_a_file(&piece, false) {
            continue;
        }
        let Some(path) = launched_script(&step.words) else {
            return false;
        };
        let Some((only_on_success, write)) = written_just_before(&steps[..=index], path) else {
            return false;
        };
        // `bash g.sh` and `sh g.sh` look a slash-free operand up on `$PATH`
        // when the working directory has none, so an absent file there is
        // no proof of which script runs if the write fails.
        // `node out/g` loads `out/g.js`, `out/g.json` or `out/g/index.js`
        // when `out/g` is missing, so an absent operand proves nothing there.
        let searches_path = step.words[0] == "node"
            || (matches!(step.words[0].as_str(), "bash" | "sh") && !path.contains('/'));
        let unchanged_since_read = !searches_path
            && steps[..write].iter().all(prepares_nothing)
            && absent(path, moves, context);
        if !(only_on_success || unchanged_since_read) {
            return false;
        }
        launched = true;
    }
    launched
}

/// The script file a plain `INTERPRETER FILE ...` launch runs.
fn launched_script(words: &[String]) -> Option<&str> {
    let (program, rest) = words.split_first()?;
    let file = rest.first()?;
    // `bash +x old.sh` reads `+x` as an option and runs `old.sh`.
    (SCRIPT_INTERPRETERS.contains(&program.as_str()) && plain_path(file) && !file.starts_with('+'))
        .then_some(file.as_str())
}

/// Whether the steps before the last one, back to the write of `path`, are all
/// heredoc writes joined to each other and to the launch in sequence. The
/// answer says whether every join is `&&`, so the launch runs only once the
/// write succeeded and a file already at the path cannot keep its old text.
///
/// The write itself must run whenever the steps before it let the launch run:
/// after `||`, a pipe or a background job it may be skipped, and under `!` the
/// `&&` after it runs the launch only when the write failed. Either way the
/// launch would run whatever the file already held, so neither counts.
///
/// The answer also holds the index of the write.
fn written_just_before(steps: &[Step], path: &str) -> Option<(bool, usize)> {
    let (launch, before) = steps.split_last()?;
    let mut joined_by = launch.joined_by.as_str();
    let mut only_on_success = true;
    for (index, step) in before.iter().enumerate().rev() {
        if !SEQUENTIAL.contains(&joined_by) {
            return None;
        }
        only_on_success &= joined_by == "&&";
        match step.writes.as_deref() {
            Some(written) if written == path => {
                let runs = SEQUENTIAL.contains(&step.joined_by.as_str()) && !step.negated;
                return runs.then_some((only_on_success, index));
            }
            Some(_) => joined_by = step.joined_by.as_str(),
            None => return None,
        }
    }
    None
}

/// Whether a step before the write cannot leave a file at the script's path:
/// another heredoc write the command spells, `mkdir`, which makes only
/// directories, or a `cd` into a plain directory, which only moves the shell.
/// A relative script path after a `cd` is still refused by [`absent`], which
/// cannot tell where the shell will be by then. The absent-file proof is read before anything runs, so any
/// other step, such as `cp old.py g.py && chmod 444 g.py`, could place a file
/// the write then fails over, and the launch would run that file instead.
///
/// A `mkdir` counts only with plain operands: a quote, an expansion or a
/// redirect could run something else, such as `mkdir "$(cp old.py g.py)"`.
fn prepares_nothing(step: &Step) -> bool {
    if step.writes.is_some() {
        return true;
    }
    let Some((program, rest)) = step.words.split_first() else {
        return false;
    };
    match program.as_str() {
        "mkdir" => rest
            .iter()
            .all(|word| matches!(word.as_str(), "-p" | "--parents" | "-v") || plain_path(word)),
        "cd" => matches!(rest, [directory] if plain_path(directory)),
        _ => false,
    }
}

/// Whether nothing stands at `path` yet. A relative path is read from the
/// hook's working directory, so a text that changes directory keeps the
/// failure. So does a path that leads into `/proc` or `/dev`, written there
/// (`/proc/self/cwd/g.py`), climbing there (`/tmp/../proc/self/cwd/g.py`) or
/// through a symbolic link on the way: those name a different file once a
/// `cd` has run, and the hook would check the wrong one.
fn absent(path: &str, moves: bool, context: PathContext<'_>) -> bool {
    let full = if Path::new(path).is_absolute() {
        PathBuf::from(path)
    } else {
        match context.cwd {
            Some(cwd) if !moves => Path::new(cwd).join(path),
            _ => return false,
        }
    };
    if process_relative(&spelled(&full)) || leads_into_process_dir(&full) {
        return false;
    }
    std::fs::symlink_metadata(full).is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
}

/// `path` with each `..` taken from the text. Where `/tmp` is itself a link,
/// following it first would read `/tmp/../proc` as another folder.
fn spelled(path: &Path) -> PathBuf {
    let mut built = PathBuf::new();
    for component in path.components() {
        if component == Component::ParentDir {
            built.pop();
        } else {
            built.push(component.as_os_str());
        }
    }
    built
}

/// Whether `path` lies under `/proc` or `/dev`, where what it names can
/// depend on the process reading it (`/proc/self/cwd`, `/dev/fd/3`).
fn process_relative(path: &Path) -> bool {
    let mut components = path.components();
    matches!(components.next(), Some(Component::RootDir))
        && matches!(
            components.next(),
            Some(Component::Normal(first)) if first == "proc" || first == "dev"
        )
}

/// Whether the absolute `path`, read one component at a time as the kernel
/// reads it (following each existing symbolic link and taking `..` from
/// where that leaves), passes through `/proc` or `/dev`. A chain of links
/// too long to follow counts as passing through.
fn leads_into_process_dir(path: &Path) -> bool {
    let mut hops = 0;
    resolved(path, &mut hops).is_none()
}

/// `path` with its existing symbolic links followed, or `None` once it
/// passes through `/proc` or `/dev` or follows more than 40 links.
fn resolved(path: &Path, hops: &mut u8) -> Option<PathBuf> {
    let mut built = PathBuf::new();
    for component in path.components() {
        match component {
            Component::ParentDir => {
                built.pop();
            }
            Component::CurDir => {}
            other => built.push(other.as_os_str()),
        }
        if process_relative(&built) {
            return None;
        }
        if let Ok(target) = std::fs::read_link(&built) {
            *hops += 1;
            if *hops > 40 {
                return None;
            }
            built.pop();
            built = resolved(&built.join(target), hops)?;
        }
    }
    Some(built)
}

/// The steps of the text, or `None` when it holds a heredoc this reader does
/// not take as a plain file write, a body that expands anything, an open quote
/// or a body nothing closes.
fn steps(text: &str) -> Option<Vec<Step>> {
    let mut steps = Vec::new();
    let mut joined_by = String::from("\n");
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        let mut pending = None;
        for (piece, after) in pieces(line)? {
            let (words, negated) = past_reserved_words(&piece);
            let writes = if piece.contains("<<") {
                if pending.is_some() {
                    return None;
                }
                let (path, delimiter, quoted) = heredoc_write(&words)?;
                pending = Some((delimiter, quoted));
                Some(path)
            } else {
                None
            };
            if words.is_empty() {
                joined_by = stronger(joined_by, after);
            } else {
                steps.push(Step {
                    words,
                    writes,
                    joined_by: std::mem::replace(&mut joined_by, after),
                    negated,
                });
            }
        }
        if let Some((delimiter, quoted)) = pending {
            loop {
                let row = lines.next()?;
                if row == delimiter {
                    break;
                }
                if !quoted && row.contains(['$', '`', '\\']) {
                    return None;
                }
            }
        }
        joined_by = stronger(String::from("\n"), joined_by);
    }
    Some(steps)
}

/// The separator that decides how two steps run when `next` follows
/// `current` with no step between them: any that is not sequential wins.
fn stronger(current: String, next: String) -> String {
    if next.is_empty() || !(current.is_empty() || SEQUENTIAL.contains(&current.as_str())) {
        current
    } else {
        next
    }
}

/// `cat > PATH <<'D'` or `cat <<'D' > PATH`, with the delimiter either quoted
/// or bare. Appending, `<<-` and any other program keep the failure.
fn heredoc_write(words: &[String]) -> Option<(String, String, bool)> {
    let (program, rest) = words.split_first()?;
    if program != "cat" {
        return None;
    }
    let (mut path, mut delimiter) = (None, None);
    let mut tokens = rest.iter();
    while let Some(token) = tokens.next() {
        if let Some(spec) = token.strip_prefix("<<") {
            let spec = if spec.is_empty() {
                tokens.next()?.as_str()
            } else {
                spec
            };
            if delimiter.is_some() || spec.starts_with(['-', '<']) {
                return None;
            }
            delimiter = Some(spec);
        } else if let Some(target) = token.strip_prefix('>') {
            let target = if target.is_empty() {
                tokens.next()?.as_str()
            } else {
                target
            };
            if path.is_some() || target.starts_with(['>', '&', '|']) {
                return None;
            }
            path = Some(target);
        } else {
            return None;
        }
    }
    let (path, spec) = (path?, delimiter?);
    let quoted = spec.len() > 2
        && ((spec.starts_with('\'') && spec.ends_with('\''))
            || (spec.starts_with('"') && spec.ends_with('"')));
    let delimiter = if quoted {
        &spec[1..spec.len() - 1]
    } else {
        spec
    };
    let plain = !delimiter.is_empty()
        && delimiter
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '_');
    (plain && plain_path(path)).then(|| (path.to_owned(), delimiter.to_owned(), quoted))
}

/// A path spelled with plain characters only: no quote, expansion, glob,
/// escape or home shorthand, and not an option.
fn plain_path(word: &str) -> bool {
    !word.is_empty()
        && !word.starts_with('-')
        && word.chars().all(|character| {
            character.is_ascii_alphanumeric()
                || matches!(character, '/' | '.' | '_' | '-' | '+' | ',' | '@' | ':')
        })
}

/// The words of a step, past the reserved words that only say when it runs,
/// and whether a `!` among them inverts the step's status.
fn past_reserved_words(piece: &str) -> (Vec<String>, bool) {
    let mut negated = false;
    let words = piece
        .split_whitespace()
        .skip_while(|word| {
            negated |= *word == "!";
            matches!(
                *word,
                "do" | "then" | "else" | "if" | "elif" | "while" | "until" | "!"
            )
        })
        .map(str::to_owned)
        .collect();
    (words, negated)
}

/// The pieces of one line, each with the separator that follows it. A quote
/// left open is `None`. A redirect such as `2>&1` or `&>log` is not a
/// separator. So is a line with a comment: a separator after `#` starts no
/// command, and this reader does not skip comments.
fn pieces(line: &str) -> Option<Vec<(String, String)>> {
    let chars: Vec<char> = line.chars().collect();
    let mut out = Vec::new();
    let (mut piece, mut quote) = (String::new(), None::<char>);
    let mut index = 0;
    while index < chars.len() {
        let character = chars[index];
        if let Some(open) = quote {
            piece.push(character);
            if character == open {
                quote = None;
            }
            index += 1;
            continue;
        }
        let previous = index.checked_sub(1).map(|at| chars[at]);
        let next = chars.get(index + 1).copied();
        let redirect =
            character == '&' && (matches!(previous, Some('>' | '<')) || next == Some('>'));
        let expansion = matches!(character, '{' | '(') && previous == Some('$');
        if character == '#'
            && previous.is_none_or(|before| {
                before.is_whitespace() || matches!(before, ';' | '&' | '|' | '(' | ')' | '{' | '}')
            })
        {
            return None;
        }
        if matches!(character, '\'' | '"') {
            quote = Some(character);
        } else if character == '\\' {
            piece.push(character);
            if let Some(escaped) = next {
                piece.push(escaped);
            }
            index += 2;
            continue;
        } else if !redirect
            && !expansion
            && matches!(character, ';' | '&' | '|' | '(' | ')' | '{' | '}')
        {
            let mut separator = String::from(character);
            while let Some(&more) = chars.get(index + 1) {
                if !matches!(more, ';' | '&' | '|') {
                    break;
                }
                separator.push(more);
                index += 1;
            }
            out.push((std::mem::take(&mut piece), separator));
            index += 1;
            continue;
        }
        piece.push(character);
        index += 1;
    }
    if quote.is_some() {
        return None;
    }
    out.push((piece, String::new()));
    Some(out)
}

#[cfg(test)]
#[path = "native_command_unmodeled_written_tests.rs"]
mod tests;

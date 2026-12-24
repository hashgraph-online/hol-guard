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

#[path = "native_command_unmodeled_written_launch.rs"]
mod launch;
#[path = "native_command_unmodeled_written_mixed.rs"]
mod mixed;
#[path = "native_command_unmodeled_written_pieces.rs"]
mod pieces;

pub(super) use mixed::without_written_launches;
use mixed::Runs;
use pieces::pieces;

use launch::{changes_nothing, launch, unquoted_path};

/// Separators after which the next step runs only once the one before it has
/// run: a newline, `;` and `&&`. A pipe, a background job, `||` or a group
/// lets the launch start before, or without, the write.
const SEQUENTIAL: &[&str] = &["\n", ";", "&&"];

/// One simple command of the text, with heredoc bodies removed.
struct Step {
    words: Vec<String>,
    /// The literal path this step writes from a heredoc that expands nothing.
    writes: Option<String>,
    /// The text it writes there.
    body: String,
    /// Whether an interpreter reads its program from this step's heredoc.
    fed: bool,
    /// The separator between the step before and this one.
    joined_by: String,
    /// Whether a `!` inverts the step's status, so a step after `&&` runs
    /// when it failed.
    negated: bool,
    /// Whether this step opens a loop, so later steps may run before it again.
    repeats: bool,
}

/// Whether every script file the text launches through an interpreter is one
/// the text wrote before the launch from a heredoc that expands nothing, to a
/// literal path, either joined by `&&` or where no file stood when the command
/// was read.
///
/// After a newline or `;`, a file that already stood there could keep its old
/// contents if the write failed, and that text is not in the command, so it
/// keeps the failure, unless it already holds the very text the write spells:
/// an approved command leaves that file behind, and running it again must not
/// lose the approval. So does a step between the write and the launch that
/// could replace the file, and a launch this reader cannot pick the file out
/// of.
pub(super) fn runs_only_scripts_it_wrote(text: &str, context: PathContext<'_>) -> bool {
    let Some(steps) = steps(&launch::with_leading_settings(text)) else {
        return false;
    };
    let mut launched = false;
    if steps.iter().any(|step| step.fed) {
        return false;
    }
    for (index, step) in steps.iter().enumerate() {
        let Some(run) = launch(&step.words) else {
            if super::prefix::interpreter_launch_reads_a_file(&step.words.join(" "), false) {
                return false;
            }
            continue;
        };
        if !runs_what_it_wrote(&steps, index, &run, text, context) {
            return false;
        }
        launched = true;
    }
    launched
}

/// Whether the launch at `index` runs the text an earlier step wrote.
fn runs_what_it_wrote(
    steps: &[Step],
    index: usize,
    run: &launch::Launch,
    text: &str,
    context: PathContext<'_>,
) -> bool {
    runs(steps, index, run, text, context) == Some(Runs::Spelled)
}

/// What the launch at `index` runs, or `None` when an earlier step may not
/// have written it or something else could stand at its path.
fn runs(
    steps: &[Step],
    index: usize,
    run: &launch::Launch,
    text: &str,
    context: PathContext<'_>,
) -> Option<Runs> {
    // Any `cd` word counts, not only a leading one: `builtin cd`,
    // `command cd`, `time cd` and `DIR=x cd` change directory too.
    let moves = steps.iter().any(|step| {
        step.words
            .iter()
            .any(|word| matches!(word.as_str(), "cd" | "pushd" | "popd"))
    });
    let path = run.path.as_str();
    let (only_on_success, write) = written_just_before(&steps[..=index], path)?;
    // `bash g.sh`, `sh g.sh` and `zsh g.sh` look a slash-free operand up on `$PATH`
    // when the working directory has none, so an absent file there is
    // no proof of which script runs if the write fails.
    // `node out/g` loads `out/g.js`, `out/g.json` or `out/g/index.js`
    // when `out/g` is missing, so an absent operand proves nothing there.
    let searches_path = run.interpreter == "node"
        || (matches!(run.interpreter, "bash" | "sh" | "zsh") && !path.contains('/'));
    let places_nothing = steps[..write]
        .iter()
        .all(|step| prepares_nothing(step) || launch::runs_spelled_text(step, path));
    let unchanged_since_read = !searches_path
        && places_nothing
        && (absent(path, moves, context)
            || text.contains(&steps[write].body)
                && holds(path, moves, context, &steps[write].body));
    // An `echo` or `ls` on the way counts only while it is still that
    // program.
    let before = &steps[..index];
    // A script path that is itself a link can lead to the log another launch
    // prints to, which would then empty the script before it runs.
    let repeats = steps.iter().any(|step| step.repeats);
    let logged = if repeats { steps } else { &steps[write..index] };
    let logs = logged
        .iter()
        .any(|step| step.writes.is_none() && !launch::quiet(&step.words));
    let direct = || located(path, moves, context).is_some_and(|full| !launch::is_a_link(&full));
    let kept = (!logs || direct())
        && (only_on_success || places_nothing)
        && launch::loops_keep_the_script(steps, index, path)
        && (!before.iter().any(changes_nothing) || launch::names_keep_their_meaning(before));
    kept.then_some(if only_on_success || unchanged_since_read {
        Runs::Spelled
    } else {
        Runs::SpelledOrEarlier
    })
}

/// Whether the steps before the last one, back to the write of `path`, all
/// leave that file alone and are joined to each other and to the launch in
/// sequence. The answer says whether every join is `&&`, so the launch runs
/// only once the write succeeded and a file already at the path cannot keep
/// its old text.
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
        // A pipe out of a step that leaves the file alone, as in
        // `ls | head -3` or `echo '{}' | python3 g.py`, is one statement with
        // the step it feeds. A pipe out of the write is not a sequence.
        if joined_by != "|" || step.writes.is_some() {
            if !SEQUENTIAL.contains(&joined_by) {
                return None;
            }
            only_on_success &= joined_by == "&&";
        }
        match step.writes.as_deref() {
            Some(written) if written == path => {
                let runs = SEQUENTIAL.contains(&step.joined_by.as_str()) && !step.negated;
                return runs.then_some((only_on_success, index));
            }
            None if !keeps_the_script(step, path) => return None,
            _ => joined_by = step.joined_by.as_str(),
        }
    }
    None
}

/// Whether a step between the write and the launch leaves the script at `path`
/// as it was written: it changes nothing, makes directories, or runs that same
/// script, whose own text this command spells. A `cd` counts only for a path
/// that names the same file from every directory.
fn keeps_the_script(step: &Step, path: &str) -> bool {
    if step.words[0] == "cd" {
        let path = Path::new(path);
        return prepares_nothing(step)
            && path.is_absolute()
            && !process_relative(&spelled(path))
            && !leads_into_process_dir(path);
    }
    prepares_nothing(step)
        || launch::runs_spelled_text(step, path)
        || (launch::prints_to_a_log(&step.words, path)
            && launch(&step.words).is_some_and(|run| run.path == path))
}

/// Whether a step before the write cannot leave a file at the script's path:
/// another heredoc write the command spells, a step that changes nothing,
/// `mkdir`, which makes only directories, a plain setting, or a `cd` into a
/// plain directory, which only moves the shell.
/// A relative script path after a `cd` is still refused by [`absent`], which
/// cannot tell where the shell will be by then. The absent-file proof is read before anything runs, so any
/// other step, such as `cp old.py g.py && chmod 444 g.py`, could place a file
/// the write then fails over, and the launch would run that file instead.
///
/// A `mkdir` counts only with plain operands: a quote, an expansion or a
/// redirect could run something else, such as `mkdir "$(cp old.py g.py)"`.
fn prepares_nothing(step: &Step) -> bool {
    if step.writes.is_some() || changes_nothing(step) {
        return true;
    }
    let Some((program, rest)) = step.words.split_first() else {
        return false;
    };
    match program.as_str() {
        "mkdir" => rest
            .iter()
            .all(|word| matches!(word.as_str(), "-p" | "--parents" | "-v") || plain_path(word)),
        "cd" => matches!(rest, [directory] if only_a_folder(directory)),
        _ => step.words.iter().all(|word| launch::plain_setting(word)),
    }
}

/// Whether the operand of a `cd` can do nothing but name a folder: a plain
/// path, the home shorthand before one, or either with settings expanded, as
/// in `cd ~/app` and `cd "$HOME/app"`. Which folder that is does not matter
/// here: a script path that depends on it is refused by [`absent`] and
/// [`keeps_the_script`]. A `${...}` can assign a name or run a command, so it
/// keeps the failure.
fn only_a_folder(word: &str) -> bool {
    let bare = ['"', '\'']
        .iter()
        .find_map(|quote| word.strip_prefix(*quote)?.strip_suffix(*quote))
        .unwrap_or(word);
    let bare = bare
        .strip_prefix('~')
        .map_or(bare, |rest| if rest.is_empty() { "/" } else { rest });
    let mut parts = bare.split('$');
    let lead = parts.next().unwrap_or_default();
    let mut settings = 0;
    let expands_plainly = parts.all(|part| {
        settings += 1;
        part.starts_with(|first: char| first.is_ascii_alphabetic()) && plain_path(part)
    });
    expands_plainly && (plain_path(lead) || (lead.is_empty() && settings > 0))
}

/// Whether nothing stands at `path` yet. A relative path is read from the
/// hook's working directory, so a text that changes directory keeps the
/// failure. So does a path that leads into `/proc` or `/dev`, written there
/// (`/proc/self/cwd/g.py`), climbing there (`/tmp/../proc/self/cwd/g.py`) or
/// through a symbolic link on the way: those name a different file once a
/// `cd` has run, and the hook would check the wrong one.
fn absent(path: &str, moves: bool, context: PathContext<'_>) -> bool {
    located(path, moves, context).is_some_and(|full| {
        std::fs::symlink_metadata(full)
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
    })
}

/// Whether an ordinary file at `path` already holds exactly `body`, so a write
/// that fails over it still leaves the text this command spells.
fn holds(path: &str, moves: bool, context: PathContext<'_>, body: &str) -> bool {
    located(path, moves, context).is_some_and(|full| {
        std::fs::symlink_metadata(&full)
            .is_ok_and(|found| found.is_file() && found.len() == body.len() as u64)
            && std::fs::read(full).is_ok_and(|text| text == body.as_bytes())
    })
}

/// The absolute path the launch reads, when the hook can tell it.
fn located(path: &str, moves: bool, context: PathContext<'_>) -> Option<PathBuf> {
    let full = if Path::new(path).is_absolute() {
        PathBuf::from(path)
    } else {
        match context.cwd {
            Some(cwd) if !moves => Path::new(cwd).join(path),
            _ => return None,
        }
    };
    (!process_relative(&spelled(&full)) && !leads_into_process_dir(&full)).then_some(full)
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
            let (mut words, negated, repeats) = past_reserved_words(&piece);
            let (mut writes, mut fed) = (None, false);
            if piece.contains("<<") {
                if pending.is_some() {
                    return None;
                }
                if let Some((path, delimiter, quoted)) = heredoc_write(&words) {
                    pending = Some((delimiter, quoted));
                    writes = Some(path);
                } else {
                    let (program, delimiter) = launch::fed_program(&words)?;
                    pending = Some((delimiter, true));
                    (words, fed) = (program, true);
                }
            }
            if words.is_empty() {
                joined_by = stronger(joined_by, after);
            } else {
                steps.push(Step {
                    words,
                    writes,
                    body: String::new(),
                    fed,
                    joined_by: std::mem::replace(&mut joined_by, after),
                    negated,
                    repeats,
                });
            }
        }
        if let Some((delimiter, quoted)) = pending {
            let mut body = String::new();
            loop {
                let row = lines.next()?;
                if row == delimiter {
                    break;
                }
                if !quoted && row.contains(['$', '`', '\\']) {
                    return None;
                }
                body.push_str(row);
                body.push('\n');
            }
            // The one heredoc of this line belongs to the last step that has one.
            let reads = |step: &&mut Step| step.fed || step.writes.is_some();
            if let Some(step) = steps.iter_mut().rev().find(reads) {
                step.body = body;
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
            path = Some(unquoted_path(target)?);
        } else {
            return None;
        }
    }
    let (path, spec) = (path?, delimiter?);
    let (delimiter, quoted) = heredoc_delimiter(spec)?;
    Some((path, delimiter, quoted))
}

/// The delimiter a heredoc names and whether it is quoted, so its body expands
/// nothing.
fn heredoc_delimiter(spec: &str) -> Option<(String, bool)> {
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
    plain.then(|| (delimiter.to_owned(), quoted))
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
/// whether a `!` among them inverts the step's status, and whether the step
/// opens a loop.
fn past_reserved_words(piece: &str) -> (Vec<String>, bool, bool) {
    let (mut negated, mut repeats) = (false, false);
    let words: Vec<String> = piece
        .split_whitespace()
        .skip_while(|word| {
            negated |= *word == "!";
            repeats |= matches!(*word, "while" | "until");
            matches!(
                *word,
                "do" | "then" | "else" | "if" | "elif" | "while" | "until" | "!"
            )
        })
        .map(str::to_owned)
        .collect();
    repeats |= words
        .first()
        .is_some_and(|word| matches!(word.as_str(), "for" | "foreach" | "select" | "repeat"));
    (words, negated, repeats)
}

#[cfg(test)]
#[path = "native_command_unmodeled_written_tests.rs"]
mod tests;

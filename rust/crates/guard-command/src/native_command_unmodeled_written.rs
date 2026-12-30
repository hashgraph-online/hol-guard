//! A script the command writes from a heredoc and runs straight after.
//!
//! `cat > /tmp/w/g.py <<'PY' ... PY` followed by `python3 /tmp/w/g.py` runs
//! the program spelled between the delimiters. That text is part of the
//! command, so its words already count toward the owners, and approving the
//! command approves that exact program. The file did not exist yet when Guard
//! read the command, so the launch looked like a script nobody had opened and
//! blocked outright, with no approval left to give it, while the same write
//! alone, and the same launch alone, each reached review.
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use crate::pretool::PathContext;

#[path = "native_command_unmodeled_written_apart.rs"]
mod apart;
#[path = "native_command_unmodeled_written_compares.rs"]
mod compares;
#[path = "native_command_unmodeled_written_folders.rs"]
mod folders;
#[path = "native_command_unmodeled_written_launch.rs"]
mod launch;
#[path = "native_command_unmodeled_written_mixed.rs"]
mod mixed;
#[path = "native_command_unmodeled_written_pieces.rs"]
mod pieces;
#[path = "native_command_unmodeled_written_steps.rs"]
mod steps;

pub(super) use launch::only_output_redirects;
pub(super) use mixed::without_written_launches;
use mixed::Runs;
use steps::{heredoc_delimiter, plain_path, steps, Step, SEQUENTIAL};

use launch::{changes_nothing, launch, unquoted_path};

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
    let Some(steps) = read_steps(text) else {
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

/// The steps of the text, with its leading settings filled in and each value a
/// plain command prints read as the `:` it amounts to for the files.
fn read_steps(text: &str) -> Option<Vec<Step>> {
    steps(&apart::without_kept_output(
        &launch::with_leading_settings(text),
        launch::only_prints_or_looks,
    ))
}

/// Whether the step at `at` removes or copies files that are plainly not the
/// script at `path`.
fn leaves_the_script(steps: &[Step], at: usize, path: &str, context: PathContext<'_>) -> bool {
    let folders = folders::standing(steps, at, context);
    // A later `cd` can still decide where the launch finds the script.
    folders::places(path, steps, steps.len(), context).is_some_and(|places| {
        apart::changes_only_others(&steps[at], path, &places, folders.as_deref())
    })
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
    let path = run.path.as_str();
    let (only_on_success, write) = written_just_before(steps, index, path, context)?;
    // `bash g.sh`, `sh g.sh` and `zsh g.sh` look a slash-free operand up on `$PATH`
    // when the working directory has none, so an absent file there is
    // no proof of which script runs if the write fails.
    // `node out/g` loads `out/g.js`, `out/g.json` or `out/g/index.js`
    // when `out/g` is missing, so an absent operand proves nothing there.
    let searches_path = run.interpreter == "node"
        || (matches!(run.interpreter, "bash" | "sh" | "zsh") && !path.contains('/'));
    let places_nothing = steps[..write].iter().enumerate().all(|(at, step)| {
        prepares_nothing(step)
            || launch::runs_spelled_text(step, path)
            || apart::only_removes(&step.words)
            || leaves_the_script(steps, at, path, context)
    });
    // Every file the path can name has to pass: a `cd` before the write may
    // have failed and left the shell where it was.
    let body = &steps[write].body;
    let spelled = text.contains(body);
    let places = folders::places(path, steps, index, context);
    let every = |proof: &dyn Fn(&Path) -> bool| {
        places
            .as_ref()
            .is_some_and(|places| places.iter().all(|place| proof(place)))
    };
    let unchanged_since_read = !searches_path
        && places_nothing
        && every(&|place| absent(place) || spelled && holds(place, body));
    // An `echo`, `ls` or `cp` on the way counts only while it is still that
    // program.
    let before = &steps[..index];
    let read_by_name = |step: &Step| changes_nothing(step) || apart::is_read_here(&step.words);
    // A script path that is itself a link can lead to the log another launch
    // prints to, which would then empty the script before it runs.
    let repeats = steps.iter().any(|step| step.repeats);
    let logged = if repeats { steps } else { &steps[write..index] };
    let logs = logged
        .iter()
        .any(|step| step.writes.is_none() && !launch::quiet(&step.words));
    let kept = (!logs || every(&|place| !launch::is_a_link(place)))
        && (only_on_success || places_nothing)
        && launch::loops_keep_the_script(steps, index, path)
        && (!before.iter().any(read_by_name) || launch::names_keep_their_meaning(before));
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
/// A write that spells the path another way, or from another folder, counts
/// when it is the same file once every `cd` works. The launch may then run
/// without one of them having worked, so its success alone proves nothing.
///
/// The answer also holds the index of the write.
fn written_just_before(
    steps: &[Step],
    launch: usize,
    path: &str,
    context: PathContext<'_>,
) -> Option<(bool, usize)> {
    let mut joined_by = steps[launch].joined_by.as_str();
    let (mut only_on_success, mut moved) = (true, false);
    for (index, step) in steps[..launch].iter().enumerate().rev() {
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
            Some(written)
                if (written == path && !moved)
                    || folders::same_file(steps, index, written, launch, path, context) =>
            {
                let runs = SEQUENTIAL.contains(&step.joined_by.as_str()) && !step.negated;
                return runs.then_some((only_on_success && written == path && !moved, index));
            }
            None if step.words[0] == "cd" && Path::new(path).is_relative() => {
                if !prepares_nothing(step) {
                    return None;
                }
                moved = true;
                joined_by = step.joined_by.as_str();
            }
            None if !keeps_the_script(step, path)
                && !leaves_the_script(steps, index, path, context) =>
            {
                return None
            }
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
        return prepares_nothing(step) && path.is_absolute() && is_ordinary_file_path(path);
    }
    prepares_nothing(step)
        || launch::runs_spelled_text(step, path)
        || (launch::prints_to_a_log(&step.words, path)
            && launch(&step.words).is_some_and(|run| run.path == path))
}

/// Whether a step before the write cannot leave a file at the script's path:
/// another heredoc write the command spells, a step that changes nothing,
/// `mkdir`, which makes only directories, a plain setting, or a
/// `cd` into a plain directory, which only moves the shell.
/// A relative script path after a `cd` is looked for by [`folders::places`] in
/// every folder the shell can be in by then. The absent-file proof is read
/// before anything runs, so any other step, such as `cp old.py g.py && chmod 444 g.py`, could place a file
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
/// here: a script path that depends on it is judged by [`folders::places`] and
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

/// Whether nothing stands at `path` yet.
fn absent(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
}

/// Whether an ordinary file at `path` already holds exactly `body`, so a write
/// that fails over it still leaves the text this command spells.
fn holds(path: &Path, body: &str) -> bool {
    std::fs::symlink_metadata(path)
        .is_ok_and(|found| found.is_file() && found.len() == body.len() as u64)
        && crate::runtime_read_paths::open_runtime_file(path).is_some_and(|file| {
            let mut text = Vec::new();
            file.take(body.len() as u64 + 1)
                .read_to_end(&mut text)
                .is_ok_and(|_| text == body.as_bytes())
        })
}

/// Whether the absolute `path` names the same file for every process. One
/// that leads into `/proc` or `/dev`, written there (`/proc/self/cwd/g.py`),
/// climbing there (`/tmp/../proc/self/cwd/g.py`) or through a symbolic link on
/// the way, names a different file once a `cd` has run, and the hook would
/// check the wrong one.
fn is_ordinary_file_path(path: &Path) -> bool {
    !process_relative(&spelled(path)) && !leads_into_process_dir(path)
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
/// depend on the process reading it (`/proc/self/cwd`, `/dev/fd/3`). A folder
/// on a Windows drive, such as `C:/dev/app`, is an ordinary one.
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

#[cfg(test)]
#[path = "native_command_unmodeled_written_tests.rs"]
mod tests;

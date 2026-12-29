//! Steps beside a written script that change files, but never that one.
//!
//! `cat > /tmp/w/g.py <<'PY' ... PY`, `cp app.py app.bak.py` and then
//! `python3 /tmp/w/g.py` blocked with no approval left to give, while the
//! same three steps without the write reached review. A step counts here only
//! where its own words show that it cannot place a file at the script's path.
use std::path::{Path, PathBuf};

use crate::pretool::generic::chain_literals::shell_variable::ordinary_shell_variable;

use super::launch::{is_a_link, quiet};
use super::{unquoted_path, Step};

/// Whether this module read the step by the name of its program, which then
/// has to be that program. `curl` is left out, since its settings file can send
/// an answer to any path, and so is Git, whose settings can start a program.
pub(super) fn is_read_here(words: &[String]) -> bool {
    words
        .first()
        .is_some_and(|program| matches!(program.as_str(), "rm" | "cp"))
}

/// Whether the step is an `rm` of plainly spelled files. It places nothing,
/// so before the write it can only clear the way.
pub(super) fn only_removes(words: &[String]) -> bool {
    removed(words).is_some()
}

fn removed(words: &[String]) -> Option<Vec<String>> {
    let (program, rest) = words.split_first()?;
    let files = rest
        .iter()
        .filter(|word| !matches!(word.as_str(), "-f" | "-v" | "-r" | "-rf" | "-fr" | "--"))
        .map(|word| unquoted_path(word))
        .collect::<Option<Vec<_>>>()?;
    (program == "rm" && !files.is_empty()).then_some(files)
}

/// Whether the step removes or copies files that are plainly not the script,
/// which is spelled `path` and stands at one of `places`. `folders` are those
/// the shell can be in at the step, or `None` where that is unknown and only a
/// full path says which file it names.
pub(super) fn changes_only_others(
    step: &Step,
    path: &str,
    places: &[PathBuf],
    folders: Option<&[PathBuf]>,
) -> bool {
    if step.writes.is_some() || !quiet(&step.words) {
        return false;
    }
    let script = name(path);
    if let Some(files) = removed(&step.words) {
        // A folder above the script would take it along, and Node then looks
        // for the script under other names.
        return files.iter().all(|file| {
            !name(file).is_empty()
                && name(file) != "."
                && !file.split('/').any(|part| part == "..")
                && !places.iter().any(|place| leads_through(place, &name(file)))
        });
    }
    let [program, rest @ ..] = step.words.as_slice() else {
        return false;
    };
    let files: Vec<&String> = rest
        .iter()
        .filter(|word| !matches!(word.as_str(), "-p" | "-f" | "-v"))
        .collect();
    let (true, [from, to]) = (program == "cp", files.as_slice()) else {
        return false;
    };
    let (Some(from), Some(to)) = (unquoted_path(from), unquoted_path(to)) else {
        return false;
    };
    let targets: Vec<PathBuf> = match folders {
        _ if Path::new(&to).is_absolute() => vec![PathBuf::from(&to)],
        Some(folders) => folders.iter().map(|folder| folder.join(&to)).collect(),
        None => return false,
    };
    // A folder gains a file of the first name, and any of these may already be
    // a link: the target to the script, or the script to the target.
    let is_free = |target: &PathBuf| {
        let folder = std::fs::symlink_metadata(target).is_ok_and(|found| found.is_dir());
        !is_a_link(&if folder {
            target.join(name_as_written(&from))
        } else {
            target.clone()
        })
    };
    name(&from) != script
        && name(&to) != script
        && targets.iter().all(is_free)
        && !places.iter().any(|place| is_a_link(place))
}

/// Whether `place` is, or lies below, something called `name`, by its own
/// words or by where the links on its way lead.
fn leads_through(place: &Path, name: &str) -> bool {
    let holds = |path: &Path| {
        path.components()
            .any(|part| part.as_os_str().to_string_lossy().to_lowercase() == name)
    };
    holds(place)
        || place
            .ancestors()
            .skip(1)
            .find_map(|folder| folder.canonicalize().ok())
            .is_none_or(|folder| holds(&folder))
}

fn name_as_written(path: &str) -> &str {
    let path = path.trim_end_matches('/');
    path.rsplit('/').next().unwrap_or(path)
}

fn name(path: &str) -> String {
    name_as_written(path).to_lowercase()
}

/// `text` with each line that only keeps what a plain command prints, as in
/// `V=$(cat VERSION)`, read as the `:` it amounts to for the files. The name
/// is an ordinary one and nothing inside the parentheses expands, quotes or
/// redirects, so `prints` judges the very words the shell runs.
pub(super) fn without_kept_output(text: &str, prints: impl Fn(&[String]) -> bool) -> String {
    let kept = |line: &str| {
        let (name, value) = line.trim().split_once('=')?;
        let value = value
            .strip_prefix('"')
            .map_or(Some(value), |value| value.strip_suffix('"'))?;
        let inside = value.strip_prefix("$(")?.strip_suffix(')')?;
        // `cp a.py g.py; V` is no name, and its copy must stay in sight.
        let plain = !name.starts_with(|first: char| first.is_ascii_digit())
            && name
                .chars()
                .all(|part| part.is_ascii_alphanumeric() || part == '_')
            && ordinary_shell_variable(name)
            && !inside.contains([
                '$', '`', '(', ')', '<', '>', ';', '&', '\\', '"', '\'', '#', '{', '}',
            ])
            && inside.split('|').all(|part| {
                let words: Vec<String> = part.split_whitespace().map(str::to_owned).collect();
                // A pattern that starts a word can turn into an option, such as
                // the `-v` of `printf`, which can run what follows it.
                !words.is_empty()
                    && !words.iter().any(|word| {
                        word.starts_with(['*', '?', '['])
                            || (word.starts_with('-') && word.contains(['*', '?', '[']))
                    })
                    && prints(&words)
            });
        plain.then_some(())
    };
    let mut lines = text.split('\n');
    let mut out = Vec::new();
    while let Some(line) = lines.next() {
        out.push(if kept(line).is_some() { ":" } else { line });
        // The text of a heredoc is what the script holds, never a step.
        for end in delimiters(line) {
            for row in lines.by_ref() {
                out.push(row);
                if row == end {
                    break;
                }
            }
        }
    }
    out.join("\n")
}

/// The plain delimiters of the heredocs a line opens.
fn delimiters(line: &str) -> Vec<String> {
    line.split("<<")
        .skip(1)
        .map(|spec| {
            spec.trim_start_matches(['-', ' ', '\t', '\'', '"'])
                .chars()
                .take_while(|character| character.is_ascii_alphanumeric() || *character == '_')
                .collect::<String>()
        })
        .filter(|end| !end.is_empty())
        .collect()
}

#[cfg(test)]
#[path = "native_command_unmodeled_written_apart_tests.rs"]
mod tests;

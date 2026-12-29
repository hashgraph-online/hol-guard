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
/// has to be that program.
pub(super) fn is_read_here(words: &[String]) -> bool {
    words
        .first()
        .is_some_and(|program| matches!(program.as_str(), "curl" | "rm" | "cp"))
}

/// `curl` options that take no value and write no file.
const CURL_FLAGS: &str = "sSfLkIig46v";

/// Whether the step prints what a server answers and writes no file. Git is
/// left out: even `git status` can start a program its settings name.
pub(super) fn only_fetches(words: &[String]) -> bool {
    words
        .split_first()
        .is_some_and(|(program, rest)| program == "curl" && quiet(words) && prints_an_answer(rest))
}

/// Whether the operands of a `curl` are options that write no file, and
/// addresses.
fn prints_an_answer(operands: &[String]) -> bool {
    let mut rest = operands.iter();
    let mut addresses = 0;
    while let Some(word) = rest.next() {
        match word.as_str() {
            "-m" | "--max-time" | "--connect-timeout" => {
                let number = |value: &String| {
                    value
                        .chars()
                        .all(|character| character.is_ascii_digit() || character == '.')
                };
                if !rest.next().is_some_and(number) {
                    return false;
                }
            }
            "-o" | "--output" => {
                if rest.next().is_none_or(|target| target != "/dev/null") {
                    return false;
                }
            }
            // `%output{FILE}` in the format writes that file, and `@FILE` or a
            // name keeps the format itself out of sight.
            "-w" | "--write-out" => {
                let hides =
                    |format: &String| format.contains("output") || format.contains(['@', '$']);
                if rest.next().is_none_or(hides) {
                    return false;
                }
            }
            "--silent" | "--show-error" | "--fail" | "--location" | "--head" => {}
            word => match word.strip_prefix('-') {
                Some(letters) => {
                    if letters.is_empty() || !letters.chars().all(|flag| CURL_FLAGS.contains(flag))
                    {
                        return false;
                    }
                }
                None => {
                    let bare = word.trim_matches(['"', '\'']);
                    // Outside quotes a name can split into more options.
                    if word.contains('$')
                        && !(word.len() > 1 && word.starts_with('"') && word.ends_with('"'))
                    {
                        return false;
                    }
                    if !["http://", "https://"]
                        .iter()
                        .any(|scheme| bare.starts_with(scheme))
                    {
                        return false;
                    }
                    addresses += 1;
                }
            },
        }
    }
    addresses > 0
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

/// Whether the step removes or copies files that are plainly not the script
/// at `path`. `folders` are those the shell can be in at the step, or `None`
/// where that is unknown and only a full path says which file it names.
pub(super) fn changes_only_others(step: &Step, path: &str, folders: Option<&[PathBuf]>) -> bool {
    if step.writes.is_some() || !quiet(&step.words) {
        return false;
    }
    let script = name(path);
    if let Some(files) = removed(&step.words) {
        // A folder above the script would take it along, and Node then looks
        // for the script under other names.
        return files.iter().all(|file| {
            name(file) != script
                && !path
                    .split('/')
                    .any(|part| part.eq_ignore_ascii_case(&name(file)))
                && !file.split('/').any(|part| part == "..")
                && !name(file).is_empty()
                && name(file) != "."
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
    // The target may be a folder, which then gains a file of the first name,
    // and either one may already be a link that leads to the script.
    let inside = format!("{}/{}", to.trim_end_matches('/'), name(&from));
    let is_free = |target: &str| match folders {
        _ if Path::new(target).is_absolute() => !is_a_link(Path::new(target)),
        Some(folders) => folders
            .iter()
            .all(|folder| !is_a_link(&folder.join(target))),
        None => false,
    };
    name(&from) != script && name(&to) != script && is_free(&to) && is_free(&inside)
}

fn name(path: &str) -> String {
    let path = path.trim_end_matches('/');
    path.rsplit('/').next().unwrap_or(path).to_lowercase()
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
        let plain = ordinary_shell_variable(name)
            && !inside.contains([
                '$', '`', '(', ')', '<', '>', ';', '&', '\\', '"', '\'', '#', '{', '}',
            ])
            && inside.split('|').all(|part| {
                let words: Vec<String> = part.split_whitespace().map(str::to_owned).collect();
                !words.is_empty() && prints(&words)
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

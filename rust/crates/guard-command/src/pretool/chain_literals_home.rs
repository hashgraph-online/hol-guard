//! `find "$HOME/.nvm/versions/node" -maxdepth 1 -type d` is how agents most
//! often name a folder in the home directory, yet the same read written
//! `find ~/.nvm/versions/node ...` was proven while the `$HOME` spelling went
//! to review. Both expand from the shell's HOME, so once that HOME is the
//! declared home directory, `$HOME` and `${HOME}` outside single quotes and
//! escapes name exactly that directory until something in the list could set
//! it. Writing the path in their place lets each step be judged on the path
//! it really names. Anything this pass does not fully understand returns
//! `None`, so the expansion stays opaque.

use super::lex::{items, tokenize_ordered};
use super::pwd::project_uses;
use super::{assignment, listed, KEYWORDS};

/// Programs that neither leave the working directory nor create a folder.
const STAYING_PROGRAMS: &str = "[ awk cat column cut date echo egrep export false fgrep grep head \
     jq kubectl printf rg sed sleep sort tail test tr true uniq wc";

/// The command with each home-directory expansion replaced by `home`; `None`
/// when nothing is replaced, the directory is not a plain absolute literal,
/// or any step at or before a replaced use could set `HOME`.
pub(super) fn project(command: &str, home: &str, cwd: Option<&str>) -> Option<String> {
    let spelled = cluster_file_spelled(command, cwd);
    let command = spelled.as_deref().unwrap_or(command);
    project_uses(command, home, "HOME", use_width, |_| false)
}

/// The command with the tilde of `--kubeconfig ~/FILE` and of
/// `export KUBECONFIG=~/FILE` written as the `$HOME` it expands to, so the
/// file passes the same trust check as its full path. Every shell expands a
/// bare tilde that starts a word. An older `sh` keeps the one after `export
/// NAME=` and looks for a folder named `~` whenever `kubectl` runs, so that
/// form also needs the working directory to hold no such folder and every
/// step to be one that cannot create one or leave the directory.
fn cluster_file_spelled(command: &str, cwd: Option<&str>) -> Option<String> {
    const SETTING: &str = "KUBECONFIG=";
    let chars: Vec<char> = command.chars().collect();
    let list = items(&tokenize_ordered(&chars)?)?;
    let text = |(from, to): (usize, usize)| chars[from..to].iter().collect::<String>();
    let mut tildes = Vec::new();
    let stays = |stage: &[(usize, usize)]| {
        let words: Vec<String> = stage.iter().map(|&word| text(word)).collect();
        let program = words.iter().find(|word| {
            !listed(KEYWORDS, word) && assignment(&word.chars().collect::<Vec<_>>()).is_none()
        });
        // A bracket inside one single-quoted word, such as a search pattern, runs nothing.
        let quoted = |word: &str| {
            word.len() > 1
                && word.starts_with('\'')
                && word.ends_with('\'')
                && word.matches('\'').count() == 2
        };
        !words
            .iter()
            .any(|word| word.contains(['(', '`']) && !quoted(word))
            && program.is_none_or(|word| {
                let base = word.rsplit('/').next().unwrap_or(word);
                listed(STAYING_PROGRAMS, base)
            })
    };
    let stayed = list
        .iter()
        .flat_map(|(stages, _)| stages)
        .all(|stage| stays(stage))
        && cwd.is_some_and(|cwd| {
            std::fs::symlink_metadata(std::path::Path::new(cwd).join("~"))
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        });
    for (stages, _) in &list {
        for stage in stages {
            let exports = text(stage[0]) == "export";
            for pair in stage.windows(2) {
                let (option, value) = (text(pair[0]), text(pair[1]));
                if option == "--kubeconfig" && value.starts_with("~/") {
                    tildes.push(pair[1].0);
                }
            }
            for &word in stage.iter().skip(1).filter(|_| exports && stayed) {
                if text(word).starts_with("KUBECONFIG=~/") {
                    tildes.push(word.0 + SETTING.len());
                }
            }
        }
    }
    if tildes.is_empty() {
        return None;
    }
    tildes.sort_unstable();
    let mut out = String::with_capacity(command.len() + tildes.len() * 4);
    for (at, c) in chars.iter().enumerate() {
        if tildes.binary_search(&at).is_ok() {
            out.push_str("$HOME");
        } else {
            out.push(*c);
        }
    }
    Some(out)
}

/// The length of a home-directory use at the start of `rest`, 0 when it
/// starts some other expansion, and `None` for a `$HOME` the shell would
/// subscript or modify (zsh's `$HOME[1]`, `$HOME:h`).
fn use_width(rest: &[char]) -> Option<usize> {
    let starts = |text: &str| {
        rest.len() >= text.len() && rest.iter().zip(text.chars()).all(|(a, b)| *a == b)
    };
    if starts("${HOME}") {
        return Some(7);
    }
    if starts("$HOME") {
        return match rest.get(5) {
            Some(c) if c.is_ascii_alphanumeric() || *c == '_' => Some(0),
            Some('[' | ':') => None,
            _ => Some(5),
        };
    }
    Some(0)
}

#[cfg(test)]
#[path = "chain_literals_home_tests.rs"]
mod tests;

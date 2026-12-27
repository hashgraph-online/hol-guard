//! Output redirects into a file whose name holds a variable.
//!
//! `./rig run a > out/a.txt` reviews, since the redirect names a literal path.
//! Agents write the same line with the file named by the loop variable or by
//! a setting: `while read -r h; do ./rig run "$h" > "out/$h.txt"; done`. The
//! projection takes literal targets only, so the whole command failed
//! evaluation and was blocked with no approval left to give it.
//!
//! The text still shows every program that runs and that a file is written,
//! so the review can ask about it. Each variable is read here as one plain
//! path word. The answer this feeds is never quieter than a review, and the
//! command that runs is the raw text.
//!
//! What the text can tell about the file still decides. A target that shows a
//! hidden, credential or startup name keeps the evaluation failure and its
//! block, and so does one beside such a name anywhere in the command, because
//! a variable may carry it: `for f in ~/.zshrc; do echo x >> "$f"; done`.

use std::sync::OnceLock;

use regex::Regex;

#[path = "native_command_unmodeled_target_names.rs"]
mod target_names;

/// What a variable is read as.
const STAND_IN: &str = "named";

/// Stands for a variable while its target is read, so that the letters of
/// [`STAND_IN`] in the target itself are not taken for one.
const VARIABLE: char = '\u{1}';

/// Names that only say where temporary files go.
const FOLDER_NAMES: &[&str] = &["TMPDIR", "RUNNER_TEMP"];

/// The path the projection should read for a redirect `target` of `command`
/// that holds a variable or a quoted part, or `None` to leave it as written.
pub(super) fn named_target(target: &str, command: &str) -> Option<String> {
    let computed = target.contains('$');
    if !computed && !target.contains('"') {
        return None;
    }
    let target = super::super::expansion::as_plain_parameters(target);
    let mut path = String::with_capacity(target.len());
    let mut rest = target.as_str();
    let mut quoted = false;
    let leads = rest.trim_start_matches('"').starts_with('$');
    while let Some(character) = rest.chars().next() {
        rest = &rest[character.len_utf8()..];
        match character {
            '"' => quoted = !quoted,
            '$' => {
                rest = after_parameter(rest, command, path.is_empty())?;
                path.push(VARIABLE);
            }
            _ if character.is_ascii_alphanumeric() || "._-/+@%,=:".contains(character) => {
                path.push(character);
            }
            _ => return None,
        }
    }
    let marked = path;
    let path = marked.replace(VARIABLE, STAND_IN);
    let hidden = path
        .split('/')
        .any(|part| part.starts_with('.') && !matches!(part, "." | ".."));
    let refused = quoted
        || path.is_empty()
        || path.starts_with('-')
        || hidden
        || crate::pretool::sensitive_read_path_argument(&path)
        || (computed && names_a_guarded_file(command, leads, &marked));
    (!refused).then_some(path)
}

/// The text after the parameter whose `$` was just read: an ordinary name the
/// command itself sets, braced or not, a script argument or the shell's own
/// process number. One that `leads` the target decides which folder it is
/// in, so a line `read` from a file or a program does not count there: the
/// text shows nothing of where it points.
fn after_parameter<'a>(rest: &'a str, command: &str, leads: bool) -> Option<&'a str> {
    if let Some(after) = rest.strip_prefix('$') {
        return Some(after);
    }
    let braced = rest.strip_prefix('{');
    let body = braced.unwrap_or(rest);
    let end = body
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(body.len());
    let end = if braced.is_none() && body.starts_with(|c: char| c.is_ascii_digit()) {
        1
    } else {
        end
    };
    let (name, after) = body.split_at(end);
    let after = match braced {
        Some(_) => after.strip_prefix('}')?,
        // zsh reads `$f:h` and `$f[1]` as more than the name.
        None if after.starts_with([':', '[']) => return None,
        None => after,
    };
    let positional = !name.is_empty() && name.bytes().all(|byte| byte.is_ascii_digit());
    let ordinary = !name.is_empty()
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && crate::pretool::generic::chain_literals::shell_variable::ordinary_shell_variable(name)
        && target_names::sets_before_use(command, name, leads);
    (positional || ordinary || FOLDER_NAMES.contains(&name)).then_some(after)
}

/// The text each `${NAME:-text}`, `${NAME-text}` or `${NAME:+text}` puts in
/// place of its name. `${f:-.bashrc}` writes that file when `f` is empty, and
/// reading the expansion as its plain name drops it.
fn fallbacks(command: &str) -> impl Iterator<Item = &str> {
    command.match_indices("${").filter_map(move |(at, open)| {
        let body = &command[at + open.len()..];
        let body = &body[..body.find('}')?];
        let end = body.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))?;
        let operators = [':', '-', '+', '?', '='];
        body[end..]
            .starts_with(operators)
            .then(|| body[end..].trim_start_matches(operators))
    })
}

/// Whether a word ends in a bare hidden name, such as the `.bash` a target
/// `"${f}rc"` would finish.
fn hidden_stem(word: &str) -> bool {
    word.rsplit('/')
        .next()
        .and_then(|name| name.strip_prefix('.'))
        .is_some_and(|name| {
            name.is_empty() || name.bytes().all(|b| b.is_ascii_alphabetic() || b == b'_')
        })
        && !matches!(word, "." | "./")
}

/// Whether the command names a file that a program or shell reads on its own,
/// or a credential, which one of its variables could carry into the target.
/// A home path counts too when the variable `leads` the target, unless the
/// path is a plain one a literal redirect could write. Each `${NAME}` is read
/// as `$NAME` first, since the split at braces would part it from its path.
/// What an expansion falls back to is read as well, and each text once more
/// without its quotes, since `.""zshrc` is one word. When letters follow a
/// variable in the target `path`, a hidden name may stand in two parts, and a
/// variable that is empty leaves the name after it. A backslash at the end of
/// a line joins the next one to it, so the text is read joined as well.
fn names_a_guarded_file(command: &str, leads: bool, path: &str) -> bool {
    text_names_a_guarded_file(command, leads, path)
        || (command.contains("\\\n")
            && text_names_a_guarded_file(&command.replace("\\\n", ""), leads, path))
}

/// [`names_a_guarded_file`] for the text as it stands.
fn text_names_a_guarded_file(command: &str, leads: bool, path: &str) -> bool {
    let finishes = finishes_a_name(path);
    static GUARDED: OnceLock<Regex> = OnceLock::new();
    let guarded = GUARDED.get_or_init(|| {
        Regex::new(
            r"(?i)(?:^|/)(?:\.[a-z_]*(?:rc|profile|login|logout|aliases|env)|\.(?:config|git|ssh|aws|kube|gnupg|docker|hol-guard)|launch(?:agents|daemons)|authorized_keys|crontab)(?:/|$)",
        )
        .expect("guarded file names")
    });
    let plain = super::super::expansion::as_bare_parameters(command);
    // A lone `.` is mostly a folder a program is given, so it counts only as a
    // value, or when it would start one of the names above.
    let dotted =
        finishes && (sets_a_dot(command) || guarded.is_match(&path.replace(VARIABLE, ".")));
    if guarded.is_match(&path.replace(VARIABLE, "")) {
        return true;
    }
    let joined = without_quotes(&plain);
    let fallbacks: Vec<String> = fallbacks(command)
        .flat_map(|text| [text.to_owned(), without_quotes(text)])
        .collect();
    let guarded_word = [plain.as_str(), joined.as_str()]
        .into_iter()
        .chain(fallbacks.iter().map(String::as_str))
        .flat_map(|text| text.split(|c: char| c.is_whitespace() || "'\"`(){}[],;|&<>=".contains(c)))
        .filter(|word| !word.is_empty())
        .any(|word| {
            let home = ["~", "$HOME", "HOME"]
                .iter()
                .any(|prefix| word.split('/').next() == Some(prefix));
            guarded.is_match(word)
                || (finishes && hidden_stem(word))
                || (dotted && word == ".")
                || (word.contains(['/', '.']) && crate::pretool::sensitive_read_path_argument(word))
                || (leads && home && !plain_home_word(word))
        });
    guarded_word
}

/// Whether a variable is given a lone `.`, by an assignment, a loop's list or
/// what an expansion falls back to.
fn sets_a_dot(command: &str) -> bool {
    static DOT: OnceLock<Regex> = OnceLock::new();
    let dot = DOT.get_or_init(|| {
        Regex::new(r#"(?:(?:^|[\s;&|(])\w+\+?=\(?|\$\{\w+:?[-+?=]|\bin\s(?:[^;\n]*\s)?)["']*\.["']*(?:[\s;&|)}]|$)"#)
            .expect("a lone dot")
    });
    dot.is_match(command)
}

/// Whether letters of the target, or another variable, follow a variable.
fn finishes_a_name(path: &str) -> bool {
    path.split(VARIABLE)
        .skip(1)
        .any(|after| after.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_'))
        || path.contains("\u{1}\u{1}")
}

/// `text` with its quotes removed the way the shell removes them, and the
/// backslashes that escape a character outside single quotes.
fn without_quotes(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut quote = None;
    let mut characters = text.chars();
    while let Some(character) = characters.next() {
        match (quote, character) {
            (Some(open), _) if open == character => quote = None,
            (None, '\'' | '"') => quote = Some(character),
            (None, '\\') => out.extend(characters.next()),
            _ => out.push(character),
        }
    }
    out
}

/// A home path spelled `~/notes` or `$HOME/notes`.
fn plain_home_word(word: &str) -> bool {
    word.split_once('/')
        .is_some_and(|(_, rest)| super::plain_home_relative(&format!("~/{rest}")).is_some())
}

#[cfg(test)]
#[path = "native_command_unmodeled_named_targets_tests.rs"]
mod tests;

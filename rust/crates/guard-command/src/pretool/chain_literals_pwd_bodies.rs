//! A working-directory use inside a command substitution.
//!
//! `title=$(chromium --headless --dump-dom "file://$PWD/public/index.html")`
//! reads a page the session just wrote. The substitution runs in a subshell
//! that starts in the shell's directory, so `$PWD` there names the same
//! directory as outside, as long as nothing inside the body changes it first.
//!
//! Each `$(...)` body is read on its own with the same step rules: no `cd`,
//! no command that could set the variable or run text as code, and no
//! redirection ahead of a command word. The body then stands in the outer
//! command as one word that starts with `$`, so a substitution in a command
//! word's place still keeps the command opaque. A backtick substitution, a
//! nested substitution or a body the lexer cannot read keeps it opaque too.

use super::super::assignment;
use super::super::lex::{items, names_variable, tokenize, Stage, Token};

/// The command with each `$(...)` replaced by `$` and filler of the same
/// width, once every body `holds`; the command itself when it has none.
pub(super) fn outer(chars: &[char], holds: impl Fn(&[char]) -> bool) -> Option<Vec<char>> {
    let text: String = chars.iter().collect();
    let spans = crate::shell_structure::extract_command_substitution_spans(&text);
    let mut out = chars.to_vec();
    for span in &spans {
        if span.kind != "dollar"
            || span.start >= span.end
            || span.end > chars.len()
            || !holds(chars.get(span.body_start..span.body_end)?)
        {
            return None;
        }
        out[span.start] = '$';
        for character in &mut out[span.start + 1..span.end] {
            *character = 'x';
        }
    }
    Some(out)
}

/// Whether no step of `body` has a command word that `steers` names. Each
/// step's leading assignments are skipped, as the shell skips them.
pub(super) fn holds(
    body: &[char],
    steers: impl Fn(&str, &[(usize, usize)], usize) -> bool,
) -> bool {
    let Some(list) = tokenize(body).and_then(|tokens| items(&tokens)) else {
        return false;
    };
    list.iter().all(|(stages, _)| {
        stages.iter().all(|stage| {
            let leading = stage
                .iter()
                .take_while(|&&(from, to)| assignment(&body[from..to]).is_some())
                .count();
            match command_word(stage, leading, body) {
                None => false,
                Some(None) => true,
                Some(Some(word)) => !steers(&word, stage, leading),
            }
        })
    })
}

/// The command word of a step whose leading assignments end at `leading`;
/// `Some(None)` when the step has none, and `None` when a redirection stands
/// ahead of it. The lexer keeps redirections as words, so one before the
/// command word (`2>/dev/null cd /etc`) would hide that word.
pub(super) fn command_word(
    stage: &[(usize, usize)],
    leading: usize,
    chars: &[char],
) -> Option<Option<String>> {
    if stage[..stage.len().min(leading + 1)]
        .iter()
        .any(|&(from, to)| chars[from..to].iter().any(|c| matches!(c, '<' | '>')))
    {
        return None;
    }
    Some(stage.get(leading).map(|&(from, to)| {
        chars[from..to]
            .iter()
            .filter(|&&c| !matches!(c, '\'' | '"' | '\\'))
            .collect()
    }))
}

/// Whether the command `word` could set the variable, change the directory
/// or run text as code.
pub(super) fn steers(
    word: &str,
    stage: &[(usize, usize)],
    leading: usize,
    chars: &[char],
    changes: &dyn Fn(&str) -> bool,
) -> bool {
    word.contains('$')
        || super::listed(super::STATE_COMMANDS, word)
        || super::listed(super::KEYWORDS, word)
        || super::listed(super::PRECOMMANDS, word)
        || super::listed(super::NAME_SETTERS, word)
        || changes(word)
        || (super::listed(super::OPTION_SETTERS, word)
            && super::sets_a_variable(
                stage[leading + 1..]
                    .iter()
                    .map(|&(from, to)| &chars[from..to]),
            ))
}

/// Whether a step runs `echo`, or `printf` with no option that could be
/// `-v`, under its own name with no leading assignment: such a step writes
/// to its output and sets no variable, whatever words it prints.
pub(super) fn prints_only(stage: &[(usize, usize)], chars: &[char]) -> bool {
    match command_word(stage, 0, chars) {
        Some(Some(word)) if word == "echo" => true,
        Some(Some(word)) if word == "printf" => {
            !super::sets_a_variable(stage[1..].iter().map(|&(from, to)| &chars[from..to]))
        }
        _ => false,
    }
}

/// Whether a step of `list` mentions the variable `name` and might set it.
/// A step that only prints sets nothing, so `printf 'HOME=%s\n' "$HOME"`
/// labels the value it prints and leaves the projection standing.
pub(super) fn some_step_may_set(list: &[(Vec<Stage>, Token)], chars: &[char], name: &str) -> bool {
    list.iter().flat_map(|(stages, _)| stages).any(|stage| {
        let text: String = stage
            .iter()
            .flat_map(|&(from, to)| chars[from..to].iter().chain([&' ']))
            .collect();
        names_variable(&text, |named| named == name) && !prints_only(stage, chars)
    })
}

/// Whether the step whose keywords end at `skip` could set a variable or run
/// text as code.
pub(in super::super) fn may_steer(stage: &[(usize, usize)], skip: usize, chars: &[char]) -> bool {
    let stage = &stage[skip..];
    let leading = stage
        .iter()
        .take_while(|&&(from, to)| assignment(&chars[from..to]).is_some())
        .count();
    match command_word(stage, leading, chars) {
        None => true,
        Some(None) => false,
        Some(Some(word)) => steers(&word, stage, leading, chars, &|_| false),
    }
}

/// Whether a step is `export NAME=VALUE...` that sets only the names it
/// spells, none of them `kept`: each name is ordinary or `KUBECONFIG`, and no
/// value holds text the shell still expands, which an older `sh` would split
/// into more settings. A cluster file may be named from `$HOME`: the home pass
/// writes that only for a home that is one plain word, and the file is trusted
/// only once it is written.
pub(in super::super) fn exports_plainly(
    stage: &[(usize, usize)],
    chars: &[char],
    kept: &str,
) -> bool {
    let mut words = stage
        .iter()
        .map(|&(from, to)| chars[from..to].iter().collect::<String>());
    words.next().as_deref() == Some("export")
        && stage.len() > 1
        && words.all(|word| {
            word.split_once('=').is_some_and(|(name, value)| {
                name != kept
                    && super::super::identifier(name)
                    && (name == "KUBECONFIG" || super::super::ordinary_name(name))
                    && !(if name == "KUBECONFIG" {
                        below_home(value)
                    } else {
                        value
                    })
                    .contains(['$', '`', '*', '?', '[', '{', '<', '>', '\\'])
            })
        })
}

/// The rest of a value that starts with `$HOME/` or `${HOME}/`, in double
/// quotes or bare; any other value unchanged.
fn below_home(value: &str) -> &str {
    let inner = value
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap_or(value);
    ["$HOME/", "${HOME}/"]
        .iter()
        .find_map(|home| inner.strip_prefix(home))
        .unwrap_or(value)
}

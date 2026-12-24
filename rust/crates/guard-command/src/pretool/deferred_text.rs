//! Text a shell keeps and runs later is judged as the command it becomes.
//!
//! `trap 'ACTION' EXIT; make` runs `ACTION` when the shell ends, but the word
//! holding it is an argument like any other to the checks that read commands
//! one by one. Here a command those checks would let run, outside the sandbox
//! or in it, is judged again with each such action written out after it, and
//! the stricter verdict stands.
//!
//! Text whose effect depends on a later line cannot be written out that way:
//! an alias changes what a following word means, and a few builtins call their
//! text back with arguments of their own. Those keep a review, as does an
//! action the shell would still expand, or one that runs beside a change of
//! directory. This only ever makes a verdict stricter.

use guard_contracts::PreToolResultV1;
use serde_json::Value;

use super::evaluate::guard_origin::shell_self::segments;

const REASON_CODE: &str = "native_shell_deferred_text_review";
const REASON: &str = "HOL Guard requires review because this command gives the shell text to run \
     later (`trap`, `alias` or a callback option) that cannot be checked in advance. Run that \
     step as a command of its own instead.";

/// Builtins that take text to run later.
const DEFERRING: &[&str] = &[
    "alias",
    "bind",
    "compgen",
    "complete",
    "emulate",
    "enable",
    "mapfile",
    "readarray",
    "sched",
    "trap",
];

/// Words a simple command may start with before the builtin it runs.
const LEADING: &[&str] = &[
    "!",
    "builtin",
    "command",
    "coproc",
    "do",
    "elif",
    "else",
    "env",
    "exec",
    "if",
    "nocorrect",
    "noglob",
    "nohup",
    "sudo",
    "then",
    "time",
    "until",
    "while",
    "{",
    "}",
];

/// Programs that change nothing, whatever directory they run in.
const PLAIN: &[&str] = &[
    ":", "echo", "exit", "false", "printf", "return", "true", "wait",
];

const DIRECTORY_CHANGES: &[&str] = &["cd", "chdir", "popd", "pushd"];

/// The most actions one command may hold before it keeps a review.
const MAX_ACTIONS: usize = 4;

/// Judge `payload` again with its deferred text written out, when `raw` would
/// let the command run.
pub(super) fn rejudge(
    raw: PreToolResultV1,
    payload: &Value,
    context: super::super::PathContext<'_>,
    judge: impl Fn(&Value) -> PreToolResultV1,
) -> PreToolResultV1 {
    if strictness(&raw) > SANDBOXED {
        return raw;
    }
    let Some(command) = super::extract_generic_signals(payload)
        .ok()
        .filter(|signals| !is_proven_patch(signals.tool_name.as_deref(), &raw))
        .and_then(|signals| signals.command)
        .filter(|command| may_defer(command))
    else {
        return raw;
    };
    let Some(projections) = later_text_written_out(&command) else {
        return super::result::generic_result(raw.action, "review", REASON_CODE, REASON);
    };
    let mut verdict = raw;
    for projected in projections {
        let judged = judge(&super::payload_with_command(payload, &command, &projected));
        if strictness(&judged) <= strictness(&verdict) {
            continue;
        }
        let launched = strictness(&judged) != SANDBOXED
            || super::chain_literals::launch::launches_as_judged(&judged, &command, context);
        let judged = if launched {
            judged
        } else {
            super::chain_literals::launch::reviewed(judged)
        };
        // The verdict is about the command as it was sent.
        verdict = PreToolResultV1 {
            action: verdict.action,
            ..judged
        };
    }
    verdict
}

const SANDBOXED: usize = 2;

fn strictness(result: &PreToolResultV1) -> usize {
    [
        "allow",
        "warn",
        "sandbox-required",
        "review",
        "require-reapproval",
    ]
    .iter()
    .position(|action| *action == result.minimum_action)
    .unwrap_or(usize::MAX)
}

/// Whether the call is a patch already proven to be an ordinary file edit.
///
/// Codex sends a patch in the field a shell command uses. Its lines go into
/// files and no shell reads them, so a `trap` in an edited script is text.
fn is_proven_patch(tool: Option<&str>, raw: &PreToolResultV1) -> bool {
    tool == Some("apply_patch") && raw.reason_code == "native_exact_safe_file_write"
}

/// Whether the text could name one of the builtins, however it is quoted.
///
/// `$'\164rap'` spells a name in codes, so any such word is worth a look.
fn may_defer(command: &str) -> bool {
    if command.contains("$'") {
        return true;
    }
    let bare: String = command
        .chars()
        .filter(|c| !matches!(c, '\'' | '"' | '\\' | '\n' | '\r'))
        .collect();
    DEFERRING.iter().any(|name| bare.contains(name))
}

/// `command` once for each action it defers, with that action as its last
/// line. `None` when some of its deferred text cannot be read in advance.
fn later_text_written_out(command: &str) -> Option<Vec<String>> {
    let text = super::closed_input::without_line_continuations(command);
    let command_segments = segments(&text);
    let mut actions: Vec<String> = Vec::new();
    let read_as = without_empty_actions(text);
    collect(&read_as, &segments(&read_as), &mut actions)?;
    // An action may set another one.
    let mut read = 0;
    while read < actions.len() {
        let text = super::closed_input::without_line_continuations(&actions[read]);
        let read_as = without_empty_actions(text);
        collect(&read_as, &segments(&read_as), &mut actions)?;
        read += 1;
    }
    actions.retain(|action| !is_plain(action));
    if actions.is_empty() {
        return Some(Vec::new());
    }
    let changes_directory = |commands: &[Vec<String>]| {
        commands
            .iter()
            .flatten()
            .any(|word| DIRECTORY_CHANGES.contains(&word.as_str()))
    };
    if changes_directory(&command_segments) {
        return None;
    }
    let mut written = Vec::new();
    for action in &actions {
        let own = segments(action);
        let projected = format!("{command}\n{action}");
        let all = segments(&super::closed_input::without_line_continuations(&projected));
        // An open quote or here-document would swallow the added line.
        let count = |commands: &[Vec<String>], one| commands.iter().filter(|c| *c == one).count();
        let added = own
            .iter()
            .all(|one| count(&all, one) > count(&command_segments, one));
        if !added || changes_directory(&own) {
            return None;
        }
        written.push(projected);
    }
    Some(written)
}

/// Adds the actions that `commands`, the commands of `text`, defer to
/// `actions`, each once. `None` when one cannot be read in advance or there are
/// too many.
fn collect(text: &str, commands: &[Vec<String>], actions: &mut Vec<String>) -> Option<()> {
    // Text glued to the end of a substitution (`X=$(date)y trap …`) is read as
    // a command of its own, whose first word belongs to the word before it.
    // Before a program is named, the word after that one starts the command.
    let unnamed = commands.iter().any(|words| {
        words.last().is_some_and(|word| word.ends_with('$')) && command_start(words).is_none()
    });
    let attached = if unnamed { attached(text) } else { Vec::new() };
    for words in commands.iter().chain(&rejoined(text, commands)) {
        let glued = || {
            let (first, rest) = words.split_first()?;
            attached.contains(first).then(|| builtin(rest))?
        };
        let Some((builtin, operands)) = builtin(words).or_else(glued) else {
            continue;
        };
        if builtin != "trap" {
            if calls_back(builtin, operands) {
                return None;
            }
            continue;
        }
        let Some(action) = trap_action(operands) else {
            continue;
        };
        if !is_literal(action) {
            return None;
        }
        if !actions.iter().any(|known| known == action) {
            actions.push(action.to_owned());
        }
        if actions.len() > MAX_ACTIONS {
            return None;
        }
    }
    Some(())
}

/// `commands` with those put together again that were cut at the `&` or `|` of a
/// redirection such as `2>&1`, `&>file` or `>|file`. A `text` without such an
/// operator has none, and there a `>` that ends a command was quoted.
fn rejoined(text: &str, commands: &[Vec<String>]) -> Vec<Vec<String>> {
    if ![">&", "<&", "&>", ">|"]
        .iter()
        .any(|cut| text.contains(cut))
    {
        return Vec::new();
    }
    let descriptor = |word: &String| {
        word.starts_with('$') || word.bytes().all(|b| b == b'-' || b.is_ascii_digit())
    };
    let mut whole: Vec<Vec<String>> = Vec::new();
    for words in commands {
        let open = whole.last().and_then(|before| before.last());
        let first = words.first();
        // `< <(…)` ends in an operator too, but a command follows it.
        let cut = open.is_some_and(|word| {
            redirection(word) == Some("") && (word.ends_with('>') || first.is_some_and(descriptor))
        }) || first.is_some_and(|word| word.starts_with('>'));
        match whole.last_mut() {
            Some(before) if cut => before.extend(words.iter().cloned()),
            _ => whole.push(words.clone()),
        }
    }
    whole
}

/// The words of `text`, without quotes, that directly follow the end of a
/// substitution.
fn attached(text: &str) -> Vec<String> {
    let bare: String = text
        .chars()
        .filter(|c| !matches!(c, '\'' | '"' | '\\'))
        .collect();
    let mut open = false;
    let mut found = Vec::new();
    for (at, c) in bare.char_indices() {
        open ^= c == '`';
        if c == ')' || c == '`' && !open {
            let rest = &bare[at + 1..];
            let ends = |c: char| c.is_whitespace() || ";&|()`".contains(c);
            let word = rest.split(ends).next().unwrap_or(rest);
            if !word.is_empty() {
                found.push(word.to_owned());
            }
        }
    }
    found
}

/// The deferring builtin a simple command runs, with the words after it.
fn builtin(words: &[String]) -> Option<(&str, &[String])> {
    let at = command_start(words)?;
    let name = unquoted_in_codes(&words[at]);
    DEFERRING.contains(&name).then(|| (name, &words[at + 1..]))
}

/// `$'trap'` is the word `trap`.
fn unquoted_in_codes(word: &str) -> &str {
    word.strip_prefix('$').unwrap_or(word)
}

/// Where the program or builtin a simple command runs is named. Assignments,
/// redirections, [`LEADING`] words and expansions, which may leave nothing, are
/// passed over before it.
fn command_start(words: &[String]) -> Option<usize> {
    let mut target_follows = false;
    for (index, word) in words.iter().enumerate() {
        if std::mem::take(&mut target_follows) {
            continue;
        }
        if DEFERRING.contains(&unquoted_in_codes(word)) {
            return Some(index);
        }
        if let Some(redirect) = redirection(word) {
            target_follows = redirect.is_empty();
            continue;
        }
        // A descriptor is left alone where a redirection such as `2>&1` is cut.
        let passed = LEADING.contains(&word.as_str())
            || word.starts_with('-')
            || word.contains(['=', '$'])
            || word.bytes().all(|byte| byte.is_ascii_digit());
        if !passed {
            return Some(index);
        }
    }
    None
}

/// What a redirection such as `2>file` or `{fd}<file` names, empty when the
/// next word does.
fn redirection(word: &str) -> Option<&str> {
    let operator = word
        .trim_start_matches(|c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '{' | '}'));
    operator
        .starts_with(['<', '>'])
        .then(|| operator.trim_start_matches(['<', '>']))
}

/// Whether a builtin other than `trap` is given text to run later. An operand
/// the shell expands could be the option that does so, and a file name matching
/// a pattern could be an alias definition.
fn calls_back(builtin: &str, operands: &[String]) -> bool {
    let options: &[char] = match builtin {
        "alias" => {
            return operands
                .iter()
                .any(|word| word.contains(['=', '$', '`', '*', '?', '[']))
        }
        "sched" => return !operands.is_empty(),
        "mapfile" | "readarray" => &['C'],
        "complete" | "compgen" => &['C', 'F'],
        "bind" => &['x'],
        "enable" => &['f'],
        _ => &['c'],
    };
    let mut target_follows = false;
    let mut takes_value = false;
    operands.iter().any(|word| {
        // Only an expansion is excused as a target: a quoted `>` reads like the
        // operator, and what follows it is then an operand.
        let target = std::mem::take(&mut target_follows);
        let value = std::mem::replace(
            &mut takes_value,
            word.starts_with('-') && word.ends_with(['d', 'G', 'P', 'S', 'W', 'X']),
        );
        if let Some(redirect) = redirection(word) {
            target_follows = redirect.is_empty() && !value;
            return false;
        }
        // `compgen -G '*.py'` takes the pattern as its value.
        word.starts_with(['$', '`']) && !target
            || word.starts_with(['*', '?', '[']) && !target && !value
            || word.starts_with('-') && (word.contains(options) || word.contains(['*', '?', '[']))
    })
}

/// The action `trap` is given, or `None` when it lists, resets or ignores.
fn trap_action(operands: &[String]) -> Option<&str> {
    let mut words = without_null_redirections(operands).into_iter();
    let mut action = words.next()?;
    // `-` resets and `-p` lists. After `--`, or in zsh, any other word that
    // starts with a dash is run.
    let letters = |word: &str| word.chars().all(|c| c.is_ascii_alphabetic());
    let mut lists = action.strip_prefix('-').is_some_and(letters);
    if action == "--" {
        (action, lists) = (words.next()?, false);
    }
    // A number in the action's place resets the signals named with it. A name
    // resets its own signal, unless another operand follows: then it is the
    // action, whichever signal that operand names.
    let runs = !action.is_empty()
        && action != "-"
        && !lists
        && !is_number(action)
        && (!is_signal(action) || words.any(|word| !opens_redirection(word)));
    runs.then_some(action)
}

fn opens_redirection(word: &str) -> bool {
    word.trim_start_matches(|c: char| c.is_ascii_digit())
        .starts_with(['<', '>'])
}

/// `text` with `trap '' INT` written as `trap - INT`. Neither has an action, but
/// the empty word is lost when the text is split into words, and the signal
/// after it would look like one. Read only as far as the quotes are certain.
fn without_empty_actions(mut text: String) -> String {
    let mut from = 0;
    while let Some(found) = text[from..].find(['\'', '"', '\\', '`', '#', '<']) {
        let at = from + found;
        let (before, after) = text.split_at(at);
        let Some(quoted) = plainly_quoted(before, after) else {
            break;
        };
        let first = before.ends_with("trap ") || before.ends_with("trap -- ");
        from = at + quoted;
        if first && quoted == 2 && text[from..].starts_with(' ') {
            text.replace_range(at..from, "-");
            from = at + 1;
        }
    }
    text
}

/// The length of the quoted word part `after` starts with, when no escape or
/// expansion in it could end the quotes elsewhere.
fn plainly_quoted(before: &str, after: &str) -> Option<usize> {
    let quote = after.chars().next().filter(|c| matches!(c, '\'' | '"'))?;
    let inside = after[1..].split_once(quote)?.0;
    let nests = quote == '"'
        && (inside.contains(['\\', '`']) || inside.contains("$(") || inside.contains("${"));
    (!before.ends_with('$') && !nests).then_some(inside.len() + 2)
}

/// `operands` without redirections to the null device. The words no longer tell
/// `>file` from an action `'>file'`, so every other one is left in place, where
/// it is read as an action; to the null device neither does anything.
fn without_null_redirections(operands: &[String]) -> Vec<&str> {
    const NULL: &str = "/dev/null";
    let mut kept = Vec::new();
    let mut words = operands.iter().map(String::as_str).peekable();
    while let Some(word) = words.next() {
        let operator = word.trim_start_matches(|c: char| c.is_ascii_digit());
        let target = [">>", ">", "<"]
            .iter()
            .find_map(|sign| operator.strip_prefix(sign));
        let bare = target == Some("") && words.peek() == Some(&NULL);
        if bare {
            words.next();
        } else if target != Some(NULL) {
            kept.push(word);
        }
    }
    kept
}

const SIGNALS: &[&str] = &[
    "ABRT", "ALRM", "BUS", "CHLD", "CONT", "DEBUG", "ERR", "EXIT", "FPE", "HUP", "ILL", "INT",
    "PIPE", "QUIT", "RETURN", "SEGV", "TERM", "TRAP", "TSTP", "TTIN", "TTOU", "USR1", "USR2",
];

fn is_signal(word: &str) -> bool {
    SIGNALS.contains(&word.strip_prefix("SIG").unwrap_or(word)) || is_number(word)
}

fn is_number(word: &str) -> bool {
    !word.is_empty() && word.bytes().all(|byte| byte.is_ascii_digit())
}

/// Whether the shell runs `action` exactly as it is written here. An expansion
/// may run before the action is stored as well as after, and the words no
/// longer tell which. The numbers `$?`, `$!` and `$$` stand for read the same
/// either way.
fn is_literal(action: &str) -> bool {
    let rest = action.replace("$?", "").replace("$!", "").replace("$$", "");
    !rest.contains(['$', '`', '\\', '{', '*', '?', '[']) && redirection(action).is_none()
}

/// Whether `action` only prints, waits or ends the shell.
fn is_plain(action: &str) -> bool {
    !action.contains(['<', '>'])
        && segments(action)
            .iter()
            .all(|words| PLAIN.contains(&words[0].as_str()))
}

#[cfg(test)]
#[path = "deferred_text_tests.rs"]
mod tests;

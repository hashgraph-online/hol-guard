//! `eval "$(ssh-agent -s)"` read as the `ssh-agent -s` it runs.
//!
//! `eval` runs text this scan cannot see, so the evaluator refuses it with no
//! approval left to give. `ssh-agent` prints only the assignments of its own
//! socket and process number, and evaluating them is its documented use, so
//! this one spelling runs nothing its text does not name. It is read as the
//! agent start itself, which takes the review its own rule gives it.
//!
//! It is read this way only as the first command of the text. A command before
//! it could make the name mean another program, through `PATH`, the `path`
//! array of zsh, an alias, a function or a sourced file, and no list of those
//! is complete. A second evaluated start keeps the refusal for the same reason.

const AGENT: &str = "ssh-agent";

/// The bodies that print shell assignments and take no operand.
const STARTS: &[&str] = &["ssh-agent", "ssh-agent -s", "ssh-agent -c", "ssh-agent -k"];

/// Words after which the name `ssh-agent` or `eval` may be something else.
const REBINDING: &[&str] = &[
    "PATH", "alias", "hash", "enable", "source", "builtin", "function", "LD_", "DYLD_", "IFS",
];

/// `text` with the documented agent start that leads it written plainly, or
/// `None` when none leads it or something in it may change what a name runs.
pub(super) fn without_agent_eval(text: &str) -> Option<String> {
    if !text.contains("eval") || !text.contains(AGENT) {
        return None;
    }
    let led = text.trim_start();
    let written = STARTS.iter().find_map(|start| {
        [("$(", ")"), ("`", "`")]
            .iter()
            .flat_map(|(open, close)| ["\"", ""].map(|quote| (open, close, quote)))
            .find_map(|(open, close, quote)| {
                let after =
                    led.strip_prefix(&format!("eval {quote}{open}{start}{close}{quote}"))?;
                ends_the_command(after).then(|| format!("{start}{after}"))
            })
    })?;
    // Every other mention, such as a function of the same name or a second
    // `eval`, is read as text this scan cannot tell the meaning of.
    let mut rest = written.clone();
    for start in STARTS.iter().rev() {
        rest = replaced(&rest, start, "");
    }
    let sources = rest
        .split(|letter: char| letter.is_whitespace() || matches!(letter, ';' | '&' | '|'))
        .any(|word| word == ".");
    (!sources
        && !rest.contains(AGENT)
        && !rest.contains("eval")
        && !rest.contains("()")
        && !REBINDING.iter().any(|word| rest.contains(word)))
    .then_some(written)
}

/// `text` with each `spelled` that is a whole command replaced.
fn replaced(text: &str, spelled: &str, with: &str) -> String {
    let mut written = String::with_capacity(text.len());
    let mut from = 0;
    while let Some(at) = text[from..].find(spelled).map(|at| from + at) {
        let end = at + spelled.len();
        let starts = text[..at]
            .trim_end_matches([' ', '\t'])
            .chars()
            .next_back()
            .is_none_or(|before| matches!(before, ';' | '&' | '|' | '\n'));
        let ends = ends_the_command(&text[end..]);
        written.push_str(&text[from..at]);
        written.push_str(if starts && ends { with } else { spelled });
        from = end;
    }
    written.push_str(&text[from..]);
    written
}

/// Whether the command stops here, with at most its output discarded. `eval`
/// joins every word it is given, so a word after the redirect would run too.
fn ends_the_command(rest: &str) -> bool {
    let blank = [' ', '\t'];
    let mut rest = rest.trim_start_matches(blank);
    if let Some(target) = rest.strip_prefix('>') {
        let Some(after) = target.trim_start_matches(blank).strip_prefix("/dev/null") else {
            return false;
        };
        rest = after.trim_start_matches(blank);
    }
    // `&>` is one more redirect, so the command goes on after it.
    rest.is_empty()
        || rest.starts_with([';', '|', '\n'])
        || (rest.starts_with('&') && !rest.starts_with("&>"))
}

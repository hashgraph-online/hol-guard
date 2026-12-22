//! `for id in $(gh run list ... --jq '.[].databaseId'); do gh run view $id;
//! done` runs its body once for each id.
//!
//! The list is written as one fixed number, and the body is then judged on
//! that number. GitHub reads every id the same way. A file does not: one named
//! by a real id may exist where none is named by the stand-in. So the name may
//! be used only by `gh`, `echo` and `printf`, and never as the file a
//! redirection opens. Arithmetic reads a name without its `$`, so a body with
//! `$((...))`, `((...))` or `$[...]` is refused.

use crate::shell_structure::ShellCommandSubstitution;

/// Words that stand ahead of a command in a loop or a condition.
const OPENERS: [&str; 7] = ["do", "then", "else", "elif", "if", "while", "!"];

/// Whether every later use of `$name` is an argument of a command that reads
/// it as an id or prints it.
pub(super) fn ids_only_reach_gh(
    chars: &[char],
    spans: &[ShellCommandSubstitution],
    list: &ShellCommandSubstitution,
    name: &str,
) -> bool {
    let uses = |from: usize, to: usize| {
        let text: String = chars[from..to].iter().collect();
        text.contains(&format!("${name}")) || text.contains(&format!("${{{name}"))
    };
    let body: String = chars[list.end..].iter().collect();
    if name.is_empty()
        || body.contains("((")
        || body.contains("$[")
        || spans
            .iter()
            .any(|span| span.start >= list.end && uses(span.start, span.end))
    {
        return false;
    }
    let (mut single, mut double, mut escaped, mut comment) = (false, false, false, false);
    // The program of the current command, once its first word has ended, and
    // whether the current word is the file of a redirection.
    let (mut program, mut word, mut opened) = (None::<String>, String::new(), false);
    for at in list.end..=chars.len() {
        let character = chars.get(at).copied().unwrap_or('\n');
        if comment {
            if character == '\n' {
                comment = false;
                program = None;
                opened = false;
                word.clear();
            }
            continue;
        }
        if escaped {
            escaped = false;
            word.push(character);
            continue;
        }
        let bare = !single && !double;
        // A quote that crosses a line is not the shell's reading of a `# '`
        // comment, so the body keeps its review.
        if !bare && character == '\n' {
            return false;
        }
        if bare && character == '#' {
            comment = true;
            word.clear();
            continue;
        }
        let ends_command = bare && matches!(character, ';' | '&' | '|' | '\n' | '(' | ')');
        if ends_command || (bare && (character.is_whitespace() || matches!(character, '<' | '>'))) {
            if !word.is_empty() {
                if !opened && program.is_none() && !OPENERS.contains(&word.as_str()) {
                    program = Some(std::mem::take(&mut word));
                }
                word.clear();
                opened = false;
            }
            if matches!(character, '<' | '>') {
                opened = true;
            }
            // `2>&1` goes on with the same command.
            if ends_command && !(character == '&' && opened) {
                program = None;
                opened = false;
            }
            continue;
        }
        match character {
            '\\' if !single => escaped = true,
            '\'' if !double => single = !single,
            '"' if !single => double = !double,
            '$' if uses(at, (at + name.len() + 2).min(chars.len())) => {
                if opened || !matches!(program.as_deref(), Some("gh" | "echo" | "printf")) {
                    return false;
                }
            }
            _ => {}
        }
        word.push(character);
    }
    !single && !double
}

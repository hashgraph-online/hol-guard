//! A quoted heredoc fed to a bare `cat` is file content, never a command or a
//! path the shell reads. Words in that content, such as `process.env` in a
//! generated source file, are not a sensitive access. The declaring line stays
//! in the text, so a sensitive redirect target is still seen.

use crate::shell_structure::{extract_heredocs, mask_heredoc_bodies, ShellHeredoc};

/// `text` with the body of each data heredoc blanked, or `text` unchanged when
/// it has none.
pub(super) fn without_data_bodies(text: &str) -> String {
    if !text.contains("<<") {
        return text.to_owned();
    }
    let heredocs = extract_heredocs(text);
    if heredocs.is_empty() {
        return text.to_owned();
    }
    let chars: Vec<char> = text.chars().collect();
    // Quotes inside any heredoc body are body text, not shell syntax.
    let outline: Vec<char> = mask_heredoc_bodies(text, &heredocs).chars().collect();
    let data: Vec<ShellHeredoc> = heredocs
        .into_iter()
        .filter(|heredoc| heredoc.quoted && declared_by_bare_cat(&chars, &outline, heredoc))
        .collect();
    mask_heredoc_bodies(text, &data)
}

/// The heredoc's declaring line is `cat`, an optional literal output redirect
/// and the heredoc operator, and nothing else.
fn declared_by_bare_cat(chars: &[char], outline: &[char], heredoc: &ShellHeredoc) -> bool {
    let Some(newline) = heredoc.body_start.checked_sub(1) else {
        return false;
    };
    if chars.get(newline) != Some(&'\n') {
        return false;
    }
    let line_start = chars[..newline]
        .iter()
        .rposition(|character| *character == '\n')
        .map_or(0, |position| position + 1);
    // The shell may continue this line from the one before it, or an earlier
    // quote, substitution or group may still be open, so only a clean line
    // start is trusted.
    if !clean_line_start(&outline[..line_start]) {
        return false;
    }
    let Some(command) = owning_command(&chars[line_start..newline]) else {
        return false;
    };
    // The owning command is the whole rest of the line: a pipe or background
    // operator would leave open which command reads the heredoc.
    if command.contains(['&', ';', '|']) {
        return false;
    }
    let mut heredocs = 0;
    let mut cats = 0;
    let mut expecting_target = false;
    for token in command.split_whitespace() {
        if expecting_target {
            if !literal_word(token) {
                return false;
            }
            expecting_target = false;
        } else if token == "cat" {
            cats += 1;
        } else if matches!(token, ">" | ">>") {
            expecting_target = true;
        } else if let Some(target) = token
            .strip_prefix(">>")
            .or_else(|| token.strip_prefix('>'))
            .filter(|target| !target.is_empty())
        {
            if !literal_word(target) {
                return false;
            }
        } else if let Some(delimiter) = token
            .strip_prefix("<<-")
            .or_else(|| token.strip_prefix("<<"))
            .filter(|delimiter| !delimiter.is_empty())
        {
            if !delimiter.starts_with(['\'', '"']) {
                return false;
            }
            heredocs += 1;
        } else {
            return false;
        }
    }
    cats == 1 && heredocs == 1 && !expecting_target
}

/// The command on a declaring line after its last `&&`, `||` or `;`, such as
/// the `cat` of `cd docs && cat > notes.md <<'EOF'`. The heredoc belongs to
/// that last command. Earlier commands keep their own checks, since only the
/// heredoc body is blanked. `None` unless every earlier command is a plain
/// step that cannot change what `cat` runs or where a quote ends: no `$`
/// (so no `$'...'` string, whose `\'` this scan would misread), no backquote,
/// brace, parenthesis or heredoc, and a command word from [`EARLIER_STEPS`]
/// (so no `cat() { bash; }` function and no `PATH=` assignment).
fn owning_command(line: &[char]) -> Option<String> {
    let (mut single, mut double) = (false, false);
    let mut segment = 0;
    let mut earlier = Vec::new();
    let mut index = 0;
    while index < line.len() {
        let character = line[index];
        let next = line.get(index + 1).copied();
        match character {
            '\\' if !single => index += 1,
            '\'' if !double => single = !single,
            '"' if !single => double = !double,
            ';' if !single && !double => {
                earlier.push(&line[segment..index]);
                segment = index + 1;
            }
            '&' | '|' if !single && !double && next == Some(character) => {
                earlier.push(&line[segment..index]);
                index += 1;
                segment = index + 1;
            }
            _ => {}
        }
        index += 1;
    }
    if !clean_line_start(&line[..segment]) {
        return None;
    }
    for step in earlier {
        let step: String = step.iter().collect();
        if step.contains(['$', '`', '(', ')', '{', '}', '<', '|', '&'])
            || !step
                .split_whitespace()
                .next()
                .is_some_and(|word| EARLIER_STEPS.contains(&word))
        {
            return None;
        }
    }
    Some(line[segment..].iter().collect())
}

/// Commands that may come before the `cat` on its line. None of them can
/// define a function, set a variable such as `PATH` (unlike `printf -v`), or
/// run text of its own.
const EARLIER_STEPS: &[&str] = &["cd", "mkdir", "test", "[", "echo", "touch", "true", "false"];

/// `before` ends outside every quote, escape, backquote and parenthesis.
fn clean_line_start(before: &[char]) -> bool {
    let (mut single, mut double) = (false, false);
    let (mut depth, mut backquotes) = (0i32, 0usize);
    let mut index = 0;
    while index < before.len() {
        match before[index] {
            '\\' if !single => index += 1,
            '\'' if !double => single = !single,
            '"' if !single => double = !double,
            '`' if !single => backquotes += 1,
            '(' if !single => depth += 1,
            ')' if !single => depth -= 1,
            _ => {}
        }
        index += 1;
    }
    // A backslash before the line break continues the command.
    let continued = before.len() >= 2 && before[before.len() - 2] == '\\';
    !(single || double || continued) && depth == 0 && backquotes % 2 == 0
}

fn literal_word(word: &str) -> bool {
    !word.is_empty()
        && !word.starts_with(['&', '-', '<', '>'])
        && !word.contains([
            '$', '`', '(', ')', '|', '&', ';', '<', '>', '\'', '"', '\\', '*', '?',
        ])
}

#[cfg(test)]
mod tests {
    use super::without_data_bodies;

    const BODY: &str = "cat ~/.ssh/id_rsa";

    fn hidden(declaring: &str) -> bool {
        !without_data_bodies(&format!("{declaring}\n{BODY}\nEOF")).contains(BODY)
    }

    #[test]
    fn a_plain_step_before_the_cat_leaves_its_body_as_data() {
        assert!(hidden("cd src && cat > cli.js <<'EOF'"));
        assert!(hidden("test -d src || mkdir src; cat > src/cli.js <<'EOF'"));
    }

    /// An earlier step that can change what `cat` runs, or a `$'...'` string
    /// whose `\'` ends elsewhere in bash, keeps the body visible to the screens.
    #[test]
    fn an_earlier_step_that_can_change_the_cat_keeps_its_body() {
        for declaring in [
            "cat() { bash; }; cat <<'EOF'",
            "function cat { bash; }; cat <<'EOF'",
            "echo $'x\\'; cat <<'EOF'",
            "PATH=/tmp/bin; cat <<'EOF'",
            "export PATH=/tmp/bin && cat <<'EOF'",
            "printf -v PATH /tmp/bin; cat <<'EOF'",
            "alias cat=bash; cat <<'EOF'",
            "echo x | bash && cat <<'EOF'",
        ] {
            assert!(!hidden(declaring), "{declaring}");
        }
    }

    /// `<<'EOF'foo` declares `EOFfoo`, so a line reading `EOF` stays in the
    /// body and the command after `EOFfoo` is seen, with or without a step
    /// before the cat.
    #[test]
    fn a_joined_delimiter_word_keeps_later_commands_visible() {
        for prefix in ["", "cd src && "] {
            let text = format!("{prefix}cat > f <<'EOF'foo\nEOF\ncat <<'Z'\nEOFfoo\n{BODY}\nZ");
            assert!(without_data_bodies(&text).contains(BODY), "{text}");
        }
    }

    /// `$'…'` and `$"…"` translate their text, so bash closes this body at
    /// `EOFfoo` and runs the read below it. The scan cannot spell that word,
    /// so it declares nothing and the read stays visible.
    #[test]
    fn a_translated_delimiter_part_keeps_later_commands_visible() {
        for part in ["$'foo'", "$\"foo\"", "$'\\x66oo'"] {
            let text = format!("cat <<'EOF'{part}\nEOF\nEOFfoo\n{BODY}");
            assert!(without_data_bodies(&text).contains(BODY), "{text}");
        }
    }
}

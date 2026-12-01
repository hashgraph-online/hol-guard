//! String comparisons a Windows command reader takes the way Git Bash does.
//!
//! Agents wait for a clock with a test that sorts two strings:
//! `until [ "$(date +%Y%m%d)" \> "20200101" ]; do sleep 5; done` or
//! `if [[ "$t" > "20200101" ]]; then break; fi`. Git Bash reads `\>` in `[` and
//! a lone `>` in `[[` as the comparison word, and opens nothing. The Windows
//! reader keeps an unquoted backslash literal, so it read the first as a
//! backslash and a redirection into `20200101`, and the `[[` comparison, which
//! the reader spells `\>` for `[`, the same way. Each wait was held for review
//! on Windows while macOS and Linux allowed it.
//!
//! The agent may hand the same text to PowerShell or cmd instead. A Windows
//! test machine showed what each does with these shapes:
//!
//! - PowerShell never reads `\>` or `\<` as an operator; both stay part of a
//!   word. A `[` or `[[` that starts a statement, and a bash `if`, `while` or
//!   `do`, fail to parse, so the script runs nothing. A bash word such as
//!   `until` or `elif` is a command PowerShell cannot find, and it opens no
//!   redirection for it. `<` is reserved and never parses.
//! - cmd reads `<` and `>` as redirections wherever they stand, even after a
//!   `\`, and its command runs until the next `&`, `|` or line break; `;` does
//!   not end it. `<` gives the command a file to read and `>` creates or
//!   empties the named file.
//!
//! So an operator is read as the comparison word only where cmd's command is
//! one that opens nothing of its own and reads no input (`[`, `[[`, `!`, `if`,
//! `elif`, `until`, `while`), and, for `>`, only where the file cmd would
//! create is named by a plain number, such as a date, a time or a version.
//! At worst cmd then leaves an empty file with that number for a name in the
//! current folder. Any other spelling keeps the literal reading and its
//! review.

/// Commands cmd may find at the start of a line that compares strings. None
/// is a program that reads its input or writes a file: `[` is at most Git's
/// `test`, `if` fails on the bash operands, and the rest name no program.
const INERT_COMMANDS: &[&str] = &["[", "[[", "!", "if", "elif", "until", "while"];

/// How long a numbered operand may be. Dates, times, epochs and versions are
/// far shorter.
const NUMBER_LIMIT: usize = 32;

/// How a command segment spells each string-comparison operator, so the word
/// reader takes the operator as a word and not a redirection.
pub(crate) struct ComparisonSpelling {
    /// `[[` operators written `\<`, as `[` spells them.
    escape: Vec<usize>,
    /// Operators written `'<'`, for a Windows reader that keeps `\` literal.
    quote: Vec<usize>,
    /// The backslash of an escaped comparison a Windows reader drops.
    drop: Vec<usize>,
}

impl ComparisonSpelling {
    /// Find the comparisons in `read`. On Windows a `[[` operator, or the
    /// operator of an escaped `\<` or `\>` word, is quoted only where
    /// [`comparison_is_inert`] holds; every other `[[` operator keeps the
    /// `\<` spelling, which that reader takes as a redirection.
    pub(crate) fn new(read: &str, windows: bool) -> Self {
        let compares = crate::shell_conditional::comparison_positions(read);
        if !windows {
            return Self {
                escape: compares,
                quote: Vec::new(),
                drop: Vec::new(),
            };
        }
        let chars: Vec<char> = read.chars().collect();
        let (mut quote, escape): (Vec<usize>, Vec<usize>) = compares
            .into_iter()
            .partition(|operator| comparison_is_inert(&chars, *operator));
        let drop = escaped_comparisons(read);
        quote.extend(drop.iter().map(|backslash| backslash + 1));
        Self {
            escape,
            quote,
            drop,
        }
    }

    /// `read` with each operator, and each dropped backslash, as a plain
    /// character the segment splitter passes over.
    pub(crate) fn split_source(&self, read: &str) -> String {
        read.chars()
            .enumerate()
            .map(|(index, character)| {
                if self.escape.contains(&index)
                    || self.quote.contains(&index)
                    || self.drop.contains(&index)
                {
                    '_'
                } else {
                    character
                }
            })
            .collect()
    }

    /// Append the character at `index` of the read text to a segment.
    pub(crate) fn push(&self, text: &mut String, index: usize, character: char) {
        if self.drop.contains(&index) {
            return;
        }
        if self.quote.contains(&index) {
            text.push('\'');
            text.push(character);
            text.push('\'');
            return;
        }
        if self.escape.contains(&index) {
            text.push('\\');
        }
        text.push(character);
    }
}

/// The index of the backslash of each unquoted `\<` or `\>` word that a
/// Windows reader may take as the comparison word Git Bash reads.
///
/// A here-document keeps the literal reading: its body is text a command
/// reads, while cmd runs each of its lines as a command of its own.
pub(crate) fn escaped_comparisons(text: &str) -> Vec<usize> {
    let mut found = Vec::new();
    if text.contains("<<") || !(text.contains("\\<") || text.contains("\\>")) {
        return found;
    }
    let chars: Vec<char> = text.chars().collect();
    let (mut single, mut ansi, mut double) = (false, false, false);
    let mut index = 0;
    while index < chars.len() {
        let character = chars[index];
        if single {
            if ansi && character == '\\' {
                index += 2;
                continue;
            }
            single = character != '\'';
        } else if double {
            if character == '\\' {
                index += 2;
                continue;
            }
            double = character != '"';
        } else {
            match character {
                '\'' => {
                    single = true;
                    ansi = index > 0 && chars[index - 1] == '$';
                }
                '"' => double = true,
                '\\' => {
                    if matches!(chars.get(index + 1), Some('<' | '>'))
                        && index > 0
                        && blank(chars[index - 1])
                        && comparison_is_inert(&chars, index + 1)
                    {
                        found.push(index);
                    }
                    // `\'` and `\"` are escaped quotes the Windows reader
                    // never opens; any other pair is skipped the same way.
                    index += 2;
                    continue;
                }
                _ => {}
            }
        }
        index += 1;
    }
    found
}

/// Whether the comparison operator at `operator`, a lone `<` or `>` followed
/// by its right operand, opens nothing under PowerShell or cmd that matters.
pub(crate) fn comparison_is_inert(chars: &[char], operator: usize) -> bool {
    let Some(operand) = right_operand(chars, operator) else {
        return false;
    };
    let named_by_number = || {
        operand.len() <= NUMBER_LIMIT
            && operand.split('.').all(|part| {
                !part.is_empty() && part.chars().all(|value| value.is_ascii_digit())
            })
    };
    match chars[operator] {
        '<' => cmd_command_is_inert(chars, operator),
        '>' => named_by_number() && cmd_command_is_inert(chars, operator),
        _ => false,
    }
}

fn blank(character: char) -> bool {
    matches!(character, ' ' | '\t')
}

/// The word after the operator, without one pair of double quotes. cmd strips
/// those quotes from a file name; it keeps single quotes, so a single-quoted
/// operand names a different file in each shell and does not count.
fn right_operand(chars: &[char], operator: usize) -> Option<String> {
    let mut index = operator + 1;
    if !chars.get(index).copied().is_some_and(blank) {
        return None;
    }
    while chars.get(index).copied().is_some_and(blank) {
        index += 1;
    }
    let quoted = chars.get(index) == Some(&'"');
    if quoted {
        index += 1;
    }
    let start = index;
    while let Some(&value) = chars.get(index) {
        if (quoted && value == '"') || (!quoted && value.is_whitespace()) {
            break;
        }
        if matches!(value, '"' | '\'' | '\n' | '\r') {
            return None;
        }
        index += 1;
    }
    if quoted && chars.get(index) != Some(&'"') {
        return None;
    }
    let operand: String = chars[start..index].iter().collect();
    (!operand.is_empty()).then_some(operand)
}

/// Whether the command cmd runs around `operator` starts with one of
/// [`INERT_COMMANDS`]. cmd's command starts after the last `&`, `|` or line
/// break outside its double quotes. A `^` escape in it changes where cmd
/// splits the line, so it keeps the literal reading.
///
/// cmd also replaces `%NAME%` before it splits, which `date +%Y%m%d` spells
/// by accident. Those names come from the environment the agent started
/// with, unless the text itself can assign one with `set`, `for` or `call`,
/// so a `%` keeps the literal reading only next to one of those words.
fn cmd_command_is_inert(chars: &[char], operator: usize) -> bool {
    let mut quoted = false;
    let mut start = 0;
    let mut index = 0;
    while index < operator {
        match chars[index] {
            '"' => quoted = !quoted,
            // `^&` is a plain `&` to cmd, so the command goes on past it.
            '^' if !quoted => index += 1,
            '&' | '|' | '\n' | '\r' if !quoted => start = index + 1,
            _ => {}
        }
        index += 1;
    }
    let command = &chars[start..operator];
    if quoted
        || command.contains(&'^')
        || (command.contains(&'%') && cmd_may_assign_variables(chars))
    {
        return false;
    }
    let first: String = command
        .iter()
        .skip_while(|value| blank(**value))
        .take_while(|value| !value.is_whitespace())
        .collect();
    INERT_COMMANDS.contains(&first.as_str())
}

fn cmd_may_assign_variables(chars: &[char]) -> bool {
    let text = chars.iter().collect::<String>().to_ascii_lowercase();
    ["set", "for", "call"]
        .iter()
        .any(|word| text.contains(word))
}

#[cfg(test)]
mod tests {
    use super::{comparison_is_inert, escaped_comparisons};

    fn backslashes(text: &str) -> Vec<usize> {
        text.char_indices()
            .filter(|(_, value)| *value == '\\')
            .map(|(index, _)| index)
            .collect()
    }

    #[test]
    fn a_clock_comparison_reads_as_git_bash_reads_it() {
        for text in [
            r#"until [ "$(date +%Y%m%d)" \> "20200101" ]; do sleep 5; done; echo quiet-window-done"#,
            r#"while true; do t=$(date +%Y%m%d); if [ "$t" \> "20200101" ]; then echo done; break; fi; sleep 10; done"#,
            r#"while [ "$(date +%H%M)" \< "1500" ]; do sleep 30; done; echo ok"#,
            r#"[ "$(date +%H)" \> "12" ] && echo late"#,
            r#"[ "$v" \> 1.2.10 ] || echo old"#,
            r#"true && [ "$v" \< "main" ]"#,
            r#"if [ "$a" \< "$b" ]; then echo first; fi"#,
        ] {
            assert_eq!(escaped_comparisons(text), backslashes(text), "{text}");
        }
    }

    #[test]
    fn a_comparison_cmd_could_run_keeps_the_literal_reading() {
        for text in [
            // cmd would empty a file named by a word, not a number.
            r#"[ "$a" \> "package.json" ]"#,
            r#"[ "$a" \> .git/config ]"#,
            r#"[ "$a" \> '12' ]"#,
            // cmd runs a real program and feeds it the file or its output.
            r#"cat notes.md; [ "$a" \> 12 ]"#,
            r#"tee; [ "$a" \< notes.md ]"#,
            r#"echo [ "$a" \> 12 ]"#,
            // A `^` or an assigned `%` changes how cmd splits the line.
            r#"cat notes.md ^& [ "$a" \> 12 ]"#,
            "set A=x^&del notes.md\n[ \"%A%\" \\> 12 ]",
            r#"for %i in (1) do [ "%i" \> 12 ]"#,
            // Not a word of its own.
            r#"[ "$a" \>12 ]"#,
            r#"[ "$a"\> 12 ]"#,
            // Quoted, or inside a here-document.
            r#"echo '[ "$a" \> 12 ]'"#,
            r#"echo "[ x \> 12 ]""#,
            "cat <<EOF\n[ \"$a\" \\> 12 ]\nEOF",
            // An operand without one.
            r#"[ "$a" \> ]"#,
            r#"[ "$a" \> "12 ]"#,
        ] {
            assert_eq!(escaped_comparisons(text), Vec::<usize>::new(), "{text}");
        }
    }

    #[test]
    fn a_double_bracket_comparison_follows_the_same_rule() {
        let inert = |text: &str| {
            let chars: Vec<char> = text.chars().collect();
            let operator = chars
                .iter()
                .position(|value| matches!(value, '<' | '>'))
                .unwrap();
            comparison_is_inert(&chars, operator)
        };
        for text in [
            r#"while [[ "$(date +%Y%m%d)" < "20200101" ]]; do sleep 5; done"#,
            r#"while true; do t=$(date +%Y%m%d); if [[ "$t" > "20200101" ]]; then break; fi; done"#,
            r#"[[ "a" < "b" ]] && echo yes"#,
            r#"until [[ "$(date +%H%M%S)" > "145135" ]]; do sleep 5; done"#,
        ] {
            assert!(inert(text), "{text}");
        }
        for text in [
            r#"[[ "$t" > "notes.md" ]]"#,
            r#"x=1; [[ "$t" > "12" ]]"#,
            r#"time [[ "$t" > "12" ]]"#,
            r#"true && cat <<<x; [[ "$t" < "notes.md" ]]"#,
        ] {
            assert!(!inert(text), "{text}");
        }
    }
}

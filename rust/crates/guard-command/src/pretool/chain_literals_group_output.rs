//! Whether something else in a command can carry what a plain `cat` prints to a
//! file or a program: a compound command the shell may redirect as a whole, or
//! a word that can redirect the shell itself.

use super::super::super::listed;
use crate::shell_structure::ShellScanState;

/// Programs that often take the current folder, `.`, as an operand.
const READS_THE_FOLDER: &str =
    " cargo cp du echo find git go grep ls node npm npx python3 rg tree ";

/// The characters that end a command.
const ENDS: [char; 7] = ['\n', ';', '&', '|', '(', ')', '`'];

/// Stands in for a character of `ENDS` that is quoted or escaped, so it stays
/// inside its word.
const QUOTED_END: char = '\u{1}';

/// Whether the command might send a plain `cat`'s output anywhere but its own:
/// it holds a word that opens a compound command, or one that can redirect the
/// shell, or it runs a name only the shell can expand. Quotes and backslashes
/// are dropped first and redirections end a word, so `'exec'>run.sh` reads as
/// `exec`. A `.` is the folder, not the shell's own command, only behind a
/// program listed above.
///
/// The command is read twice, with every `ENDS` character ending a command and
/// with only the unquoted ones doing so, and either reading is enough: the
/// first sees through a quote the scan misjudged, and the second sees that
/// `TAG=';ls' . ./setup.sh` runs `.`, not `ls`.
pub(super) fn redirects_a_group(chars: &[char]) -> bool {
    let text: String = chars.iter().collect();
    let legible = quotes_are_legible(&text);
    [text, quoted_ends_kept(chars)].iter().any(|text| {
        let bare = text.replace("\\\n", "").replace(['\'', '"', '\\'], "");
        reads_as_redirected(&bare, legible)
    })
}

fn reads_as_redirected(text: &str, legible: bool) -> bool {
    let opens = |word: &str| {
        matches!(
            word,
            "{" | "do" | "then" | "else" | "case" | "coproc" | "exec" | "eval" | "source"
        )
    };
    // What precedes may leave the first word something other than the program:
    // after `>&` or `>|` it is a file, and after a substitution it may be the
    // rest of an assignment.
    let mut follows_a_word = false;
    text.split_inclusive(ENDS).any(|part| {
        let command = part.trim_end_matches(ENDS);
        let first = command.split_whitespace().next().unwrap_or_default();
        let folder = legible
            && !follows_a_word
            && listed(READS_THE_FOLDER, first)
            && !command.replace("{}", "").contains(['{', '}']);
        follows_a_word = [">&", "<&", ">|", ")", "`"]
            .iter()
            .any(|end| part.ends_with(end));
        let mut words = command
            .split(|c: char| c.is_whitespace() || matches!(c, '<' | '>'))
            .filter(|word| !word.is_empty());
        words
            .clone()
            .any(|word| opens(word) || (word == "." && !folder))
            || words
                .find(|word| !word.contains('='))
                .is_some_and(|word| word.contains('$'))
    })
}

/// Whether the shared scan follows this command's quotes. It reads `$'…'` as
/// `'…'` and does not know comments, where a quote is only a letter.
fn quotes_are_legible(text: &str) -> bool {
    !text.contains("$'")
        && !text.lines().any(|line| {
            line.match_indices('#').any(|(at, _)| {
                let starts_a_word = line[..at]
                    .chars()
                    .next_back()
                    .is_none_or(|c| c.is_whitespace() || ENDS.contains(&c));
                starts_a_word && line[at..].contains(['\'', '"', '\\', '`'])
            })
        })
}

/// The command with each quoted or escaped `ENDS` character replaced. The
/// inside of a substitution is code of its own and stays as it is.
fn quoted_ends_kept(chars: &[char]) -> String {
    let mut kept = chars.to_vec();
    let mut state = ShellScanState::new();
    let mut index = 0;
    while index < chars.len() {
        let (quote, _, in_backtick) = state.snapshot();
        let next = state.advance(chars, index);
        let hidden = if quote.is_some() && next == index + 1 {
            index
        } else if chars[index] == '\\' {
            index + 1
        } else {
            chars.len()
        };
        let line_continues = chars[index] == '\\' && chars.get(hidden) == Some(&'\n');
        if !in_backtick
            && !line_continues
            && chars
                .get(hidden)
                .is_some_and(|c| ENDS.contains(c) && *c != '`')
        {
            kept[hidden] = QUOTED_END;
        }
        index = next;
    }
    kept.iter().collect()
}

#[cfg(test)]
mod tests {
    fn redirects(command: &str) -> bool {
        super::redirects_a_group(&command.chars().collect::<Vec<_>>())
    }

    #[test]
    fn a_sourced_file_behind_a_value_that_names_a_program_counts() {
        for command in [
            "TAG=';ls' . ./setup.sh",
            "TAG=$(true)ls . ./setup.sh",
            "TAG=\"$(true) ls\" . ./setup.sh",
            "TAG=\"$(true);ls\" . ./setup.sh",
            "TAG=`true`ls . ./setup.sh",
            "TAG=${x:-;ls y} . ./setup.sh",
        ] {
            assert!(redirects(command), "{command:?}");
        }
    }

    #[test]
    fn a_folder_a_program_reads_does_not() {
        for command in [
            "ls .",
            "N=$(find . -name x | wc -l); echo \"a; b\"; ls .",
            "find . -name x -exec ls {} \\;",
        ] {
            assert!(!redirects(command), "{command:?}");
        }
    }
}

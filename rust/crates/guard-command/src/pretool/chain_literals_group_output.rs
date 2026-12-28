//! Whether something else in a command can carry what a plain `cat` prints to a
//! file or a program: a compound command the shell may redirect as a whole, or
//! a word that can redirect the shell itself.

use super::super::super::listed;
use crate::shell_structure::ShellScanState;

/// Programs that often take the current folder, `.`, as an operand.
const READS_THE_FOLDER: &str =
    " cargo cp du echo find git go grep ls node npm npx python3 rg tree ";

/// Words that may stand before the program a command runs.
const BEFORE_THE_PROGRAM: &str = " ! -- -p builtin command elif if time until while ";

/// The characters that end a command.
const ENDS: [char; 7] = ['\n', ';', '&', '|', '(', ')', '`'];

/// Stands in for a character that would end a command or a word but is quoted
/// or escaped, so it stays inside its word.
const QUOTED_END: char = '\u{1}';

/// Whether the command might send a plain `cat`'s output anywhere but its own:
/// it holds a word that opens a compound command, or one that can redirect the
/// shell, or it runs a name only the shell can expand. Quotes and backslashes
/// are dropped first and redirections end a word, so `'exec'>run.sh` reads as
/// `exec`. A `.` is the folder, not the shell's own command, only behind a
/// program listed above.
///
/// The command is read twice, and either reading is enough. The first takes
/// every separator at face value, so it sees code inside a quoted argument, as
/// in `trap '. ./setup.sh' DEBUG`. The second keeps quoted ones inside their
/// word, so it sees that `TAG=';ls' . ./setup.sh` runs `.`, not `ls`, and it
/// needs each program spelled out. Where the scan may misjudge the quotes, the
/// first reading needs that too.
pub(super) fn redirects_a_group(chars: &[char]) -> bool {
    let chars = without_comments(chars);
    let text: String = chars.iter().collect();
    let legible = quotes_are_legible(&text);
    let kept = quoted_ends_kept(&chars);
    [(text, !legible), (kept, true)]
        .iter()
        .any(|(text, spelled_out)| {
            let bare = text.replace("\\\n", "").replace(['\'', '"', '\\'], "");
            reads_as_redirected(&bare, legible, *spelled_out)
        })
}

fn reads_as_redirected(text: &str, legible: bool, spelled_out: bool) -> bool {
    let opens = |word: &str| {
        matches!(
            word,
            "{" | "do" | "then" | "else" | "case" | "coproc" | "exec" | "eval" | "source" | "trap"
        )
    };
    // What precedes may leave the first word something other than the program:
    // after `>&` or `>|` it is a file, and after a substitution it may be the
    // rest of an assignment.
    let mut after_a_word = false;
    text.split_inclusive(ENDS).any(|part| {
        let command = part.trim_end_matches(ENDS);
        let first = command.split_whitespace().next().unwrap_or_default();
        let folder = legible
            && !after_a_word
            && listed(READS_THE_FOLDER, first)
            && !command.replace("{}", "").contains(['{', '}']);
        let continued = after_a_word;
        after_a_word = [">&", "<&", ">|", ")", "`"]
            .iter()
            .any(|end| part.ends_with(end));
        let mut words = command
            .split(|c: char| c.is_whitespace() || matches!(c, '<' | '>'))
            .filter(|word| !word.is_empty());
        words.any(|word| opens(word) || (word == "." && !folder))
            || runs_an_unclear_name(command, continued, spelled_out)
    })
}

/// Whether the shell may expand the name of the program `command` runs, as in
/// `$x >run.sh`, `command ${x#=}`, `>run.sh $x`, `ex{e,}c` or `e[x]ec`. With
/// `spelled_out`, any name that is not plainly a program's counts.
/// `after_a_word` says the first word may still belong to what precedes.
fn runs_an_unclear_name(command: &str, after_a_word: bool, spelled_out: bool) -> bool {
    let unclear = |word: &str| {
        if spelled_out {
            !is_a_program_name(word)
        } else {
            word.contains('$')
        }
    };
    let mut skips_next = after_a_word;
    for piece in command.split_inclusive(|c: char| c.is_whitespace() || matches!(c, '<' | '>')) {
        let redirects = piece.ends_with(['<', '>']);
        let word = piece.trim_end_matches(|c: char| c.is_whitespace() || matches!(c, '<' | '>'));
        if word.is_empty() {
            skips_next |= redirects;
            continue;
        }
        let names_a_file = std::mem::replace(&mut skips_next, redirects);
        let descriptor = redirects && word.bytes().all(|b| b.is_ascii_digit());
        let precedes = descriptor || assigns(word) || listed(BEFORE_THE_PROGRAM, word);
        if !precedes && unclear(word) && (after_a_word || !names_a_file) {
            return true;
        }
        if !names_a_file && !precedes {
            return false;
        }
    }
    false
}

/// Whether `word` names a program with no character the shell expands.
fn is_a_program_name(word: &str) -> bool {
    matches!(word, "[" | "[[" | ":")
        || word
            .strip_prefix("~/")
            .unwrap_or(word)
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+' | '@' | '/'))
}

/// Whether `word` is `NAME=…` or `NAME+=…`, which runs nothing.
fn assigns(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        let name = name.strip_suffix('+').unwrap_or(name);
        !name.is_empty() && name.chars().all(|c| c == '_' || c.is_ascii_alphanumeric())
    })
}

/// The command with each comment blanked, so a quote or a word in one is not
/// read as code. Nothing is blanked where `#` may be part of an expansion or a
/// subscript, or where the scan does not follow the quotes.
fn without_comments(chars: &[char]) -> Vec<char> {
    let mut kept = chars.to_vec();
    let text: String = chars.iter().collect();
    if ["$'", "${", "((", "[", "`"]
        .iter()
        .any(|odd| text.contains(odd))
    {
        return kept;
    }
    let mut state = ShellScanState::new();
    let mut index = 0;
    let mut starts_a_word = true;
    while index < chars.len() {
        let c = chars[index];
        if c == '#' && starts_a_word && state.snapshot().0.is_none() {
            while index < chars.len() && chars[index] != '\n' {
                kept[index] = ' ';
                index += 1;
            }
            continue;
        }
        index = state.advance(chars, index);
        starts_a_word = c.is_whitespace() || matches!(c, ';' | '&' | '|' | '(');
    }
    kept
}

/// Whether the shared scan follows this command's quotes. It reads `$'…'` as
/// `'…'` and does not know comments, where a quote is only a letter; a comment
/// still here is one `without_comments` left alone.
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

/// The command with each quoted or escaped separator replaced. The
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
            && chars.get(hidden).is_some_and(|&c| {
                c != '`' && (ENDS.contains(&c) || c.is_whitespace() || matches!(c, '<' | '>'))
            })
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
            "ls # don't\nTAG=';ls' . ./setup.sh",
            "echo a\\ #; . ./setup.sh",
            "echo a#; . ./setup.sh",
            "echo $(true)#; . ./setup.sh",
            "echo ${x:- # }; . ./setup.sh",
            "a[1 # ]=2; . ./setup.sh",
        ] {
            assert!(redirects(command), "{command:?}");
        }
    }

    #[test]
    fn a_program_only_the_shell_can_name_counts() {
        for command in [
            "$x >run.sh",
            "${x#=} >run.sh",
            "a=1 b+=2 ${x#=} >run.sh",
            "command $x >run.sh",
            "command -p -- $x >run.sh",
            "! builtin $x >run.sh",
            "if $x >run.sh; then",
            ">run.sh $x",
            "2> run.sh $x",
            ">command $x",
            ">a=b $x",
            ">&2 $x",
            "ex{e,}c >run.sh",
            "e[x]ec >run.sh",
            "e?ec >run.sh",
            "@(exec) >run.sh",
            ">\"file with spaces\" $x >run.sh",
            ">file\\ with\\ spaces $x >run.sh",
            "A=\"a b\" $x >run.sh",
            "a[0]=v $x >run.sh",
            "a[b=c]=v $x >run.sh",
            "HOME=exec; ~ >run.sh",
            "trap '$x >run.sh' DEBUG",
        ] {
            assert!(redirects(command), "{command:?}");
        }
    }

    #[test]
    fn a_folder_a_program_reads_does_not() {
        for command in [
            "ls .",
            "# \"note\"\nls .",
            "ls . # don't do; exec it",
            "a=$x b+=$x ls src 2>&1",
            "echo \"$x\" > \"$y\"",
            "echo \"a; [b] c\" 'd\n*e'",
            "[ -n \"$x\" ] && ~/bin/tool ./a[0] {b,c}",
            "A=\"a b\" ./run.sh >\"file with $x\"",
            "echo '#' a # \"b\"\nls .",
            "N=$(find . -name x | wc -l); echo \"a; b\"; ls .",
            "find . -name x -exec ls {} \\;",
        ] {
            assert!(!redirects(command), "{command:?}");
        }
    }
}

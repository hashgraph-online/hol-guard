//! What must hold for a name's value to stand where the name stood.
use super::names_variable;
use regex::Regex;
use std::sync::OnceLock;

/// A character that means itself everywhere outside single quotes.
pub(super) fn plain(character: char) -> bool {
    character.is_ascii_alphanumeric() || "/._,@+:-".contains(character)
}

/// Whether the text sets `name` once and otherwise only reads it, as `$name`
/// or `${name}`. A word that merely spells the name may be a `read`, an
/// `unset` or arithmetic; zsh reads `$name:h` and `$name[1]` as something
/// other than the value.
pub(super) fn only_read(text: &str, name: &str) -> bool {
    let word = |character: char| character.is_ascii_alphanumeric() || character == '_';
    let mut set = 0;
    for (at, _) in text.match_indices(name) {
        let (before, after) = (&text[..at], &text[at + name.len()..]);
        if before.ends_with(word) || after.starts_with(word) {
            continue;
        }
        if before.ends_with("${") {
            if !after.starts_with('}') {
                return false;
            }
        } else if before.ends_with('$') {
            if before.ends_with("$$") || after.starts_with([':', '[']) {
                return false;
            }
        } else if after.starts_with('=') && !before.ends_with(['-', '/', '.']) {
            set += 1;
        } else if !before.ends_with(['-', '/', '.', '@']) {
            return false;
        }
    }
    set == 1 && !mentions_joined(text, name)
}

/// Whether `name` stands bare once quotes and joined lines are gone, as in
/// `read DI"R"`, where the text itself does not spell it.
fn mentions_joined(text: &str, name: &str) -> bool {
    if !text.contains(['\'', '"', '\\']) {
        return false;
    }
    let joined = text.replace("\\\n", "").replace(['\'', '"', '\\'], "");
    let word = |character: char| character.is_ascii_alphanumeric() || character == '_';
    joined.match_indices(name).any(|(at, _)| {
        let (before, after) = (&joined[..at], &joined[at + name.len()..]);
        !(before.ends_with(word)
            || after.starts_with(word)
            || after.starts_with('=')
            || before.ends_with(['$', '-', '/', '.', '@'])
            || before.ends_with("${"))
    })
}

/// Whether a leading `~/` still means the home folder the caller knows.
pub(super) fn home_is_unchanged(text: &str) -> bool {
    !names_variable(text, |name| name == "HOME")
}

/// Whether the text changes how an unquoted value is split into words. The
/// setting in front of `read` lasts for that `read` alone.
pub(super) fn changes_splitting(text: &str) -> bool {
    static FOR_READ: OnceLock<Regex> = OnceLock::new();
    let for_read =
        FOR_READ.get_or_init(|| Regex::new(r"\bIFS=\S*[ \t]+read\s").expect("static regex"));
    let joined = text.replace(['\'', '"', '\\'], "");
    names_variable(&for_read.replace_all(&joined, "read "), |name| {
        name == "IFS"
    })
}

/// Whether an unquoted `value` means in the text what the name it replaces
/// meant. The shell looks for braces, `~`, settings and numbered redirects
/// before it fills names in, so a value that completes one changes it. Braces
/// also reach the name itself: `$D{cho,x}` reads `$Dcho` and `$Dx`, and
/// `{$D,x}cho` reads `$Dcho`.
pub(super) fn reads_as_written(text: &str, before: &str, value: &str, after: &str) -> bool {
    let in_braces = (value.contains(',')
        || value.contains("..")
        || before.ends_with("..")
        || after.starts_with("..")
        || after.starts_with(['{', ',', '}']))
        && opens_a_brace(text);
    let number = value.bytes().all(|byte| byte.is_ascii_digit()) && after.starts_with(['<', '>']);
    !(in_braces || number || before.ends_with('~') || after.starts_with(['=', '+']))
}

/// Whether any `{` could start a brace expansion: `${` and `{ ` do not.
fn opens_a_brace(text: &str) -> bool {
    text.match_indices('{').any(|(at, _)| {
        !text[..at].ends_with('$') && !text[at + 1..].starts_with(char::is_whitespace)
    })
}

/// Whether a word holds `?`, `*` or `[` outside quotes, so files give it.
pub(super) fn spells_files(word: &str) -> bool {
    let (mut quote, mut escaped) = (None, false);
    word.chars().any(|character| match (quote, character) {
        _ if std::mem::take(&mut escaped) => false,
        (None | Some('"'), '\\') => {
            escaped = true;
            false
        }
        (None, '\'' | '"') => {
            quote = Some(character);
            false
        }
        (Some(open), _) => {
            if open == character {
                quote = None;
            }
            false
        }
        (None, _) => matches!(character, '?' | '*' | '['),
    })
}

/// Whether a line of an unquoted heredoc body, which the shell expands before
/// the program reads it, can set no name: it reads names as `$name` or
/// `${name}`, or runs commands, whose settings stay in a shell of their own.
/// `${name:=value}`, `$((name=1))` and zsh's `$other[name=1]` set one. A line
/// that ends in a backslash takes in the next, the delimiter included.
pub(super) fn only_reads_names(line: &str) -> bool {
    let name = |character: char| character.is_ascii_alphanumeric() || character == '_';
    let mut left = line;
    while let Some(at) = left.find(['\\', '$']) {
        let after = &left[at + 1..];
        if left[at..].starts_with('\\') {
            let Some(escaped) = after.chars().next() else {
                return false;
            };
            left = &after[escaped.len_utf8()..];
            continue;
        }
        let (braced, inside) = match after.strip_prefix('{') {
            Some(inside) => (true, inside),
            None => (false, after),
        };
        let read = inside.trim_start_matches(name);
        let rest = match read.strip_prefix('}') {
            Some(rest) if braced && read.len() < inside.len() => rest,
            _ if braced => return false,
            _ if read.len() < inside.len() => read,
            // `$?`, `$#`, `$@` and the like read a value the shell keeps.
            _ if read.starts_with(['?', '#', '@', '*', '!', '$', '-']) => {
                let rest = &read[1..];
                if rest.starts_with(name) {
                    return false;
                }
                rest
            }
            _ if read.is_empty()
                || read.starts_with([' ', '\t', '"', '\'', '.', ',', '/', ')']) =>
            {
                read
            }
            _ if read.starts_with('(') && !read.starts_with("((") => read,
            _ => return false,
        };
        if rest.starts_with('[') {
            return false;
        }
        left = rest;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::only_reads_names;

    #[test]
    fn a_heredoc_line_may_read_names_and_run_commands() {
        for line in [
            "plain text",
            "cost: $5.00, $ 5 and $",
            "at $DIR/a and ${DIR}/b",
            "$(date) and `date`",
            "\\${D:=x} and \\\\",
            "status $? of $# in $$",
            "a[1] and {b}",
        ] {
            assert!(only_reads_names(line), "{line}");
        }
    }

    #[test]
    fn a_heredoc_line_that_may_set_a_name_is_refused() {
        for line in [
            "${D:=x}",
            "${(P)N::=x}",
            "${!N:=x}",
            "$((D=6))",
            "$[D=6]",
            "$a[D=6]",
            "${a}[D=6]",
            "$1[D=6]",
            "$*[D=6]",
            "$#a[D=6]",
            "$=a[D=6]",
            "$+a[D=6]",
            "\\\\${D:=x}",
            "$(printf ${D:=x})",
            "ends in \\",
        ] {
            assert!(!only_reads_names(line), "{line}");
        }
    }
}

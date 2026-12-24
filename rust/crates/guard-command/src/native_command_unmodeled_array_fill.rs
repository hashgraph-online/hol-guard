//! An array filled from one lookup.
//!
//! `files=($(git diff --name-only))` runs what `files=$(git diff --name-only)`
//! runs and keeps the output under the same name; only the splitting into
//! elements differs. The substitution reader knows no parenthesis it did not
//! open, so the array blocked outright with no approval left to give, while
//! the plain assignment was reviewed.

/// Words a command may follow directly.
const OPENING_WORDS: &[&str] = &["do", "then", "else"];

/// The text with each `NAME=($(…))` and `NAME+=($(…))` written `NAME=$(…)`.
///
/// Text whose quoting this walk cannot follow is returned as it came, and so
/// is a name with `path` in it: zsh ties the arrays `path` and `fpath` to the
/// places programs and functions are loaded from.
pub(super) fn with_plain_array_fills(text: &str) -> String {
    if !text.contains("=($(") || text.contains('`') || text.contains("<<") {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    let (mut single, mut double, mut escaped) = (false, false, false);
    let mut index = 0;
    while let Some(character) = text[index..].chars().next() {
        if std::mem::take(&mut escaped) {
            // The character stands for itself.
        } else if single {
            single = character != '\'';
        } else {
            match character {
                '\\' => escaped = true,
                '\'' if !double => single = true,
                '"' => double = !double,
                '#' if !double && opens_a_comment(&text[..index]) => return text.to_owned(),
                '=' if !double => {
                    if let Some((lookup, end)) = filled(text, index) {
                        if out.ends_with('+') {
                            out.pop();
                        }
                        out.push('=');
                        out.push_str(lookup);
                        index = end;
                        continue;
                    }
                }
                _ => {}
            }
        }
        out.push(character);
        index += character.len_utf8();
    }
    out
}

/// The lookup that fills the array whose assignment has its `=` at `at`, and
/// where the text goes on behind the closing parenthesis.
fn filled(text: &str, at: usize) -> Option<(&str, usize)> {
    let before = text[..at].strip_suffix('+').unwrap_or(&text[..at]);
    let start = before
        .trim_end_matches(|c: char| c.is_ascii_alphanumeric() || c == '_')
        .len();
    let name = &before[start..];
    if name.is_empty()
        || name.starts_with(|c: char| c.is_ascii_digit())
        || name.to_ascii_lowercase().contains("path")
        || !starts_a_command(&before[..start])
    {
        return None;
    }
    let open = at + 2;
    let body = text[at..].strip_prefix("=($(")?;
    let close = open + 2 + lookup_end(body)?;
    let rest = text[close + 1..].strip_prefix(')')?;
    rest.chars()
        .next()
        .is_none_or(|c| c.is_whitespace() || ";&|)".contains(c))
        .then_some((&text[open..=close], close + 2))
}

/// Whether a `#` behind `before` starts a comment, whose quotes open nothing.
/// In `${#files[@]}` and `a#b` it is part of a word.
fn opens_a_comment(before: &str) -> bool {
    before
        .chars()
        .next_back()
        .is_none_or(|c| c.is_whitespace() || ";&|()".contains(c))
}

/// Whether what follows `before` stands where the shell reads a command.
fn starts_a_command(before: &str) -> bool {
    let trimmed = before.trim_end_matches([' ', '\t']);
    if trimmed.is_empty() || trimmed.ends_with([';', '&', '|', '\n', '(', '{']) {
        return true;
    }
    trimmed.len() < before.len()
        && trimmed
            .rsplit(|c: char| c.is_whitespace() || ";&|(){}".contains(c))
            .next()
            .is_some_and(|word| OPENING_WORDS.contains(&word))
}

/// Where the lookup whose text starts `body` closes. A lookup inside it opens
/// quoting of its own, and a `case` holds a `)` that closes nothing, so
/// neither is followed.
fn lookup_end(body: &str) -> Option<usize> {
    let (mut single, mut double, mut escaped) = (false, false, false);
    let mut depth = 0usize;
    for (at, character) in body.char_indices() {
        if std::mem::take(&mut escaped) {
            continue;
        }
        match character {
            '\'' if !double => single = !single,
            _ if single => {}
            '\\' => escaped = true,
            '"' => double = !double,
            '#' if !double && opens_a_comment(&body[..at]) => return None,
            '$' if body[at + 1..].starts_with(['(', '\'']) => return None,
            '(' if !double => depth += 1,
            ')' if !double && depth > 0 => depth -= 1,
            ')' if !double => {
                return (!body[..at]
                    .split(|c: char| !c.is_ascii_alphanumeric())
                    .any(|word| word == "case"))
                .then_some(at)
            }
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::super::tests::{controls, decision, github};
    use super::with_plain_array_fills as plain;

    const FAILED: &str = "native_command_extension_evaluation_failed";

    #[test]
    fn an_array_filled_from_a_lookup_reads_as_the_plain_assignment() {
        for (text, expected) in [
            ("F=($(ls src)); ls", "F=$(ls src); ls"),
            ("a; F+=($(rg -l 'a)b' src))", "a; F=$(rg -l 'a)b' src)"),
            (
                "F=($(ls)); printf %s café=value '#'",
                "F=$(ls); printf %s café=value '#'",
            ),
            (
                "if a; then F=($(ls \")\")); fi",
                "if a; then F=$(ls \")\"); fi",
            ),
        ] {
            assert_eq!(plain(text), expected, "{text}");
        }
        for text in [
            "path=($(cat dirs)); ls",
            "echo 'F=($(ls))'",
            "echo \"F=($(ls))\"",
            "echo F=($(ls))",
            "F=($(ls) a); ls",
            "F=($(ls $(cat a))); ls",
            "F=($(ls))x; ls",
            "ls # it's\nF=($(ls))",
            "F=($(ls # it's)\n))",
            "é=($(ls))",
        ] {
            assert_eq!(plain(text), text);
        }
    }

    #[test]
    fn an_array_filled_from_a_lookup_is_reviewed() {
        let controls = controls(github("enabled", None), false);
        for command in [
            "F=($(rg -l foo src)); ls",
            "F=($(ls src)); echo ${#F[@]}",
            "F=($(git ls-files docs | head -3)); wc -l \"${F[@]}\"",
            "files=($(git diff --name-only)); for f in \"${files[@]}\"; do wc -l \"$f\"; done",
        ] {
            assert_eq!(decision(&controls, command).0, "review", "{command}");
        }
    }

    #[test]
    fn a_marker_search_beside_a_lookup_is_no_heredoc() {
        let controls = controls(github("enabled", None), false);
        for command in [
            "n=$(grep -c '<<<<<<<' README.md); ./rig $n",
            "for f in $(git diff --name-only); do grep -c '<<<<<<<' $f; done",
        ] {
            assert_eq!(decision(&controls, command).0, "review", "{command}");
        }
        for command in [
            "n=$(cat <<<<<<<README.md; id); $n",
            "n=$(grep -c '<<<<<<<' a); bash $n",
        ] {
            assert_eq!(decision(&controls, command).0, "block", "{command}");
        }
    }

    #[test]
    fn what_an_array_runs_keeps_its_answer() {
        let controls = controls(github("enabled", None), false);
        for (command, reason) in [
            ("F=($(cat cmd)); \"${F[@]}\"", FAILED),
            ("F=($(cat cmd)); ${F[0]} -rf x", FAILED),
            ("F=($(cat cmd)); bash ${F[0]}", FAILED),
            ("PATH=($(cat cmd)); ls", FAILED),
            ("F=($(rm -rf /)); ls", "native_destructive_command"),
        ] {
            let (action, given) = decision(&controls, command);
            assert_eq!((&*action, &*given), ("block", reason), "{command}");
        }
        let off = super::super::tests::controls(github("disabled", None), false);
        assert_eq!(decision(&off, "F=($(gh pr list)); ls").0, "block");
    }
}

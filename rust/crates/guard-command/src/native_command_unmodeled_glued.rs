//! `for f in a b; do g=src/$f.ts; wc -l $g; done`: a value put together from
//! literal text and variables the same text sets.

/// Whether `value`, an assignment's right side with its outer quotes gone, is
/// ordinary path or word characters around at least one plain `$NAME` or
/// `${NAME}`, each of which `bound` accepts.
///
/// The text holds every part of such a value, so it shows as much as the copy
/// `g=$f` does. That copy reached review while `g=src/$f` blocked with no
/// approval left to give. An operator, a substitution, arithmetic, a glob, a
/// `~`, a quote or a backslash inside the value keeps the refusal, and so does
/// a name the text never sets.
pub(super) fn spells_a_value(value: &str, bound: impl Fn(&str) -> bool) -> bool {
    let name_length = |text: &str| {
        text.find(|character: char| !(character.is_ascii_alphanumeric() || character == '_'))
            .unwrap_or(text.len())
    };
    let literal = |text: &str| {
        text.chars().all(|character| {
            character.is_ascii_alphanumeric()
                || matches!(
                    character,
                    '_' | '.' | '/' | '-' | ':' | ',' | '+' | '@' | '%'
                )
        })
    };
    let mut parts = value.split('$');
    let mut expansions = 0usize;
    parts.next().is_some_and(literal)
        && parts.all(|part| {
            expansions += 1;
            let (name, after) = match part.strip_prefix('{') {
                Some(braced) => match braced.split_once('}') {
                    Some(split) => split,
                    None => return false,
                },
                None => part.split_at(name_length(part)),
            };
            !name.is_empty()
                && !name.starts_with(|character: char| character.is_ascii_digit())
                && name_length(name) == name.len()
                && bound(name)
                && literal(after)
        })
        && expansions > 0
}

/// Whether the expansion at byte `at` of `text` sits in the value of an
/// assignment that opens its statement, `do g=src/${f}.ts;`, and that value is
/// one [`spells_a_value`] could read. A `NAME=` further along, as in
/// `env g=${f}er tool`, is an operand and does not count.
pub(in super::super) fn starts_a_statement_value(text: &str, at: usize) -> bool {
    let splits =
        |character: char| character.is_whitespace() || matches!(character, ';' | '&' | '|');
    // A separator can be a space of more than one byte.
    let start = text[..at]
        .char_indices()
        .rfind(|(_, character)| splits(*character))
        .map_or(0, |(before, character)| before + character.len_utf8());
    let end = text[at..]
        .find(splits)
        .map_or(text.len(), |after| at + after);
    let before = text[..start].trim_end_matches([' ', '\t']);
    let starts = |before: &str| before.is_empty() || before.ends_with([';', '\n']);
    // `do` is a keyword only where a statement starts: `tool do X=…` hands it on.
    let opens = starts(before)
        || ["do", "then", "else"].iter().any(|keyword| {
            before
                .strip_suffix(keyword)
                .is_some_and(|front| starts(front.trim_end_matches([' ', '\t'])))
        });
    let word = &text[start..end];
    opens
        && super::super::is_assignment(word)
        && word
            .split_once('=')
            .is_some_and(|(_, value)| spells_a_value(value, |_| true))
}

/// Follows the compound commands `words` opens and closes, innermost last.
pub(super) fn track_openers<'text>(open: &mut Vec<&'text str>, words: &[&'text str]) {
    for word in words {
        if super::OPENERS.contains(word) {
            open.push(word);
        } else if super::CLOSERS.contains(word) {
            open.pop();
        } else if !super::BINDING_KEYWORDS.contains(word) {
            break;
        }
    }
}

/// Whether `body`, the piece `words` past its leading keywords, holds only
/// assignments and stands directly in a loop, where every pass runs it before
/// the statements after it. A branch of an `if` or a `case` may be skipped, so
/// what it sets is not certain to be there.
pub(super) fn runs_every_pass(open: &[&str], words: &[&str], body: &[&str]) -> bool {
    matches!(open.last(), Some(&("for" | "while" | "until" | "select")))
        && !body.is_empty()
        && body.iter().all(|word| super::super::is_assignment(word))
        && match words.len() - body.len() {
            0 => true,
            1 => words[0] == "do",
            _ => false,
        }
}

#[cfg(test)]
#[path = "native_command_unmodeled_glued_tests.rs"]
mod tests;

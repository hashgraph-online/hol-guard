//! The header of a `for` loop read only as a count of passes.
//!
//! `for i in $(seq 1 60); do s=$(gh run view 7 --json status -q .status);
//! [ "$s" = completed ] && break; sleep 60; done` is the bounded form of the
//! `while true` poll: the words only say how many passes the loop may take.
//! The unroller refuses it, because a pass that binds a name and may leave
//! with `break` is not a list it can write out once per word. The poll reader
//! takes such a body when it never reads the loop name, and this header is
//! what hands the body over.

/// The loop name and the text after `do` of `for NAME in WORD...; do`, with the header words
/// read exactly as the unroller reads them: literal words, brace sequences
/// and a whole `$(seq ...)`. Any other header keeps its review.
///
/// The flag says the loop takes at least one pass. A header of plain words
/// always does: a sequence has already been read out into its numbers, and
/// one that counts nothing adds none. A pattern may match nothing, so a
/// header holding one, or a word that only looks like one, does not say so.
pub(in crate::pretool) fn counted_body(command: &str) -> Option<(&str, &str, bool)> {
    let rest = super::keyword(command.trim(), "for")?;
    let (name, rest) = super::next_word(rest)?;
    if !super::valid_identifier(name) || !super::ordinary_loop_name(name) {
        return None;
    }
    let rest = super::keyword(rest, "in")?;
    let (words, _, rest) = super::header_words(rest, None)?;
    if words.is_empty() {
        return None;
    }
    let body = super::keyword(rest.trim_start_matches([' ', '\t', '\n', ';']), "do")?;
    let enters = !words.iter().any(|word| super::pattern_value(word));
    Some((name, body, enters))
}

/// The first header word when every one of them is a plain number, so that a
/// pass which reads the loop name reads a number.
pub(in crate::pretool) fn first_number(command: &str) -> Option<String> {
    let rest = super::keyword(command.trim(), "for")?;
    let (_, rest) = super::next_word(rest)?;
    let (words, _, _) = super::header_words(super::keyword(rest, "in")?, None)?;
    words
        .iter()
        .all(|word| !word.is_empty() && word.bytes().all(|b| b.is_ascii_digit()))
        .then(|| words.first().map(|word| word.to_string()))?
}

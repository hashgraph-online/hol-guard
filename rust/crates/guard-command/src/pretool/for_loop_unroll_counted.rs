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
/// The flag says the loop surely takes a first pass: its header is only
/// literal words and brace sequences, with no substitution that can count
/// nothing and no pattern that can match nothing.
pub(in crate::pretool) fn counted_body(command: &str) -> Option<(&str, &str, bool)> {
    let rest = super::keyword(command.trim(), "for")?;
    let (name, rest) = super::next_word(rest)?;
    if !super::valid_identifier(name) || !super::ordinary_loop_name(name) {
        return None;
    }
    let header = super::keyword(rest, "in")?;
    let (words, _, rest) = super::header_words(header, None)?;
    if words.is_empty() {
        return None;
    }
    let enters =
        !header[..header.len() - rest.len()].contains(['$', '`', '*', '?', '[', '\\', '\'', '"']);
    let body = super::keyword(rest.trim_start_matches([' ', '\t', '\n', ';']), "do")?;
    Some((name, body, enters))
}

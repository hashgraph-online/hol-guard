//! Whether a read-only contained run would execute the command Guard judged.
//!
//! Guard judges some constructs through a rewrite: a `for` loop is its
//! unrolled list. When that rewrite leaves one inline program, the model
//! names a single read-only run. The read-only sink, though, plans the text
//! it is handed, and plans only one plain program, so a loop around that
//! program failed there before anything ran. A trailing `{ ...; }` group or
//! `( ... )` subshell is different: the runtime hands the sink the list
//! inside it, with any activation projected and home paths resolved
//! (`generic::contained_target`). The model may keep the spelling of any of
//! those steps, `~/dir` included, so the caller passes the submitted text and
//! every step. Those reasons therefore apply only while one of those texts
//! parses to the command list the model describes, or is that list sent to
//! the background with a trailing `&`, which the sink runs in its own process
//! group. A loop's text is none of them.

use crate::{parse_command, CanonicalCommandV1, CommandModelRequestV1};

/// Whether one of `candidates` (the submitted text, then each step of its
/// sink projection), parsed on its own, is the command list `model` judged.
/// A call with no command text keeps the model's reading.
pub(crate) fn runs_as_judged(model: &CanonicalCommandV1, candidates: Option<&[String]>) -> bool {
    let Some(candidates) = candidates else {
        return true;
    };
    let parses_as_model = |text: &str| {
        parse_command(&CommandModelRequestV1 {
            command: text.to_owned(),
            dialect: model.dialect.clone(),
            transport: model.transport.clone(),
            extraction_provenance: model.extraction_provenance.clone(),
        })
        .is_ok_and(|parsed| parsed.normalized_text == model.normalized_text)
    };
    candidates
        .iter()
        .any(|text| parses_as_model(text) || backgrounded(text).is_some_and(parses_as_model))
}

/// The list a trailing `&` sends to the background, when the text ends in a
/// lone `&` rather than `&&`.
fn backgrounded(text: &str) -> Option<&str> {
    let list = text.trim_end().strip_suffix('&')?.trim_end();
    (!list.ends_with('&')).then_some(list)
}

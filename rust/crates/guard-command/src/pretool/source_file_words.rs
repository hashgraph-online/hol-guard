//! Source files whose names carry a credential word.
//!
//! `literal_secrets.rs`, `password_reset.py` and `api-key-form.tsx` are code
//! named for what the code does. The word screen reads each such word on its
//! own as code: [`super::credential_keyword_text`] passes a plain source-file
//! path. The whole-command screen reads the command's text instead, where the
//! same name still holds the word. A read the exact-safe proof settles never
//! meets that screen, but one it leaves to containment does: the same `wc -l`
//! after a `cd`, `ls -l` or `stat` over the file, a `git log` limited to it.
//! Each asked for review over a file name.
//!
//! Two screens set such a name aside before they read the rest: the command
//! authority's word screen, and the action screen that clears a call naming
//! only committed documents. Both then run the tracked-document proof over
//! what is left.
//!
//! Only the file's own name is set aside, and only when it is a plain
//! source-file path. A credential word in a directory on the way
//! (`secrets/config.py`, or `cd secrets` before `cat config.py`) stays in
//! view, as do a credential location such as `.env`, `~/.ssh` or `id_rsa`, a
//! glob, a name that is not source code (`password.txt`), and every other
//! word of the command.
use std::path::Path;

/// `text` with one standalone occurrence of each word of `words` that is a
/// source file named for a credential left out.
pub(super) fn without_source_file_names(text: String, words: &[&String]) -> String {
    let mut rest = text;
    for word in words.iter().filter(|word| source_file_name(word)) {
        if let Some(at) = super::search_scope_tracked::names::standalone(&rest, word) {
            rest.replace_range(at..at + word.len(), " ");
        }
    }
    rest
}

/// Whether `word` is a plain source-file path whose credential word sits in
/// the file's own name and nowhere on the way to it.
pub(in crate::pretool) fn source_file_name(word: &str) -> bool {
    if !super::plain_source_code_path(word) || super::sensitive_location_text(word) {
        return false;
    }
    let lowered = super::normalized_haystack(word);
    let (parent, name) = lowered.rsplit_once('/').unwrap_or(("", &lowered));
    super::holds_credential_keyword(name)
        && !super::holds_credential_keyword(parent)
        && guard_secure_fs::sensitive_path_family(Path::new(word)).is_none()
        && !guard_secure_fs::credential_directory_path(Path::new(parent))
}

#[cfg(test)]
#[path = "source_file_words_tests.rs"]
mod tests;

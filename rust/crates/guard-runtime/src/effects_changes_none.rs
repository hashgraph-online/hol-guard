//! The session effect summary's file changes where no undo journal exists:
//! the journal is kept only on Unix, so there is nothing to count here.

use std::collections::BTreeMap;
use std::path::Path;

use serde_json::Value;

/// No journal, so no session changed anything the summary can count.
pub(crate) fn by_session(_home: &Path) -> BTreeMap<String, Value> {
    BTreeMap::new()
}

/// No journal digest names a session here.
pub(crate) fn digest(_session: &str) -> String {
    String::new()
}

/// No journal, so a broker session's records name none.
pub(crate) fn journal(_session: &str) -> Option<String> {
    None
}

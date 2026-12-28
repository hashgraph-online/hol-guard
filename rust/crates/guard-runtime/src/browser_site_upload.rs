//! State `act-site-upload`: what Guard found in the files of an upload.
//!
//! A person may allow uploads to one site for good. That answer covers ordinary workspace files
//! only, so Guard reads every file at each call and files the result in the intent. Any other
//! upload, and one whose workspace is not known, has no mark and asks as before.

use std::path::Path;

use guard_command::browser_upload_ordinary::uploads_ordinary_files;
use serde_json::{Map, Value};

use crate::browser_delegated_task::uploads;

/// The intent field that says what Guard found.
pub(crate) const UPLOAD_FILES: &str = "upload_files";
const ORDINARY: &str = "ordinary";

/// Files in `intent` that every file of this upload is an ordinary workspace file.
pub(crate) fn mark(intent: &mut Value, arguments: &Map<String, Value>, workspace: Option<&Path>) {
    let Value::Object(fields) = intent else {
        return;
    };
    fields.remove(UPLOAD_FILES);
    if !uploads(fields) {
        return;
    }
    let home = crate::vault_path_browse::user_home_dir();
    if uploads_ordinary_files(
        arguments,
        workspace,
        home.as_deref(),
        guard_browser_relay::is_whole_picture,
    ) {
        fields.insert(UPLOAD_FILES.to_owned(), Value::from(ORDINARY));
    }
}

/// Whether [`mark`] found only ordinary files.
pub(crate) fn files_are_ordinary(intent: &Map<String, Value>) -> bool {
    intent.get(UPLOAD_FILES).and_then(Value::as_str) == Some(ORDINARY)
}

#[cfg(test)]
#[path = "browser_site_upload_tests.rs"]
mod tests;

//! Whether a downloaded file is only a document, a picture or plain data.
//!
//! Such a file may be handed over without a card (`relay-document-download`). The proof is a
//! closed list: the name says one of these kinds, the content is exactly that kind, and nothing in
//! it can run, load or carry something else. A file that cannot be read to its end, is too large
//! or has a name another tool acts on is not plain, and the download is decided as before.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use crate::plain_office;
use crate::plain_pdf;
use crate::plain_picture;

/// The largest file read for this proof.
pub(crate) const MAX_BYTES: u64 = 20 * 1024 * 1024;

/// Names that tools read as instructions or settings, whatever wrote the file.
const ACTED_ON: &[&str] = &[
    "agents.md",
    "claude.md",
    "gemini.md",
    "skill.md",
    "copilot-instructions.md",
    "cmakelists.txt",
    "requirements.txt",
    "constraints.txt",
    "robots.txt",
    "package.json",
    "package-lock.json",
    "composer.json",
    "deno.json",
    "tsconfig.json",
    "jsconfig.json",
    "launch.json",
    "tasks.json",
    "settings.json",
    "mcp.json",
    "hooks.json",
    "plugin.json",
    "manifest.json",
    "devcontainer.json",
];

/// Whether the held file at `path` is plain and carries the system's mark. The bytes are the ones
/// that are handed over: nothing writes to a held file after the browser completed it.
pub(crate) fn held(path: &Path, name: &str, size: u64) -> io::Result<bool> {
    if size > MAX_BYTES || extension(name).is_none() || !crate::download_mark::marked(path)? {
        return Ok(false);
    }
    let mut content = Vec::new();
    File::open(path)?
        .take(MAX_BYTES + 1)
        .read_to_end(&mut content)?;
    Ok(content.len() as u64 == size && is_plain(name, &content))
}

/// Whether `content`, offered under `name`, is a plain document, picture or data file.
pub(crate) fn is_plain(name: &str, content: &[u8]) -> bool {
    if content.is_empty() || content.len() as u64 > MAX_BYTES {
        return false;
    }
    let Some(extension) = extension(name) else {
        return false;
    };
    match extension.as_str() {
        "pdf" => plain_pdf::is_plain(content),
        "docx" => plain_office::is_plain(content, "word/"),
        "xlsx" => plain_office::is_plain(content, "xl/"),
        "pptx" => plain_office::is_plain(content, "ppt/"),
        "png" | "jpg" | "jpeg" | "gif" | "webp" => plain_picture::is_whole(&extension, content),
        "txt" | "md" => text(content).is_some(),
        "csv" => text(content).is_some_and(|text| !has_formula(text)),
        "json" => text(content)
            .is_some_and(|text| serde_json::from_str::<serde_json::Value>(text).is_ok()),
        _ => false,
    }
}

/// The lowercase extension of a name that is shown as it is and that no tool acts on.
fn extension(name: &str) -> Option<String> {
    let shown =
        |letter: char| letter.is_alphanumeric() || letter.is_ascii_punctuation() || letter == ' ';
    let risky = |letter: char| matches!(letter, '/' | '\\' | ':');
    if name.len() > 255 || !name.chars().all(shown) || name.contains(risky) {
        return None;
    }
    let name = name.to_lowercase();
    if name.starts_with(['.', '-', ' ']) || ACTED_ON.contains(&name.as_str()) {
        return None;
    }
    let (_, extension) = name.rsplit_once('.')?;
    Some(extension.to_owned())
}

/// The content as text: UTF-8 with no control letters, so no terminal or editor acts on it.
fn text(content: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(content).ok()?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let plain = |letter: char| matches!(letter, '\t' | '\n' | '\r') || !letter.is_control();
    (text.chars().all(plain) && !text.starts_with("#!")).then_some(text)
}

/// Whether a spreadsheet would read a cell of `text` as a formula. A signed number is not one.
fn has_formula(text: &str) -> bool {
    text.split(['\n', '\r', ',', ';', '\t']).any(|cell| {
        let cell = cell.trim_start_matches([' ', '"', '\'']);
        match cell.chars().next() {
            Some('=' | '@') => true,
            Some('+' | '-') => !is_number(&cell[1..]),
            _ => false,
        }
    })
}

/// Whether what follows a sign is one amount or a phone number.
fn is_number(rest: &str) -> bool {
    let rest = rest.trim_end_matches([' ', '"', '\'']);
    let amount = rest.strip_prefix(['$', '€', '£', '¥']).unwrap_or(rest);
    let phone = |letter: char| letter.is_ascii_digit() || " .-()%".contains(letter);
    amount.chars().all(phone)
        || (amount.starts_with(|letter: char| letter.is_ascii_digit() || letter == '.')
            && amount.parse::<f64>().is_ok())
}

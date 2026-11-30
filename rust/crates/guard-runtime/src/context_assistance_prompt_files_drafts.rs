//! Keeps a draft, backup or old copy of a file behind the file it stands in
//! for, so a note about the Q3 revenue points at `revenue-q3.csv` before
//! `revenue-q3-draft.csv` when both match the request equally.

/// Words in a file name that mark it as an earlier or spare copy of another.
const MARKERS: &[&str] = &[
    "archive",
    "archived",
    "backup",
    "bak",
    "copy",
    "deprecated",
    "draft",
    "obsolete",
    "old",
    "previous",
    "superseded",
    "wip",
];

/// `files` with each marked copy moved to just after its unmarked sibling: a
/// file in the same folder with the same extension whose name is the copy's
/// name without the marker words. A copy with no such sibling keeps its
/// place, and nothing moves when the request itself uses a marker word,
/// since then the copy may be what it is about.
pub(super) fn finals_first(files: Vec<String>, terms: &[String]) -> Vec<String> {
    if terms
        .iter()
        .any(|term| MARKERS.contains(&term.to_lowercase().as_str()))
    {
        return files;
    }
    let finals: Vec<String> = files
        .iter()
        .map(|file| base(file))
        .filter(|(_, marked)| !marked)
        .map(|(key, _)| key)
        .collect();
    let mut out: Vec<String> = Vec::with_capacity(files.len());
    let mut held: Vec<(String, String)> = Vec::new();
    for file in files {
        let (key, marked) = base(&file);
        if !marked {
            out.push(file);
            let (waiting, rest): (Vec<_>, Vec<_>) =
                held.into_iter().partition(|(wanted, _)| *wanted == key);
            held = rest;
            out.extend(waiting.into_iter().map(|(_, copy)| copy));
        } else if finals.contains(&key)
            && !out.iter().any(|kept| base(kept) == (key.clone(), false))
        {
            held.push((key, file));
        } else {
            out.push(file);
        }
    }
    out
}

/// The folder, the name without marker words, and the extension, joined into
/// one key; and whether the name had a marker word.
fn base(path: &str) -> (String, bool) {
    let (folder, name) = path.rsplit_once('/').unwrap_or(("", path));
    let (stem, extension) = name.rsplit_once('.').unwrap_or((name, ""));
    let mut marked = false;
    let words: Vec<String> = stem
        .split(['-', '_', '.', ' '])
        .filter(|word| !word.is_empty())
        .map(str::to_lowercase)
        .filter(|word| {
            let marker = MARKERS.contains(&word.as_str());
            marked |= marker;
            !marker
        })
        .collect();
    (
        format!("{folder}/{}.{}", words.join("-"), extension.to_lowercase()),
        marked,
    )
}

#[cfg(test)]
#[path = "context_assistance_prompt_files_drafts_tests.rs"]
mod tests;

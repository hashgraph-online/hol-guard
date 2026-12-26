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

/// `files` with each marked copy's unmarked sibling moved up into the copy's
/// place, the copy right after it. The sibling is a file in the same folder
/// with the same extension whose name is the copy's name without the marker
/// words, so the pair keeps the better of their two ranks. A copy with no such
/// sibling, or ranked below it already, keeps its place, and so does a copy
/// the request names. Nothing moves when the request itself uses a marker
/// word, since then the copy may be what it is about.
pub(super) fn finals_first(files: Vec<String>, terms: &[String], named: &[String]) -> Vec<String> {
    if terms
        .iter()
        .any(|term| MARKERS.contains(&term.to_lowercase().as_str()))
    {
        return files;
    }
    let keys: Vec<(String, bool)> = files.iter().map(|file| base(file)).collect();
    let mut placed = vec![false; files.len()];
    let mut out: Vec<String> = Vec::with_capacity(files.len());
    for i in 0..files.len() {
        if placed[i] {
            continue;
        }
        let (key, marked) = &keys[i];
        if *marked && !named.contains(&files[i]) {
            let sibling =
                (i + 1..files.len()).find(|&j| !placed[j] && !keys[j].1 && keys[j].0 == *key);
            if let Some(j) = sibling {
                out.push(files[j].clone());
                placed[j] = true;
            }
        }
        out.push(files[i].clone());
        placed[i] = true;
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

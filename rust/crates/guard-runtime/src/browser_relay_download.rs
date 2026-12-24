//! BPN-T062: a held download as the command Guard decides it as.
//!
//! The relay keeps every download of a browser Guard started in a holding folder until it is
//! decided (`guard_browser_relay::downloads`). The decision is a relayed command like any other:
//! the protocol command that lets the browser save files, `Browser.setDownloadBehavior`, on the
//! site the file came from. Its verb is a download, so the call is a transfer, which no temporary
//! grant covers. Its only parameter is the file's kind, so Always allow covers that kind of file
//! from that site, as PRD C5 names the grant, and a program never rides on a document's approval.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use guard_browser_relay::command::{params_digest, CommandFacts};
use guard_browser_relay::downloads::{Download, DOWNLOAD_BEHAVIOR};
use serde_json::{Map, Value};

/// The folders this process's allowed downloads went to, with how many each got. They are kept in
/// memory only: the stored history names no folder (`browser_live/history.rs`).
static SAVED: Mutex<BTreeMap<PathBuf, usize>> = Mutex::new(BTreeMap::new());

/// Counts an allowed download at `path`. One still in the holding folder goes with the browser's
/// profile, so it is not counted as kept.
pub(crate) fn saved(path: &Path) {
    count_in(
        &mut SAVED
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()),
        path,
    );
}

fn count_in(folders: &mut BTreeMap<PathBuf, usize>, path: &Path) {
    let folder = path
        .parent()
        .filter(|folder| !folder.ends_with(crate::mcp_relay_started_browser::HOLDING));
    if let Some(folder) = folder {
        *folders.entry(folder.to_path_buf()).or_default() += 1;
    }
}

/// One line per folder that got a download, for the note at the end of the session.
pub(crate) fn saved_lines() -> Vec<String> {
    lines(
        &SAVED
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()),
    )
}

fn lines(folders: &BTreeMap<PathBuf, usize>) -> Vec<String> {
    folders
        .iter()
        .map(|(folder, count)| {
            let files = if *count == 1 { "file" } else { "files" };
            format!("{count} downloaded {files} in {}", folder.display())
        })
        .collect()
}

/// The command a held download is decided as.
pub(crate) fn download_facts(download: &Download) -> CommandFacts {
    let mut params = Map::new();
    params.insert(
        "kind".to_owned(),
        Value::String(download.kind.label().to_owned()),
    );
    CommandFacts {
        method: DOWNLOAD_BEHAVIOR.to_owned(),
        site: download.site.clone(),
        url_bearing: false,
        destination: None,
        script_hashes: Vec::new(),
        params_digest: params_digest(&params),
        page_site: download.site.clone(),
        input_release: false,
        error_page: false,
        moving: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_end_note_names_each_folder_that_kept_a_file() {
        let mut folders = BTreeMap::new();
        let profile = Path::new("profile").join(crate::mcp_relay_started_browser::HOLDING);
        for path in [
            Path::new("out").join("a.pdf"),
            Path::new("out").join("b.pdf"),
            Path::new("other").join("c.csv"),
            profile.join("held"),
        ] {
            count_in(&mut folders, &path);
        }
        assert_eq!(
            lines(&folders),
            ["1 downloaded file in other", "2 downloaded files in out"]
        );
    }
}

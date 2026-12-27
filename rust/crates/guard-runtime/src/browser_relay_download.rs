//! BPN-T062: a held download as the command Guard decides it as.
//!
//! The relay keeps every download of a browser Guard started in a holding folder until it is
//! decided (`guard_browser_relay::downloads`). The decision is a relayed command like any other:
//! the protocol command that lets the browser save files, `Browser.setDownloadBehavior`, on the
//! site the file came from. Its verb is a download, so the call is a transfer, which no temporary
//! grant covers. Its only parameter is the file's kind, so Always allow covers that kind of file
//! from that site, as PRD C5 names the grant, and a program never rides on a document's approval.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use guard_browser_relay::command::{params_digest, CommandFacts};
use guard_browser_relay::downloads::{Download, DOWNLOAD_BEHAVIOR};
use guard_command::browser_download_ledger::DownloadRecord;
use serde_json::{Map, Value};

use crate::browser_relay_call_cover::{lock, CallLedger};
use crate::browser_site_deny::call_deny_selectors;
use crate::local_store_read::{open_read_only_cached, table_exists, STORE_FILE_NAME};

/// The folders this process's allowed downloads went to, with how many each got. They are kept in
/// memory only: the stored history names no folder (`browser_live/history.rs`).
static SAVED: Mutex<BTreeMap<PathBuf, usize>> = Mutex::new(BTreeMap::new());

/// The holding folders of the browsers this relay started.
static HOLDING: Mutex<BTreeSet<PathBuf>> = Mutex::new(BTreeSet::new());

/// Names a folder whose files go with the browser's profile.
pub(crate) fn holding(folder: &Path) {
    HOLDING
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(folder.to_path_buf());
}

/// Counts an allowed download at `path`. One still in a holding folder goes with the browser's
/// profile, so it is not counted as kept. The ledger of `guard_home` gets a line about the file.
pub(crate) fn saved(guard_home: Option<&Path>, download: &Download, path: &Path) {
    count_in(
        &mut SAVED
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()),
        &HOLDING
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()),
        path,
    );
    let Some(guard_home) = guard_home else {
        return;
    };
    let record = DownloadRecord {
        path: path.to_path_buf(),
        name: download.name.clone(),
        site: download.site.clone(),
        kind: download.kind.label().to_owned(),
        size: download.size,
        by_name: false,
    };
    // The ledger only adds a line to a later shell card; a write that fails leaves the download
    // as it is.
    let _ = guard_command::browser_download_ledger::record(guard_home, &record);
}

fn count_in(folders: &mut BTreeMap<PathBuf, usize>, holding: &BTreeSet<PathBuf>, path: &Path) {
    let folder = path.parent().filter(|folder| !holding.contains(*folder));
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

/// State `relay-document-download`: whether a held file is handed over without a card. It is a
/// plain document, picture or data file of ordinary size, it carries the system's mark, and an
/// allowed click on its own site brought it. Nobody blocked that site.
pub(crate) fn is_quiet(
    download: &Download,
    calls: Option<&CallLedger>,
    guard_home: Option<&Path>,
) -> bool {
    let (Some(site), Some(began), Some(calls)) = (download.site.as_deref(), download.began, calls)
    else {
        return false;
    };
    download.plain
        && !download.mismatch
        && !download.kind.strict()
        && !may_be_blocked(download, guard_home)
        && lock(calls).spend_click(site, began)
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

/// A live saved row that is no allow and names the site, or everything an agent does.
const BLOCK_SQL: &str = "select exists (select 1 from policy_decisions \
     where action <> 'allow' \
       and (expires_at is null or julianday(expires_at) is null \
            or julianday(expires_at) > julianday('now')) \
       and (artifact_id in (?1, ?2) \
            or (artifact_id is null and scope in ('harness', 'global'))))";

/// Whether the person or the team may have blocked the site a held file came from. Such a file
/// goes to the decision, which knows the block. Anything Guard cannot read counts as a block.
pub(crate) fn may_be_blocked(download: &Download, guard_home: Option<&Path>) -> bool {
    let Some((home, name)) = guard_home.and_then(|home| Some((home, home.to_str()?))) else {
        return true;
    };
    let mut intent = Map::new();
    for (key, value) in [
        ("target_origin", download.site.as_deref()),
        ("target_url", Some(download.url.as_str())),
    ] {
        if let Some(value) = value {
            intent.insert(key.to_owned(), Value::String(value.to_owned()));
        }
    }
    crate::browser_team_hook::site_blocked(name, &intent) || block_saved(download, home)
}

fn block_saved(download: &Download, home: &Path) -> bool {
    let connection = match open_read_only_cached(&home.join(STORE_FILE_NAME)) {
        Ok(Some(connection)) => connection,
        Ok(None) => return false,
        Err(_) => return true,
    };
    match table_exists(&connection, "policy_decisions") {
        Ok(true) => {}
        Ok(false) => return false,
        Err(_) => return true,
    }
    let places = [
        call_deny_selectors(download.site.as_deref(), None),
        call_deny_selectors(None, Some(&download.url)),
    ];
    places.iter().any(|sites| {
        // Stands for a missing name, and matches no row.
        let site = |index: usize| sites.get(index).map_or("\n", String::as_str);
        connection
            .query_row(BLOCK_SQL, [site(0), site(1)], |row| row.get(0))
            .unwrap_or(true)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_end_note_names_each_folder_that_kept_a_file() {
        let mut folders = BTreeMap::new();
        let name = crate::mcp_relay_started_browser::HOLDING;
        let profile = Path::new("profile").join(name);
        let holding = BTreeSet::from([profile.clone()]);
        for path in [
            Path::new("out").join("a.pdf"),
            Path::new("out").join("b.pdf"),
            Path::new("other").join("c.csv"),
            profile.join("held"),
            // A folder of the user's own that only shares the name keeps its file.
            Path::new("mine").join(name).join("d.pdf"),
        ] {
            count_in(&mut folders, &holding, &path);
        }
        let mine = Path::new("mine").join(name);
        assert_eq!(
            lines(&folders),
            [
                format!("1 downloaded file in {}", mine.display()),
                "1 downloaded file in other".to_owned(),
                "2 downloaded files in out".to_owned(),
            ]
        );
    }
}

//! BPN-T062: a held download as the command Guard decides it as.
//!
//! The relay keeps every download of a browser Guard started in a holding folder until it is
//! decided (`guard_browser_relay::downloads`). The decision is a relayed command like any other:
//! the protocol command that lets the browser save files, `Browser.setDownloadBehavior`, on the
//! site the file came from. Its verb is a download, so the call is a transfer, which no temporary
//! grant covers. Its only parameter is the file's kind, so Always allow covers that kind of file
//! from that site, as PRD C5 names the grant, and a program never rides on a document's approval.

use guard_browser_relay::command::{params_digest, CommandFacts};
use guard_browser_relay::downloads::{Download, DOWNLOAD_BEHAVIOR};
use serde_json::{Map, Value};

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
    }
}

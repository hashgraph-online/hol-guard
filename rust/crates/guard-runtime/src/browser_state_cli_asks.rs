//! `hol-guard browser asks` (BPN-T082): the browser calls that wait for an answer, each with the
//! headline of its card, its site and its class. The Desktop app reads it for notifications, so a
//! class is `routine` only for the plain steps named here; every other card is `strict`.

use guard_contracts::{
    BrowserCardChoiceV1, BrowserCardProfileLineV1, BrowserCardV1, BrowserVerbV1,
};
use serde_json::{json, Map, Value};

use super::render::rows;
use super::{Daemon, Failure, Session};
use crate::browser_leak_key::HELD_FIELD;
use crate::daemon_cli_reply::show;

const PENDING_PATH: &str = "/v1/requests?status=pending&include_totals=false&limit=200";
/// Pages of the waiting list read at most, far more calls than anyone leaves waiting.
const MAX_PAGES: usize = 50;

impl Session<'_> {
    pub(super) fn asks(&mut self, daemon: &mut dyn Daemon) -> Result<(), Failure> {
        let answer = listed(waiting(daemon)?);
        self.emit(&answer, text)
    }
}

/// The browser calls on every page of the waiting list. Rows of every kind share the pages, so a
/// browser call can wait behind a full page of others.
fn waiting(daemon: &mut dyn Daemon) -> Result<Vec<Value>, Failure> {
    let mut asks = Vec::new();
    let mut path = PENDING_PATH.to_owned();
    for _ in 0..MAX_PAGES {
        let page = daemon.get(&path)?;
        asks.extend(page_asks(&page));
        let Some(cursor) = page.get("next_cursor").and_then(Value::as_str) else {
            break;
        };
        let next = with_cursor(cursor);
        if next == path {
            break;
        }
        path = next;
    }
    Ok(asks)
}

fn with_cursor(cursor: &str) -> String {
    let cursor: String = url::form_urlencoded::byte_serialize(cursor.as_bytes()).collect();
    format!("{PENDING_PATH}&cursor={cursor}")
}

fn page_asks(page: &Map<String, Value>) -> Vec<Value> {
    rows(page.get("items")).iter().filter_map(ask).collect()
}

fn listed(asks: Vec<Value>) -> Map<String, Value> {
    let mut answer = Map::new();
    answer.insert("schema_version".to_owned(), json!(1));
    answer.insert("asks".to_owned(), Value::Array(asks));
    answer
}

/// One waiting browser call. A row without a card this build can read is left out: the approval
/// list still shows it. So is a step Guard held without asking, which must never pop up.
fn ask(row: &Map<String, Value>) -> Option<Value> {
    if row.get(HELD_FIELD) == Some(&Value::Bool(true)) {
        return None;
    }
    let request_id = row.get("request_id")?.as_str()?;
    let created_at = row.get("created_at")?.as_str()?;
    let plain_id = request_id.len() == 32
        && request_id
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
    if !plain_id {
        return None;
    }
    let card: BrowserCardV1 = serde_json::from_value(row.get("browser_card")?.clone()).ok()?;
    Some(json!({
        "request_id": request_id,
        "headline": card.headline,
        "site": card.site.origin,
        "class": if routine(&card) { "routine" } else { "strict" },
        "own_browser": own_browser(card.profile_line),
        "created_at": created_at,
    }))
}

/// A browser Guard could not identify may be the user's own, so it counts as that.
fn own_browser(line: BrowserCardProfileLineV1) -> bool {
    !matches!(
        line,
        BrowserCardProfileLineV1::Dedicated | BrowserCardProfileLineV1::Isolated
    )
}

/// Only a plain step on a known, unsuspicious site, with nothing else to read on the card, may be
/// answered without opening it.
fn routine(card: &BrowserCardV1) -> bool {
    let plain_verb = matches!(
        card.verb,
        BrowserVerbV1::Navigate
            | BrowserVerbV1::Read
            | BrowserVerbV1::Click
            | BrowserVerbV1::Type
            | BrowserVerbV1::Key
            | BrowserVerbV1::Select
            | BrowserVerbV1::Scroll
            | BrowserVerbV1::Screenshot
            | BrowserVerbV1::TabControl
    );
    let plain_site = card.site.origin.is_some()
        && card.site.address_flags.is_empty()
        && card.site.looks_like.is_none()
        && card.site.address_class.is_none()
        && !card.site.left_granted_site
        && !card.site.first_visit_in_task
        && card.site_unseen.is_none();
    let nothing_more = card.step.is_none()
        && !card.detail.input_masked
        && card.detail.files.is_empty()
        && card.detail.facts.is_empty()
        && card.steps.is_empty()
        && card.secret.is_none()
        && card.runs_at.is_none()
        && card.risk_chips.is_empty()
        && card.provider_findings.is_empty()
        && card.more_provider_findings == 0
        && !card.skips_browser_prompt;
    plain_verb
        && plain_site
        && nothing_more
        && card.choices.contains(&BrowserCardChoiceV1::AllowOnce)
}

fn text(answer: &Map<String, Value>) -> String {
    let asks = rows(answer.get("asks"));
    if asks.is_empty() {
        return "No browser call waits for an answer.\n".to_owned();
    }
    asks.iter()
        .map(|ask| {
            let site = match ask.get("site") {
                Some(Value::String(site)) => site.clone(),
                _ => "a page with no known site".to_owned(),
            };
            format!(
                "{}  {}\n  {}\n  {}\n",
                show(ask.get("request_id")),
                show(ask.get("class")),
                show(ask.get("headline")),
                site
            )
        })
        .collect()
}

#[cfg(all(test, unix))]
#[path = "browser_state_cli_asks_tests.rs"]
mod tests;

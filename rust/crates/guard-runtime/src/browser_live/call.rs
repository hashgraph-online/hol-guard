//! The facts of one browser call that the ledger, the cap and the strip record.

use std::path::{Path, PathBuf};
use std::sync::mpsc::{sync_channel, SyncSender};
use std::sync::OnceLock;

use guard_command::browser_action_project::{
    project_browser_action, BrowserProjection, BrowserProjectionContext,
};
use guard_command::browser_driver_match::{match_browser_driver, BrowserToolCallIdentity};
use guard_command::browser_first_party_drivers::{
    first_party_browser_drivers, first_party_cloud_provider, first_party_server_driver,
};
use guard_contracts::BrowserVerbV1;
use rusqlite::{Connection, Transaction, TransactionBehavior};
use serde_json::{json, Map, Value};

use super::control::{self, Cause, Change};
use super::ended;
use super::grant_uses::Use;
use super::history::{self, Outcome, Session};
use super::ledger::{self, Ask};
use super::strip::{self, Action};

pub(crate) const MCP_ROUTE: &str = "mcp";
pub(crate) const HOOK_ROUTE: &str = "hook";

/// One browser call of a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Call {
    guard_home: PathBuf,
    pub(crate) key: String,
    harness: String,
    route: &'static str,
    browser: String,
    pub(crate) site: Option<String>,
    verb: &'static str,
    /// The word the session's history counts this call under.
    step: &'static str,
    digest: String,
}

/// How many records may wait to be written. More than that are dropped, never waited for.
const MAX_WAITING: usize = 1024;

/// What the recorder writes for a call.
enum Record {
    Acted(Call),
    Blocked(Call),
    Refused(Call),
    Used(Use),
    #[cfg(test)]
    Barrier(SyncSender<()>),
}

/// Hands a use of saved grants to the recorder.
pub(super) fn used_soon(used: Use) {
    record_soon(Record::Used(used));
}

#[cfg(test)]
#[path = "test_enqueue.rs"]
mod test_enqueue;
#[cfg(test)]
pub(crate) use test_enqueue::observe_next as observe_next_enqueue_for_test;

/// Hands `record` to the one thread that writes them, so a session's steps are listed in the order
/// Guard let them through.
fn record_soon(record: Record) {
    #[cfg(test)]
    if test_enqueue::intercept(&record) {
        return;
    }
    let _ = recorder().try_send((record, super::now_ms()));
}

/// A record and when its call happened, in milliseconds.
type Stamped = (Record, i64);

static RECORDER: OnceLock<SyncSender<Stamped>> = OnceLock::new();

fn recorder() -> &'static SyncSender<Stamped> {
    RECORDER.get_or_init(|| {
        let (sender, records) = sync_channel::<Stamped>(MAX_WAITING);
        let _ = std::thread::Builder::new()
            .name("guard-browser-strip".to_owned())
            .spawn(move || {
                for (record, at_ms) in records {
                    record.write(at_ms);
                }
            });
        sender
    })
}

/// Wait for records already enqueued before removing their synthetic test home.
/// The same FIFO consumer processes the barrier only after earlier stores have
/// been closed. Production never waits for this best-effort recorder.
#[cfg(test)]
pub(crate) fn flush_records_for_test() {
    use std::sync::mpsc::TrySendError;
    use std::time::{Duration, Instant};

    let Some(recorder) = RECORDER.get() else {
        return;
    };
    let (done, received) = sync_channel(1);
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut barrier = (Record::Barrier(done), 0);
    loop {
        match recorder.try_send(barrier) {
            Ok(()) => break,
            Err(TrySendError::Full(record)) => {
                assert!(
                    Instant::now() < deadline,
                    "browser recorder queue did not drain"
                );
                barrier = record;
                std::thread::yield_now();
            }
            Err(TrySendError::Disconnected(_)) => panic!("browser recorder disconnected"),
        }
    }
    received
        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .expect("browser recorder did not finish queued fixture rows");
}

impl Record {
    /// Writes what happened at `at_ms`, under that time. A history the user forgot since then stays
    /// forgotten, but the session is still listed as live so it can be stopped. A session that
    /// ended since then is not listed again.
    fn write(self, at_ms: i64) {
        let guard_home = match &self {
            Self::Acted(call) | Self::Blocked(call) | Self::Refused(call) => &call.guard_home,
            Self::Used(used) => &used.guard_home,
            #[cfg(test)]
            Self::Barrier(done) => {
                let _ = done.try_send(());
                return;
            }
        };
        let Some(store) = super::open(guard_home) else {
            return;
        };
        let _ = self.write_in(&store.connection, at_ms);
    }

    /// The checks and the write are one transaction, so a forget or an end cannot land between them.
    fn write_in(&self, connection: &Connection, at_ms: i64) -> rusqlite::Result<()> {
        let at = at_ms / 1_000;
        let write = Transaction::new_unchecked(connection, TransactionBehavior::Immediate)?;
        let kept = !since(history::forgotten_ms(&write), at_ms);
        match self {
            Self::Acted(call) | Self::Blocked(call) => {
                let live = !ended::since(&write, &call.key, at_ms)?;
                match self {
                    Self::Acted(_) if live && kept => call.acted_in(&write, at)?,
                    Self::Acted(_) if kept => call.took_in(&write, at)?,
                    Self::Blocked(_) if live && kept => call.blocked_in(&write, at)?,
                    Self::Blocked(_) if kept => call.refused_in(&write, at)?,
                    _ if live => call.seen(&write, at)?,
                    _ => {}
                }
            }
            Self::Refused(call) if kept => call.refused_in(&write, at)?,
            Self::Refused(_) => {}
            Self::Used(_) if since(history::device_forgotten_ms(&write), at_ms) => {}
            Self::Used(used) => used.write(&write, at)?,
            #[cfg(test)]
            Self::Barrier(_) => unreachable!("barrier already handled"),
        }
        write.commit()
    }
}

/// Whether the user forgot after `at_ms`. A store that cannot say so records nothing.
fn since(forgotten: rusqlite::Result<Option<i64>>, at_ms: i64) -> bool {
    forgotten.map_or(true, |forgotten| {
        forgotten.is_some_and(|reset| at_ms <= reset)
    })
}

/// The word for the step `intent` takes: the high-stakes step when it takes one, else its class.
pub(crate) fn verb(intent: &Value) -> &'static str {
    let named = |key: &str| intent.get(key).and_then(Value::as_str);
    match named("step_kind") {
        Some("pay") => return "pay",
        Some("delete") => return "delete",
        Some("send") => return "send",
        Some("sign_in") => return "sign-in",
        Some("grant_access") => return "grant-access",
        Some("security_setting") => return "security-setting",
        Some("install") => return "install",
        _ => {}
    }
    match named("intent") {
        Some("browser.navigation") => "open",
        Some("browser.inspect") => "read",
        Some("browser.interact") => "act",
        Some("browser.transfer") => "transfer",
        _ => "control",
    }
}

/// The word the history counts `tool` under: what its driver's profile says the call does, or
/// `verb` for a high-stakes step and for a tool no profile lists.
pub(crate) fn step(
    server: Option<&str>,
    tool: &str,
    arguments: &Map<String, Value>,
    verb: &'static str,
) -> &'static str {
    if !matches!(verb, "open" | "read" | "act" | "transfer" | "control") {
        return verb;
    }
    let named = BrowserToolCallIdentity {
        harness_tool_name: tool,
        mcp_server_name: server,
        mcp_tool_name: server.is_some().then_some(tool),
        package: None,
    };
    // Cursor's hook names a server by the package its launch runs.
    let launched = BrowserToolCallIdentity {
        package: server,
        ..named
    };
    let drivers = first_party_browser_drivers();
    let matched =
        match_browser_driver(drivers, &named).or_else(|| match_browser_driver(drivers, &launched));
    let projected = matched.map(|matched| {
        project_browser_action(&matched, arguments, &BrowserProjectionContext::default())
    });
    let Some(BrowserProjection::Classified(action)) = projected else {
        return verb;
    };
    match action.verb {
        BrowserVerbV1::Navigate => "open",
        BrowserVerbV1::Read | BrowserVerbV1::Screenshot | BrowserVerbV1::Scroll => "read",
        BrowserVerbV1::Click => "click",
        BrowserVerbV1::Type => "type",
        BrowserVerbV1::Upload => "upload",
        BrowserVerbV1::Download => "download",
        _ => verb,
    }
}

/// The site `intent` names, as an origin.
pub(crate) fn site(intent: &Value) -> Option<String> {
    let named = |key: &str| intent.get(key).and_then(Value::as_str);
    guard_browser_relay::targets::origin(named("target_origin").or_else(|| named("target_url"))?)
}

impl Call {
    /// The call `intent` describes. `page_url` names the site of a step that names none itself.
    pub(crate) fn of(
        guard_home: &Path,
        key: String,
        harness: &str,
        route: &'static str,
        intent: &Value,
        arguments: &Map<String, Value>,
        page_url: Option<&str>,
    ) -> Option<Self> {
        let named = |field: &str| intent.get(field).and_then(Value::as_str);
        let tool = named("mcp_tool_name").unwrap_or_default();
        let site = site(intent).or_else(|| page_url.and_then(guard_browser_relay::targets::origin));
        // The same step on another site, or through another driver, needs an approval of its own,
        // so it is another ask.
        let bytes = guard_policy_snapshot::canonical_json_bytes(&json!({
            "tool": tool,
            "arguments": arguments,
            "server": named("mcp_server_name"),
            "site": site,
        }))
        .ok()?;
        let provider = named("mcp_server_name")
            .and_then(first_party_server_driver)
            .and_then(first_party_cloud_provider);
        let browser = match provider {
            Some(provider) => format!("{}{provider}", strip::PROVIDER_PREFIX),
            None => named("profile_mode").unwrap_or("unknown").to_owned(),
        };
        let verb = verb(intent);
        Some(Self {
            guard_home: guard_home.to_owned(),
            key,
            harness: harness.to_owned(),
            route,
            browser,
            site,
            verb,
            step: step(named("mcp_server_name"), tool, arguments, verb),
            digest: guard_policy_snapshot::digest_bytes(&bytes),
        })
    }

    /// Counts a call Guard blocks and lists its session, on the recorder's thread, so `stop --all`
    /// reaches a session none of whose calls went through.
    pub(crate) fn blocked_soon(&self) {
        record_soon(Record::Blocked(self.clone()));
    }

    fn blocked_in(&self, connection: &Connection, now_unix: i64) -> rusqlite::Result<()> {
        self.seen(connection, now_unix)?;
        self.refused_in(connection, now_unix)
    }

    /// Counts a call a stop, a pause or the ask cap refuses. It does not list the session as seen:
    /// the user stopped it, and further tries do not make it live again.
    pub(crate) fn refused_soon(&self) {
        record_soon(Record::Refused(self.clone()));
    }

    fn refused_in(&self, connection: &Connection, now_unix: i64) -> rusqlite::Result<()> {
        history::add(connection, self.session(), Outcome::Blocked, now_unix)
    }

    fn session(&self) -> Session<'_> {
        Session {
            key: &self.key,
            harness: &self.harness,
            route: self.route,
            browser: &self.browser,
        }
    }

    /// Records the ask this call raised, once its card is the call's answer. A store that cannot
    /// be written leaves the ask uncounted; the card itself stands either way.
    pub(crate) fn asked(&self) {
        let now = super::now_unix();
        if let Some(store) = super::open(&self.guard_home) {
            let _ = self.seen(&store.connection, now);
            let _ = self.carded_in(&store.connection, now);
        }
    }

    /// `asked` for a review the daemon's own queue filed. That queue has already stored the card,
    /// so an ask past the cap pauses the session behind its card and the next call is refused.
    pub(crate) fn asked_by_daemon(&self) {
        if let Ok(place) =
            self.over_cap(crate::guard_config_load::browser_ask_cap(&self.guard_home))
        {
            place.keep();
        }
        self.asked();
    }

    /// Counts the ask of a card that is shown, in a row no call still waiting for its own card can
    /// give back.
    fn carded_in(&self, connection: &Connection, now_unix: i64) -> rusqlite::Result<()> {
        let write = Transaction::new_unchecked(connection, TransactionBehavior::Immediate)?;
        if !self.asked_in(&write, now_unix)? {
            ledger::carded(&write, &self.ask(), now_unix)?;
        }
        write.commit()
    }

    pub(crate) fn asked_in(
        &self,
        connection: &Connection,
        now_unix: i64,
    ) -> rusqlite::Result<bool> {
        ledger::record_in(connection, &self.ask(), now_unix)
    }

    fn ask(&self) -> Ask<'_> {
        Ask {
            session_key: &self.key,
            harness: &self.harness,
            route: self.route,
            site: self.site.as_deref(),
            verb: self.verb,
            call_digest: &self.digest,
        }
    }

    /// Records the step in the session's last actions, once the call is let through. The answer
    /// does not wait for it, and a claim still holding its transaction commits first.
    pub(crate) fn acted_soon(&self) {
        record_soon(Record::Acted(self.clone()));
    }

    pub(crate) fn acted_in(&self, connection: &Connection, now_unix: i64) -> rusqlite::Result<()> {
        self.seen(connection, now_unix)?;
        let action = Action {
            verb: self.verb,
            site: self.site.as_deref(),
            opens: self.verb == "open",
        };
        strip::acted(connection, &self.key, &action, now_unix)?;
        self.took_in(connection, now_unix)
    }

    /// Counts the step in the history alone.
    fn took_in(&self, connection: &Connection, now_unix: i64) -> rusqlite::Result<()> {
        let took = Outcome::Took {
            step: self.step,
            site: self.site.as_deref(),
        };
        history::add(connection, self.session(), took, now_unix)
    }

    fn seen(&self, connection: &Connection, now_unix: i64) -> rusqlite::Result<()> {
        strip::seen(
            connection,
            &self.key,
            &self.harness,
            self.route,
            &self.browser,
            now_unix,
        )
    }

    /// Counts this ask before its card is raised, and returns its place, which the caller keeps
    /// once the card is written. One past the cap pauses the session instead, and the refusal that
    /// replaces its card is returned. The check and the count are one write, so two calls at once
    /// cannot both take the last place. The refusal stands even when the pause cannot be written:
    /// the asks still in the window refuse the next one too.
    pub(crate) fn over_cap(&self, cap: usize) -> Result<AskPlace, Refusal> {
        let row = super::open(&self.guard_home)
            .and_then(|store| {
                self.over_cap_in(&store.connection, cap, super::now_unix())
                    .ok()
            })
            .transpose()?
            .flatten();
        Ok(AskPlace {
            guard_home: self.guard_home.clone(),
            row,
        })
    }

    /// The ledger row this ask added, or `None` when the same ask already stands in the window. A
    /// stop or a pause that landed first refuses the ask in the same write.
    pub(crate) fn over_cap_in(
        &self,
        connection: &Connection,
        cap: usize,
        now_unix: i64,
    ) -> rusqlite::Result<Result<Option<i64>, Refusal>> {
        let write = Transaction::new_unchecked(connection, TransactionBehavior::Immediate)?;
        if let Some(refusal) = control::refusal(&write, &self.key, now_unix)? {
            return Ok(Err(refusal));
        }
        let Some(site) = control::over_cap(&write, &self.key, &self.digest, cap, now_unix)? else {
            self.seen(&write, now_unix)?;
            let added = self.asked_in(&write, now_unix)?;
            let row = added.then(|| write.last_insert_rowid());
            write.commit()?;
            return Ok(Ok(row));
        };
        let change = Change::Pause {
            cause: Cause::AskCap,
            site: site.as_deref(),
        };
        let _ = self.seen(&write, now_unix);
        let _ = control::apply(&write, &self.key, &self.harness, change, now_unix);
        let _ = write.commit();
        Ok(Err((control::PAUSED_REASON, control::CAP_LINE)))
    }
}

/// The reason code and plain line that replace a card.
pub(crate) type Refusal = (&'static str, &'static str);

/// The place an ask took in its session's window. Dropped before its card is written, it gives the
/// place back, so a card nobody saw does not count towards the cap. An ask that was already in the
/// window took no place of its own and gives none back.
#[must_use = "a place that is not kept is given back"]
#[derive(Debug)]
pub(crate) struct AskPlace {
    guard_home: PathBuf,
    row: Option<i64>,
}

impl AskPlace {
    /// The card is the call's answer, so its ask stays counted.
    pub(crate) fn keep(mut self) {
        self.row = None;
    }
}

impl Drop for AskPlace {
    fn drop(&mut self) {
        let Some(row) = self.row else {
            return;
        };
        if let Some(store) = super::open(&self.guard_home) {
            let _ = ledger::release(&store.connection, row);
        }
    }
}

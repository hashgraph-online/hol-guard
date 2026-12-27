//! BPN-T059: the sites an agent session may keep reading (PRD C3).
//!
//! Letting a navigation through adds its site to the session's read list. While the site is listed,
//! opening another of its pages, reading, a screenshot and a scroll are allowed without another
//! review. Clicking, typing and every other step still needs its own approval or grant.
//!
//! - The list is keyed by the relay's random session id (`noise_session`) and the harness. A call
//!   with no session, such as one only the hook saw, has no list and adds to none.
//! - It lives in the resident's memory. A restart, [`READ_TTL`] or more than [`MAX_SESSIONS`]
//!   newer sessions drop it, which can only add reviews. So does forgetting the browser history or
//!   this device ([`forgotten`]).
//! - It answers a review that a time-bounded session grant for the site could answer, and nothing
//!   else. The same risk tiers and clean-surface rule apply (`browser_grant_eligibility.rs`), so a
//!   cookie read, a password field or a private surface still asks, and a site deny comes first.
//! - A site is the registrable domain with its scheme, so a page on another subdomain is the same
//!   site. An address or a single-label host has no such domain and is kept as its exact origin.
//!   A listed `http` site covers its `https` pages, because sites upgrade; the reverse asks.
//! - A step Watch mode only observed adds nothing: nobody allowed it.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use guard_browser_relay::targets::origin;
use guard_command::browser_local_reach::{reach, Reach};
use guard_command::browser_provider_switches::{browser_protection_mode, BrowserProtectionMode};
use guard_command::public_suffix::registrable_domain;
use guard_contracts::{BrowserAutomationIntentV1, BrowserIntentV1, McpToolPolicySubjectV1};
use serde_json::{Map, Value};

use crate::browser_grant_eligibility::{grant_tier, surface_clean};
use crate::browser_grant_scope::{arguments_map, filed_intent, scoped_intent};
use crate::mcp_tool_policy_grants::category_for;
use crate::provider_noise_session::valid_session;

/// What the decision says when the list answered it.
pub(crate) const SUMMARY: &str = "This site was already opened with your approval in this session.";
/// The steps a listed site allows.
pub(crate) const READING_VERBS: [&str; 4] = ["navigate", "read", "screenshot", "scroll"];
const MAX_SESSIONS: usize = 256;
const MAX_SITES_PER_SESSION: usize = 128;
/// As long as the longest session grant.
const READ_TTL: Duration =
    Duration::from_secs(crate::browser_site_grant::SESSION_BOUND_SECONDS as u64);

/// One site as the list names it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Site {
    secure: bool,
    name: String,
    /// On the open web, not this computer or its local network (BPN-T066).
    public: bool,
}

impl Site {
    fn of(url: &str) -> Option<Self> {
        // Drops a user name in the address, so `https://known@other` is `other`.
        let origin = origin(url)?.to_ascii_lowercase();
        let (secure, authority) = match origin.split_once("://")? {
            ("https", authority) => (true, authority),
            ("http", authority) => (false, authority),
            _ => return None,
        };
        let host = match authority.rsplit_once(':') {
            Some((host, port)) if port.bytes().all(|byte| byte.is_ascii_digit()) => host,
            _ => authority,
        };
        let name = registrable_domain(host).unwrap_or_else(|| authority.to_owned());
        let public = reach(url) == Some(Reach::Public);
        Some(Self {
            secure,
            name,
            public,
        })
    }

    /// Whether listing `self` lets `other` be read.
    fn covers(&self, other: &Self) -> bool {
        self.name == other.name && (other.secure || !self.secure)
    }
}

/// Whether a page of `from` and a page of `to` belong to the same site.
pub(crate) fn same_site(from: &str, to: &str) -> bool {
    Site::of(from)
        .zip(Site::of(to))
        .is_some_and(|(from, to)| from.covers(&to))
}

type Key = (String, String);

#[derive(Default)]
struct Sessions {
    sites: BTreeMap<Key, VecDeque<(Site, Instant)>>,
    order: VecDeque<Key>,
    /// Sessions that opened a public site. Unlike the read list this does not age out with
    /// `READ_TTL` or the per-session site limit; it leaves only with its session (BPN-T066).
    public: BTreeSet<Key>,
    /// How many forgets the lists are newer than, as the store counts them.
    forgets: Option<i64>,
}

impl Sessions {
    fn add(&mut self, key: &Key, site: Site, now: Instant) {
        self.order.retain(|held| held != key);
        self.order.push_back(key.clone());
        if site.public {
            self.public.insert(key.clone());
        }
        let sites = self.sites.entry(key.clone()).or_default();
        sites.retain(|(held, _)| *held != site);
        sites.push_back((site, now));
        while sites.len() > MAX_SITES_PER_SESSION {
            sites.pop_front();
        }
        while self.order.len() > MAX_SESSIONS {
            if let Some(oldest) = self.order.pop_front() {
                self.sites.remove(&oldest);
                self.public.remove(&oldest);
            }
        }
    }

    /// Drops every read list when the user forgot the history since the last call. That a session
    /// opened a public site stays known, because it only tightens what comes next.
    fn forget_since(&mut self, forgets: Option<i64>) {
        if self.forgets != forgets {
            self.forgets = forgets;
            self.sites.clear();
        }
    }

    /// Adds a site a call opened. One the user forgot since the call was decided is not listed for
    /// reading, but a public one still marks its session.
    fn remember(&mut self, opened: &OpenedSite, now: Instant) {
        let listed = self.sites.get(&opened.key).cloned();
        self.add(&opened.key, opened.site.clone(), now);
        if self.forgets != opened.forgets {
            match listed {
                Some(listed) => self.sites.insert(opened.key.clone(), listed),
                None => self.sites.remove(&opened.key),
            };
        }
    }

    fn opened_public(&self, key: &Key) -> bool {
        self.public.contains(key)
    }

    fn covers(&self, key: &Key, site: &Site, now: Instant) -> bool {
        self.sites.get(key).is_some_and(|sites| {
            sites
                .iter()
                .any(|(held, at)| held.covers(site) && now.duration_since(*at) < READ_TTL)
        })
    }
}

static SESSIONS: Mutex<Option<Sessions>> = Mutex::new(None);

/// Tells the lists how often the user forgot the history. The relay's decider calls this for each
/// call it decides, before a list can answer one.
pub(crate) fn forgotten(forgets: Option<i64>) {
    if let Ok(mut sessions) = SESSIONS.lock() {
        sessions
            .get_or_insert_with(Sessions::default)
            .forget_since(forgets);
    }
}

/// The site a forwarded navigation adds to its session's list.
#[derive(Debug, Clone)]
pub(crate) struct OpenedSite {
    key: Key,
    site: Site,
    /// How many forgets the call was decided after.
    forgets: Option<i64>,
}

impl OpenedSite {
    /// The site `subject` opens, or `None` when it is no navigation, names no web address or
    /// belongs to no session.
    pub(crate) fn of(
        subject: &McpToolPolicySubjectV1,
        intent: Option<&BrowserAutomationIntentV1>,
    ) -> Option<Self> {
        let intent = intent.filter(|intent| intent.intent == BrowserIntentV1::Navigation)?;
        Some(Self {
            key: key(subject)?,
            site: Site::of(intent.target_url.as_deref()?)?,
            forgets: SESSIONS.lock().ok()?.as_ref().and_then(|held| held.forgets),
        })
    }

    /// Adds the site, once the call is let through.
    pub(crate) fn remember(&self) {
        if let Ok(mut sessions) = SESSIONS.lock() {
            sessions
                .get_or_insert_with(Sessions::default)
                .remember(self, Instant::now());
        }
    }
}

fn key(subject: &McpToolPolicySubjectV1) -> Option<Key> {
    let session = subject.noise_session.as_deref()?;
    valid_session(session).then(|| (session.to_owned(), subject.harness.clone()))
}

/// Whether the session of `noise_session` and `harness` has opened a public site (BPN-T066).
pub(crate) fn opened_public_site(noise_session: Option<&str>, harness: &str) -> bool {
    let Some(session) = noise_session.filter(|session| valid_session(session)) else {
        return false;
    };
    let key = (session.to_owned(), harness.to_owned());
    SESSIONS.lock().is_ok_and(|sessions| {
        sessions
            .as_ref()
            .is_some_and(|sessions| sessions.opened_public(&key))
    })
}

/// Whether the session's read list answers the review of `subject`.
pub(crate) fn covers(
    subject: &McpToolPolicySubjectV1,
    intent: Option<&BrowserAutomationIntentV1>,
    risks: &[String],
    page_url: Option<&str>,
) -> bool {
    let Some(key) = key(subject) else {
        return false;
    };
    let Some(site) = reading_site(subject, intent, risks, page_url) else {
        return false;
    };
    browser_protection_mode() != BrowserProtectionMode::Legacy
        && SESSIONS.lock().is_ok_and(|sessions| {
            sessions
                .as_ref()
                .is_some_and(|sessions| sessions.covers(&key, &site, Instant::now()))
        })
}

/// The site a routine reading step on a clean surface reads, or `None` for any other call.
fn reading_site(
    subject: &McpToolPolicySubjectV1,
    intent: Option<&BrowserAutomationIntentV1>,
    risks: &[String],
    page_url: Option<&str>,
) -> Option<Site> {
    let filed = filed_intent(intent?)?;
    let arguments = arguments_map(&subject.arguments);
    let scoped = scoped_intent(&filed, None, &arguments, &subject.harness, page_url);
    let fields = scoped.as_object()?;
    let category = category_for(text(fields, "intent")?)?;
    let tier = grant_tier(category, risks)?;
    let reading = READING_VERBS.contains(&text(fields, "verb")?);
    if !reading || !tier.allows("session-site", surface_clean(fields)) {
        return None;
    }
    Site::of(text(fields, "target_origin")?)
}

fn text<'a>(fields: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    fields.get(key)?.as_str()
}

#[cfg(test)]
#[path = "browser_read_sites_tests.rs"]
mod tests;

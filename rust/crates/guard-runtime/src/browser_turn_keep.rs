//! "Stay signed in here" (PRD E2).
//!
//! After the person's turn Guard offers to keep the sign-in for agents. Nothing is kept until the
//! person says yes. Guard then keeps the cookies of that one site in the secret store of the
//! system (`browser_kept_sites.rs`), so there is no browser folder an agent could read, and puts
//! them back when a browser that Guard started opens the site.
//!
//! Only cookies are kept. A site that signs people in with something else needs the person again.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use guard_browser_relay::page_gate::PageLoad;
use guard_command::browser_leak_address::site_of;
use serde_json::{json, Map, Value};

use super::page::{signs_in_for_others, Page};
use super::{Desk, Session};
use crate::aibom_artifact::sha256_hex;
use crate::browser_kept_sites::{self as kept, Vault};
use crate::browser_live::offer::{self, State};

/// How long the person has to answer.
const OFFER_SECONDS: i64 = 10 * 60;
/// How many looks Guard takes to see where the person signed in.
const LOOKS: u32 = 3;
/// After how many looks Guard keeps the newer cookies of a site.
const LOOKS_PER_REFRESH: u32 = 20;
const DAY: f64 = 24.0 * 60.0 * 60.0;
/// What a cookie is set with, next to its place.
const PARTS: [&str; 9] = [
    "name",
    "value",
    "path",
    "secure",
    "httpOnly",
    "sameSite",
    "priority",
    "partitionKey",
    "sourceScheme",
];

/// The kept sign-ins one process uses.
pub(super) struct Keeper {
    vault: Box<dyn Vault + Send + Sync>,
    memory: Mutex<Memory>,
    /// Held while a sign-in is written, so no turn begins in between. Taken before every other lock.
    commit: Mutex<()>,
}

#[derive(Default)]
struct Memory {
    /// The sets of tabs and the sites that were opened in them. A sign-in is put back only before
    /// the first page of a site, so it never replaces a newer one.
    opened: HashSet<(String, String)>,
    /// The sites a sign-in was put back on, in order.
    restored: Vec<String>,
    /// The kept sites of the open browser, each with a digest of what was kept last.
    followed: HashMap<String, Option<String>>,
    following: bool,
}

impl Keeper {
    pub(super) fn new(vault: Box<dyn Vault + Send + Sync>) -> Self {
        Self {
            vault,
            memory: Mutex::default(),
            commit: Mutex::default(),
        }
    }

    pub(super) fn commit(&self) -> MutexGuard<'_, ()> {
        self.commit.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Each change is one assignment, so a panicked thread left it whole.
    fn memory(&self) -> MutexGuard<'_, Memory> {
        self.memory.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Desk {
    /// The sites a kept sign-in was put back on so far.
    pub(crate) fn restored(&self) -> Vec<String> {
        self.keeper.memory().restored.clone()
    }

    /// The cookies to set before `load`, the first page of a kept site in its set of tabs.
    pub(crate) fn sign_in_for(self: &Arc<Self>, guard_home: &Path, load: &PageLoad) -> Vec<Value> {
        let Some(site) = site_of(&load.url) else {
            return Vec::new();
        };
        // Many sites are first opened in the clear and answer with the address that is not. No
        // sign-in goes out before that one.
        if !load.url.starts_with("https://") {
            return Vec::new();
        }
        let opened = (load.context.clone(), site.clone());
        if !self.keeper.memory().opened.insert(opened) || load.method != "GET" {
            return Vec::new();
        }
        let now = crate::browser_live::now_unix();
        // A sign-in that cannot be read is like none: the site asks for it, and the person signs
        // in again.
        let cookies = kept::take_out(self.keeper.vault.as_ref(), guard_home, &site, now);
        let cookies: Vec<Value> = cookies
            .ok()
            .flatten()
            .unwrap_or_default()
            .iter()
            .filter_map(to_set)
            .collect();
        if !cookies.is_empty() {
            self.keeper.memory().restored.push(site.clone());
            self.follow(guard_home, site, None);
        }
        cookies
    }

    /// Asks the person whether agents stay signed in where they just signed in, and keeps the
    /// sign-in if they say yes. Returns when that is settled.
    /// `turn` is the one that ended: a newer one makes its own offer.
    pub(super) fn offer_to_keep(
        self: &Arc<Self>,
        session: &Session,
        named: Option<&str>,
        turn: u32,
    ) {
        let Some(site) = self.signed_in_on(named) else {
            return;
        };
        if kept::is_kept(&session.guard_home, &site) {
            return self.follow(&session.guard_home, site, None);
        }
        let until = crate::browser_live::now_unix() + OFFER_SECONDS;
        let owner = (session.key.as_str(), session.harness.as_str());
        let mut id = [0_u8; 16];
        if getrandom::fill(&mut id).is_err() {
            return;
        }
        let id = hex::encode(id);
        let made = {
            // No turn begins in between, so the offer of an older turn never covers a newer one.
            let memory = self.memory();
            memory.turns == turn
                && !self.is_on()
                && crate::browser_live::open(&session.guard_home).is_some_and(|store| {
                    offer::make(&store.connection, owner, (&id, &site), until).is_ok()
                })
        };
        if !made {
            return;
        }
        let Some(is_yes) = self.answer_to(session, &id, turn, until) else {
            return;
        };
        if is_yes && !self.keep(turn, &session.guard_home, &site) {
            if let Some(store) = crate::browser_live::open(&session.guard_home) {
                let _ = offer::failed(&store.connection, &id);
            }
            return;
        }
        // Only this one: a turn that began just now may have made its own.
        if let Some(store) = crate::browser_live::open(&session.guard_home) {
            let _ = offer::over(&store.connection, &id);
        }
    }

    /// Waits for the answer to the offer `id` and says whether it is yes. None once another turn
    /// began, which removed this offer and makes its own.
    fn answer_to(&self, session: &Session, id: &str, turn: u32, until: i64) -> Option<bool> {
        loop {
            std::thread::sleep(self.look_every);
            if self.turns() != turn {
                return None;
            }
            if !self.browser.is_open() {
                return Some(false);
            }
            // The time first: an answer that was taken in time counts, however late it is read.
            let is_over = crate::browser_live::now_unix() >= until;
            match answered(session, id) {
                Some(State::Keeping) => return Some(true),
                Some(State::Offered) if !is_over => {}
                _ => return Some(false),
            }
        }
    }

    /// The site the person signed in on: the one they were called for if it is still open, or the
    /// only open one. A company's sign-in service is never it. None while a page still asks for a
    /// sign-in: the person gave the browser back without one.
    fn signed_in_on(&self, named: Option<&str>) -> Option<String> {
        let named = named.and_then(|site| site_of(&format!("https://{site}")));
        for look in 0..LOOKS {
            if look > 0 {
                std::thread::sleep(self.look_every);
            }
            let pages = self.browser.pages();
            if pages.iter().flatten().any(Page::asks_for_a_sign_in) {
                continue;
            }
            let open: BTreeSet<String> = pages
                .iter()
                .flatten()
                .filter(|page| page.origin.starts_with("https://") && !page.is_a_company_sign_in())
                .filter_map(|page: &Page| site_of(&page.origin))
                .collect();
            if let Some(named) = named.as_ref().filter(|named| open.contains(*named)) {
                return Some(named.clone());
            }
            if pages.iter().all(Option::is_some) {
                let mut open = open.into_iter();
                return open.next().filter(|_| open.next().is_none());
            }
        }
        None
    }

    /// Every cookie of the browser, once each of its sets of tabs answered.
    fn all_cookies(&self) -> Option<Vec<Value>> {
        (0..LOOKS).find_map(|look| {
            if look > 0 {
                std::thread::sleep(self.look_every);
            }
            let (every, is_whole) = self.browser.cookies();
            is_whole.then_some(every)
        })
    }

    /// Keeps the sign-in of `turn`, unless another turn began since.
    fn keep(self: &Arc<Self>, turn: u32, guard_home: &Path, site: &str) -> bool {
        // Half a sign-in would be put back as one that does not work.
        let Some(every) = self.all_cookies() else {
            return false;
        };
        let cookies = cookies_of(&every, site);
        let now = crate::browser_live::now_unix();
        let vault = self.keeper.vault.as_ref();
        let done = {
            let _still = self.keeper.commit();
            !cookies.is_empty()
                && !self.is_on()
                && self.turns() == turn
                && kept::keep(vault, guard_home, site, &cookies, true, now) == Ok(true)
        };
        if done {
            self.follow(guard_home, site.to_owned(), Some(digest(&cookies)));
        }
        done
    }

    /// Keeps the newer cookies of `site` while the browser is open. Many sites renew a sign-in
    /// with every visit and refuse the old one.
    fn follow(self: &Arc<Self>, guard_home: &Path, site: String, digest: Option<String>) {
        let mut memory = self.keeper.memory();
        // What was seen of this sign-in before still shows a sign-out.
        let before = memory.followed.remove(&site).flatten();
        memory.followed.insert(site, digest.or(before));
        if memory.following {
            return;
        }
        let (desk, guard_home) = (self.clone(), guard_home.to_owned());
        memory.following = std::thread::Builder::new()
            .name("guard-browser-sign-in".to_owned())
            .spawn(move || desk.refresh_until_closed(&guard_home))
            .is_ok();
    }

    fn refresh_until_closed(&self, guard_home: &Path) {
        let mut soon = 0;
        // A site is opened before its page is, so the browser counts as closed only after a look.
        loop {
            for _ in 0..LOOKS_PER_REFRESH {
                std::thread::sleep(self.look_every.max(Duration::from_millis(1)));
                if !self.browser.is_open() {
                    let mut memory = self.keeper.memory();
                    memory.followed.clear();
                    memory.following = false;
                    return;
                }
                // Only a sign-in that was seen can be missed later, so a new one is looked at soon.
                let is_new = |seen: &Option<String>| seen.is_none();
                if !self.keeper.memory().followed.values().any(is_new) {
                    soon = 0;
                } else if soon < LOOKS_PER_REFRESH {
                    soon += 1;
                    break;
                }
            }
            self.refresh(guard_home);
        }
    }

    fn refresh(&self, guard_home: &Path) {
        // A sign-in that is under way is not kept half done, nor one that a turn began to change
        // while the pages answered.
        let turn = self.turns();
        if self.is_on() {
            return;
        }
        let followed = self.keeper.memory().followed.clone();
        let open = || -> BTreeSet<String> {
            let pages = self.browser.pages();
            let sites = pages.iter().flatten().map(|page| site_of(&page.origin));
            sites.flatten().collect()
        };
        // A page that closes or opens in between takes or brings its cookies.
        let before = open();
        let (every, is_whole) = self.browser.cookies();
        let after = open();
        if !is_whole {
            return;
        }
        for (site, seen) in followed {
            let _still = self.keeper.commit();
            if self.is_on() || self.turns() != turn {
                return;
            }
            let cookies = cookies_of(&every, &site);
            let now = Some(digest(&cookies));
            if cookies.is_empty() {
                // The site is open without any cookie it had: the person or the site signed out.
                let is_open = before.contains(&site) && after.contains(&site);
                if seen.is_some() && is_open {
                    let vault = self.keeper.vault.as_ref();
                    if kept::forget(vault, guard_home, &site).is_ok() {
                        self.keeper.memory().followed.remove(&site);
                    }
                }
                continue;
            }
            if now == seen {
                continue;
            }
            let at = crate::browser_live::now_unix();
            let vault = self.keeper.vault.as_ref();
            match kept::keep(vault, guard_home, &site, &cookies, false, at) {
                Ok(true) => {
                    self.keeper.memory().followed.insert(site, now);
                }
                // The person chose "Forget".
                Ok(false) => {
                    self.keeper.memory().followed.remove(&site);
                }
                Err(_) => {}
            }
        }
    }
}

/// What the person answered. A store that cannot be read says nothing yet.
fn answered(session: &Session, id: &str) -> Option<State> {
    let store = session
        .guard_home
        .join(crate::local_store_read::STORE_FILE_NAME);
    match crate::local_store_read::open_read_only(&store) {
        Ok(Some(connection)) => offer::state(&connection, id).unwrap_or(Some(State::Offered)),
        _ => Some(State::Offered),
    }
}

/// Removes any offer of `session`.
pub(super) fn withdraw(session: &Session) {
    if let Some(store) = crate::browser_live::open(&session.guard_home) {
        // A row that stays runs out on its own.
        let _ = offer::withdraw(&store.connection, &session.key);
    }
}

/// The host a cookie belongs to, and whether it also belongs to the hosts below it.
fn host_of(cookie: &Value) -> Option<(&str, bool)> {
    let domain = cookie["domain"].as_str()?;
    let host = domain.strip_prefix('.');
    let is_wide = host.is_some();
    let host = host.unwrap_or(domain);
    (!host.is_empty()).then_some((host, is_wide))
}

/// The cookies of `site`, without those of a service where people sign in for other sites: they
/// would sign an agent in on every one of them.
fn cookies_of(cookies: &[Value], site: &str) -> Vec<Value> {
    let is_ours = |cookie: &&Value| {
        host_of(cookie)
            .filter(|(host, _)| !signs_in_for_others(host))
            .and_then(|(host, _)| site_of(&format!("https://{host}")))
            .as_deref()
            == Some(site)
    };
    cookies.iter().filter(is_ours).cloned().collect()
}

/// `cookie`, as Chrome described it, as the parameters that set it again.
fn to_set(cookie: &Value) -> Option<Value> {
    let (host, is_wide) = host_of(cookie)?;
    let mut set = Map::new();
    for part in PARTS {
        if let Some(value) = cookie.get(part).filter(|value| !value.is_null()) {
            set.insert(part.to_owned(), value.clone());
        }
    }
    if is_wide {
        set.insert("domain".to_owned(), cookie["domain"].clone());
    } else {
        // Only an address without a domain makes a cookie of this one host.
        let path = cookie["path"].as_str().unwrap_or("/");
        set.insert("url".to_owned(), json!(format!("https://{host}{path}")));
    }
    if cookie["session"] != json!(true) {
        if let Some(expires) = cookie["expires"].as_f64().filter(|at| *at > 0.0) {
            set.insert("expires".to_owned(), json!(expires));
        }
    }
    Some(Value::Object(set))
}

/// Changes when a cookie does, or when its end moved by a day. The end of a sign-in moves with
/// every page on many sites, and that alone is no reason to write.
fn digest(cookies: &[Value]) -> String {
    let mut lines: Vec<String> = cookies
        .iter()
        .map(|cookie| {
            let day = (cookie["expires"].as_f64().unwrap_or(-1.0) / DAY).floor();
            json!([
                cookie["name"],
                cookie["domain"],
                cookie["path"],
                cookie["value"],
                cookie["secure"],
                cookie["httpOnly"],
                cookie["sameSite"],
                cookie["partitionKey"],
                day
            ])
            .to_string()
        })
        .collect();
    lines.sort_unstable();
    sha256_hex(&lines.join("\n"))
}

#[cfg(test)]
#[path = "browser_turn_keep_tests.rs"]
mod tests;

//! The person's turn at the browser an agent uses (E1).
//!
//! A second factor, a passkey, a company sign-in and a captcha are for a person. For those steps
//! the browser is the person's: the protocol relay (`guard_browser_relay::turn`) passes nothing
//! between the driver and the browser, and the agent hears only that Guard waits for the person.
//! The agent starts a turn with a tool that Guard adds to the driver's list
//! (`browser_turn_tool.rs`), or Guard starts it when an open page needs a person
//! (`browser_turn_page.rs`).
//!
//! A turn ends when the person gives the browser back, when the sign-in is finished, when the
//! window is closed, or after ten minutes. The relay empties the secret fields first. Guard's
//! store holds the site, a fixed reason and times, never anything of the page.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use guard_browser_relay::turn::Turn;

use crate::browser_kept_sites::{SystemVault, Vault};
use crate::browser_live::turn::{self as rows, Held, Reason};

#[path = "browser_turn_keep.rs"]
mod keep;
#[path = "browser_turn_page.rs"]
mod page;
#[path = "browser_turn_tool.rs"]
pub(crate) mod tool;

use page::Page;

/// How long a person has.
const LIMIT_SECONDS: i64 = 10 * 60;
/// How often Guard looks whether the turn is over.
const LOOK_EVERY: Duration = Duration::from_secs(1);
/// How many looks in a row have to agree that a sign-in is finished or that no page is open. A
/// sign-in goes over more than one page, with nothing to fill in between them.
const AGREE: u8 = 3;
/// When Guard looks at a page after a step, counted from the step. Both looks have to agree.
const LOOKS_AFTER_A_STEP: [Duration; 2] = [Duration::from_millis(500), Duration::from_millis(1500)];
/// How many turns one session gets, so that no page can have the person called again and again.
const TURNS: u32 = 10;
/// After this many turns that nobody took, Guard calls nobody again.
const MISSED: u32 = 2;

/// Why a turn ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ending {
    GivenBack,
    Finished,
    Closed,
    TimeUp,
}

/// What came of asking for a turn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Begun {
    Yes,
    Already,
    /// The browser has no window that a person can use.
    NoWindow,
    /// No page is open.
    NoPage,
    /// The person was called too often, or did not come.
    NoMore,
    Failed,
}

/// The browser a turn is about.
trait Window: Send + Sync {
    fn hand_over(&self) -> bool;
    fn take_back(&self);
    /// Raises the window with the page on `site`.
    fn show(&self, site: Option<&str>);
    fn is_handed_over(&self) -> bool;
    fn is_open(&self) -> bool;
    /// What each open page shows. A page that did not answer is `None`.
    fn pages(&self) -> Vec<Option<Page>>;
    /// The cookies, and whether every open page answered.
    fn cookies(&self) -> (Vec<serde_json::Value>, bool);
}

impl Window for Turn {
    fn hand_over(&self) -> bool {
        self.begin()
    }

    fn take_back(&self) {
        self.end();
    }

    fn show(&self, site: Option<&str>) {
        self.show(site);
    }

    fn is_handed_over(&self) -> bool {
        self.is_on()
    }

    fn is_open(&self) -> bool {
        self.covers_a_browser()
    }

    fn pages(&self) -> Vec<Option<Page>> {
        self.ask_pages(page::LOOK)
            .into_iter()
            .map(|answer| answer.as_deref().and_then(Page::read))
            .collect()
    }

    fn cookies(&self) -> (Vec<serde_json::Value>, bool) {
        Turn::cookies(self)
    }
}

#[derive(Default)]
struct Memory {
    /// How the last turn ended, until the agent was told.
    ended: Option<Ending>,
    turns: u32,
    missed: u32,
    /// The sites Guard itself started a turn on.
    called_for: HashSet<String>,
}

/// The turns of one process, which serves one driver.
pub(crate) struct Desk {
    browser: Arc<dyn Window>,
    memory: Mutex<Memory>,
    /// Guard's browser shows a window.
    window: AtomicBool,
    /// A look after a step is under way.
    looking: AtomicBool,
    /// Another step ended since that look began.
    again: AtomicBool,
    look_every: Duration,
    /// The sign-ins the person lets agents keep.
    keeper: keep::Keeper,
}

/// Who a turn belongs to.
#[derive(Clone)]
pub(crate) struct Session {
    pub(crate) guard_home: PathBuf,
    pub(crate) harness: String,
    pub(crate) key: String,
}

impl Session {
    /// The session of this relay process. `None` without a session name, which leaves the
    /// dashboard nothing to give back.
    pub(crate) fn of_this_relay(guard_home: &str, harness: &str) -> Option<Self> {
        let session = crate::mcp_relay_resident::request::noise_session()?;
        Some(Self {
            guard_home: PathBuf::from(guard_home),
            harness: harness.to_owned(),
            key: crate::browser_grant_scope::session_ref_digest(Some(&session))?,
        })
    }
}

/// The relay's side of the turn, shared by the MCP relay and its protocol relay.
pub(crate) fn relay() -> &'static Arc<Turn> {
    static TURN: OnceLock<Arc<Turn>> = OnceLock::new();
    TURN.get_or_init(Arc::default)
}

pub(crate) fn desk() -> &'static Arc<Desk> {
    static DESK: OnceLock<Arc<Desk>> = OnceLock::new();
    DESK.get_or_init(|| {
        let vault = Box::new(SystemVault);
        Arc::new(Desk::new(relay().clone(), LOOK_EVERY, vault))
    })
}

impl Desk {
    fn new(
        browser: Arc<dyn Window>,
        look_every: Duration,
        vault: Box<dyn Vault + Send + Sync>,
    ) -> Self {
        Self {
            browser,
            memory: Mutex::default(),
            window: AtomicBool::new(false),
            looking: AtomicBool::new(false),
            again: AtomicBool::new(false),
            look_every,
            keeper: keep::Keeper::new(vault),
        }
    }

    /// Guard started the browser, with a window or without one.
    pub(crate) fn note_window(&self, shown: bool) {
        self.window.store(shown, Ordering::Relaxed);
    }

    pub(crate) fn is_on(&self) -> bool {
        self.browser.is_handed_over()
    }

    /// How often the person had the browser in this session. After a turn it may be signed in.
    pub(crate) fn turns(&self) -> u32 {
        self.memory().turns
    }

    /// Each change is one assignment, so a panicked thread left it whole.
    fn memory(&self) -> MutexGuard<'_, Memory> {
        self.memory.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// How the last turn ended, once.
    fn take_ending(&self) -> Option<Ending> {
        self.memory().ended.take()
    }

    /// Gives the browser to the person and calls them. `site` is only shown.
    pub(crate) fn begin(
        self: &Arc<Self>,
        session: &Session,
        reason: Reason,
        site: Option<String>,
    ) -> Begun {
        self.begin_as(session, reason, site, false)
    }

    /// `by_itself`: Guard saw the page ask, and calls the person without the agent.
    fn begin_as(
        self: &Arc<Self>,
        session: &Session,
        reason: Reason,
        site: Option<String>,
        by_itself: bool,
    ) -> Begun {
        if !self.browser.is_open() {
            return Begun::NoPage;
        }
        if !self.window.load(Ordering::Relaxed) {
            return Begun::NoWindow;
        }
        let turn = {
            let _still = self.keeper.commit();
            let mut memory = self.memory();
            if self.browser.is_handed_over() {
                return Begun::Already;
            }
            if memory.turns >= TURNS || memory.missed >= MISSED {
                return Begun::NoMore;
            }
            if !self.browser.hand_over() {
                return Begun::Already;
            }
            memory.turns += 1;
            memory.ended = None;
            memory.turns
        };
        // An offer that nobody answered was about the turn before.
        keep::withdraw(session);
        let now = crate::browser_live::now_unix();
        let held = Held {
            id: rows::new_id().unwrap_or_default(),
            site,
            reason,
            started_unix: now,
            expires_unix: now + LIMIT_SECONDS,
        };
        let noted = crate::browser_live::open(&session.guard_home).is_some_and(|store| {
            !held.id.is_empty()
                && rows::begin(&store.connection, (&session.key, &session.harness), &held).is_ok()
        });
        let (desk, owner, until) = (self.clone(), session.clone(), held.expires_unix);
        let named = held.site.clone();
        // Without a row nobody could give the browser back, and without the thread nothing would.
        let watched = noted
            && std::thread::Builder::new()
                .name("guard-browser-turn".to_owned())
                .spawn(move || {
                    let ending = desk.watch(&owner, until, by_itself);
                    if matches!(ending, Ending::GivenBack | Ending::Finished) {
                        desk.offer_to_keep(&owner, named.as_deref(), turn);
                    }
                })
                .is_ok();
        if !watched {
            forget(session);
            self.browser.take_back();
            return Begun::Failed;
        }
        self.browser.show(held.site.as_deref());
        call_the_person(&session.guard_home, &held);
        Begun::Yes
    }

    /// Waits for the end of the turn and ends it.
    fn watch(&self, session: &Session, until: i64, by_itself: bool) -> Ending {
        // Guard saw the page ask before it called the person.
        let mut sign_in = SignIn {
            begun: by_itself,
            ..SignIn::default()
        };
        let ending = loop {
            std::thread::sleep(self.look_every);
            if given_back(session) {
                break Ending::GivenBack;
            }
            if crate::browser_live::now_unix() >= until {
                break Ending::TimeUp;
            }
            if !self.browser.is_open() {
                break Ending::Closed;
            }
            if let Some(ending) = sign_in.look(&self.browser.pages()) {
                break ending;
            }
        };
        // Before the end: the agent may start the next turn at once, and that row has to stay.
        forget(session);
        self.end(ending);
        ending
    }

    fn end(&self, ending: Ending) {
        // Held over both, so that the tool never sees a turn that is over without its ending.
        let mut memory = self.memory();
        self.browser.take_back();
        memory.ended = Some(ending);
        memory.missed = if ending == Ending::TimeUp {
            memory.missed + 1
        } else {
            0
        };
    }

    /// Waits up to `patience` for the end of a turn.
    fn wait(&self, patience: Duration) -> bool {
        let deadline = Instant::now() + patience;
        while self.is_on() {
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        true
    }

    /// A step that may have opened a page is over: looks whether that page needs a person. The
    /// agent waits for nothing.
    pub(crate) fn look_after_a_step(self: &Arc<Self>, session: Session) {
        if self.is_on() || !self.window.load(Ordering::Relaxed) {
            return;
        }
        self.again.store(true, Ordering::Release);
        if self.looking.swap(true, Ordering::AcqRel) {
            return;
        }
        let desk = self.clone();
        let started = std::thread::Builder::new()
            .name("guard-browser-look".to_owned())
            .spawn(move || {
                if let Some((reason, site)) = desk.look_until_quiet(&session.guard_home) {
                    desk.begin_once(&session, reason, site);
                }
            });
        if started.is_err() {
            self.looking.store(false, Ordering::Release);
        }
    }

    /// Looks again as long as steps ended meanwhile, so the last page is always seen.
    fn look_until_quiet(&self, guard_home: &Path) -> Option<(Reason, String)> {
        loop {
            let mut needed = None;
            while needed.is_none() && self.again.swap(false, Ordering::AcqRel) {
                needed = self.look_twice(guard_home);
            }
            self.looking.store(false, Ordering::Release);
            if needed.is_some()
                || !self.again.load(Ordering::Acquire)
                || self.looking.swap(true, Ordering::AcqRel)
            {
                return needed;
            }
        }
    }

    /// What the page needs, when both looks agree.
    fn look_twice(&self, guard_home: &Path) -> Option<(Reason, String)> {
        let mut needed = None;
        let mut before = Duration::ZERO;
        for (look, at) in LOOKS_AFTER_A_STEP.into_iter().enumerate() {
            std::thread::sleep(at.saturating_sub(before));
            before = at;
            let seen = page::needs_a_person(&self.browser.pages(), guard_home);
            if seen.is_none() || (look > 0 && seen != needed) {
                return None;
            }
            needed = seen;
        }
        needed
    }

    /// Guard calls the person once for a site. After that only the agent does, with its tool.
    fn begin_once(self: &Arc<Self>, session: &Session, reason: Reason, site: String) {
        let is_new = self.memory().called_for.insert(site.clone());
        // A call that reached nobody does not count.
        if is_new && self.begin_as(session, reason, Some(site.clone()), true) != Begun::Yes {
            self.memory().called_for.remove(&site);
        }
    }
}

/// Whether the person is done with what they were called for.
#[derive(Default)]
struct SignIn {
    begun: bool,
    nothing_left: u8,
    no_page: u8,
}

impl SignIn {
    fn look(&mut self, pages: &[Option<Page>]) -> Option<Ending> {
        if pages.is_empty() {
            self.no_page += 1;
            return (self.no_page >= AGREE).then_some(Ending::Closed);
        }
        self.no_page = 0;
        if pages.iter().flatten().any(Page::is_a_sign_in) {
            self.begun = true;
            self.nothing_left = 0;
        } else if pages.iter().any(Option::is_none) {
            // A page that loads or does not answer may still ask for something.
            self.nothing_left = 0;
        } else if self.begun {
            self.nothing_left += 1;
        }
        (self.nothing_left >= AGREE).then_some(Ending::Finished)
    }
}

/// Whether the person gave the browser back. A store that cannot be read says nothing, and the
/// turn still ends in time.
fn given_back(session: &Session) -> bool {
    let store = session
        .guard_home
        .join(crate::local_store_read::STORE_FILE_NAME);
    matches!(
        crate::local_store_read::open_read_only(&store),
        Ok(Some(connection)) if rows::is_given_back(&connection, &session.key) == Ok(true)
    )
}

fn forget(session: &Session) {
    if let Some(store) = crate::browser_live::open(&session.guard_home) {
        // A row that stays runs out on its own.
        let _ = rows::over(&store.connection, &session.key);
    }
}

/// Tells the person that the browser waits for them. The words are Guard's own.
fn call_the_person(guard_home: &Path, held: &Held) {
    if cfg!(test)
        || crate::effect_review_notice::disabled_by_environment()
        || crate::guard_config_load::desktop_notifications(guard_home, None) == Ok(false)
    {
        return;
    }
    let Some(url) = crate::daemon_policy_authority::approval_center_daemon_url(guard_home)
        .filter(|url| !url.is_empty())
    else {
        return;
    };
    let message = words(held);
    let _ = std::thread::Builder::new()
        .name("hol-guard-turn-notice".to_owned())
        .spawn(move || {
            crate::desktop_notification::send_approval(
                "browser-turn",
                "Your turn in the browser",
                &message,
                &url,
            )
        });
}

fn words(held: &Held) -> String {
    let task = held.reason.task();
    let place = held
        .site
        .as_deref()
        .map_or_else(String::new, |site| format!(" on {site}"));
    format!("Please {task}{place}. The agent sees nothing until you are done.")
}

#[cfg(test)]
#[path = "browser_turn_tests.rs"]
mod tests;

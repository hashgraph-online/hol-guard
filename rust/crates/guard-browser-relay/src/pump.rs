//! Moves messages between one driver and the browser once both upgrades are done.
//!
//! The driver side runs on the calling thread: each command is reduced to facts, decided, and then
//! forwarded or answered with the hold error. The browser side runs on its own thread: events update
//! target tracking, replies release their slot, and everything is forwarded to the driver untouched.
//! Any error on either side closes both connections; nothing falls through unrelayed.

use std::collections::{hash_map::Entry, HashMap};
use std::io;
use std::net::TcpStream;
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex};

use serde_json::Value;

use crate::asker::Asker;
use crate::caps::COMMANDS_AWAITING_REPLY;
use crate::command::{
    facts, hold_reply, note_forwarded, parse_command, Command, RelayDecider, RelayDecision,
};
use crate::downloads::{Downloads, Seen};
use crate::fills::{Fills, Step};
use crate::frame::Sender;
use crate::message::Message;
use crate::targets::Tracker;
use crate::turn::{unblock, Heard, Now, Side, Turn, WAITING};
use crate::wire::{lock, Reader, Stop, Writer};

/// Policy violation: the driver sent something that is not a protocol command.
const CLOSE_POLICY: u16 = 1008;
/// The driver sent a binary message, which the protocol never uses.
const CLOSE_UNSUPPORTED: u16 = 1003;
const TOO_MANY_WAITING: &str = "too many commands are waiting for the browser";
const ID_IN_USE: &str = "Guard is using this command id; send the command again with another one";
const PAGE_MOVED: &str = "the page changed while Guard decided this command; send it again";

/// One relayed connection after both opening handshakes.
pub(crate) struct Pump {
    pub(crate) client: TcpStream,
    pub(crate) client_leftover: Vec<u8>,
    pub(crate) upstream: TcpStream,
    pub(crate) upstream_leftover: Vec<u8>,
    pub(crate) tracker: Tracker,
    /// The holding folder of a browser Guard started (BPN-T062).
    pub(crate) downloads: Option<Arc<Downloads>>,
    /// The saved secrets the driver's calls may type (BPN-T074).
    pub(crate) fills: Option<Arc<Fills>>,
    /// Whose turn it is in the browser (SBP-T062).
    pub(crate) turn: Arc<Turn>,
}

/// Commands forwarded and not yet answered, by id.
pub(crate) type Pending = Arc<Mutex<HashMap<u64, u32>>>;

/// What both threads of one connection share.
pub(crate) struct Link {
    to_client: Writer,
    to_browser: Writer,
    pub(crate) tracker: Mutex<Tracker>,
    pending: Pending,
    downloads: Option<Arc<Downloads>>,
    fills: Option<Arc<Fills>>,
    asker: Asker,
    turn: Arc<Turn>,
    side: Side,
    /// Held while the driver is told what it missed, so nothing newer overtakes that.
    telling: Mutex<()>,
}

impl Pump {
    /// Runs until either side closes or breaks the protocol.
    pub(crate) fn run(self, decider: &mut dyn RelayDecider) -> io::Result<()> {
        let budget = Arc::new(AtomicUsize::new(0));
        let link = Arc::new(Link {
            to_client: Writer::new(self.client.try_clone()?, false),
            to_browser: Writer::new(self.upstream.try_clone()?, true),
            tracker: Mutex::new(self.tracker),
            pending: Pending::default(),
            downloads: self.downloads,
            fills: self.fills,
            asker: Asker::default(),
            turn: self.turn,
            side: Side::default(),
            telling: Mutex::default(),
        });
        link.turn.join(&link);
        let mut from_client = Reader::new(
            self.client,
            self.client_leftover,
            Sender::Client,
            budget.clone(),
        );
        let from_browser = Reader::new(
            self.upstream,
            self.upstream_leftover,
            Sender::Server,
            budget,
        );

        let browser_side = {
            let link = link.clone();
            std::thread::Builder::new()
                .name("guard-browser-relay-upstream".to_owned())
                .spawn(move || browser_loop(from_browser, &link))?
        };
        let stop = client_loop(&mut from_client, &link, decider);
        if let Stop::Protocol(code) = stop {
            link.to_client.close(code);
        }
        link.cut();
        let _ = browser_side.join();
        Ok(())
    }
}

impl Link {
    /// Takes note of a turn that began, and gives the driver what it missed in one that ended.
    fn catch_up(&self, now: Now) -> io::Result<()> {
        let _telling = lock(&self.telling);
        self.side.catch_up(now, &lock(&self.pending));
        for event in self.side.kept(now) {
            self.to_client.send(&Message::Text(self.clean(event)))?;
        }
        Ok(())
    }

    /// The page chose what it says, so it may hold a saved secret.
    fn clean(&self, text: String) -> String {
        let cleaned = self
            .fills
            .as_ref()
            .and_then(|fills| fills.clean_message(&text));
        cleaned.unwrap_or(text)
    }

    /// A turn ended: the driver need not wait for the next message to hear of its pages.
    pub(crate) fn wake(&self) {
        let now = self.turn.read();
        if self.catch_up(*now).is_err() {
            self.to_client.shutdown();
        }
    }

    /// The open pages, each by its session.
    pub(crate) fn pages(&self) -> Vec<Option<String>> {
        lock(&self.tracker).page_sessions()
    }

    /// The same, each with the number of the document it shows.
    pub(crate) fn page_documents(&self) -> Vec<(Option<String>, u64)> {
        lock(&self.tracker).page_documents()
    }

    /// Whether `page` is still open.
    pub(crate) fn shows(&self, page: Option<&str>) -> bool {
        self.pages().iter().any(|open| open.as_deref() == page)
    }

    /// Ends the connection on both sides.
    pub(crate) fn cut(&self) {
        self.to_client.shutdown();
        self.to_browser.shutdown();
    }

    pub(crate) fn ask_pages(&self, expression: &str) -> Vec<Option<String>> {
        self.on_every_page(|page| self.ask(page, expression))
    }

    /// Does the same with every open page at once, so that a page that does not answer holds up no
    /// other.
    pub(crate) fn on_every_page<T: Send>(&self, step: impl Fn(Option<&str>) -> T + Sync) -> Vec<T> {
        self.on_pages(&self.pages(), step)
    }

    /// The same with these pages only.
    pub(crate) fn on_pages<T: Send>(
        &self,
        pages: &[Option<String>],
        step: impl Fn(Option<&str>) -> T + Sync,
    ) -> Vec<T> {
        std::thread::scope(|scope| {
            let step = &step;
            let asked: Vec<_> = pages
                .iter()
                .map(|page| scope.spawn(move || step(page.as_deref())))
                .collect();
            asked
                .into_iter()
                .filter_map(|asked| asked.join().ok())
                .collect()
        })
    }

    /// Sends a command of Guard's own and waits for its result. The driver does not hear of it.
    pub(crate) fn order(
        &self,
        page: Option<&str>,
        method: &str,
        params: serde_json::Value,
    ) -> Option<serde_json::Value> {
        let taken = |id| lock(&self.pending).contains_key(&id);
        self.asker
            .command(&self.to_browser, page, method, params, &taken)
    }

    /// The same without waiting.
    pub(crate) fn tell(&self, page: Option<&str>, method: &str, params: serde_json::Value) {
        let taken = |id| lock(&self.pending).contains_key(&id);
        let _ = self
            .asker
            .tell(&self.to_browser, page, method, params, &taken);
    }

    /// The cookies each open page's browser context holds, or `None` for a page that did not
    /// answer. The driver does not hear of it.
    pub(crate) fn cookies(&self) -> Vec<Option<Vec<serde_json::Value>>> {
        self.on_every_page(|page| self.order(page, "Network.getAllCookies", serde_json::json!({})))
            .into_iter()
            .map(|answer| match answer?["cookies"].take() {
                serde_json::Value::Array(cookies) => Some(cookies),
                _ => None,
            })
            .collect()
    }

    /// Raises the window with the page on `site`. A page that cannot be raised stays where it is.
    pub(crate) fn show(&self, site: Option<&str>) {
        let pages = lock(&self.tracker).pages_to_show(site);
        for session in pages {
            let raised = serde_json::json!({});
            self.tell(session.as_deref(), "Page.bringToFront", raised);
        }
    }

    pub(crate) fn ask(&self, session: Option<&str>, expression: &str) -> Option<String> {
        let taken = |id| lock(&self.pending).contains_key(&id);
        self.asker
            .ask(&self.to_browser, session, expression, &taken)
    }

    /// Sends the driver one message of the browser, unless it is the person's turn.
    fn tell_driver(&self, text: String) -> io::Result<()> {
        let now = self.turn.read();
        self.catch_up(*now)?;
        self.pass_on(*now, text, None)
    }

    /// Judges a message by the turn it was heard in, so the caller still reads that turn.
    fn pass_on(&self, now: Now, text: String, answers: Option<u64>) -> io::Result<()> {
        let heard = self.side.hear(now, &text, answers);
        let text = match heard {
            Heard::Pass => text,
            Heard::Instead(text) => text,
            Heard::Nothing => {
                if let Some((method, params, session)) = unblock(&text) {
                    let taken = |id| lock(&self.pending).contains_key(&id);
                    self.asker.tell(
                        &self.to_browser,
                        session.as_deref(),
                        method,
                        params,
                        &taken,
                    )?;
                }
                return Ok(());
            }
            Heard::TooMuch => return Err(io::Error::other("too much happened in one turn")),
        };
        self.to_client.send(&Message::Text(self.clean(text)))
    }

    /// Decides one command, then sends it to the browser or answers it.
    fn command(
        &self,
        text: String,
        command: &Command,
        decider: &mut dyn RelayDecider,
    ) -> io::Result<()> {
        let answer = |reason: &str| {
            self.to_client
                .send(&Message::Text(hold_reply(command, reason)))
        };
        {
            let now = self.turn.read();
            self.catch_up(*now)?;
            if now.is_held() {
                return answer(WAITING);
            }
        }
        let waiting = lock(&self.pending)
            .values()
            .map(|count| *count as usize)
            .sum::<usize>();
        if waiting >= COMMANDS_AWAITING_REPLY {
            return answer(TOO_MANY_WAITING);
        }
        if self.asker.awaits(command.id) {
            return answer(ID_IN_USE);
        }
        // The tracker lock is released before deciding, so events keep flowing while a decision
        // waits on the person.
        let command_facts = facts(command, &lock(&self.tracker));
        if let RelayDecision::Hold { reason } = decider.decide(&command_facts) {
            return answer(&reason);
        }
        // A turn cannot begin while a command is on its way, and none leaves once one began.
        let now = self.turn.read();
        self.catch_up(*now)?;
        if now.is_held() {
            return answer(WAITING);
        }
        // Events kept flowing while the decision waited, so the page may have moved. A command
        // whose site changed is held, not sent to the new page.
        let still = {
            let mut tracker = lock(&self.tracker);
            let now = facts(command, &tracker);
            let same = now.site == command_facts.site
                && now.moving == command_facts.moving
                && now.error_page == command_facts.error_page;
            if same {
                note_forwarded(command, &mut tracker);
            }
            same
        };
        if !still {
            return answer(PAGE_MOVED);
        }
        let step = self.fills.as_ref().map_or(Step::Pass, |fills| {
            fills.step(
                command,
                command_facts.page_site.as_deref(),
                &|session, asked| self.ask(session, asked),
            )
        });
        let text = match step {
            Step::Answer(reply) => return self.to_client.send(&Message::Text(reply)),
            Step::Send(typed) => typed,
            // A driver's download folder becomes the holding folder.
            Step::Pass => self
                .downloads
                .as_ref()
                .and_then(|downloads| downloads.rewrite(command))
                .unwrap_or(text),
        };
        // Both sides take an id before they look for the other's, so one of them always sees it.
        // An id has one command at a time: a late answer must not pass for a newer one's.
        match lock(&self.pending).entry(command.id) {
            Entry::Occupied(_) => return answer(ID_IN_USE),
            Entry::Vacant(free) => free.insert(1),
        };
        if self.asker.awaits(command.id) {
            release(&self.pending, command.id);
            return answer(ID_IN_USE);
        }
        self.to_browser.send(&Message::Text(text))
    }
}

fn client_loop(reader: &mut Reader, link: &Link, decider: &mut dyn RelayDecider) -> Stop {
    loop {
        let message = match reader.next() {
            Ok(message) => message,
            Err(stop) => return stop,
        };
        let sent = match message {
            Message::Text(text) => {
                let Ok(command) = parse_command(&text) else {
                    return Stop::Protocol(CLOSE_POLICY);
                };
                link.command(text, &command, decider)
            }
            Message::Binary(_) => return Stop::Protocol(CLOSE_UNSUPPORTED),
            Message::Ping(payload) => link.to_client.send(&Message::Pong(payload)),
            Message::Pong(_) => Ok(()),
            Message::Close(code) => {
                link.to_browser.close(code.unwrap_or(1000));
                return Stop::Closed;
            }
        };
        if sent.is_err() {
            return Stop::Closed;
        }
    }
}

fn browser_loop(mut reader: Reader, link: &Arc<Link>) {
    loop {
        let sent = match reader.next() {
            Ok(Message::Text(text)) => {
                if link.asker.take(&text) {
                    continue;
                }
                heard_from_browser(link, text)
            }
            Ok(Message::Binary(bytes)) => {
                let now = link.turn.read();
                if now.is_held() {
                    Ok(())
                } else {
                    link.to_client.send(&Message::Binary(bytes))
                }
            }
            Ok(Message::Ping(payload)) => link.to_browser.send(&Message::Pong(payload)),
            Ok(Message::Pong(_)) => Ok(()),
            Ok(Message::Close(code)) => {
                link.to_client.close(code.unwrap_or(1000));
                break;
            }
            Err(Stop::Protocol(code)) => {
                link.to_browser.close(code);
                break;
            }
            Err(Stop::Closed) => break,
        };
        if sent.is_err() {
            break;
        }
    }
    link.to_client.shutdown();
    link.to_browser.shutdown();
}

fn heard_from_browser(link: &Arc<Link>, text: String) -> io::Result<()> {
    // All under one lock: a turn that ends looks at every page that was heard of before, and what
    // was heard during a turn is judged as such.
    let now = link.turn.read();
    link.catch_up(*now)?;
    let answers = observe(&text, &link.tracker, &link.pending);
    if let Some(downloads) = &link.downloads {
        // The driver hears a download finished only once Guard decided it.
        if let Seen::Completed(event) = downloads.observe(&text) {
            drop(now);
            let link = Arc::clone(link);
            downloads.hand_over(event, move |text| {
                let _ = link.tell_driver(text);
            });
            return Ok(());
        }
    }
    link.pass_on(*now, text, answers)
}

/// Reads what target tracking needs from one browser message. A reply only releases its slot, so
/// a large reply (a screenshot) is not parsed when the browser writes its id first, as it does.
/// Returns the command it answers.
pub(crate) fn observe(text: &str, tracker: &Mutex<Tracker>, pending: &Pending) -> Option<u64> {
    if let Some(id) = leading_id(text) {
        release(pending, id);
        return Some(id);
    }
    let Ok(Value::Object(message)) = serde_json::from_str::<Value>(text) else {
        return None;
    };
    if let Some(id) = message.get("id").and_then(Value::as_u64) {
        release(pending, id);
        return Some(id);
    }
    if let Some(method) = message.get("method").and_then(Value::as_str) {
        let params = message.get("params").unwrap_or(&Value::Null);
        let session = message.get("sessionId").and_then(Value::as_str);
        lock(tracker).observe(method, params, session);
    }
    None
}

pub(crate) fn leading_id(text: &str) -> Option<u64> {
    let rest = text.strip_prefix("{\"id\":")?;
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    if digits == 0 || !rest[digits..].starts_with([',', '}']) {
        return None;
    }
    rest[..digits].parse().ok()
}

fn release(pending: &Pending, id: u64) {
    let mut pending = lock(pending);
    if let Some(count) = pending.get_mut(&id) {
        *count -= 1;
        if *count == 0 {
            pending.remove(&id);
        }
    }
}

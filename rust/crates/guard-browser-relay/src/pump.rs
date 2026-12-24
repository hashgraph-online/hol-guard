//! Moves messages between one driver and the browser once both upgrades are done.
//!
//! The driver side runs on the calling thread: each command is reduced to facts, decided, and then
//! forwarded or answered with the hold error. The browser side runs on its own thread: events update
//! target tracking, replies release their slot, and everything is forwarded to the driver untouched.
//! Any error on either side closes both connections; nothing falls through unrelayed.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use serde_json::Value;

use crate::asker::Asker;
use crate::caps::{COMMANDS_AWAITING_REPLY, CONNECTION_BUFFER_BYTES, MESSAGE_BYTES};
use crate::command::{
    facts, hold_reply, note_forwarded, parse_command, RelayDecider, RelayDecision,
};
use crate::downloads::{Downloads, Seen};
use crate::fills::{Fills, Step};
use crate::frame::{decode, encode, new_mask, Sender};
use crate::hang_up::hang_up;
use crate::message::{to_frame, Message, Reassembler};
use crate::targets::Tracker;

const READ_CHUNK: usize = 64 * 1024;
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
}

#[derive(Debug)]
pub(crate) enum Stop {
    /// The peer went away or a socket failed.
    Closed,
    /// The peer broke the protocol; send this close status first.
    Protocol(u16),
}

impl From<io::Error> for Stop {
    fn from(_: io::Error) -> Self {
        Self::Closed
    }
}

/// Reads whole messages from one side, charging every buffered byte to the connection's budget.
pub(crate) struct Reader {
    stream: TcpStream,
    sender: Sender,
    buf: Vec<u8>,
    reassembler: Reassembler,
    budget: Arc<AtomicUsize>,
    charged: usize,
}

impl Reader {
    pub(crate) fn new(
        stream: TcpStream,
        leftover: Vec<u8>,
        sender: Sender,
        budget: Arc<AtomicUsize>,
    ) -> Self {
        let mut reader = Self {
            stream,
            sender,
            buf: leftover,
            reassembler: Reassembler::new(MESSAGE_BYTES),
            budget,
            charged: 0,
        };
        let _ = reader.charge();
        reader
    }

    /// The socket it reads, for another thread to shut down.
    pub(crate) fn socket(&self) -> io::Result<TcpStream> {
        self.stream.try_clone()
    }

    pub(crate) fn next(&mut self) -> Result<Message, Stop> {
        let mut chunk = vec![0_u8; READ_CHUNK];
        loop {
            match decode(&self.buf, self.sender, MESSAGE_BYTES) {
                Ok(Some((frame, used))) => {
                    self.buf.drain(..used);
                    let pushed = self.reassembler.push(frame);
                    self.charge()?;
                    match pushed {
                        Ok(Some(message)) => return Ok(message),
                        Ok(None) => continue,
                        Err(error) => return Err(Stop::Protocol(error.close_code())),
                    }
                }
                Ok(None) => {}
                Err(error) => return Err(Stop::Protocol(error.close_code())),
            }
            let read = self.stream.read(&mut chunk)?;
            if read == 0 {
                return Err(Stop::Closed);
            }
            self.buf.extend_from_slice(&chunk[..read]);
            self.charge()?;
        }
    }

    /// Moves this reader's share of the connection budget to what it holds now.
    fn charge(&mut self) -> Result<(), Stop> {
        let held = self.buf.len() + self.reassembler.buffered();
        if held >= self.charged {
            self.budget.fetch_add(held - self.charged, Ordering::SeqCst);
        } else {
            self.budget.fetch_sub(self.charged - held, Ordering::SeqCst);
        }
        self.charged = held;
        if self.budget.load(Ordering::SeqCst) > CONNECTION_BUFFER_BYTES {
            return Err(Stop::Protocol(1009));
        }
        Ok(())
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        self.budget.fetch_sub(self.charged, Ordering::SeqCst);
    }
}

/// A shared writer for one side. Frames toward the browser are masked.
#[derive(Clone)]
pub(crate) struct Writer {
    stream: Arc<Mutex<TcpStream>>,
    masked: bool,
}

impl Writer {
    /// Every message leaves at once. Otherwise the system holds a small one, such as a reply sent
    /// right after an event, until the peer acknowledges the last: about 40 ms on each command.
    pub(crate) fn new(stream: TcpStream, masked: bool) -> Self {
        let _ = stream.set_nodelay(true);
        Self {
            stream: Arc::new(Mutex::new(stream)),
            masked,
        }
    }

    pub(crate) fn send(&self, message: &Message) -> io::Result<()> {
        let mask = if self.masked {
            Some(new_mask().map_err(|_| io::Error::other("no randomness for a mask"))?)
        } else {
            None
        };
        let bytes = encode(&to_frame(message), mask);
        let mut stream = lock(&self.stream);
        stream.write_all(&bytes)?;
        stream.flush()
    }

    fn close(&self, code: u16) {
        let _ = self.send(&Message::Close(Some(code)));
    }

    pub(crate) fn shutdown(&self) {
        hang_up(&lock(&self.stream));
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The secrets a connection may type and Guard's questions to its pages.
type Filling = (Arc<Fills>, Arc<Asker>);

/// Commands forwarded and not yet answered, by id.
pub(crate) type Pending = Arc<Mutex<HashMap<u64, u32>>>;

impl Pump {
    /// Runs until either side closes or breaks the protocol.
    pub(crate) fn run(self, decider: &mut dyn RelayDecider) -> io::Result<()> {
        let budget = Arc::new(AtomicUsize::new(0));
        let to_client = Writer::new(self.client.try_clone()?, false);
        let to_browser = Writer::new(self.upstream.try_clone()?, true);
        let tracker = Arc::new(Mutex::new(self.tracker));
        let pending: Pending = Arc::default();
        let filling = self.fills.map(|fills| (fills, Arc::new(Asker::default())));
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
            let (to_client, to_browser) = (to_client.clone(), to_browser.clone());
            let (tracker, pending) = (tracker.clone(), pending.clone());
            let (downloads, filling) = (self.downloads.clone(), filling.clone());
            std::thread::Builder::new()
                .name("guard-browser-relay-upstream".to_owned())
                .spawn(move || {
                    browser_loop(
                        from_browser,
                        &to_client,
                        &to_browser,
                        &tracker,
                        &pending,
                        downloads.as_ref(),
                        filling.as_ref(),
                    )
                })?
        };
        let stop = client_loop(
            &mut from_client,
            &to_client,
            &to_browser,
            &tracker,
            &pending,
            self.downloads.as_deref(),
            filling.as_ref(),
            decider,
        );
        if let Stop::Protocol(code) = stop {
            to_client.close(code);
        }
        to_client.shutdown();
        to_browser.shutdown();
        let _ = browser_side.join();
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn client_loop(
    reader: &mut Reader,
    to_client: &Writer,
    to_browser: &Writer,
    tracker: &Mutex<Tracker>,
    pending: &Pending,
    downloads: Option<&Downloads>,
    filling: Option<&Filling>,
    decider: &mut dyn RelayDecider,
) -> Stop {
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
                let waiting = lock(pending)
                    .values()
                    .map(|count| *count as usize)
                    .sum::<usize>();
                if waiting >= COMMANDS_AWAITING_REPLY {
                    to_client.send(&Message::Text(hold_reply(&command, TOO_MANY_WAITING)))
                } else if filling.is_some_and(|(_, asker)| asker.awaits(command.id)) {
                    to_client.send(&Message::Text(hold_reply(&command, ID_IN_USE)))
                } else {
                    // The tracker lock is released before deciding, so events keep flowing while a
                    // decision waits on the person.
                    let command_facts = facts(&command, &lock(tracker));
                    let decision = decider.decide(&command_facts);
                    match decision {
                        RelayDecision::Forward => {
                            // Events kept flowing while the decision waited, so the page may have
                            // moved. A command whose site changed is held, not sent to the new page.
                            let still = {
                                let mut tracker = lock(tracker);
                                let now = facts(&command, &tracker);
                                let same = now.site == command_facts.site
                                    && now.moving == command_facts.moving
                                    && now.error_page == command_facts.error_page;
                                if same {
                                    note_forwarded(&command, &mut tracker);
                                }
                                same
                            };
                            let step = match filling {
                                _ if !still => Step::Answer(hold_reply(&command, PAGE_MOVED)),
                                Some((fills, asker)) => fills.step(
                                    &command,
                                    command_facts.page_site.as_deref(),
                                    &|session, asked| {
                                        let taken = |id| lock(pending).contains_key(&id);
                                        asker.ask(to_browser, session, asked, &taken)
                                    },
                                ),
                                None => Step::Pass,
                            };
                            let text = match step {
                                Step::Answer(reply) => Err(reply),
                                Step::Send(typed) => Ok(typed),
                                // A driver's download folder becomes the holding folder.
                                Step::Pass => Ok(downloads
                                    .and_then(|downloads| downloads.rewrite(&command))
                                    .unwrap_or(text)),
                            };
                            match text {
                                Ok(text) => {
                                    *lock(pending).entry(command.id).or_insert(0) += 1;
                                    to_browser.send(&Message::Text(text))
                                }
                                Err(reply) => to_client.send(&Message::Text(reply)),
                            }
                        }
                        RelayDecision::Hold { reason } => {
                            to_client.send(&Message::Text(hold_reply(&command, &reason)))
                        }
                    }
                }
            }
            Message::Binary(_) => return Stop::Protocol(CLOSE_UNSUPPORTED),
            Message::Ping(payload) => to_client.send(&Message::Pong(payload)),
            Message::Pong(_) => Ok(()),
            Message::Close(code) => {
                to_browser.close(code.unwrap_or(1000));
                return Stop::Closed;
            }
        };
        if sent.is_err() {
            return Stop::Closed;
        }
    }
}

fn browser_loop(
    mut reader: Reader,
    to_client: &Writer,
    to_browser: &Writer,
    tracker: &Mutex<Tracker>,
    pending: &Pending,
    downloads: Option<&Arc<Downloads>>,
    filling: Option<&Filling>,
) {
    loop {
        let sent = match reader.next() {
            Ok(Message::Text(text)) => {
                if filling.is_some_and(|(_, asker)| asker.take(&text)) {
                    continue;
                }
                observe(&text, tracker, pending);
                match downloads.map(|downloads| (downloads, downloads.observe(&text))) {
                    // The driver hears a download finished only once Guard decided it.
                    Some((downloads, Seen::Completed(event))) => {
                        let to_client = to_client.clone();
                        let fills = filling.map(|(fills, _)| Arc::clone(fills));
                        downloads.hand_over(event, move |text| {
                            // The page chose the file's name, so it may hold a saved secret too.
                            let cleaned = fills.and_then(|fills| fills.clean_message(&text));
                            let _ = to_client.send(&Message::Text(cleaned.unwrap_or(text)));
                        });
                        Ok(())
                    }
                    _ => {
                        let cleaned = filling.and_then(|(fills, _)| fills.clean_message(&text));
                        to_client.send(&Message::Text(cleaned.unwrap_or(text)))
                    }
                }
            }
            Ok(Message::Binary(bytes)) => to_client.send(&Message::Binary(bytes)),
            Ok(Message::Ping(payload)) => to_browser.send(&Message::Pong(payload)),
            Ok(Message::Pong(_)) => Ok(()),
            Ok(Message::Close(code)) => {
                to_client.close(code.unwrap_or(1000));
                break;
            }
            Err(Stop::Protocol(code)) => {
                to_browser.close(code);
                break;
            }
            Err(Stop::Closed) => break,
        };
        if sent.is_err() {
            break;
        }
    }
    to_client.shutdown();
    to_browser.shutdown();
}

/// Reads what target tracking needs from one browser message. A reply only releases its slot, so
/// a large reply (a screenshot) is not parsed when the browser writes its id first, as it does.
pub(crate) fn observe(text: &str, tracker: &Mutex<Tracker>, pending: &Pending) {
    if let Some(id) = leading_id(text) {
        release(pending, id);
        return;
    }
    let Ok(Value::Object(message)) = serde_json::from_str::<Value>(text) else {
        return;
    };
    if let Some(id) = message.get("id").and_then(Value::as_u64) {
        release(pending, id);
        return;
    }
    if let Some(method) = message.get("method").and_then(Value::as_str) {
        let params = message.get("params").unwrap_or(&Value::Null);
        let session = message.get("sessionId").and_then(Value::as_str);
        lock(tracker).observe(method, params, session);
    }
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

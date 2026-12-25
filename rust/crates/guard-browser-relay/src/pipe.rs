//! The debugging pipe of a browser Guard started (BPN-T054b).
//!
//! A browser started with only a debugging pipe opens no debugging port, so no other program can
//! send it a command. The pipe is one stream of messages that each end in a zero byte. The relay
//! needs several connections to the browser (the driver's and the page gate's), so each one is
//! its own session on the pipe: the browser keeps their settings, events and tabs apart exactly
//! as it does for separate sockets.
//!
//! A connection's other end is a socket inside this process, so the relay's reading, framing and
//! hanging up are the same as for a browser that has a port.

use std::collections::{HashMap, HashSet};
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender as Queue};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};

use crate::caps::{CONNECTION_BUFFER_BYTES, MESSAGE_BYTES};
use crate::discovery::DiscoveryKind;
use crate::frame::{encode, Frame, Opcode, Sender};
use crate::hang_up::hang_up;
use crate::message::{to_frame, Message};
use crate::pipe_message::Members;
use crate::pipe_socket::private_pair;
use crate::pipe_writer::PipeWriter;
use crate::pump::Reader;
use crate::upstream::STARTED_BROWSER_PATH;

const READ_CHUNK: usize = 64 * 1024;
/// The session member the browser adds to a message, on top of the message itself.
const SESSION_ROOM: usize = 1024;
/// How long the browser may take to answer Guard's own command.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(10);
const PAGE_PATH: &str = "/devtools/page/";
/// The browser's own answer for a session that ended.
const NO_SESSION_CODE: i64 = -32001;
const NO_SESSION: &str = "Session with given id not found.";

/// The browser behind one debugging pipe. Clones reach the same browser.
#[derive(Clone)]
pub struct BrowserPipe(Arc<Shared>);

struct Shared {
    /// `None` once the pipe ended.
    writer: Mutex<Option<PipeWriter>>,
    routes: Mutex<Routes>,
}

#[derive(Default)]
struct Routes {
    ended: bool,
    last_id: u32,
    /// Commands the browser has not answered, by the id they were sent with.
    waiting: HashMap<u32, Waiting>,
    /// Each connection, by the session it was opened with.
    connections: HashMap<String, Connection>,
    /// The connection each session belongs to.
    owners: HashMap<String, String>,
    /// Sessions the browser opened for Guard that have no connection yet and have not ended.
    opened: HashSet<String>,
}

enum Waiting {
    Guard(Queue<Vec<u8>>),
    Connection { session: String, id: Value },
}

/// The sending half of one connection. Its thread writes, so a connection that reads slowly, such
/// as a page gate that waits for the user, never holds up another.
#[derive(Clone)]
struct Connection {
    queue: Queue<Vec<u8>>,
    queued: Arc<AtomicUsize>,
    socket: Arc<TcpStream>,
}

impl Connection {
    fn send(&self, frame: Vec<u8>) {
        let held = self.queued.fetch_add(frame.len(), Ordering::SeqCst) + frame.len();
        if held > CONNECTION_BUFFER_BYTES || self.queue.send(frame).is_err() {
            hang_up(&self.socket);
        }
    }

    fn send_text(&self, payload: Vec<u8>) {
        let frame = Frame {
            fin: true,
            opcode: Opcode::Text,
            payload,
        };
        self.send(encode(&frame, None));
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn ended() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "the browser is gone")
}

impl BrowserPipe {
    /// Takes the two ends of a started browser's debugging pipe.
    pub fn open(
        mut from_browser: impl Read + Send + 'static,
        to_browser: impl Write + Send + 'static,
    ) -> io::Result<Self> {
        let shared = Arc::new(Shared {
            writer: Mutex::new(Some(PipeWriter::start(to_browser)?)),
            routes: Mutex::default(),
        });
        let reading = shared.clone();
        spawn("guard-browser-pipe", move || {
            let _ = reading.read(&mut from_browser);
            reading.end();
        })?;
        Ok(Self(shared))
    }

    /// Whether the pipe is over, so only a new browser can answer.
    pub fn ended(&self) -> bool {
        lock(&self.0.routes).ended
    }

    /// Waits until the browser answers, for at most `limit`.
    pub fn wait_ready(&self, limit: Duration) -> io::Result<()> {
        self.0
            .ask("Browser.getVersion", json!({}), limit)
            .map(|_| ())
    }

    /// Opens a connection for the socket `path` a driver asked for: the browser's own, or one
    /// page's.
    pub(crate) fn connect(&self, path: &str) -> io::Result<TcpStream> {
        let (method, params) = if path == STARTED_BROWSER_PATH {
            ("Target.attachToBrowserTarget", json!({}))
        } else if let Some(target) = path.strip_prefix(PAGE_PATH) {
            (
                "Target.attachToTarget",
                json!({"targetId": target, "flatten": true}),
            )
        } else {
            return Err(io::Error::other("no such browser socket"));
        };
        let answer = self.0.ask(method, params, ANSWER_TIMEOUT)?;
        let session = answer
            .get("sessionId")
            .and_then(Value::as_str)
            .ok_or_else(|| io::Error::other("the browser named no session"))?;
        self.0.clone().attach(session.to_owned())
    }

    /// The answer the browser's own discovery address would give, with its socket paths.
    pub(crate) fn discovery(&self, kind: DiscoveryKind) -> io::Result<Vec<u8>> {
        let socket = |path: &str| format!("ws://browser{path}");
        let body = match kind {
            DiscoveryKind::Version => {
                let version = self
                    .0
                    .ask("Browser.getVersion", json!({}), ANSWER_TIMEOUT)?;
                json!({
                    "Browser": version["product"],
                    "Protocol-Version": version["protocolVersion"],
                    "User-Agent": version["userAgent"],
                    "V8-Version": version["jsVersion"],
                    "WebKit-Version": version["revision"],
                    "webSocketDebuggerUrl": socket(STARTED_BROWSER_PATH),
                })
            }
            DiscoveryKind::List => {
                let listed = self.0.ask("Target.getTargets", json!({}), ANSWER_TIMEOUT)?;
                let targets = listed["targetInfos"].as_array().cloned();
                let entry = |target: Value| {
                    let id = target["targetId"].as_str().unwrap_or_default();
                    json!({
                        "id": id,
                        "type": target["type"],
                        "title": target["title"],
                        "url": target["url"],
                        "webSocketDebuggerUrl": socket(&format!("{PAGE_PATH}{id}")),
                    })
                };
                Value::Array(targets.unwrap_or_default().into_iter().map(entry).collect())
            }
        };
        serde_json::to_vec(&body).map_err(io::Error::other)
    }
}

fn spawn(name: &str, run: impl FnOnce() + Send + 'static) -> io::Result<()> {
    std::thread::Builder::new()
        .name(name.to_owned())
        .spawn(run)
        .map(|_| ())
}

impl Routes {
    /// An id no unanswered command has. The browser takes 31 bits.
    fn next_id(&mut self) -> u32 {
        loop {
            self.last_id = self.last_id % (i32::MAX as u32) + 1;
            if !self.waiting.contains_key(&self.last_id) {
                return self.last_id;
            }
        }
    }

    /// Forgets a connection with its sessions and unanswered commands.
    fn forget(&mut self, session: &str) -> Option<Connection> {
        self.owners.retain(|_, owner| owner != session);
        self.waiting.retain(|_, waiting| {
            !matches!(waiting, Waiting::Connection { session: sender, .. } if sender == session)
        });
        self.connections.remove(session)
    }
}

impl Shared {
    /// Sends one command before `deadline`. A browser that stops reading may hold part of a
    /// command, so nothing can follow it and the pipe is over for every connection.
    fn write(&self, command: &Value, deadline: Instant) -> io::Result<()> {
        let mut bytes = serde_json::to_vec(command).map_err(io::Error::other)?;
        bytes.push(0);
        let writer = lock(&self.writer).clone().ok_or_else(ended)?;
        writer.write(bytes, deadline).inspect_err(|_| self.end())
    }

    /// Sends Guard's own command and waits for its result.
    fn ask(&self, method: &str, params: Value, limit: Duration) -> io::Result<Value> {
        let (answer, answered) = channel();
        let id = {
            let mut routes = lock(&self.routes);
            if routes.ended {
                return Err(ended());
            }
            let id = routes.next_id();
            routes.waiting.insert(id, Waiting::Guard(answer));
            id
        };
        let deadline = Instant::now() + limit;
        let command = json!({"id": id, "method": method, "params": params});
        let answer = self.write(&command, deadline).and_then(|()| {
            answered
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .map_err(|error| match error {
                    RecvTimeoutError::Timeout => {
                        io::Error::new(io::ErrorKind::TimedOut, "the browser did not answer")
                    }
                    RecvTimeoutError::Disconnected => ended(),
                })
        });
        lock(&self.routes).waiting.remove(&id);
        let mut answer: Value = serde_json::from_slice(&answer?).map_err(io::Error::other)?;
        match answer.get_mut("result") {
            Some(result) => Ok(result.take()),
            None => Err(io::Error::other("the browser refused the command")),
        }
    }

    /// Opens the connection that owns `session` and returns the relay's end of it.
    fn attach(self: Arc<Self>, session: String) -> io::Result<TcpStream> {
        let (ours, theirs) = private_pair()?;
        let (queue, frames) = channel();
        let connection = Connection {
            queue,
            queued: Arc::default(),
            socket: Arc::new(ours.try_clone()?),
        };
        let writing = (ours.try_clone()?, connection.queued.clone());
        {
            let mut routes = lock(&self.routes);
            if routes.ended || !routes.opened.remove(&session) {
                return Err(ended());
            }
            routes.owners.insert(session.clone(), session.clone());
            routes
                .connections
                .insert(session.clone(), connection.clone());
        }
        let reading = self.clone();
        let own = session.clone();
        let started = spawn("guard-browser-pipe-out", move || {
            write_frames(writing.0, &frames, &writing.1);
        })
        .and_then(|()| {
            spawn("guard-browser-pipe-in", move || {
                reading.forward(ours, &own, &connection);
                reading.detach(&own);
            })
        });
        if let Err(error) = started {
            self.detach(&session);
            return Err(error);
        }
        Ok(theirs)
    }

    /// Ends a connection and its session in the browser.
    fn detach(&self, session: &str) {
        let (connection, id) = {
            let mut routes = lock(&self.routes);
            (routes.forget(session), routes.next_id())
        };
        if let Some(connection) = connection {
            hang_up(&connection.socket);
            let command = json!({
                "id": id,
                "method": "Target.detachFromTarget",
                "params": {"sessionId": session},
            });
            let _ = self.write(&command, Instant::now() + ANSWER_TIMEOUT);
        }
    }

    /// Sends the commands of one connection to the browser until it ends.
    fn forward(&self, socket: TcpStream, own: &str, connection: &Connection) {
        let mut commands = Reader::new(socket, Vec::new(), Sender::Client, Arc::default());
        loop {
            let text = match commands.next() {
                Ok(Message::Text(text)) => text,
                Ok(Message::Ping(payload)) => {
                    connection.send(encode(&to_frame(&Message::Pong(payload)), None));
                    continue;
                }
                Ok(Message::Pong(_)) => continue,
                Ok(Message::Binary(_) | Message::Close(_)) | Err(_) => return,
            };
            let Ok(Value::Object(command)) = serde_json::from_str(&text) else {
                return;
            };
            if self.forward_one(command, own, connection).is_err() {
                return;
            }
        }
    }

    fn forward_one(
        &self,
        mut command: Map<String, Value>,
        own: &str,
        connection: &Connection,
    ) -> io::Result<()> {
        let named = command.get("sessionId").and_then(Value::as_str);
        let session = named.unwrap_or(own).to_owned();
        let id = command.get("id").cloned().unwrap_or(Value::Null);
        let sent = {
            let mut routes = lock(&self.routes);
            // A connection reaches only the sessions the browser opened for it.
            let owned = routes
                .owners
                .get(&session)
                .is_some_and(|owner| owner == own);
            owned.then(|| {
                let sent = routes.next_id();
                let waiting = Waiting::Connection {
                    session: own.to_owned(),
                    id: id.clone(),
                };
                routes.waiting.insert(sent, waiting);
                sent
            })
        };
        let Some(sent) = sent else {
            let refusal = json!({
                "id": id,
                "error": {"code": NO_SESSION_CODE, "message": NO_SESSION},
            });
            connection.send_text(refusal.to_string().into_bytes());
            return Ok(());
        };
        command.insert("id".to_owned(), json!(sent));
        command.insert("sessionId".to_owned(), Value::String(session));
        self.write(&Value::Object(command), Instant::now() + ANSWER_TIMEOUT)
    }

    /// Reads the browser's messages until the pipe ends.
    fn read(&self, from_browser: &mut dyn Read) -> io::Result<()> {
        let mut chunk = vec![0_u8; READ_CHUNK];
        let mut message = Vec::new();
        loop {
            let read = match from_browser.read(&mut chunk) {
                Ok(0) => return Ok(()),
                Ok(read) => read,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            };
            let mut rest = &chunk[..read];
            while let Some(end) = rest.iter().position(|byte| *byte == 0) {
                message.extend_from_slice(&rest[..end]);
                self.route(&message);
                message.clear();
                rest = &rest[end + 1..];
            }
            message.extend_from_slice(rest);
            if message.len() > MESSAGE_BYTES + SESSION_ROOM {
                return Err(io::Error::other("the browser's message is too large"));
            }
        }
    }

    /// Hands one message from the browser to the connection it belongs to.
    fn route(&self, text: &[u8]) {
        let Some(message) = Members::read(text) else {
            return;
        };
        let session = message.string("sessionId");
        let mut routes = lock(&self.routes);
        let (owner, id) = match message.string("method") {
            Some(method) => {
                let owner = session.and_then(|session| routes.owners.get(session).cloned());
                let child = message
                    .value("params")
                    .and_then(Members::read)
                    .and_then(|params| params.string("sessionId"));
                match (method, child) {
                    ("Target.attachedToTarget", Some(child)) => {
                        if let Some(owner) = &owner {
                            routes.owners.insert(child.to_owned(), owner.clone());
                        }
                    }
                    ("Target.detachedFromTarget", Some(child)) => {
                        if let Some(connection) = routes.connections.get(child).cloned() {
                            routes.forget(child);
                            hang_up(&connection.socket);
                        }
                        routes.owners.remove(child);
                        routes.opened.remove(child);
                    }
                    _ => {}
                }
                (owner, None)
            }
            None => {
                let answered = message
                    .value("id")
                    .and_then(|id| std::str::from_utf8(id).ok()?.parse::<u32>().ok())
                    .and_then(|id| routes.waiting.remove(&id));
                match answered {
                    Some(Waiting::Guard(asker)) => {
                        let result = message.value("result").and_then(Members::read);
                        if let Some(opened) = result.and_then(|result| result.string("sessionId")) {
                            routes.opened.insert(opened.to_owned());
                        }
                        let _ = asker.send(text.to_vec());
                        return;
                    }
                    Some(Waiting::Connection { session, id }) => {
                        (Some(session), Some(id.to_string()))
                    }
                    None => return,
                }
            }
        };
        let Some(owner) = owner else {
            return;
        };
        let connection = routes.connections.get(&owner).cloned();
        drop(routes);
        if let Some(connection) = connection {
            // The connection's own session is what a socket never names.
            let own = session == Some(owner.as_str());
            connection.send_text(message.rewritten(id.as_deref(), own));
        }
    }

    /// The browser is gone: ends every connection and every wait.
    fn end(&self) {
        let connections = {
            let mut routes = lock(&self.routes);
            routes.ended = true;
            routes.waiting.clear();
            routes.owners.clear();
            std::mem::take(&mut routes.connections)
        };
        for connection in connections.values() {
            hang_up(&connection.socket);
        }
        *lock(&self.writer) = None;
    }
}

/// Writes one connection's frames until it ends.
fn write_frames(mut socket: TcpStream, frames: &Receiver<Vec<u8>>, queued: &AtomicUsize) {
    while let Ok(frame) = frames.recv() {
        if socket.write_all(&frame).is_err() {
            hang_up(&socket);
            return;
        }
        queued.fetch_sub(frame.len(), Ordering::SeqCst);
    }
}

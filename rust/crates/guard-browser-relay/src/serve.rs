//! The loopback listener (BP-T083): checks each connection before reading a frame, proxies the
//! discovery documents and relays one driver connection at a time.

use std::io;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use crate::capability::{Capability, Route};
use crate::command::RelayDecider;
use crate::discovery::{rewrite, DiscoveryKind};
use crate::downloads::Downloads;
use crate::fills::Fills;
use crate::handshake::{
    check_upgrade_response, client_request, new_client_key, parse_request, upgrade_response,
    HandshakeError, Request,
};
use crate::hang_up::hang_up;
use crate::http;
use crate::page_gate::{Gated, PageGate};
use crate::peer;
use crate::pump::Pump;
use crate::stop::{StopCheck, StopWatch};
use crate::targets::Tracker;
use crate::turn::Turn;
use crate::upstream::{StartedBrowser, Upstream, STARTED_BROWSER_PATH};

/// How long a peer has to finish its opening request, and the browser to answer one.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Writes to either side that stall this long close the connection.
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
/// Connections being checked or answered at once; more are dropped unread.
const OPEN_HANDLERS: usize = 16;

/// Builds the decider for one relayed connection. It is called on that connection's own thread and
/// the decider never leaves it, so the decider itself need not be `Send`.
pub type DeciderFactory = dyn Fn() -> Box<dyn RelayDecider> + Send + Sync;

/// What one listener relays to. The hosted-session header value is kept only here, in memory, and
/// is never printed: this type has no `Debug`.
pub struct RelayConfig {
    pub upstream: Upstream,
    /// `0` picks a free port.
    pub listen_port: u16,
    /// A header the browser requires on the upgrade, as `(name, value)`.
    pub upstream_header: Option<(String, String)>,
}

/// The browser one listener relays to.
enum Browser {
    Running(RelayConfig),
    /// Started when the first driver connects, and stopped when that driver leaves.
    Started(Arc<dyn StartedBrowser>),
}

impl RelayConfig {
    /// A header the browser requires on the upgrade.
    fn header(&self) -> Option<(&str, &str)> {
        self.upstream_header
            .as_ref()
            .map(|(name, value)| (name.as_str(), value.as_str()))
    }
}

impl Browser {
    /// The browser's own answer at a discovery address, starting it when it is the relay's to
    /// start.
    fn discovery(&self, kind: DiscoveryKind, path: &str) -> io::Result<Vec<u8>> {
        match self {
            Self::Running(config) => {
                let mut browser = connect(&config.upstream)?;
                http::fetch(&mut browser, config.upstream.host(), path)
            }
            Self::Started(browser) => browser.start()?.discovery(kind),
        }
    }

    fn finished(&self) {
        if let Self::Started(browser) = self {
            browser.finished();
        }
    }
}

/// How long closing waits for the listener to notice.
const CLOSE_WAKE: Duration = Duration::from_millis(200);

/// A bound listener and its capability.
pub struct Relay {
    listener: TcpListener,
    shared: Arc<Shared>,
}

struct Shared {
    capability: Capability,
    browser: Browser,
    listen: String,
    local: SocketAddr,
    active: AtomicBool,
    handlers: AtomicUsize,
    stop: OnceLock<Arc<StopCheck>>,
    fills: OnceLock<Arc<Fills>>,
    turn: OnceLock<Arc<Turn>>,
    closed: AtomicBool,
}

/// Closes a relay from outside the thread that serves it.
pub struct Closer(Arc<Shared>);

impl Closer {
    /// Ends [`Relay::serve`]: no connection is accepted any more, and an open one is closed as a
    /// stopped session's is. The port is free once `serve` returned and its relay is dropped.
    pub fn close(&self) {
        self.0.closed.store(true, Ordering::SeqCst);
        // Wakes the listener, which waits for a connection.
        let _ = TcpStream::connect_timeout(&self.0.local, CLOSE_WAKE);
    }
}

impl Shared {
    /// Whether the browser is the person's now. It then tells nobody its pages and addresses.
    fn is_the_persons(&self) -> bool {
        self.turn.get().is_some_and(|turn| turn.is_on())
    }

    /// Whether the user stopped the session this relay serves, or it ended.
    fn stopped(&self) -> bool {
        self.closed.load(Ordering::SeqCst) || self.stop.get().is_some_and(|stopped| stopped())
    }
}

impl Relay {
    /// Binds the loopback listener and mints its capability.
    pub fn bind(config: RelayConfig) -> io::Result<Self> {
        let port = config.listen_port;
        Self::bind_browser(Browser::Running(config), port)
    }

    /// Binds a listener on a free port for a browser the relay starts itself, on the first driver
    /// connection. A driver that wants a browser socket is given [`STARTED_BROWSER_PATH`] under
    /// [`Relay::endpoint`].
    pub fn bind_started(browser: Arc<dyn StartedBrowser>) -> io::Result<Self> {
        Self::bind_browser(Browser::Started(browser), 0)
    }

    fn bind_browser(browser: Browser, port: u16) -> io::Result<Self> {
        let capability =
            Capability::new().map_err(|_| io::Error::other("no randomness for a capability"))?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
        let local = listener.local_addr()?;
        let shared = Shared {
            capability,
            browser,
            listen: format!("{}:{}", Ipv4Addr::LOCALHOST, local.port()),
            local,
            active: AtomicBool::new(false),
            handlers: AtomicUsize::new(0),
            stop: OnceLock::new(),
            fills: OnceLock::new(),
            turn: OnceLock::new(),
            closed: AtomicBool::new(false),
        };
        Ok(Self {
            listener,
            shared: Arc::new(shared),
        })
    }

    /// Refuses every connection while `stopped` answers true, and closes an open one soon after it
    /// first does.
    pub fn stopped_when(self, stopped: Arc<StopCheck>) -> Self {
        let _ = self.shared.stop.set(stopped);
        self
    }

    /// Types the saved secrets `fills` holds orders for in place of their placeholders.
    pub fn filling(self, fills: Arc<Fills>) -> Self {
        let _ = self.shared.fills.set(fills);
        self
    }

    /// Lets the person take their turn in the browser this relay serves.
    #[must_use]
    pub fn taking_turns(self, turn: Arc<Turn>) -> Self {
        let _ = self.shared.turn.set(turn);
        self
    }

    /// The listening address.
    pub fn local_addr(&self) -> SocketAddr {
        self.shared.local
    }

    /// The HTTP endpoint a driver is given: discovery and sockets live under it. It carries the
    /// capability, so it is printed once to the invoking terminal and never logged.
    pub fn endpoint(&self) -> String {
        format!(
            "http://{}{}",
            self.shared.listen,
            self.shared.capability.prefix()
        )
    }

    /// What closes this relay once its session ended.
    pub fn closer(&self) -> Closer {
        Closer(self.shared.clone())
    }

    /// Accepts connections until the relay is closed or the listener fails.
    pub fn serve(&self, decider: Arc<DeciderFactory>) -> io::Result<()> {
        while !self.shared.closed.load(Ordering::SeqCst) {
            self.accept_one(decider.clone())?;
        }
        Ok(())
    }

    /// Accepts one connection and hands it to its own thread.
    pub fn accept_one(&self, decider: Arc<DeciderFactory>) -> io::Result<()> {
        let (stream, peer) = match self.listener.accept() {
            Ok(accepted) => accepted,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => return Ok(()),
            Err(error) => return Err(error),
        };
        if !peer::check(peer, self.shared.local).allowed() {
            return Ok(());
        }
        if self.shared.handlers.fetch_add(1, Ordering::SeqCst) >= OPEN_HANDLERS {
            self.shared.handlers.fetch_sub(1, Ordering::SeqCst);
            return Ok(());
        }
        let shared = self.shared.clone();
        let spawned = std::thread::Builder::new()
            .name("guard-browser-relay".to_owned())
            .spawn(move || {
                handle(&shared, stream, &decider);
                shared.handlers.fetch_sub(1, Ordering::SeqCst);
            });
        if spawned.is_err() {
            self.shared.handlers.fetch_sub(1, Ordering::SeqCst);
        }
        Ok(())
    }
}

fn handle(shared: &Arc<Shared>, mut stream: TcpStream, decider: &Arc<DeciderFactory>) {
    if stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT)).is_err()
        || stream.set_write_timeout(Some(WRITE_TIMEOUT)).is_err()
    {
        return;
    }
    let request = match http::read_head(&mut stream, parse_request) {
        Ok(Ok((request, leftover))) => (request, leftover),
        Ok(Err(HandshakeError::MethodNotAllowed)) => {
            return http::status(&mut stream, 405, "Method Not Allowed")
        }
        Ok(Err(_)) => return http::status(&mut stream, 400, "Bad Request"),
        Err(_) => return,
    };
    match request {
        (Request::Get { path }, _) => match shared.capability.route(&path) {
            Some(_) if shared.stopped() => http::status(&mut stream, 403, "Forbidden"),
            Some(_) if shared.is_the_persons() => {
                http::status(&mut stream, 503, "Waiting for the person")
            }
            Some(Route::Version) => {
                discovery(shared, &mut stream, DiscoveryKind::Version, "/json/version")
            }
            Some(Route::List) => discovery(shared, &mut stream, DiscoveryKind::List, "/json/list"),
            Some(Route::Socket(_)) => http::status(&mut stream, 426, "Upgrade Required"),
            None => http::status(&mut stream, 404, "Not Found"),
        },
        (Request::Upgrade(upgrade), leftover) => {
            let Some(Route::Socket(path)) = shared.capability.route(&upgrade.path) else {
                return http::status(&mut stream, 404, "Not Found");
            };
            if shared.stopped() {
                return http::status(&mut stream, 403, "Forbidden");
            }
            if shared.is_the_persons() {
                return http::status(&mut stream, 503, "Waiting for the person");
            }
            if let Browser::Running(config) = &shared.browser {
                if !browser_socket_allowed(&config.upstream, path) {
                    return http::status(&mut stream, 403, "Forbidden");
                }
            }
            if shared.active.swap(true, Ordering::SeqCst) {
                return http::status(&mut stream, 409, "Conflict");
            }
            relay(shared, stream, leftover, path, &upgrade.key, decider);
            // Before the slot frees, so the next driver never reaches a browser that is stopping.
            shared.browser.finished();
            shared.active.store(false, Ordering::SeqCst);
        }
    }
}

/// When the operator named a browser socket, that is the only browser socket the relay opens.
/// Page sockets are unaffected.
fn browser_socket_allowed(upstream: &Upstream, path: &str) -> bool {
    match upstream.browser_path() {
        Some(named) if path.starts_with("/devtools/browser/") => path == named,
        _ => true,
    }
}

fn discovery(shared: &Shared, stream: &mut TcpStream, kind: DiscoveryKind, path: &str) {
    let answer = shared
        .browser
        .discovery(kind, path)
        .ok()
        .and_then(|body| rewrite(&body, kind, &shared.listen, &shared.capability).ok());
    match answer {
        Some(body) => {
            let _ = http::json(stream, &body);
        }
        None => http::status(stream, 502, "Bad Gateway"),
    }
}

fn relay(
    shared: &Arc<Shared>,
    mut client: TcpStream,
    leftover: Vec<u8>,
    path: &str,
    client_key: &str,
    deciders: &Arc<DeciderFactory>,
) {
    let decider: &DeciderFactory = deciders.as_ref();
    if !leftover.is_empty() {
        // A driver may not send frames before it has the upgrade answer.
        return http::status(&mut client, 400, "Bad Request");
    }
    let opened = match &shared.browser {
        Browser::Running(config) => {
            open_upstream(config, path).map(|(socket, leftover)| (socket, leftover, None, None))
        }
        Browser::Started(browser) => open_started(browser.as_ref(), path, deciders)
            .map(|(socket, gate, downloads)| (socket, Vec::new(), Some(gate), downloads)),
    };
    let Some((upstream, upstream_leftover, gate, downloads)) = opened else {
        return http::status(&mut client, 502, "Bad Gateway");
    };
    if std::io::Write::write_all(&mut client, &upgrade_response(client_key)).is_err()
        || client.set_read_timeout(None).is_err()
        || upstream.set_read_timeout(None).is_err()
    {
        return;
    }
    let tracker = match path.strip_prefix("/devtools/page/") {
        Some(target) => Tracker::for_page(target),
        None => Tracker::for_browser(),
    };
    let pump = Pump {
        client,
        client_leftover: Vec::new(),
        upstream,
        upstream_leftover,
        tracker,
        downloads,
        fills: shared.fills.get().cloned(),
        turn: shared.turn.get().cloned().unwrap_or_default(),
    };
    // Held until the connection ends. Without its watch, neither a stop nor the end of the session
    // could close the connection.
    let watched = shared.clone();
    let stopped: Arc<StopCheck> = Arc::new(move || watched.stopped());
    let Ok(_watch) = StopWatch::start(stopped, [&pump.client, &pump.upstream]) else {
        return;
    };
    match gate {
        Some(gate) => {
            let _ = run_gated(pump, gate, decider);
        }
        None => {
            let _ = pump.run(decider().as_mut());
        }
    }
}

/// Runs the driver's connection and the page gate until either ends, and ends the other with it:
/// no driver stays connected to a browser whose page loads nobody decides.
fn run_gated(pump: Pump, gate: PageGate, decider: &DeciderFactory) -> io::Result<()> {
    let gate_socket = gate.socket()?;
    gate_socket.set_read_timeout(None)?;
    let tied = [pump.client.try_clone()?, pump.upstream.try_clone()?];
    std::thread::scope(|scope| {
        let watching = std::thread::Builder::new()
            .name("guard-browser-page-gate".to_owned())
            .spawn_scoped(scope, move || {
                let _cut = CutOnEnd(tied);
                gate.run(decider().as_mut());
            })?;
        let ran = pump.run(&mut Gated(decider()));
        hang_up(&gate_socket);
        let _ = watching.join();
        ran
    })
}

/// Closes the driver's connection when the gate's thread ends, also when it ends by a panic.
struct CutOnEnd([TcpStream; 2]);

impl Drop for CutOnEnd {
    fn drop(&mut self) {
        for socket in &self.0 {
            hang_up(socket);
        }
    }
}

/// Connects a driver to the browser the relay started. Page loads are paused, and downloads sent
/// to the holding folder, before the driver can cause either.
fn open_started(
    browser: &dyn StartedBrowser,
    path: &str,
    deciders: &Arc<DeciderFactory>,
) -> Option<(TcpStream, PageGate, Option<Arc<Downloads>>)> {
    let pipe = browser.start().ok()?;
    let open = |path: &str| {
        let socket = pipe.connect(path).ok()?;
        limit_waits(&socket).ok()?;
        Some(socket)
    };
    let driver = open(path)?;
    let downloads = browser
        .holding_folder()
        .map(|holding| Arc::new(Downloads::new(holding, deciders.clone())));
    let behavior = downloads.as_ref().map(|downloads| downloads.behavior(None));
    let gate = PageGate::attach(open(STARTED_BROWSER_PATH)?, Vec::new(), behavior)?
        .with_downloads(downloads.clone());
    Some((driver, gate, downloads))
}

/// Opens the socket at `path` of the browser `config` names and completes its upgrade.
fn open_upstream(config: &RelayConfig, path: &str) -> Option<(TcpStream, Vec<u8>)> {
    let upstream = &config.upstream;
    let mut stream = connect(upstream).ok()?;
    let key = new_client_key().ok()?;
    let request = client_request(upstream.host(), path, &key, config.header()).ok()?;
    std::io::Write::write_all(&mut stream, &request).ok()?;
    let checked = http::read_head(&mut stream, |buf| {
        check_upgrade_response(buf, &key).map(|done| done.map(|used| ((), used)))
    });
    let ((), leftover) = checked.ok()?.ok()?;
    Some((stream, leftover))
}

/// How long the relay waits on the browser while a connection opens, and for any write.
fn limit_waits(stream: &TcpStream) -> io::Result<()> {
    stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
    stream.set_write_timeout(Some(WRITE_TIMEOUT))
}

fn connect(upstream: &Upstream) -> io::Result<TcpStream> {
    let mut last = io::Error::new(io::ErrorKind::NotFound, "no address for the browser");
    for address in upstream.host().to_socket_addrs()? {
        match TcpStream::connect_timeout(&address, HANDSHAKE_TIMEOUT) {
            Ok(stream) => {
                limit_waits(&stream)?;
                return Ok(stream);
            }
            Err(error) => last = error,
        }
    }
    Err(last)
}

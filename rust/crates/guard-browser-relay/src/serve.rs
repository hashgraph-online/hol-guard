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

impl Browser {
    /// Where the browser answers now, starting it when it is the relay's to start.
    fn upstream(&self) -> io::Result<Upstream> {
        match self {
            Self::Running(config) => Ok(config.upstream.clone()),
            Self::Started(browser) => browser.start(),
        }
    }

    /// A header the browser requires on the upgrade.
    fn header(&self) -> Option<(&str, &str)> {
        match self {
            Self::Running(config) => config
                .upstream_header
                .as_ref()
                .map(|(name, value)| (name.as_str(), value.as_str())),
            Self::Started(_) => None,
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
        .upstream()
        .and_then(|upstream| {
            let mut browser = connect(&upstream)?;
            http::fetch(&mut browser, upstream.host(), path)
        })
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
    let opened = shared.browser.upstream().ok().and_then(|browser| {
        let driver = open_upstream(&shared.browser, &browser, path)?;
        match shared.browser {
            Browser::Running(_) => Some((driver, None, None)),
            // Page loads are paused, and downloads sent to the holding folder, before the driver
            // can cause either.
            Browser::Started(ref started) => {
                let (socket, leftover) =
                    open_upstream(&shared.browser, &browser, STARTED_BROWSER_PATH)?;
                let downloads = started
                    .holding_folder()
                    .map(|holding| Arc::new(Downloads::new(holding, deciders.clone())));
                let behavior = downloads.as_ref().map(|downloads| downloads.behavior(None));
                let gate =
                    PageGate::attach(socket, leftover, behavior)?.with_downloads(downloads.clone());
                Some((driver, Some(gate), downloads))
            }
        }
    });
    let Some(((upstream, upstream_leftover), gate, downloads)) = opened else {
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

/// Opens the socket at `path` of the browser answering at `upstream` and completes its upgrade.
fn open_upstream(
    browser: &Browser,
    upstream: &Upstream,
    path: &str,
) -> Option<(TcpStream, Vec<u8>)> {
    let path = started_path(browser, upstream, path)?;
    let mut stream = connect(upstream).ok()?;
    let key = new_client_key().ok()?;
    let request = client_request(upstream.host(), path, &key, browser.header()).ok()?;
    std::io::Write::write_all(&mut stream, &request).ok()?;
    let checked = http::read_head(&mut stream, |buf| {
        check_upgrade_response(buf, &key).map(|done| done.map(|used| ((), used)))
    });
    let ((), leftover) = checked.ok()?.ok()?;
    Some((stream, leftover))
}

/// The socket path to open for the path the driver asked for. A browser the relay started serves
/// its own browser socket, under its real path or [`STARTED_BROWSER_PATH`], and its page sockets.
fn started_path<'a>(browser: &Browser, upstream: &'a Upstream, path: &'a str) -> Option<&'a str> {
    if matches!(browser, Browser::Started(_)) && path == STARTED_BROWSER_PATH {
        return upstream.browser_path();
    }
    browser_socket_allowed(upstream, path).then_some(path)
}

fn connect(upstream: &Upstream) -> io::Result<TcpStream> {
    let mut last = io::Error::new(io::ErrorKind::NotFound, "no address for the browser");
    for address in upstream.host().to_socket_addrs()? {
        match TcpStream::connect_timeout(&address, HANDSHAKE_TIMEOUT) {
            Ok(stream) => {
                stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
                stream.set_write_timeout(Some(WRITE_TIMEOUT))?;
                return Ok(stream);
            }
            Err(error) => last = error,
        }
    }
    Err(last)
}

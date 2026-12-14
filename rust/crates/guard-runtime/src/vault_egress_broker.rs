//! Ephemeral loopback credential-injecting egress broker for `hol-guard secrets run`.
//!
//! Instead of placing real API keys into a child process's environment, the
//! runner injects opaque single-run placeholder tokens (`gvt_<32-hex>`) and
//! starts this ephemeral broker on `127.0.0.1:<random-port>`. When the child
//! sends an HTTP/HTTPS request through the broker:
//!
//! 1. The broker checks every placeholder token in headers/query/body against
//!    that secret's exact `allowed_hosts` allowlist.
//! 2. Any attempt to send a placeholder to an undeclared host returns `403`
//!    (`vault_egress_host_denied`) and never touches the real secret.
//! 3. External traffic is HTTPS-only (`http://` is permitted only for loopback
//!    `127.0.0.1`/`localhost` test/dev endpoints); redirects are disabled (`0`).
//! 4. `Accept-Encoding` is forced to `identity` and compressed responses are
//!    refused so reflected credentials cannot slip past redaction in gzip bytes.

use std::collections::{BTreeMap, HashSet};
use std::io::Write;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use guard_command::egress_caller::{policy_send, EgressPolicy, EgressProxy};
use serde_json::json;
use zeroize::Zeroizing;

#[path = "vault_egress_http.rs"]
pub(crate) mod http;

use http::{
    host_matches, parse_target, read_http_request, redact_bytes, redact_intervals,
    substitute_bytes_and_verify, write_json_reply, ParsedTarget,
};

const MAX_RESPONSE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_CONCURRENT_CONNS: usize = 32;
const UPSTREAM_TIMEOUT_SECS: f64 = 120.0;
const HOP_BY_HOP_HEADERS: &[&str] = &[
    "host",
    "connection",
    "proxy-connection",
    "keep-alive",
    "transfer-encoding",
    "content-length",
    "accept-encoding",
    "te",
    "trailer",
    "upgrade",
    "proxy-authorization",
];

pub(crate) struct BrokerSecret {
    pub(crate) placeholder: String,
    pub(crate) value: Zeroizing<String>,
    pub(crate) allowed_hosts: Vec<String>,
}

pub(crate) struct BrokerStats {
    pub(crate) forwarded: usize,
    pub(crate) blocked: usize,
    pub(crate) redacted_responses: usize,
}

struct BrokerState {
    secrets: Vec<BrokerSecret>,
    all_allowed_hosts: HashSet<String>,
    forwarded: AtomicUsize,
    blocked: AtomicUsize,
    redacted_responses: AtomicUsize,
    active_conns: AtomicUsize,
    workers: Mutex<Vec<JoinHandle<()>>>,
    shutdown: AtomicBool,
}

pub(crate) struct VaultEgressBroker {
    addr: SocketAddr,
    state: Arc<BrokerState>,
    worker: Option<JoinHandle<()>>,
}

struct ExactUrlPolicy {
    allowed_url: String,
    loopback_direct: bool,
}

impl EgressPolicy for ExactUrlPolicy {
    fn validate(&self, url: &str) -> Result<(), String> {
        if url == self.allowed_url {
            Ok(())
        } else {
            Err("vault_egress_redirect_denied".to_owned())
        }
    }

    fn proxy(&self, _url: &str) -> EgressProxy {
        if self.loopback_direct {
            EgressProxy::Direct
        } else {
            EgressProxy::Environment
        }
    }
}

pub(crate) fn mint_placeholder_token() -> Result<String, String> {
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| "vault_entropy_unavailable".to_owned())?;
    Ok(format!("gvt_{}", hex::encode(bytes)))
}

impl VaultEgressBroker {
    pub(crate) fn start(secrets: Vec<BrokerSecret>) -> Result<Self, String> {
        let mut all_allowed_hosts = HashSet::new();
        for secret in &secrets {
            for host in &secret.allowed_hosts {
                all_allowed_hosts.insert(host.clone());
            }
        }
        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|_| "vault_egress_broker_bind_failed".to_owned())?;
        let addr = listener
            .local_addr()
            .map_err(|_| "vault_egress_broker_bind_failed".to_owned())?;
        let state = Arc::new(BrokerState {
            secrets,
            all_allowed_hosts,
            forwarded: AtomicUsize::new(0),
            blocked: AtomicUsize::new(0),
            redacted_responses: AtomicUsize::new(0),
            active_conns: AtomicUsize::new(0),
            workers: Mutex::new(Vec::new()),
            shutdown: AtomicBool::new(false),
        });
        let worker_state = Arc::clone(&state);
        let worker = thread::Builder::new()
            .name("vault-egress-broker".to_owned())
            .spawn(move || accept_loop(listener, worker_state))
            .map_err(|_| "vault_egress_broker_spawn_failed".to_owned())?;
        Ok(Self {
            addr,
            state,
            worker: Some(worker),
        })
    }

    pub(crate) fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.addr.port())
    }

    fn shutdown_workers(&mut self) {
        self.state.shutdown.store(true, Ordering::Release);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(200));
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        let handles: Vec<JoinHandle<()>> = self
            .state
            .workers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .drain(..)
            .collect();
        for handle in handles {
            let _ = handle.join();
        }
    }

    pub(crate) fn stop(mut self) -> BrokerStats {
        self.shutdown_workers();
        BrokerStats {
            forwarded: self.state.forwarded.load(Ordering::Acquire),
            blocked: self.state.blocked.load(Ordering::Acquire),
            redacted_responses: self.state.redacted_responses.load(Ordering::Acquire),
        }
    }
}

impl Drop for VaultEgressBroker {
    fn drop(&mut self) {
        self.shutdown_workers();
    }
}

fn accept_loop(listener: TcpListener, state: Arc<BrokerState>) {
    for stream in listener.incoming() {
        if state.shutdown.load(Ordering::Acquire) {
            break;
        }
        let Ok(mut stream) = stream else {
            continue;
        };
        let prev = state.active_conns.fetch_add(1, Ordering::AcqRel);
        if prev >= MAX_CONCURRENT_CONNS {
            state.active_conns.fetch_sub(1, Ordering::AcqRel);
            write_json_reply(
                &mut stream,
                503,
                "Service Unavailable",
                json!({"ok": false, "error": "vault_egress_broker_busy"}),
            );
            continue;
        }
        let conn_state = Arc::clone(&state);
        if let Ok(handle) = thread::Builder::new()
            .name("vault-egress-conn".to_owned())
            .spawn(move || {
                handle_connection(stream, &conn_state);
                conn_state.active_conns.fetch_sub(1, Ordering::AcqRel);
            })
        {
            let mut list = state.workers.lock().unwrap_or_else(|p| p.into_inner());
            list.retain(|h| !h.is_finished());
            list.push(handle);
        } else {
            state.active_conns.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

fn substitute_and_verify(
    text: &str,
    target: &ParsedTarget,
    secrets: &[BrokerSecret],
    matched_any_secret: &mut bool,
) -> Result<Zeroizing<String>, &'static str> {
    let mut current = Zeroizing::new(text.to_owned());
    for secret in secrets {
        if current.contains(secret.placeholder.as_str()) {
            *matched_any_secret = true;
            if !host_matches(&secret.allowed_hosts, &target.authority, target.scheme) {
                return Err("vault_egress_host_denied");
            }
            let replaced = current.replace(secret.placeholder.as_str(), secret.value.as_str());
            *current = replaced;
        }
    }
    Ok(current)
}

fn is_compressed_encoding(headers: &BTreeMap<String, String>) -> bool {
    headers
        .get("content-encoding")
        .map(|val| {
            let norm = val.trim().to_ascii_lowercase();
            !norm.is_empty() && norm != "identity"
        })
        .unwrap_or(false)
}

fn handle_connection(mut stream: TcpStream, state: &BrokerState) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let req = match read_http_request(&stream) {
        Ok(parsed) => parsed,
        Err((status, code)) => {
            write_json_reply(
                &mut stream,
                status,
                "Error",
                json!({"ok": false, "error": code}),
            );
            return;
        }
    };
    let (method, raw_target, headers, body_bytes) =
        (req.method, req.raw_target, req.headers, req.body);
    let target = match parse_target(&raw_target) {
        Ok(target) => target,
        Err((status, code)) => {
            if status == 403 {
                state.blocked.fetch_add(1, Ordering::AcqRel);
            }
            write_json_reply(
                &mut stream,
                status,
                "Forbidden",
                json!({"ok": false, "error": code}),
            );
            return;
        }
    };

    let mut matched_secret = false;
    let resolved_url =
        match substitute_and_verify(&target.url, &target, &state.secrets, &mut matched_secret) {
            Ok(url) => url,
            Err(code) => {
                state.blocked.fetch_add(1, Ordering::AcqRel);
                write_json_reply(
                    &mut stream,
                    403,
                    "Forbidden",
                    json!({"ok": false, "error": code, "host": target.authority}),
                );
                return;
            }
        };
    let mut forward_headers: BTreeMap<String, String> = BTreeMap::new();
    for (name, value) in &headers {
        if HOP_BY_HOP_HEADERS.contains(&name.as_str()) {
            continue;
        }
        let substituted =
            match substitute_and_verify(value, &target, &state.secrets, &mut matched_secret) {
                Ok(val) => val,
                Err(code) => {
                    state.blocked.fetch_add(1, Ordering::AcqRel);
                    write_json_reply(
                        &mut stream,
                        403,
                        "Forbidden",
                        json!({"ok": false, "error": code, "host": target.authority}),
                    );
                    return;
                }
            };
        forward_headers.insert(name.clone(), (*substituted).clone());
    }
    forward_headers.insert("accept-encoding".to_owned(), "identity".to_owned());

    let forward_body = if body_bytes.is_empty() {
        None
    } else {
        let substituted_bytes = match substitute_bytes_and_verify(
            body_bytes,
            &target,
            &state.secrets,
            &mut matched_secret,
        ) {
            Ok(val) => val,
            Err(code) => {
                state.blocked.fetch_add(1, Ordering::AcqRel);
                write_json_reply(
                    &mut stream,
                    403,
                    "Forbidden",
                    json!({"ok": false, "error": code, "host": target.authority}),
                );
                return;
            }
        };
        let Ok(body_str) = String::from_utf8(substituted_bytes.to_vec()) else {
            write_json_reply(
                &mut stream,
                415,
                "Unsupported Media Type",
                json!({"ok": false, "error": "vault_egress_binary_body_unsupported"}),
            );
            return;
        };
        Some(body_str)
    };

    if !matched_secret {
        let union: Vec<String> = state.all_allowed_hosts.iter().cloned().collect();
        if !host_matches(&union, &target.authority, target.scheme) {
            state.blocked.fetch_add(1, Ordering::AcqRel);
            write_json_reply(
                &mut stream,
                403,
                "Forbidden",
                json!({"ok": false, "error": "vault_egress_host_denied", "host": target.authority}),
            );
            return;
        }
    }

    let policy = ExactUrlPolicy {
        allowed_url: (*resolved_url).clone(),
        loopback_direct: target.is_loopback,
    };
    let (status, resp_headers, resp_body) = match policy_send(
        &method,
        &resolved_url,
        forward_headers,
        forward_body,
        UPSTREAM_TIMEOUT_SECS,
        0,
        MAX_RESPONSE_BYTES,
        &policy,
    ) {
        Ok(exchange) => exchange,
        Err(_) => {
            write_json_reply(
                &mut stream,
                502,
                "Bad Gateway",
                json!({"ok": false, "error": "vault_egress_upstream_failed"}),
            );
            return;
        }
    };

    if is_compressed_encoding(&resp_headers) {
        state.blocked.fetch_add(1, Ordering::AcqRel);
        write_json_reply(
            &mut stream,
            502,
            "Bad Gateway",
            json!({"ok": false, "error": "vault_egress_compressed_response_refused"}),
        );
        return;
    }

    let is_head = method == "HEAD";
    let upstream_content_length = resp_headers.get("content-length").cloned();
    let (scrubbed_body, body_redacted) = if is_head {
        (Vec::new(), false)
    } else {
        redact_bytes(resp_body, &state.secrets)
    };
    let needles: Vec<&[u8]> = state.secrets.iter().map(|s| s.value.as_bytes()).collect();
    let mut header_redacted = false;
    let mut head = format!("HTTP/1.1 {status} OK\r\n");
    for (name, value) in resp_headers {
        if HOP_BY_HOP_HEADERS.contains(&name.as_str()) {
            continue;
        }
        let (clean_name_bytes, name_hit) = redact_intervals(name.as_bytes(), &needles, None);
        if name_hit {
            header_redacted = true;
            continue;
        }
        let (clean_val_bytes, val_hit) = redact_intervals(value.as_bytes(), &needles, None);
        if val_hit {
            header_redacted = true;
        }
        let clean_name = String::from_utf8_lossy(&clean_name_bytes);
        let clean_val = String::from_utf8_lossy(&clean_val_bytes);
        head.push_str(&format!("{clean_name}: {clean_val}\r\n"));
    }
    let content_length = if is_head {
        upstream_content_length.unwrap_or_else(|| "0".to_owned())
    } else {
        scrubbed_body.len().to_string()
    };
    head.push_str(&format!(
        "Content-Length: {content_length}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"
    ));
    if body_redacted || header_redacted {
        state.redacted_responses.fetch_add(1, Ordering::AcqRel);
    }
    state.forwarded.fetch_add(1, Ordering::AcqRel);
    let _ = stream.write_all(head.as_bytes());
    if !is_head {
        let _ = stream.write_all(&scrubbed_body);
    }
    let _ = stream.flush();
}

//! The native MCP relay's `tools/call` authority: one resident round trip.
//!
//! Each call is sent to the live resident that runs this executable as one
//! `mcp_relay_decide` request, which builds the identity, evaluates the tool
//! policy, routes the call and queues the evidence the proxy would record.
//! A forward's evidence is held under a ticket, and the relay commits it with
//! `mcp_relay_commit` once the child answered, as the proxy records a forward
//! only after the child's response. A forward the relay drops at the catalog
//! boundary, and one whose decision answer never arrived, is never committed.
//! Each forward carries its own ticket, so a nested call never commits or
//! drops the outer call's record. Commits run after the host has the
//! response; a ticket a full drain kept is retried after a later forward.
//! The facts the proxy fixes for a session (the launch fingerprint, the
//! server identity, the workspace the approval hash binds and the launcher
//! paths) are computed once, so no call hashes the executable again.
//!
//! A call the proxy forwards only after claiming its saved approval comes
//! back as a held claim. Once the relay's own drain found the catalog the
//! decision saw still current, it sends that ticket with `mcp_relay_claim`
//! to the same resident, never a rediscovered one, which claims the approval,
//! re-decides the call and answers it as the proxy answers after its claim.
//!
//! The relay answers only what the resident decided. A call it cannot send
//! as the proxy would see it (arguments whose key order or numbers the
//! decoded map lost, an empty tool name), a resident
//! that cannot be reached, and every deferred decision get the proxy's
//! fail-closed "no native decision" response.

use std::collections::VecDeque;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};

use crate::claude_hook_bridge_http::remaining;
use crate::managed_policy_load::ManagedPolicySource;
use crate::mcp_relay_args::RelayArgs;
use crate::mcp_relay_authority::{
    blocked_response, no_decision_response, tool_name, undecided_response, ClaimTicket,
    ForwardTicket, RelayAuthority, ToolCallVerdict,
};
use crate::mcp_relay_catalog::{CatalogSnapshot, RelayCatalog};
use crate::mcp_relay_decide::inline::Reply as InlineReply;
use crate::mcp_relay_launch::Launch;
use crate::mcp_relay_package_eval::{evaluate_package_request, PackageEvalFacts};
use crate::mcp_relay_pending::COMMIT_RESULT_SCHEMA;
use crate::resident_state::ResidentState;
use crate::supply_chain_eval_transport::ResidentEvalTransport;
use zeroize::Zeroizing;

const STATE_DIRECTORY: &str = "native-runtime";
const RESULT_SCHEMA: &str = "guard-mcp-relay-decide-result.v1";
/// A resident that may have seen a call is never asked about it twice, so this is all the time its
/// answer gets. The first call of a session takes longer than a second on a busy Windows machine.
const DECIDE_TIMEOUT: Duration = Duration::from_millis(if cfg!(windows) { 3_000 } else { 1_000 });
const COMMIT_TIMEOUT: Duration = Duration::from_millis(250);
/// The resident rolls a claim back unless it can commit well before this.
const CLAIM_TIMEOUT: Duration = Duration::from_millis(3_000);
const MINIMUM_TIMEOUT: Duration = Duration::from_millis(50);
/// Tickets a full drain kept, retried later; the oldest is dropped beyond it.
const MAX_RETAINED: usize = 16;
/// The session facts every decision request carries.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct RelayFacts {
    guard_home: String,
    workspace: Option<String>,
    hash_workspace: String,
    harness: String,
    server_name: String,
    source_scope: String,
    config_path: String,
    transport: String,
    server_id: Option<String>,
    fingerprint: Map<String, Value>,
    server_identity: Value,
    launcher_path: Option<String>,
    /// The proxy's own `PATH`, as set.
    path: Option<String>,
    launcher_home: String,
    /// The relay's working directory, which the proxy reports as its own.
    cwd: Option<String>,
    /// This relay's random agent-session id, sent on browser calls (BP-T127).
    /// `None` when the random draw failed: the relay then sends no session
    /// rather than refusing every call.
    noise_session: Option<String>,
    /// How many times the user had stopped every browser session when this relay started
    /// (BPN-T070), sent on browser calls. `None` while the store cannot be read.
    browser_stops: Option<i64>,
}

/// The process facts the proxy reads from its own environment.
pub(crate) struct ProcessFacts {
    pub(crate) path: Option<OsString>,
    pub(crate) home: Option<OsString>,
    pub(crate) cwd: Option<PathBuf>,
}

impl ProcessFacts {
    pub(crate) fn current() -> Self {
        Self {
            path: std::env::var_os("PATH"),
            home: crate::mcp_relay_args::user_home(),
            cwd: std::env::current_dir().ok(),
        }
    }
}

/// A resident this relay reached, kept for the next call.
struct Resident {
    state: ResidentState,
    token: Zeroizing<Vec<u8>>,
    /// The digest this relay's own durable copy is published under, when it
    /// runs as one.
    durable_digest: Option<String>,
}

/// The decision authority the relay ships with.
pub(crate) struct ResidentRelayAuthority {
    facts: Option<RelayFacts>,
    resident: Option<Resident>,
    commits: Commits,
    /// Asks the daemon to prepare the lane when a call is deferred.
    kick: Option<Box<dyn crate::mcp_relay_lane::LaneKick>>,
    /// The lane was not ready at startup and the first call has not waited
    /// for it yet.
    warming: bool,
    /// Decides the page loads of a browser Guard started, so no answer it takes is read by the
    /// agent (`browser_driver_page_load.rs`).
    page_loads: bool,
    /// The relayed catalog's report, until the resident records it.
    report: Option<report::CatalogReport>,
    /// The last browser answer, on its way to the resident.
    feed: Option<leak::Feed>,
    /// Answers the resident has not confirmed yet, oldest first.
    unfed: std::collections::VecDeque<Vec<u8>>,
    clean: clean::CleanSession,
    first_click: first_click::FirstClick,
    /// `_inline_prompt_available`: the client declared the `elicitation`
    /// capability in its `initialize`, so a route may ask for the prompt.
    inline_available: bool,
    /// The answer to the prompt the relay just raised, which the next decide
    /// of that same call carries. One slot: the relay hands the answer over
    /// with nothing else running, and the next request spends it.
    inline_answer: Option<InlineReply>,
    /// BP-T062: the page the relayed browser session is on.
    page: crate::mcp_relay_browser_page::BrowserPage,
}

/// What a commit request did with one ticket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sent {
    Committed,
    /// The record may still be held: a full drain or an unanswered request.
    Retained,
    /// The resident holds no record for the ticket.
    Gone,
}

/// Tickets of answered forwards the relay still has to commit.
#[derive(Debug, Default)]
struct Commits {
    /// Forwards the child answered, committed once the host has the response.
    due: Vec<String>,
    /// Tickets whose record may still be held, oldest first.
    retained: VecDeque<String>,
    /// The tickets among them in whose calls Guard typed a saved password.
    filled: Vec<String>,
}

impl Commits {
    fn retain(&mut self, ticket: String) {
        if self.retained.len() >= MAX_RETAINED {
            self.retained.pop_front();
        }
        self.retained.push_back(ticket);
    }

    /// After a forward, commit the retained tickets and then the due ones,
    /// stopping at the first the resident did not take; each ticket is
    /// single-use, so a retry never records a call twice.
    /// Adds the ticket of the answered call `message`.
    fn add(&mut self, ticket: Option<String>, message: &Value) {
        if crate::browser_fill_relay::typed(message) {
            self.filled.extend(ticket.clone());
        }
        self.due.extend(ticket);
    }

    fn settle(&mut self, mut send: impl FnMut(&str, bool) -> Sent) {
        if self.due.is_empty() {
            return;
        }
        let mut work: Vec<String> = self.retained.drain(..).collect();
        work.append(&mut self.due);
        let mut open = true;
        for ticket in work {
            let filled = self.filled.contains(&ticket);
            let sent = if open {
                send(&ticket, filled)
            } else {
                Sent::Retained
            };
            if sent == Sent::Retained {
                open = false;
                self.retain(ticket);
            }
        }
        let kept = &self.retained;
        self.filled.retain(|ticket| kept.contains(ticket));
    }
}

impl ResidentRelayAuthority {
    /// Without session facts every call is answered "no native decision".
    pub(crate) fn new(args: &RelayArgs, launch: &Launch, process: &ProcessFacts) -> Self {
        Self {
            facts: relay_facts(args, launch, process),
            resident: None,
            commits: Commits::default(),
            kick: None,
            warming: false,
            page_loads: false,
            report: None,
            feed: None,
            unfed: Default::default(),
            clean: clean::CleanSession::of_launch(&args.args, &launch.launch_env),
            first_click: first_click::FirstClick::of_launch(
                clean::CleanSession::of_launch(&args.args, &launch.launch_env).holds(),
            ),
            inline_available: false,
            inline_answer: None,
            page: Default::default(),
        }
    }

    /// Queue a completed forward's evidence for the daemon's drain.
    fn commit(&self, ticket: &str, filled: bool) -> Sent {
        let (Some(facts), Some(resident)) = (self.facts.as_ref(), self.resident.as_ref()) else {
            return Sent::Retained;
        };
        let mut request = json!({"guard_home": facts.guard_home, "ticket": ticket});
        if filled {
            request["filled"] = json!(true);
        }
        let payload = json!({"operation": "mcp_relay_commit", "request": request});
        let Ok(payload) = serde_json::to_vec(&payload) else {
            return Sent::Retained;
        };
        // Only the resident that issued the ticket holds its record.
        match send(resident, &payload, Instant::now() + COMMIT_TIMEOUT) {
            Ok(output) => committed(&output),
            Err(_) => Sent::Retained,
        }
    }

    fn exchange(&mut self, guard_home: &Path, payload: &[u8]) -> Option<Vec<u8>> {
        self.exchange_until(guard_home, payload, Instant::now() + DECIDE_TIMEOUT)
    }

    fn exchange_until(
        &mut self,
        guard_home: &Path,
        payload: &[u8],
        deadline: Instant,
    ) -> Option<Vec<u8>> {
        let state_base = guard_home.join(STATE_DIRECTORY);
        let previous = match self.resident.take() {
            Some(resident) => match send(&resident, payload, deadline) {
                Ok(output) => {
                    self.resident = Some(resident);
                    return Some(output);
                }
                Err(retryable) => Some((resident.state, retryable)),
            },
            None => None,
        };
        let fresh = discover(&state_base)?;
        // A resident that may have seen the request is never asked again: a
        // retry goes only to a restarted resident or follows a teardown
        // before authentication.
        if let Some((state, retryable)) = previous {
            let same = state.process_id == fresh.state.process_id
                && state.process_start_marker == fresh.state.process_start_marker;
            if same && !retryable {
                self.resident = Some(fresh);
                return None;
            }
        }
        // The fresh resident is held whether or not its send landed: it is the
        // one this round went to, so it is the one a caller reading the lane's
        // runtime records the round against. A send that failed because the
        // resident is gone fails the same way on the next call, which
        // rediscovers from there.
        let output = send(&fresh, payload, deadline);
        self.resident = Some(fresh);
        output.ok()
    }

    /// Build the claim request one round sends.
    fn claim_payload(
        &self,
        ticket: &str,
        evaluation: Option<Map<String, Value>>,
    ) -> Option<Vec<u8>> {
        let facts = self.facts.as_ref()?;
        let mut request = json!({"guard_home": facts.guard_home, "ticket": ticket});
        if let Some(evaluation) = evaluation {
            request
                .as_object_mut()?
                .insert("package_evaluation".to_string(), Value::Object(evaluation));
        }
        serde_json::to_vec(&json!({"operation": "mcp_relay_claim", "request": request})).ok()
    }

    /// Send one claim round to the resident that decided the call.
    ///
    /// Only that resident holds the claim, and a round that spends it is never
    /// repeated: a lost answer spends nothing twice.
    fn send_claim(&self, payload: &[u8]) -> Option<Vec<u8>> {
        let resident = self.resident.as_ref()?;
        send(resident, payload, Instant::now() + CLAIM_TIMEOUT).ok()
    }

    /// Evaluate the package request one call carries, and build the decide
    /// request that carries the verdict back.
    ///
    /// The evaluation travels on the lane the decision travels on, and its
    /// rounds are requests like any other (`ResidentLane`). An evaluation that
    /// settles on no verdict, a call whose intent this process does not read
    /// and an environment the proxy could not have sent all leave the call
    /// undecided, which fails it closed.
    fn evaluated(&mut self, request: &Value) -> Option<Vec<u8>> {
        let environment = request::process_environment()?;
        // The decide path's evaluation is the pre-claim one, which the proxy
        // runs with no external-archive network of its own.
        let evaluation = self.evaluation(request, false)?;
        request::evaluated_request(request, environment, evaluation)
    }

    /// Evaluate the package request one call carries.
    ///
    /// `external_archive_network` is the authorization the proxy gives the
    /// evaluation it runs after a claim and withholds from the one it runs
    /// before (`runtime_mcp.py:1832`).
    fn evaluation(
        &mut self,
        request: &Value,
        external_archive_network: bool,
    ) -> Option<Map<String, Value>> {
        let intent = crate::mcp_relay_decide::relayed_package_intent(request.clone())?;
        let session = self.facts.as_ref()?;
        let guard_home = session.guard_home.clone();
        let workspace = session.workspace.clone();
        let harness = session.harness.clone();
        let source_scope = session.source_scope.clone();
        let config_path = session.config_path.clone();
        let facts = PackageEvalFacts {
            guard_home: &guard_home,
            workspace: workspace.as_deref(),
            harness: &harness,
            source_scope: &source_scope,
            config_path: &config_path,
        };
        let home = PathBuf::from(&guard_home);
        let mut transport = ResidentEvalTransport::new(self, &home);
        let settled = evaluate_package_request(
            &facts,
            &intent,
            external_archive_network,
            &ManagedPolicySource::native(),
            &mut transport,
        )
        .ok()?;
        // Neither evaluation retains a verified archive: `package_eval_request`
        // asks for none, so no answer here binds one. An evaluation that
        // demands the binding is answered as the refusal instead
        // (`mcp_relay_decide_package_archive.rs`). A retained blob would make
        // that answer wrong, and this process has no path to the proxy's
        // binding, so the call fails closed.
        if !settled.retained_archives.is_empty() {
            // `_cleanup_external_archive_downloads` (`runtime_mcp.py:1795`):
            // whatever answers the call, no staged blob outlives it.
            for archive in &settled.retained_archives {
                archive.cleanup();
            }
            return None;
        }
        settled.payload.as_object().cloned()
    }

    /// Tell the resident this call has no evaluation to decide from.
    ///
    /// The relay has already failed this call closed; the resident answers
    /// with the refusal the lane names. That answer no longer changes later
    /// sessions: the server stays with the relay, and its later package calls
    /// are decided as usual.
    /// Tells the resident the evaluation did not settle, and returns the
    /// cause its reply names, so a superseded runtime still says so.
    fn mark_unsettled(&mut self, guard_home: &Path, request: &Value) -> String {
        let Some(payload) = request::unsettled_payload(request) else {
            return defer::REQUEST_UNSENDABLE.to_owned();
        };
        defer::reply_cause(self.exchange(guard_home, &payload).as_deref())
    }
}

/// The first live resident of this caller's own runtime, with its token.
fn discover(state_base: &Path) -> Option<Resident> {
    // Discovery checks the directory's privacy; it must already exist.
    if !std::fs::symlink_metadata(state_base).is_ok_and(|metadata| metadata.is_dir()) {
        return None;
    }
    let durable_digest = crate::resident_state::durable_runtime_digest(state_base);
    let states = crate::resident_state::discover_same_executable_states(state_base).ok()?;
    states.into_iter().find_map(|(_scope, _digest, state)| {
        crate::resident_state::validate_direct_lane_process_identity(
            state.process_id,
            &state.process_start_marker,
            &state.runtime_sha256,
            durable_digest.as_deref(),
        )
        .ok()?;
        let token = crate::resident_state::token_from_state(&state).ok()?;
        Some(Resident {
            state,
            token,
            durable_digest: durable_digest.clone(),
        })
    })
}

/// Send once; `Err(true)` when the connection was torn down before the
/// resident could read the request.
fn send(resident: &Resident, payload: &[u8], deadline: Instant) -> Result<Vec<u8>, bool> {
    let timeout = remaining(deadline);
    if timeout < MINIMUM_TIMEOUT {
        return Err(false);
    }
    let identity = crate::resident_client::ExpectedProcessIdentity {
        process_id: resident.state.process_id,
        start_marker: &resident.state.process_start_marker,
        runtime: crate::resident_client::ExpectedRuntime::for_direct_lane(
            &resident.state.runtime_sha256,
            resident.durable_digest.as_deref(),
        ),
    };
    crate::resident_client::send_request_for_digest_detailed(
        &resident.state.transport,
        &resident.state.endpoint,
        &resident.token,
        payload,
        timeout,
        &identity,
    )
    .map_err(|error| error.retryable_teardown)
}

#[path = "mcp_relay_resident_authority.rs"]
mod authority;
#[path = "mcp_relay_resident_browser.rs"]
mod browser;
#[path = "mcp_relay_resident_clean.rs"]
mod clean;
#[path = "mcp_relay_resident_defer.rs"]
pub(crate) mod defer;
#[path = "mcp_relay_resident_first_click.rs"]
mod first_click;
#[path = "mcp_relay_resident_lane.rs"]
mod lane;
#[path = "mcp_relay_resident_leak.rs"]
mod leak;
#[path = "mcp_relay_python_wire.rs"]
mod python_wire;
#[path = "mcp_relay_resident_reclaim.rs"]
mod reclaim;
#[path = "mcp_relay_resident_report.rs"]
mod report;
#[path = "mcp_relay_resident_request.rs"]
pub(crate) mod request;
use authority::committed;
#[cfg(test)]
use authority::{prepare, reply, Reply};
use python_wire::python_canonical;
use request::{decide_request, relay_facts};

#[cfg(test)]
#[path = "mcp_relay_resident_tests.rs"]
mod tests;
#[cfg(test)]
#[path = "mcp_relay_resident_wire_tests.rs"]
mod wire_tests;

//! The resident relay authority's trait answers and the decide wire: how a
//! `tools/call` becomes a decide request and how the resident's reply is read.

use super::*;
/// A package evaluation borrows the same lane a decision travels on: the
/// resident is already discovered, its direct-lane identity already checked,
/// and an evaluation's rounds are requests like any other.
impl crate::supply_chain_eval_transport::ResidentLane for ResidentRelayAuthority {
    fn exchange_until(&mut self, payload: &[u8], deadline: Instant) -> Option<Vec<u8>> {
        let guard_home = PathBuf::from(&self.facts.as_ref()?.guard_home);
        ResidentRelayAuthority::exchange_until(self, &guard_home, payload, deadline)
    }

    fn runtime_sha256(&self) -> Option<String> {
        self.resident
            .as_ref()
            .map(|resident| resident.state.runtime_sha256.clone())
    }
}

impl RelayAuthority for ResidentRelayAuthority {
    fn decide(
        &mut self,
        message: &Value,
        params: &Map<String, Value>,
        order: Option<&[String]>,
        catalog: &RelayCatalog,
    ) -> ToolCallVerdict {
        let id = message.get("id");
        let no_decision = || ToolCallVerdict::Respond(no_decision_response(id, params));
        let Some(facts) = self.facts.as_ref() else {
            defer::note(defer::FACTS_UNAVAILABLE);
            return no_decision();
        };
        // The answer belongs to this call: the relay raised its prompt with
        // nothing else running, so the next request it sends spends it.
        let answer = self.inline_answer.take();
        // A decide carrying an answer never offers the probe: the probe's
        // offer returns before the answer is read, which would drop it.
        let may_probe = self.page.may_probe() && answer.is_none();
        // Read before the page is taken for the request, which borrows the session's page.
        let blank_source = self.page.blank_source();
        let inline = json!({
            "available": self.inline_available,
            "answer": answer,
        });
        let started = self.page.started_package();
        let page = self.page.for_decide();
        // The site to remember as allowed, when the answer says a site grant allowed the call:
        // a mock or a saved secret is probed for as well. A source probe before an explicit
        // local navigation does not create a site grant.
        let confirmed_page = page
            .filter(|page| {
                page.confirmed
                    && !params.get("arguments").is_some_and(
                        guard_command::browser_mcp_intent::has_explicit_local_destination,
                    )
            })
            .map(|page| page.url.to_owned());
        let Some((message, mut request, expected)) =
            prepare(facts, message, order, catalog, &inline, page, may_probe)
        else {
            defer::note(defer::REQUEST_UNSENDABLE);
            return no_decision();
        };
        let mut request = with_blank_source(request, blank_source);
        // BPN-T074: sent only when set, so every other request reads as it did before.
        if crate::browser_fill_relay::ready(started, params) {
            request["browser_fill_ready"] = Value::Bool(true);
        }
        let Some(payload) = request::decide_payload(&request) else {
            defer::note(defer::REQUEST_UNSENDABLE);
            return no_decision();
        };
        let guard_home = PathBuf::from(&facts.guard_home);
        // The resident scopes a browser grant by the driver tools the
        // session's catalog covers, so a report still in flight lands first.
        self.await_report();
        self.warm_up();
        let mut output = self.exchange(&guard_home, &payload);
        // Retries share one budget: each is bounded by it, and none starts
        // without the time a resident needs to answer.
        // A defer the daemon's republish clears is waited on for longer: an
        // approval re-signs the store and the daemon republishes it unasked,
        // closing the lane meanwhile, and the call then reads it.
        let mut window = crate::mcp_relay_lane::RetryWindow::starting(Instant::now());
        while reply_of(output.as_deref()).is_none() {
            let code = output.as_deref().and_then(defer::defer_code);
            let deadline = window.deadline(code.as_deref());
            if !self.rekick(output.as_deref(), deadline) || remaining(deadline) < MINIMUM_TIMEOUT {
                break;
            }
            output = self.exchange_until(&guard_home, &payload, deadline);
        }
        // A package call is decided from an evaluation whose archive and
        // registry rounds this relay performs, which the decide round trip
        // cannot hold. The resident asks for it once and the same call is sent
        // again with it attached.
        if matches!(reply_of(output.as_deref()), Some(Reply::Evaluate { .. })) {
            let Some(payload) = self.evaluated(&request) else {
                let cause = self.mark_unsettled(&guard_home, &request);
                defer::note(defer::PACKAGE_UNEVALUATED);
                return ToolCallVerdict::Respond(undecided_response(id, params, &cause));
            };
            output = self.exchange(&guard_home, &payload);
        }
        let mut granted_page = None;
        let verdict = match output.as_deref().and_then(reply) {
            Some(Reply::Forward { ticket, site_grant }) => {
                granted_page = confirmed_page.filter(|_| site_grant);
                ToolCallVerdict::Forward(ForwardTicket {
                    message,
                    expected,
                    evidence: Some(ticket),
                })
            }
            Some(Reply::Claim { ticket }) => ToolCallVerdict::Claim(ClaimTicket {
                message,
                expected,
                claim: ticket,
                request,
            }),
            Some(Reply::Elicit { params }) => ToolCallVerdict::Elicit(params),
            Some(Reply::ConfirmPage { params }) => ToolCallVerdict::ConfirmPage(params),
            Some(Reply::Block { message, data }) => ToolCallVerdict::Respond(blocked_response(
                id,
                &tool_name(params),
                Some(&message),
                Some(data),
            )),
            // The evaluation travels with the second send, so a second request
            // for one is an answer this exchange cannot take.
            Some(Reply::Evaluate { .. }) => {
                let cause = self.mark_unsettled(&guard_home, &request);
                defer::note(defer::PACKAGE_UNDECIDED);
                ToolCallVerdict::Respond(undecided_response(id, params, &cause))
            }
            None => {
                let cause = defer::reply_cause(output.as_deref());
                defer::note(&cause);
                ToolCallVerdict::Respond(undecided_response(id, params, &cause))
            }
        };
        let verdict = self.with_secrets(verdict);
        match &verdict {
            ToolCallVerdict::Respond(_) => self.flush_direct_evidence(&guard_home),
            ToolCallVerdict::Forward(ticket) => {
                self.page.cover(&ticket.message);
                match granted_page {
                    Some(url) => self.page.forwarding_on_confirmed(&url),
                    None => self.page.forwarding(),
                }
            }
            _ => {}
        }
        verdict
    }

    fn claim(&mut self, ticket: ClaimTicket) -> ToolCallVerdict {
        let Some(payload) = self.claim_payload(&ticket.claim, None) else {
            return unsettled(&ticket);
        };
        let mut answered = self.send_claim(&payload);
        let asked = answered.as_deref().and_then(reply);
        // A package call's claim is spent against an evaluation the authority
        // runs after the claim, whose archive and registry rounds this relay
        // performs. The claim request cannot carry them either, so the
        // authority holds the same rows against a fresh ticket and asks for
        // the evaluation. The round that asked spent nothing.
        if let Some(Reply::Evaluate { ticket: Some(held) }) = asked {
            let Some(evaluation) = self.evaluation(&ticket.request, true) else {
                return unsettled(&ticket);
            };
            let Some(payload) = self.claim_payload(&held, Some(evaluation)) else {
                return unsettled(&ticket);
            };
            answered = self.send_claim(&payload);
        }
        match answered.as_deref().and_then(reply) {
            Some(Reply::Forward {
                ticket: evidence, ..
            }) => {
                let verdict = self.with_secrets(ToolCallVerdict::Forward(ForwardTicket {
                    message: ticket.message,
                    expected: ticket.expected,
                    evidence: Some(evidence),
                }));
                if let ToolCallVerdict::Forward(ticket) = &verdict {
                    self.page.cover(&ticket.message);
                    self.page.forwarding();
                }
                verdict
            }
            Some(Reply::Block { message, data }) => {
                let params = ticket
                    .message
                    .get("params")
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                ToolCallVerdict::Respond(blocked_response(
                    ticket.message.get("id"),
                    &tool_name(&params),
                    Some(&message),
                    Some(data),
                ))
            }
            // The decision the claim settles was already made, so a second
            // claim and a prompt are answers this exchange cannot take. The
            // evaluation travels with the second claim, so a second request
            // for one cannot be taken either.
            Some(Reply::Claim { .. })
            | Some(Reply::Elicit { .. })
            | Some(Reply::Evaluate { .. })
            | Some(Reply::ConfirmPage { .. }) => unsettled(&ticket),
            // A refused claim names its cause as a refused decision does, so
            // a version skew asks for a restart or repair the same way.
            None => ToolCallVerdict::Respond(refused_claim(&ticket.message, answered.as_deref())),
        }
    }

    fn boundary_changed(&mut self, ticket: ForwardTicket) -> Value {
        // The call was never written, so its evidence is never committed.
        self.page.uncover(&ticket.message);
        self.page.not_written();
        let params = ticket
            .message
            .get("params")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        no_decision_response(ticket.message.get("id"), &params)
    }

    fn complete(&mut self, ticket: ForwardTicket, mut response: Value) -> Value {
        crate::browser_fill_relay::clean(self.page.started_package(), &mut response);
        self.commits.due.extend(ticket.evidence);
        self.page.uncover(&ticket.message);
        self.page.answered(&response);
        response
    }

    fn settle(&mut self) {
        let mut commits = std::mem::take(&mut self.commits);
        commits.settle(|ticket| self.commit(ticket));
        self.commits = commits;
        self.poll_report();
    }

    fn client_capabilities(&mut self, params: Option<&Value>) {
        // `_record_client_capabilities`: only a declared `elicitation` object
        // offers the prompt, so anything else leaves the queue route alone.
        self.inline_available = params
            .and_then(|params| params.get("capabilities"))
            .and_then(Value::as_object)
            .is_some_and(|capabilities| {
                capabilities
                    .get("elicitation")
                    .is_some_and(Value::is_object)
            });
    }

    fn elicited(&mut self, answer: Option<&Value>) {
        // `_request_inline_approval` answers an unanswered prompt with a
        // cancel, which falls through to the approval queue.
        self.inline_answer = Some(answer.map_or(InlineReply::Fallthrough, InlineReply::classify));
    }

    fn page_probed(&mut self, response: Option<&Value>) {
        self.page.probed(response);
    }

    fn catalog_complete(&mut self, tools: &[Value]) {
        if self.page.started_package().is_some() {
            crate::browser_driver_page_load::share_listed_tools(tools);
        }
        self.report_server(tools);
    }
}

impl ResidentRelayAuthority {
    /// Readies the saved secrets an allowed call types (BPN-T074). When one cannot be read, the
    /// call is refused instead: it was never written, so its evidence is never committed.
    fn with_secrets(&self, verdict: ToolCallVerdict) -> ToolCallVerdict {
        let (ToolCallVerdict::Forward(ticket), Some(facts)) = (&verdict, self.facts.as_ref())
        else {
            return verdict;
        };
        let home = Path::new(&facts.guard_home);
        let opened =
            crate::browser_fill_relay::open(home, self.page.started_package(), &ticket.message);
        let Err((_, line)) = opened else {
            return verdict;
        };
        let tool = ticket.message.get("params").and_then(Value::as_object);
        ToolCallVerdict::Respond(blocked_response(
            ticket.message.get("id"),
            &tool.map(tool_name).unwrap_or_default(),
            Some(line),
            Some(json!({"approvalRequests": [], "guardPolicyAction": "block"})),
        ))
    }

    /// Commit evidence queued by this decision before the relay answers the
    /// client. The daemon drain remains the normal path, while this bounded
    /// pass closes the response-to-inbox race for short-lived relay sessions.
    fn flush_direct_evidence(&mut self, guard_home: &Path) {
        let payload = json!({
            "operation": "hook_direct_evidence_commit",
            "deadline_budget_ms": 500,
            "request": {
                "guard_home": guard_home,
                "batch": {"budget_ms": 250, "shutdown": false},
            },
        });
        let Ok(payload) = serde_json::to_vec(&payload) else {
            return;
        };
        let _ = self.exchange_until(
            guard_home,
            &payload,
            Instant::now() + Duration::from_millis(500),
        );
    }
}

/// The frame the child would read and the decide request built from it, or
/// `None` when the call is not sent. The proxy writes the child
/// `json.dumps(json.loads(frame))`, so the request, its evidence and the
/// forwarded frame all come from that one rewrite. An id the rewrite would
/// change is not sent: the host correlates the answer by the id it sent.
pub(super) fn prepare(
    facts: &RelayFacts,
    message: &Value,
    order: Option<&[String]>,
    catalog: &RelayCatalog,
    inline: &Value,
    page: Option<crate::mcp_relay_browser_page::SentPage<'_>>,
    may_probe: bool,
) -> Option<(Value, Value, CatalogSnapshot)> {
    let frame = python_canonical(message).filter(|frame| frame.get("id") == message.get("id"))?;
    let call = frame.get("params")?.as_object()?;
    let (mut request, expected) = decide_request(facts, call, order, catalog, inline)?;
    // BP-T062: only a known page is sent, so a call decided without one, and
    // every call of a relay that has seen no page, reads as it did before.
    // `confirmed`, `left_granted_site` and `reached_mid_task` are sent only when set, so their
    // absence reads as it did before too.
    if let Some(sent) = page {
        let mut page = json!({"url": sent.url});
        for (flag, set) in [
            ("confirmed", sent.confirmed),
            ("left_granted_site", sent.left_granted_site),
            ("reached_mid_task", sent.reached_mid_task),
        ] {
            if set {
                page[flag] = Value::Bool(true);
            }
        }
        // BP-T086: a confirmed page's script inventory, sent only when there is one.
        if !sent.script_hashes.is_empty() {
            page["script_hashes"] = json!(sent.script_hashes);
        }
        // PRD B5: the granted site, sent only when a grant covered one.
        if let Some(granted) = sent.granted_origin {
            page["granted_origin"] = json!(granted);
        }
        request
            .as_object_mut()?
            .insert("browser_page".to_owned(), page);
    } else if may_probe {
        // BP-T057: no page is known, so the resident may ask for the probe once.
        request
            .as_object_mut()?
            .insert("browser_page_probe".to_owned(), Value::Bool(true));
    }
    Some((frame, request, expected))
}

/// BP-T062: the verified blank source travels with the decide request, sent only when the relay
/// has one, so a request without it reads as it did before. A resident that predates the field
/// rejects it, so the call fails closed until the resident is restarted.
pub(super) fn with_blank_source(mut request: Value, blank_source: bool) -> Value {
    if blank_source {
        if let Some(object) = request.as_object_mut() {
            object.insert("browser_blank_source".to_owned(), Value::Bool(true));
        }
    }
    request
}

/// How the resident answered one commit.
pub(super) fn committed(output: &[u8]) -> Sent {
    let Ok(result) = serde_json::from_slice::<Value>(output) else {
        return Sent::Retained;
    };
    if result.get("schema").and_then(Value::as_str) != Some(COMMIT_RESULT_SCHEMA) {
        return Sent::Retained;
    }
    let flag = |name: &str| result.get(name).and_then(Value::as_bool);
    match (flag("committed"), flag("retained")) {
        (Some(true), _) => Sent::Committed,
        (Some(false), Some(false)) => Sent::Gone,
        _ => Sent::Retained,
    }
}

/// What the resident decided.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Reply {
    Forward {
        ticket: String,
        /// A site grant allowed the call on the page Guard confirmed.
        site_grant: bool,
    },
    Claim {
        ticket: String,
    },
    Block {
        message: String,
        data: Value,
    },
    /// Raise the client's inline prompt, then decide this call again.
    Elicit {
        params: Value,
    },
    /// Evaluate the package request this call carries, then ask again with
    /// the evaluation attached: a decide with no ticket is decided again, and
    /// a claim carries the ticket its rows are held against again.
    Evaluate {
        ticket: Option<String>,
    },
    /// Send the driver's page probe with these `tools/call` params, then
    /// decide this call again with the page it reports.
    ConfirmPage {
        params: Value,
    },
}

/// The answer to a claim the authority refused, named by its cause.
pub(super) fn refused_claim(message: &Value, answered: Option<&[u8]>) -> Value {
    let cause = defer::reply_cause(answered);
    defer::note(&cause);
    let params = message
        .get("params")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    undecided_response(message.get("id"), &params, &cause)
}

fn reply_of(output: Option<&[u8]>) -> Option<Reply> {
    output.and_then(reply)
}

pub(super) fn reply(output: &[u8]) -> Option<Reply> {
    let result: Value = serde_json::from_slice(output).ok()?;
    if result.get("schema")?.as_str()? != RESULT_SCHEMA {
        return None;
    }
    let ticket = || {
        result
            .get("ticket")?
            .as_str()
            .filter(|ticket| !ticket.is_empty())
            .map(str::to_owned)
    };
    match result.get("outcome")?.as_str()? {
        "forward" => Some(Reply::Forward {
            ticket: ticket()?,
            site_grant: result.get("site_grant").and_then(Value::as_bool) == Some(true),
        }),
        "claim" => Some(Reply::Claim { ticket: ticket()? }),
        "evaluate" => Some(Reply::Evaluate { ticket: ticket() }),
        "elicit" => Some(Reply::Elicit {
            params: result
                .get("params")
                .filter(|params| params.is_object())?
                .clone(),
        }),
        "confirm_page" => Some(Reply::ConfirmPage {
            params: result
                .get("params")
                .filter(|params| {
                    params.get("name").is_some_and(Value::is_string)
                        && params.get("arguments").is_some_and(Value::is_object)
                })?
                .clone(),
        }),
        "block" => Some(Reply::Block {
            message: result.get("message")?.as_str()?.to_owned(),
            data: result.get("data").filter(|data| data.is_object())?.clone(),
        }),
        _ => None,
    }
}

/// A claim that settled nothing: its cause is named on stderr, and the call is answered with no
/// decision.
fn unsettled(ticket: &ClaimTicket) -> ToolCallVerdict {
    defer::note(defer::CLAIM_UNSETTLED);
    ToolCallVerdict::Respond(ticket.no_decision())
}

#[cfg(test)]
#[path = "mcp_relay_resident_claim_tests.rs"]
mod claim_tests;

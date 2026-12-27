//! What the relay does for a driver whose browser Guard started: saved secrets, and the person's
//! turn (`browser_turn.rs`).

use guard_command::browser_leak_address::site_of;
use guard_command::browser_mcp_intent::classify_operation;
use guard_contracts::BrowserIntentV1;

use super::*;
use crate::browser_live::turn;
use crate::browser_turn::{desk, tool, Session};

impl ResidentRelayAuthority {
    /// Readies the saved secrets an allowed call types (BPN-T074). When one cannot be read, the
    /// call is refused instead: it was never written, so its evidence is never committed.
    pub(super) fn with_secrets(&self, verdict: ToolCallVerdict) -> ToolCallVerdict {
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

    /// Adds Guard's own tool to the driver's list.
    pub(super) fn offer_turns(&self, listing: &mut Value) {
        if self.page.started_package().is_none() {
            return;
        }
        tool::offer(listing);
        // The hook leaves the call to this relay only on this record.
        if let Some(session) = self.turn_session() {
            if let Some(store) = crate::browser_live::open(&session.guard_home) {
                let now = crate::browser_live::now_unix();
                let _ = turn::offer_tool(&store.connection, &session.key, now);
            }
        }
    }

    /// Answers the call of Guard's own tool, and every call while the person has the browser.
    pub(super) fn answer_for_the_person(
        &mut self,
        id: Option<&Value>,
        params: &Map<String, Value>,
    ) -> Option<Value> {
        self.page.started_package()?;
        let site = self.page.current().and_then(site_of);
        let session = self.turn_session();
        let answer = tool::answer(desk(), session.as_ref(), site, id, params);
        self.person_had_it();
        answer
    }

    /// After a turn nothing Guard knew about the page holds: the person may have signed in, and
    /// may have left it.
    pub(super) fn person_had_it(&mut self) {
        let over = self.page.started_package().is_some() && !desk().is_on();
        if over && self.first_click.handed_over(desk().turns()) {
            self.clean.end();
            self.page.moved_by_the_person();
        }
    }

    /// What the agent gets instead of an answer that came while the person had the browser: the
    /// step began before, and its answer may show what the person did.
    pub(super) fn kept_from_the_agent(&mut self, response: &Value) -> Option<Value> {
        self.page.started_package()?;
        if !desk().is_on() && self.first_click.knows(desk().turns()) {
            return None;
        }
        self.person_had_it();
        Some(tool::still(response.get("id")))
    }

    /// The step `message` is over. The page it led to may need a person.
    pub(super) fn look_for_the_person(&self, message: &Value) {
        let Some(facts) = self
            .facts
            .as_ref()
            .filter(|_| self.page.started_package().is_some())
        else {
            return;
        };
        let moved = message
            .pointer("/params/name")
            .and_then(Value::as_str)
            .and_then(|name| classify_operation(name, &facts.server_name))
            .is_some_and(|intent| intent != BrowserIntentV1::Inspect);
        if let Some(session) = moved.then(|| self.turn_session()).flatten() {
            desk().look_after_a_step(session);
        }
    }

    fn turn_session(&self) -> Option<Session> {
        let facts = self.facts.as_ref()?;
        Session::of_this_relay(&facts.guard_home, &facts.harness)
    }
}

//! The tool an agent calls a person with, and what it hears while the person has the browser.
//!
//! Guard adds the tool to the list of a driver whose browser it started. The call never reaches
//! the driver: the relay answers it. While the turn lasts, every other call is answered here too.

use std::time::Duration;

use guard_command::browser_hook_mcp::HookBrowserMcpCall;
use serde_json::{json, Map, Value};

use super::{Begun, Desk, Ending, Session};
use crate::browser_live::turn::Reason;

/// The tool's name in the driver's list.
pub(crate) const NAME: &str = "guard_ask_person";
/// How long a call waits for a turn that is under way, well below what a client allows.
const PATIENCE: Duration = Duration::from_secs(20);

const STARTED: &str = "The person was asked to take over the browser. It is their turn now, and \
    you see nothing of it. Call this tool again to wait for them.";
const STILL: &str = "Guard is waiting for the person. Call guard_ask_person again to go on \
    waiting. Do not try another way in.";
const NO_WINDOW: &str = "This browser has no window a person can use. Tell the user in your \
    answer that a person has to do this step.";
const NO_PAGE: &str = "No page is open. Open the page the person is needed on first.";
const NO_MORE: &str = "The person was asked before in this session and will not be asked again. \
    Tell the user in your answer which step is left for them.";
const FAILED: &str = "Guard could not hand over the browser. Tell the user in your answer which \
    step is left for them.";
const WHICH: &str = "Say why a person is needed: second-factor, passkey, company-login or captcha.";

/// Adds the tool to the driver's answer to `tools/list`. Only the last page of a list gets it, and
/// never next to a tool of the same name.
pub(crate) fn offer(response: &mut Value) {
    let Some(result) = response.get_mut("result").and_then(Value::as_object_mut) else {
        return;
    };
    if result.get("nextCursor").is_some_and(|next| !next.is_null()) {
        return;
    }
    let Some(tools) = result.get_mut("tools").and_then(Value::as_array_mut) else {
        return;
    };
    if tools
        .iter()
        .any(|tool| tool.get("name").and_then(Value::as_str) == Some(NAME))
    {
        return;
    }
    tools.push(json!({
        "name": NAME,
        "description": "Hands the browser to the person for a step only they can do: a code from \
            a second device, a passkey, a company sign-in or a captcha. The person gets a notice. \
            You see nothing of the browser until they are done. Call it again to wait for them.",
        "inputSchema": {
            "type": "object",
            "properties": {"reason": {
                "type": "string",
                "enum": Reason::EVERY.map(Reason::name),
                "description": "What the person is needed for.",
            }},
            "required": ["reason"],
            "additionalProperties": false,
        },
    }));
}

/// Whether a browser call an AI tool's hook read is this tool, with nothing but its reason. The hook
/// leaves it to the relay, which answers it: calling a person must not cost a card first. A call
/// that carries anything else keeps the hook's review.
pub(crate) fn hook_calls(call: &HookBrowserMcpCall) -> bool {
    let named = call.artifact.command.as_deref().is_some_and(|tool| {
        tool.strip_suffix(NAME).is_some_and(|before| {
            before.is_empty() || ["__", ":", "."].iter().any(|mark| before.ends_with(mark))
        })
    });
    named && reason_of(&call.arguments).is_some()
}

/// The reason a call names, when it names nothing else.
fn reason_of(arguments: &Value) -> Option<Reason> {
    let fields = arguments.as_object().filter(|fields| fields.len() == 1)?;
    Reason::parse(fields.get("reason")?.as_str()?)
}

/// The answer to the call `params`, when it is the tool's own or comes during the person's turn.
/// `None` lets the call go on.
pub(crate) fn answer(
    desk: &std::sync::Arc<Desk>,
    session: Option<&Session>,
    site: Option<String>,
    id: Option<&Value>,
    params: &Map<String, Value>,
) -> Option<Value> {
    if params.get("name").and_then(Value::as_str) != Some(NAME) {
        return desk.is_on().then(|| said(id, STILL, true));
    }
    if desk.is_on() && !desk.wait(PATIENCE) {
        return Some(said(id, STILL, false));
    }
    if let Some(ending) = desk.take_ending() {
        return Some(said(id, over(ending), false));
    }
    let Some(reason) = params.get("arguments").and_then(reason_of) else {
        return Some(said(id, WHICH, true));
    };
    let stopped = session.and_then(|session| {
        let key = Some(session.key.clone());
        crate::browser_live::relay::SessionHold::of(session.guard_home.clone(), key).line()
    });
    if let Some(line) = stopped {
        return Some(said(id, line, true));
    }
    let begun = session.map_or(Begun::Failed, |session| desk.begin(session, reason, site));
    let (text, is_error) = match begun {
        Begun::Yes => (STARTED, false),
        Begun::Already => (STILL, false),
        Begun::NoWindow => (NO_WINDOW, true),
        Begun::NoPage => (NO_PAGE, true),
        Begun::NoMore => (NO_MORE, true),
        Begun::Failed => (FAILED, true),
    };
    Some(said(id, text, is_error))
}

const fn over(ending: Ending) -> &'static str {
    match ending {
        Ending::GivenBack => {
            "The person gave the browser back. Read the page to see where it stands."
        }
        Ending::Finished => {
            "The person finished the sign-in. Read the page to see where it stands."
        }
        Ending::Closed => "The person closed the page. Open it again if you still need it.",
        Ending::TimeUp => {
            "The person did not finish in time. Tell the user in your answer which step is left \
             for them."
        }
    }
}

/// The answer to a step that may not reach the agent, because the person has the browser.
pub(crate) fn still(id: Option<&Value>) -> Value {
    said(id, STILL, true)
}

fn said(id: Option<&Value>, text: &str, is_error: bool) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id.cloned().unwrap_or(Value::Null),
        "result": {"content": [{"type": "text", "text": text}], "isError": is_error},
    })
}

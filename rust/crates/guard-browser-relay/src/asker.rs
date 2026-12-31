//! Guard's own questions to a page, on the driver's connection (BPN-T074).
//!
//! The relay adds an evaluation to the commands it sends and keeps the answer: the driver never
//! sees either. Ids count down from the largest the protocol takes, far from a driver's own, which
//! count up from one.

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, SyncSender};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use serde_json::{json, Value};

use crate::message::Message;
use crate::pump::leading_id;
use crate::wire::Writer;

/// How long a page has to answer. A page stopped at a dialog never does.
const ANSWER_WITHIN: Duration = Duration::from_secs(5);
const LARGEST_ID: u64 = i32::MAX as u64;

#[derive(Default)]
pub(crate) struct Asker {
    asked: AtomicU64,
    waiting: Mutex<HashMap<u64, SyncSender<Option<Value>>>>,
}

impl Asker {
    /// Evaluates `expression` in the page of `session` and waits for the text it returns.
    /// `taken` tells whether a command of the driver still waits for its answer under an id.
    pub(crate) fn ask(
        &self,
        browser: &Writer,
        session: Option<&str>,
        expression: &str,
        taken: &dyn Fn(u64) -> bool,
    ) -> Option<String> {
        let params = json!({"expression": expression, "returnByValue": true, "silent": true});
        let result = self.command(browser, session, "Runtime.evaluate", params, taken)?;
        result["result"]["value"].as_str().map(str::to_owned)
    }

    /// Sends a command of Guard's own and waits for its result.
    pub(crate) fn command(
        &self,
        browser: &Writer,
        session: Option<&str>,
        method: &str,
        params: Value,
        taken: &dyn Fn(u64) -> bool,
    ) -> Option<Value> {
        let (answer, answered) = sync_channel(1);
        // A late answer is still Guard's own, so its id stays known and never reaches the driver.
        self.send(browser, session, method, params, taken, answer)
            .ok()
            .and_then(|()| answered.recv_timeout(ANSWER_WITHIN).ok())
            .flatten()
    }

    /// Sends a command of Guard's own. The driver does not hear its answer, and nobody waits.
    pub(crate) fn tell(
        &self,
        browser: &Writer,
        session: Option<&str>,
        method: &str,
        params: Value,
        taken: &dyn Fn(u64) -> bool,
    ) -> io::Result<()> {
        self.send(browser, session, method, params, taken, sync_channel(1).0)
    }

    fn send(
        &self,
        browser: &Writer,
        session: Option<&str>,
        method: &str,
        params: Value,
        taken: &dyn Fn(u64) -> bool,
        answer: SyncSender<Option<Value>>,
    ) -> io::Result<()> {
        let id = loop {
            let id = LARGEST_ID - self.asked.fetch_add(1, Ordering::SeqCst) % (LARGEST_ID / 2);
            let mut waiting = self.lock();
            // Looked at under this lock, so an answer the driver waits for never finds a waiter of
            // Guard's. The driver takes its id before it looks here, so one of the two always sees
            // the other, and it holds no lock while it looks.
            if !waiting.contains_key(&id) && !taken(id) {
                waiting.insert(id, answer);
                break id;
            }
        };
        let mut command = json!({"id": id, "method": method, "params": params});
        if let Some(session) = session {
            command["sessionId"] = Value::from(session);
        }
        browser.send(&Message::Text(command.to_string()))
    }

    /// Whether a question under `id` still has no answer. The driver may not use that id meanwhile.
    pub(crate) fn awaits(&self, id: u64) -> bool {
        self.lock().contains_key(&id)
    }

    /// Whether `message` from the browser answers one of Guard's questions. It is then spent.
    pub(crate) fn take(&self, message: &str) -> bool {
        let Some(id) = leading_id(message).filter(|id| *id > LARGEST_ID / 2) else {
            return false;
        };
        let Some(waiting) = self.lock().remove(&id) else {
            return false;
        };
        let result = serde_json::from_str::<Value>(message)
            .ok()
            .and_then(|mut answer| answer.get_mut("result").map(Value::take));
        let _ = waiting.try_send(result);
        true
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<u64, SyncSender<Option<Value>>>> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

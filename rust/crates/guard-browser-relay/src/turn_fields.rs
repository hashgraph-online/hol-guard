//! What the person typed leaves the page before the agent sees the page again (SBP-T062).
//!
//! When a turn begins Guard notes what every field holds, and when it ends it empties the fields
//! that hold something else. Neither needs a hint in the page's code. On a page that opened during
//! the turn there is no note, so there it empties the fields somebody typed in. A field for a code or
//! a password is emptied whatever the note says. Both run in a world of Guard's own in every frame,
//! which the page can neither see nor change, and reach the parts a page closed to its own code.
//!
//! An editable part of a page may be a box for a code, or a document of the person's. One named as
//! a code or a password is emptied. Any other that may hold what the person typed is not touched:
//! the page is left for an empty one.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

use crate::pump::Link;

/// The name of Guard's own world in a page. The driver never hears of it.
pub(crate) const WORLD: &str = "hol-guard-turn";
/// A note this late may hold what the person typed, so it is not taken. Nobody types a code in less.
pub(crate) const NOTE_WITHIN: Duration = Duration::from_millis(300);
/// A page may move while it is asked, so it is asked again.
const TRIES: usize = 2;
/// All the pages together get this long. After it a page is left.
pub(crate) const EMPTY_WITHIN: Duration = Duration::from_secs(10);
const FIELDS: &str = r#"(noting, begun, within, ...closed) => {
  const full = (node) => 'value' in node ? node.value : node.textContent.trim();
  if (noting === 'again') {
    const emptied = globalThis.holGuardEmptied ?? [];
    delete globalThis.holGuardEmptied;
    return emptied.some(full) ? 'left' : 'done';
  }
  if (noting && Date.now() - begun > within) return 'late';
  const before = noting ? undefined : globalThis.holGuardFields;
  const fields = new WeakMap();
  const untyped = ['checkbox', 'radio', 'button', 'submit', 'reset', 'image', 'file', 'range', 'color'];
  const secret = /one-time|otp|passw/i;
  const named = (node) => ['id', 'name', 'autocomplete', 'aria-label', 'placeholder', 'data-placeholder']
    .some((name) => secret.test(node.getAttribute(name) ?? ''));
  let left = false;
  const emptied = [];
  const touched = (node, root) => {
    if (secret.test(`${node.type} ${node.autocomplete} ${node.name} ${node.id}`)) return true;
    if (before && before.has(node)) return before.get(node) !== node.value;
    if (node.type === 'hidden') return false;
    try {
      if (node.matches(':user-valid, :user-invalid')) return true;
    } catch {}
    return node === root.activeElement || node.value !== node.defaultValue;
  };
  const roots = [document, ...closed];
  while (roots.length) {
    const root = roots.pop();
    for (const node of root.querySelectorAll('*')) {
      if (node.shadowRoot) roots.push(node.shadowRoot);
      const typed = node instanceof HTMLInputElement || node instanceof HTMLTextAreaElement;
      if (!typed && node.isContentEditable && !node.parentElement?.isContentEditable) {
        const text = node.textContent;
        if (noting) {
          fields.set(node, text);
        } else if (text.trim() && named(node)) {
          node.textContent = '';
          node.dispatchEvent(new Event('input', { bubbles: true }));
          emptied.push(node);
        } else if (text.trim() && before?.get(node) !== text) {
          left = true;
        }
        continue;
      }
      if (!typed || untyped.includes(node.type)) continue;
      if (noting) {
        fields.set(node, node.value);
      } else if (node.value && touched(node, root)) {
        node.value = '';
        node.dispatchEvent(new Event('input', { bubbles: true }));
        emptied.push(node);
      }
    }
  }
  // The page can put a text back, in this field or in one before it.
  if (emptied.some(full)) left = true;
  if (noting) globalThis.holGuardFields = fields;
  else {
    delete globalThis.holGuardFields;
    globalThis.holGuardEmptied = emptied;
  }
  return left ? 'left' : 'done';
}"#;

impl Link {
    /// Notes what the fields hold as the turn begins.
    pub(crate) fn note_fields(&self, begun: SystemTime) {
        let begun = begun.duration_since(UNIX_EPOCH).unwrap_or_default();
        let begun = u64::try_from(begun.as_millis()).unwrap_or_default();
        let noting = [
            json!(true),
            json!(begun),
            json!(NOTE_WITHIN.as_millis() as u64),
        ];
        let until = Instant::now() + EMPTY_WITHIN;
        self.on_every_page(|page| self.in_every_frame(page, &noting, until));
    }

    /// Empties the fields the person typed in. A page that does not say it did so is left for an
    /// empty one: what it shows may be the person's. A page that stays all the same is not handed
    /// back, so its connection ends.
    pub(crate) fn empty_fields(&self, pages: &[Option<String>], until: Instant) {
        let emptying = [json!(false), json!(0), json!(0)];
        // Emptying a field in one frame can fill one in a frame that was emptied before.
        let again = [json!("again"), json!(0), json!(0)];
        self.on_pages(pages, |page| {
            // Not every driver asked to hear of another document in the page.
            self.order_by(until, page, "Page.enable", json!({}));
            if (0..TRIES).any(|_| {
                self.in_every_frame(page, &emptying, until)
                    && self.in_every_frame(page, &again, until)
            }) {
                return;
            }
            // Waits, so that the driver finds the empty page.
            let left = self.order(page, "Page.navigate", json!({"url": "about:blank"}));
            let is_left = left.is_some_and(|left| left["errorText"].is_null());
            if !is_left && self.shows(page) {
                self.cut();
            }
        });
    }

    /// Runs [`FIELDS`] in each frame of one page. False when one of them did not answer.
    fn in_every_frame(&self, page: Option<&str>, arguments: &[Value], until: Instant) -> bool {
        let tree = self.order_by(until, page, "Page.getFrameTree", json!({}));
        let mut frames = Vec::new();
        if let Some(tree) = &tree {
            frames_of(&tree["frameTree"], &mut frames);
        }
        !frames.is_empty()
            && frames.iter().all(|frame| {
                self.in_frame(page, frame, arguments, until)
                    .is_some_and(|answer| {
                        let said = answer["result"]["value"].as_str();
                        said.is_some_and(|said| said != "left")
                    })
            })
    }

    /// An order that is not given once the time is up, so a slow page ends the turn like one that
    /// does not answer.
    fn order_by(
        &self,
        until: Instant,
        page: Option<&str>,
        method: &str,
        params: Value,
    ) -> Option<Value> {
        (Instant::now() < until)
            .then(|| self.order(page, method, params))
            .flatten()
    }

    fn in_frame(
        &self,
        page: Option<&str>,
        frame: &str,
        arguments: &[Value],
        until: Instant,
    ) -> Option<Value> {
        let world = json!({"frameId": frame, "worldName": WORLD});
        let world = self.order_by(until, page, "Page.createIsolatedWorld", world)?;
        let world = world["executionContextId"].as_i64()?;
        let document = json!({"expression": "document", "contextId": world, "silent": true});
        let document = self.order_by(until, page, "Runtime.evaluate", document)?;
        // Describing starts no tracking, so the driver's own view of the page stays as it was.
        let described = json!({
            "objectId": document["result"]["objectId"], "depth": -1, "pierce": true,
        });
        let described = self.order_by(until, page, "DOM.describeNode", described)?;
        let mut closed = Vec::new();
        closed_roots(&described["node"], &mut closed);
        let mut call: Vec<_> = arguments
            .iter()
            .map(|value| json!({ "value": value }))
            .collect();
        for root in closed {
            let root = json!({"backendNodeId": root, "executionContextId": world});
            let root = self.order_by(until, page, "DOM.resolveNode", root)?;
            call.push(json!({"objectId": root["object"]["objectId"].as_str()?}));
        }
        let call = json!({
            "functionDeclaration": FIELDS, "executionContextId": world, "arguments": call,
            "returnByValue": true, "silent": true,
        });
        self.order_by(until, page, "Runtime.callFunctionOn", call)
    }
}

/// The parts of a frame's document that its own scripts cannot reach. A frame within has its own
/// turn.
fn closed_roots(node: &Value, roots: &mut Vec<i64>) {
    let mut left = vec![node];
    while let Some(node) = left.pop() {
        for root in node["shadowRoots"].as_array().into_iter().flatten() {
            if root["shadowRootType"] == "closed" {
                roots.extend(root["backendNodeId"].as_i64());
            }
            left.push(root);
        }
        left.extend(node["children"].as_array().into_iter().flatten());
    }
}

fn frames_of(tree: &Value, frames: &mut Vec<String>) {
    if let Some(id) = tree["frame"]["id"].as_str() {
        frames.push(id.to_owned());
    }
    for child in tree["childFrames"].as_array().into_iter().flatten() {
        frames_of(child, frames);
    }
}

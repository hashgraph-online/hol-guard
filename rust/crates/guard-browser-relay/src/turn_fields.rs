//! What the person typed leaves the page before the agent sees the page again (SBP-T062).
//!
//! When a turn begins Guard notes what every field holds, and when it ends it empties the fields
//! that hold something else. Neither needs a hint in the page's code. On a page that opened during
//! the turn there is no note, so there it empties the fields somebody typed in. Both run in a world
//! of Guard's own in every frame, which the page can neither see nor change.

use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

use crate::pump::Link;

/// The name of Guard's own world in a page. The driver never hears of it.
pub(crate) const WORLD: &str = "hol-guard-turn";
/// A note this late may hold what the person typed, so it is not taken.
const NOTE_WITHIN_MS: u32 = 3000;
/// A page may move while it is asked, so it is asked again.
const TRIES: usize = 2;
const FIELDS: &str = r#"((noting, begun, within) => {
  if (noting && Date.now() - begun > within) return 'late';
  const before = noting ? undefined : globalThis.holGuardFields;
  const fields = new WeakMap();
  const untyped = ['checkbox', 'radio', 'button', 'submit', 'reset', 'image', 'file', 'range', 'color'];
  const touched = (node, root) => {
    if (before && before.has(node)) return before.get(node) !== node.value;
    if (/one-time|otp|passw/i.test(`${node.type} ${node.autocomplete} ${node.name} ${node.id}`)) return true;
    if (node.type === 'hidden') return false;
    try {
      if (node.matches(':user-valid, :user-invalid')) return true;
    } catch {}
    return node === root.activeElement || node.value !== node.defaultValue;
  };
  const roots = [document];
  while (roots.length) {
    const root = roots.pop();
    for (const node of root.querySelectorAll('*')) {
      if (node.shadowRoot) roots.push(node.shadowRoot);
      const typed = node instanceof HTMLInputElement || node instanceof HTMLTextAreaElement;
      if (!typed || untyped.includes(node.type)) continue;
      if (noting) {
        fields.set(node, node.value);
      } else if (node.value && touched(node, root)) {
        node.value = '';
        node.dispatchEvent(new Event('input', { bubbles: true }));
      }
    }
  }
  if (noting) globalThis.holGuardFields = fields;
  else delete globalThis.holGuardFields;
  return 'done';
})"#;

impl Link {
    /// Notes what the fields hold as the turn begins.
    pub(crate) fn note_fields(&self, begun: SystemTime) {
        let begun = begun.duration_since(UNIX_EPOCH).unwrap_or_default();
        let script = format!("{FIELDS}(true, {}, {NOTE_WITHIN_MS})", begun.as_millis());
        self.on_every_page(|page| self.in_every_frame(page, &script));
    }

    /// Empties the fields the person typed in. A page that does not say it did so is left for an
    /// empty one: what it shows may be the person's.
    pub(crate) fn empty_fields(&self) {
        let script = format!("{FIELDS}(false, 0, 0)");
        self.on_every_page(|page| {
            if !(0..TRIES).any(|_| self.in_every_frame(page, &script)) {
                // Waits, so that the driver finds the empty page.
                self.order(page, "Page.navigate", json!({"url": "about:blank"}));
            }
        });
    }

    /// Runs `script` in each frame of one page. False when one of them did not answer.
    fn in_every_frame(&self, page: Option<&str>, script: &str) -> bool {
        let tree = self.order(page, "Page.getFrameTree", json!({}));
        let mut frames = Vec::new();
        if let Some(tree) = &tree {
            frames_of(&tree["frameTree"], &mut frames);
        }
        if frames.is_empty() {
            return self.ask(page, script).is_some();
        }
        frames.iter().all(|frame| {
            let world = json!({"frameId": frame, "worldName": WORLD});
            let world = self.order(page, "Page.createIsolatedWorld", world);
            let Some(world) = world.and_then(|made| made["executionContextId"].as_i64()) else {
                return false;
            };
            let asked = json!({
                "expression": script, "contextId": world, "returnByValue": true, "silent": true,
            });
            self.order(page, "Runtime.evaluate", asked)
                .is_some_and(|answer| answer["result"]["value"].is_string())
        })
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

//! The size `hol-guard context lean on` picks when the user names none.
//!
//! Guard's long chats were run at 60,000 tokens and went on with about 30,000
//! after a summary. A chat with long instructions or many tools goes on with
//! more, and at 60,000 Codex would sum it up again after a few requests. So
//! the size leaves the same kind of room above the user's own chats.

use serde_json::{json, Value};

use super::Homes;
use crate::context_usage_meter::{grouped, largest_restart};

/// The size Guard's long chats were run at, and the smallest one picked.
pub(crate) const TESTED_LIMIT: u64 = 60_000;
/// Room for new work between two summaries.
const ROOM: u64 = 40_000;
const STEP: u64 = 10_000;
/// Above this a summary comes too late to save much.
const LARGEST: u64 = 200_000;

/// A picked size and the chat size it leaves room above, if one is known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Pick {
    pub(super) limit: u64,
    restart: Option<u64>,
}

impl Pick {
    fn above(restart: Option<u64>) -> Self {
        let limit = restart.map_or(TESTED_LIMIT, |size| {
            size.saturating_add(ROOM)
                .div_ceil(STEP)
                .saturating_mul(STEP)
        });
        Self {
            limit: limit.clamp(TESTED_LIMIT, LARGEST),
            restart,
        }
    }

    /// Why the size is not the tested one.
    pub(super) fn reason(&self) -> Option<String> {
        let restart = self.restart.filter(|_| self.limit > TESTED_LIMIT)?;
        let held = format!(
            "Your recent Codex chats hold up to {} tokens at the start or right after a summary.",
            grouped(restart)
        );
        let size = if restart.saturating_add(ROOM) > self.limit {
            format!(
                "Guard picks no size above {}, so Codex may sum up again soon after a summary. \
                 --limit sets a larger one.",
                grouped(LARGEST)
            )
        } else {
            "A size close to that would make Codex sum up again and again, so Guard left room \
             above it."
                .to_owned()
        };
        Some(format!("{held} {size}"))
    }
}

pub(super) fn pick(homes: &Homes) -> Pick {
    Pick::above(largest_restart(
        &homes.home_dir,
        homes.codex_home.as_deref(),
    ))
}

/// Adds the size `lean on` would pick to a lean sessions state, unless the
/// user's own size is in the config.
pub(super) fn suggest(state: &mut Value, homes: &Homes) {
    if state.get("state").and_then(Value::as_str) != Some("yours") {
        state["suggested_limit"] = json!(pick(homes).limit);
    }
}

#[cfg(test)]
mod tests {
    use super::Pick;

    #[test]
    fn the_size_leaves_room_above_the_users_own_chats() {
        let limit = |restart| Pick::above(restart).limit;
        assert_eq!(limit(None), 60_000);
        assert_eq!(limit(Some(17_000)), 60_000);
        assert_eq!(limit(Some(30_000)), 70_000);
        assert_eq!(limit(Some(84_000)), 130_000);
        assert_eq!(limit(Some(190_000)), 200_000);
        assert_eq!(limit(Some(u64::MAX)), 200_000);
    }

    #[test]
    fn a_size_other_than_the_tested_one_says_why() {
        assert_eq!(Pick::above(None).reason(), None);
        assert_eq!(Pick::above(Some(20_000)).reason(), None);
        let reason = Pick::above(Some(84_120)).reason().unwrap();
        assert!(reason.contains("84,120 tokens"), "{reason}");
        assert!(reason.contains("left room above it"), "{reason}");
        let whole = Pick::above(Some(160_000)).reason().unwrap();
        assert!(whole.contains("left room above it"), "{whole}");
        for restart in [160_001, 200_000, 240_000] {
            let reason = Pick::above(Some(restart)).reason().unwrap();
            assert!(reason.contains("no size above 200,000"), "{reason}");
            assert!(!reason.contains("left room"), "{reason}");
        }
    }
}

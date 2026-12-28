//! The size `lean on --app claude-code` picks when the user names none.
//!
//! Guard's long sessions were run at 48,000 tokens and went on with about
//! 30,000 after a summary. A session with long instructions or many tools
//! goes on with more, and at that size would be summed up again after a few
//! requests, so the size grows with what the user's own sessions hold.

use std::path::Path;

/// The size Guard's long sessions were run at, and the smallest one picked.
pub(super) const TESTED: u64 = 48_000;
/// Claude Code sums up a session in a 200,000 token window by about this
/// size anyway.
const LARGEST: u64 = 100_000;
/// The least new work worth a summary.
const LEAST_ROOM: u64 = 15_000;
const STEP: u64 = 10_000;

/// The size for the user's recent sessions, or what they hold when no size
/// Guard would pick leaves room for work.
pub(super) fn pick(home: &Path, claude_home: Option<&str>) -> Result<u64, u64> {
    above(crate::context_usage_meter::largest_claude_restart(
        home,
        claude_home,
    ))
}

fn above(restart: Option<u64>) -> Result<u64, u64> {
    let Some(restart) = restart else {
        return Ok(TESTED);
    };
    if restart + LEAST_ROOM > LARGEST {
        return Err(restart);
    }
    let size = (restart * 5 / 3).div_ceil(STEP) * STEP;
    // 30,000 is what the tested sessions went on with.
    Ok(if restart <= 30_000 {
        TESTED
    } else {
        size.min(LARGEST)
    })
}

#[cfg(test)]
mod tests {
    use super::above;

    #[test]
    fn the_size_leaves_room_above_the_users_own_sessions() {
        assert_eq!(above(None), Ok(48_000));
        assert_eq!(above(Some(23_000)), Ok(48_000));
        assert_eq!(above(Some(30_000)), Ok(48_000));
        assert_eq!(above(Some(40_000)), Ok(70_000));
        assert_eq!(above(Some(74_000)), Ok(100_000));
        assert_eq!(above(Some(85_000)), Ok(100_000));
        assert_eq!(above(Some(90_000)), Err(90_000));
    }
}

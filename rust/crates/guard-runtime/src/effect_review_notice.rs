//! The system notification for a held effect (GSB-T128).
//!
//! A held push or publish waits for the person. They learn of it from the
//! operating system and from Guard Desktop, never from text the agent reads
//! and could act on. The notice names the operation, the destination and the
//! class from the effect's own preview, and opens the approval center
//! without a session: the answer needs presence, so the link carries none.
//! It follows the same switches as every approval notification: the
//! `HOL_GUARD_DESKTOP_NOTIFICATIONS` environment and the Guard configuration.

use std::path::Path;

use guard_egress_broker::HeldEffect;

const TITLE: &str = "HOL Guard is holding an action";
const ENVIRONMENT: &str = "HOL_GUARD_DESKTOP_NOTIFICATIONS";

/// One notification: the request id it groups under, its title, its text
/// and the page it opens.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Notice {
    pub(crate) review_id: String,
    pub(crate) title: &'static str,
    pub(crate) message: String,
    pub(crate) url: String,
}

/// The notice for `effect`, opening `approval_center`.
pub(crate) fn notice(effect: &HeldEffect, approval_center: &str) -> Notice {
    let preview = &effect.preview;
    Notice {
        review_id: crate::guard_store_effect_reviews::review_id(&effect.binding.digest),
        title: TITLE,
        message: format!(
            "{} to {} ({}) is waiting for your approval in HOL Guard.",
            preview.operation,
            preview.destination,
            effect.binding.class.as_str()
        ),
        url: approval_center.to_owned(),
    }
}

/// Tell the person about a newly held `effect`, off the caller's thread. A
/// host with notifications turned off, or with no approval center to open,
/// is told nothing here; Desktop still lists the review.
pub(crate) fn held(guard_home: &Path, effect: &HeldEffect) {
    if disabled_by_environment()
        || crate::guard_config_load::desktop_notifications(guard_home, None) == Ok(false)
    {
        return;
    }
    let Some(approval_center) =
        crate::daemon_policy_authority::approval_center_daemon_url(guard_home)
            .filter(|url| !url.is_empty())
    else {
        return;
    };
    let shown = notice(effect, &approval_center);
    let _ = std::thread::Builder::new()
        .name("hol-guard-effect-notice".to_owned())
        .spawn(move || {
            crate::desktop_notification::send_approval(
                &shown.review_id,
                shown.title,
                &shown.message,
                &shown.url,
            )
        });
}

pub(crate) fn disabled_by_environment() -> bool {
    std::env::var(ENVIRONMENT).is_ok_and(|value| {
        matches!(
            value.trim().to_lowercase().as_str(),
            "0" | "false" | "off" | "no"
        )
    })
}

#[cfg(test)]
#[path = "effect_review_notice_tests.rs"]
mod tests;

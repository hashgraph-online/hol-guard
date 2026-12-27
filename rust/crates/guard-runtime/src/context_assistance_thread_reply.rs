//! The exact round identity gate for reply-triggered attachment admission.
use guard_context_assistance::RuntimeError;

pub(super) fn valid(text: &str) -> bool {
    !text.trim().is_empty() && text.len() <= 4096 && !text.contains('\0')
}

// Run the attachment effect only after the same identity check used by replies.
// Ordinary reads still admit the selected note, and equal retries remain valid.
pub(super) fn with_validated_reply(
    thread: &str,
    replies: &[String],
    pos: usize,
    reply: Option<(&str, &str)>,
    admit: impl FnOnce() -> Result<(), RuntimeError>,
) -> Result<(), RuntimeError> {
    if let Some((supplied_thread, text)) = reply {
        if supplied_thread != thread || !valid(text) || pos > replies.len() {
            return Err(RuntimeError::RequestInvalid);
        }
        if pos < replies.len() && replies[pos] != text {
            return Err(RuntimeError::ScopeDenied);
        }
    }
    admit()
}

#[cfg(test)]
#[path = "context_assistance_thread_reply_tests.rs"]
mod tests;

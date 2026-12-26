//! The workspace variables a run's box gets (GSB-T190 to GSB-T194).
//!
//! The resident reads the workspace's `.env` files on the host and names in
//! its session reply what the box gets for each variable: a placeholder the
//! broker exchanges at one bound host, or the leased value itself. The sink
//! adds them to the run's environment without replacing anything already
//! set, so neither the person's own environment nor the broker's proxy and
//! trust variables can be overridden by a workspace file.
//!
//! The sink starts the box through a host launcher, so a workspace file never
//! names a variable that a dynamic loader, the C library or a shell reads
//! when a process starts. Such a variable would act on the launcher, outside
//! the box, before the box exists.
//!
//! A leased value is in the box, so the run's output is a way out for it.
//! Every leased value is registered with this process's redactor, and the
//! sink replaces each exact occurrence in the output it replays before any
//! of that output is shown, captured or written to a log, and again in the
//! display text it finally shows, after line endings are normalized and a
//! filter chain has run.

use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock, PoisonError};

use serde_json::Value;
use zeroize::Zeroizing;

/// What a leased value becomes in a run's output.
pub(super) const REDACTED: &str = "[HOL Guard redacted a leased secret]";
/// The most variables a reply may deliver.
const MAX_VARIABLES: usize = 256;
/// The longest value a reply may deliver, as the resident reads them.
pub(super) const MAX_VALUE_BYTES: usize = 8 * 1024;
/// Guard's own variables are never set from a workspace file.
const RESERVED_PREFIX: &str = "HOL_GUARD";
/// Variable prefixes a loader, the C library or a shell reads at start.
const STARTUP_PREFIXES: [&str; 5] = ["LD_", "DYLD_", "BASH_FUNC_", "__BASH_FUNC", "MALLOC_"];
/// Single variables a loader, the C library or a shell reads at start.
const STARTUP_NAMES: [&str; 16] = [
    "BASHOPTS",
    "BASH_ENV",
    "ENV",
    "GCONV_PATH",
    "GLIBC_TUNABLES",
    "GLOBIGNORE",
    "HOSTALIASES",
    "IFS",
    "LOCALDOMAIN",
    "LOCPATH",
    "NLSPATH",
    "PATH_LOCALE",
    "PROMPT_COMMAND",
    "PS4",
    "RES_OPTIONS",
    "SHELLOPTS",
];

/// Whether a process reads `name` when it starts, before its own code runs.
fn read_at_start(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    STARTUP_PREFIXES
        .iter()
        .any(|prefix| upper.starts_with(prefix))
        || STARTUP_NAMES.contains(&upper.as_str())
}

/// The variables from one session reply.
#[derive(Default)]
pub(super) struct Secrets {
    variables: Vec<(String, Zeroizing<String>, bool)>,
}

impl std::fmt::Debug for Secrets {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_list()
            .entries(self.variables.iter().map(|(name, _, _)| name))
            .finish()
    }
}

impl Secrets {
    /// The reply's `environment` list. An entry that is malformed, names a
    /// reserved variable or holds an oversized value is dropped alone.
    pub(super) fn from_reply(payload: &Value) -> Self {
        let Some(list) = payload.get("environment").and_then(Value::as_array) else {
            return Self::default();
        };
        let variables = list
            .iter()
            .take(MAX_VARIABLES)
            .filter_map(|item| {
                let name = item.get("name")?.as_str()?;
                let value = item.get("value")?.as_str()?;
                let leased = match item.get("delivery")?.as_str()? {
                    "lease" => true,
                    "placeholder" => false,
                    _ => return None,
                };
                let usable = guard_egress_broker::environment_file::valid_name(name)
                    && !name.to_ascii_uppercase().starts_with(RESERVED_PREFIX)
                    && !read_at_start(name)
                    && !value.is_empty()
                    && value.len() <= MAX_VALUE_BYTES
                    && !value.contains('\0');
                usable.then(|| (name.to_owned(), Zeroizing::new(value.to_owned()), leased))
            })
            .collect();
        Self { variables }
    }

    /// Add each variable not already set, and register each leased value
    /// with the output redactor.
    pub(super) fn apply(&self, environment: &mut BTreeMap<String, String>) {
        for (name, value, leased) in &self.variables {
            if *leased {
                register(value.as_bytes());
            }
            environment
                .entry(name.clone())
                .or_insert_with(|| value.as_str().to_owned());
        }
    }
}

type Leased = Vec<Zeroizing<Vec<u8>>>;

fn leased() -> &'static Mutex<Leased> {
    static LEASED: OnceLock<Mutex<Leased>> = OnceLock::new();
    LEASED.get_or_init(|| Mutex::new(Vec::new()))
}

/// Register `value` and, when it holds a line feed, the form a terminal
/// writer prints it in: each bare line feed as a carriage return and line
/// feed. Display normalization turns that form back into the value, so the
/// raw match at the output cut must know it too, or a cut inside it would
/// leave a part of the value to be shown.
fn register(value: &[u8]) {
    let mut values = leased().lock().unwrap_or_else(PoisonError::into_inner);
    for form in [value.to_vec(), crlf_form(value)] {
        let form = Zeroizing::new(form);
        if !form.is_empty()
            && !values
                .iter()
                .any(|known| known.as_slice() == form.as_slice())
        {
            values.push(form);
        }
    }
    // The longest first, so a value that contains another is replaced whole
    // rather than in part.
    values.sort_by_key(|known| std::cmp::Reverse(known.len()));
}

/// The length of the longest form of a leased value, or zero with none.
pub(super) fn longest() -> usize {
    let values = leased().lock().unwrap_or_else(PoisonError::into_inner);
    values.first().map_or(0, |value| value.len())
}

/// `value` with every line feed not already after a carriage return
/// written as a carriage return and line feed.
fn crlf_form(value: &[u8]) -> Vec<u8> {
    let mut form = Vec::with_capacity(value.len());
    for (index, byte) in value.iter().enumerate() {
        if *byte == b'\n' && (index == 0 || value[index - 1] != b'\r') {
            form.push(b'\r');
        }
        form.push(*byte);
    }
    form
}

/// The first `limit` bytes of `bytes`, with every leased value that starts
/// inside them replaced whole, and whether `bytes` held more than `limit`.
/// Matching runs over the raw bytes, so the cut is taken in the input's own
/// coordinates: a value that starts before the limit is replaced even when it
/// runs past it, and nothing after the limit is shown in part.
pub(super) fn redacted_prefix(bytes: &[u8], limit: usize) -> (Vec<u8>, bool) {
    let values = leased().lock().unwrap_or_else(PoisonError::into_inner);
    let end = bytes.len().min(limit);
    let mut out = Vec::with_capacity(end);
    let mut at = 0;
    while at < end {
        let rest = &bytes[at..];
        match values
            .iter()
            .find(|value| !value.is_empty() && rest.starts_with(value))
        {
            Some(value) => {
                out.extend_from_slice(REDACTED.as_bytes());
                at += value.len();
            }
            None => {
                out.push(bytes[at]);
                at += 1;
            }
        }
    }
    (out, bytes.len() > limit)
}

/// `text` with every leased value replaced, both as registered and in the
/// display form `display` gives it, so normalizing line endings or control
/// bytes cannot rebuild a value the raw match did not see.
pub(super) fn redacted_text(mut text: String, display: impl Fn(&[u8]) -> String) -> String {
    let values = leased().lock().unwrap_or_else(PoisonError::into_inner);
    for value in values.iter() {
        let raw = String::from_utf8_lossy(value);
        let shown = Zeroizing::new(display(value));
        for form in [raw.as_ref(), shown.as_str()] {
            if !form.is_empty() && text.contains(form) {
                text = text.replace(form, REDACTED);
            }
        }
    }
    text
}

#[cfg(test)]
#[path = "contained_workspace_sink_secrets_tests.rs"]
mod tests;

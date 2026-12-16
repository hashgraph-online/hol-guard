//! The workspace variables a run's box gets (GSB-T190 to GSB-T194).
//!
//! The resident reads the workspace's `.env` files on the host and names in
//! its session reply what the box gets for each variable: a placeholder the
//! broker exchanges at one bound host, or the leased value itself. The sink
//! adds them to the run's environment without replacing anything already
//! set, so neither the person's own environment nor the broker's proxy and
//! trust variables can be overridden by a workspace file.
//!
//! A leased value is in the box, so the run's output is a way out for it.
//! Every leased value is registered with this process's redactor, and the
//! sink replaces each exact occurrence in the output it replays before any
//! of that output is shown, captured or written to a log.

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

fn register(value: &[u8]) {
    let mut values = leased().lock().unwrap_or_else(PoisonError::into_inner);
    if !values.iter().any(|known| known.as_slice() == value) {
        values.push(Zeroizing::new(value.to_vec()));
        // The longest first, so a value that contains another is replaced
        // whole rather than in part.
        values.sort_by_key(|known| std::cmp::Reverse(known.len()));
    }
}

/// `bytes` with every exact occurrence of a leased value replaced.
pub(super) fn redacted(bytes: Vec<u8>) -> Vec<u8> {
    let values = leased().lock().unwrap_or_else(PoisonError::into_inner);
    values.iter().fold(bytes, |bytes, value| {
        replace(bytes, value, REDACTED.as_bytes())
    })
}

fn replace(bytes: Vec<u8>, from: &[u8], to: &[u8]) -> Vec<u8> {
    if from.is_empty() || bytes.len() < from.len() {
        return bytes;
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at..].starts_with(from) {
            out.extend_from_slice(to);
            at += from.len();
        } else {
            out.push(bytes[at]);
            at += 1;
        }
    }
    out
}

#[cfg(test)]
#[path = "contained_workspace_sink_secrets_tests.rs"]
mod tests;

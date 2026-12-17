//! Workspace secrets in the box (GSB-T190 to GSB-T194).
//!
//! A box cannot read the workspace's `.env` files: the sandbox withholds
//! them as secret files. The resident reads them on the host instead, when
//! a session opens, and hands each value to the box in one of two ways:
//!
//! - A variable the gate binds to a destination host is exchanged. The box
//!   gets a random placeholder; the broker puts the value in place of the
//!   placeholder only in a request header bound for that host, and the
//!   value itself never enters the box.
//! - Any other variable is leased. The box gets the value, and the broker
//!   and the run's output both treat it as a known secret: a request that
//!   carries it is refused, and output that shows it is redacted.
//!
//! The strict profile leases nothing. A value too short to recognise again
//! is withheld, because it could leave the box unrecognised. A variable
//! bound to a host the session already lends a credential to is withheld,
//! so a lent credential is never replaced by a workspace value. Every
//! withheld variable is reported by name and reason; no value is ever
//! reported, logged or audited.

use std::collections::BTreeMap;
use std::path::Path;

use guard_egress_broker::environment_file::{self, Files};
use guard_egress_broker::{Credentials, Exchanges, Host, Profile};
use serde_json::{json, Value};
use zeroize::Zeroizing;

/// How a variable reaches the box.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Delivery {
    /// The box holds a placeholder the broker exchanges at one host.
    Placeholder,
    /// The box holds the value, which the broker and the output redactor
    /// both refuse to let out.
    Lease,
}

impl Delivery {
    fn as_str(self) -> &'static str {
        match self {
            Delivery::Placeholder => "placeholder",
            Delivery::Lease => "lease",
        }
    }
}

/// What the session delivers, kept with it so a reused session replies with
/// the same placeholders.
#[derive(Default)]
pub(crate) struct Secrets {
    /// The digest of the files these were read from.
    pub(crate) digest: [u8; 32],
    /// The variable-to-host bindings these were built with.
    pub(crate) destinations: BTreeMap<String, String>,
    /// Name, the text the box gets, and how it gets it.
    delivered: Vec<(String, Zeroizing<String>, Delivery)>,
    /// Name and reason of each variable the box does not get.
    withheld: Vec<(String, &'static str)>,
}

impl std::fmt::Debug for Secrets {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Secrets")
            .field(
                "delivered",
                &self
                    .delivered
                    .iter()
                    .map(|(name, _, delivery)| (name, delivery))
                    .collect::<Vec<_>>(),
            )
            .field("withheld", &self.withheld)
            .finish()
    }
}

/// Read the workspace's files. Cheap and bounded, so it runs before the
/// session table is locked and its digest decides whether a session fits.
pub(crate) fn read(workspace: &Path) -> Files {
    environment_file::read(workspace)
}

/// Decide each variable's delivery. Exchanged values and leased values are
/// registered as known secrets on `credentials`, so the broker refuses any
/// request that carries one and stops any response that reflects one.
pub(crate) fn deliver(
    files: Files,
    destinations: &BTreeMap<String, String>,
    profile: Profile,
    credentials: &mut Credentials,
    exchanges: &mut Exchanges,
) -> Secrets {
    let mut secrets = Secrets {
        digest: files.digest,
        destinations: destinations.clone(),
        ..Secrets::default()
    };
    for entry in files.entries {
        let name = entry.name;
        let host = destinations.get(&name).map(|text| Host::parse(text));
        let outcome = match host {
            Some(None) => Err("destination_invalid"),
            Some(Some(host)) if credentials.lends_for(&host) => Err("destination_lent"),
            Some(Some(host)) => exchange(credentials, exchanges, host, entry.value),
            None if profile == Profile::Strict => Err("lease_refused"),
            None => lease(credentials, entry.value),
        };
        match outcome {
            Ok((text, delivery)) => secrets.delivered.push((name, text, delivery)),
            Err(reason) => secrets.withheld.push((name, reason)),
        }
    }
    secrets
}

type Outcome = Result<(Zeroizing<String>, Delivery), &'static str>;

fn exchange(
    credentials: &mut Credentials,
    exchanges: &mut Exchanges,
    host: Host,
    value: Zeroizing<String>,
) -> Outcome {
    // A line break or other control byte cannot stand in the header the
    // broker writes the value into.
    if value
        .chars()
        .any(|character| character != '\t' && character.is_control())
    {
        return Err("not_one_header");
    }
    if !credentials.register_known(value.as_bytes()) {
        return Err("too_short");
    }
    let placeholder = exchanges.bind(host, value).ok_or("exchange_full")?;
    Ok((Zeroizing::new(placeholder), Delivery::Placeholder))
}

fn lease(credentials: &mut Credentials, value: Zeroizing<String>) -> Outcome {
    if !credentials.register_lease(value.as_bytes()) {
        return Err("too_short");
    }
    Ok((value, Delivery::Lease))
}

impl Secrets {
    /// The sink's view: each delivered variable with the text the box gets,
    /// and each withheld variable by name and reason alone.
    pub(crate) fn reply(&self) -> (Value, Value) {
        let environment = self
            .delivered
            .iter()
            .map(|(name, text, delivery)| {
                json!({"name": name, "value": text.as_str(), "delivery": delivery.as_str()})
            })
            .collect();
        let withheld = self
            .withheld
            .iter()
            .map(|(name, reason)| json!({"name": name, "reason": reason}))
            .collect();
        (Value::Array(environment), Value::Array(withheld))
    }
}

#[cfg(test)]
#[path = "guard_store_egress_secrets_tests.rs"]
mod tests;

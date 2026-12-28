//! Pinning the driver in an entry the person wrote (BPN-T018).
//!
//! An entry such as `npx @playwright/mcp@latest` runs whatever version is
//! newest. When the person picks a version, Guard replaces only the package
//! word of that entry and records the version, so the next start meets the
//! same record a connected driver has. One entry changes per confirmation.
//! An entry Guard already starts through its own relay is left alone: the
//! relay's setup owns that text.

use guard_command::package_intent_common::redacted_command;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use super::launch::Started;
use super::{starts_at, Driver, Plan};
use crate::browser_driver_pin::Pin;
use crate::cloud_actions_host_config::{plan_server_word, ActiveServer, ServerPlan};

/// The package word a plan changes in an entry of the person's own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Pinned {
    /// The entry's name in the settings file.
    pub(crate) name: String,
    from: String,
    to: String,
    /// Digest of the entry as this plan read it, so a later plan can tell it changed.
    entry_sha256: String,
    /// Digest of the command text a review of this entry's start shows. `None`
    /// when another floating entry starts the same command, since a held start
    /// then does not say which entry it came from.
    launch_sha256: Option<String>,
}

impl Pinned {
    pub(crate) fn to_json(&self) -> Value {
        json!({
            "name": self.name,
            "from": self.from,
            "to": self.to,
            "entry_sha256": self.entry_sha256,
        })
    }

    /// The change in words. It repeats nothing else from the entry, which can
    /// hold the person's own arguments and settings.
    pub(crate) fn words(&self) -> String {
        format!("{} becomes {}", self.from, self.to)
    }
}

impl Plan {
    pub(crate) fn pin_offer_json(&self) -> Value {
        self.pin_offer.as_ref().map_or(Value::Null, |entry| {
            json!({
                "entry": entry.name,
                "from": entry.from,
                "version": self.pin.version,
                "entry_sha256": entry.entry_sha256,
                "launch_sha256": entry.launch_sha256,
            })
        })
    }

    /// The command that offers to pin [`Plan::pin_offer`], when there is one.
    pub(crate) fn pin_command(&self) -> Option<String> {
        self.pin_offer.as_ref().map(|_| {
            format!(
                "hol-guard browser connect {} --harness {} --pin {}",
                self.driver.server, self.harness, self.pin.version
            )
        })
    }

    /// How the person pins an entry that floats: one command where Guard can
    /// change the entry, otherwise the words to change by hand.
    pub(crate) fn floating_note(&self) -> String {
        match (&self.pin_offer, self.pin_command()) {
            (Some(entry), Some(command)) => {
                format!(
                    "{} starts {} without an exact version, so Guard asks each time it \
                     starts. To have Guard pin it, run `{command}`.",
                    entry.name,
                    self.driver.package()
                )
            }
            _ => pin_note(self.driver),
        }
    }
}

/// The plan that pins the first floating entry Guard can change alone, when
/// `server` found the driver connected and no entry starts `version` yet.
///
/// The person wrote that entry, so Guard offers this only where it can swap the
/// file in one step and give back an edit saved in between.
pub(super) fn pin_floating(
    driver: &Driver,
    harness: &str,
    text: Option<&str>,
    active: &[ActiveServer],
    server: &ServerPlan,
    version: &str,
) -> Option<(Pinned, ServerPlan)> {
    let text = text.filter(|_| server.action == "already_connected" && super::write::SWAPS)?;
    let started: Vec<_> = active
        .iter()
        .filter_map(|entry| Some((driver.started(entry)?, &entry.entry)))
        .collect();
    if started
        .iter()
        .any(|(entry, _)| entry.version_of(driver) == Some(version))
    {
        return None;
    }
    let to = format!("{}@{version}", driver.package());
    let floating = || started.iter().filter(|(entry, _)| entry.floats_in(driver));
    floating().find_map(|(entry, settings)| {
        let from = driver.spec_of(settings).filter(|spec| plain(spec))?;
        let after = plan_server_word(harness, text, &entry.name, &from, &to)?;
        let pinned = Pinned {
            name: entry.name.clone(),
            from,
            to: to.clone(),
            entry_sha256: hash(&Value::Object((*settings).clone()).to_string()),
            launch_sha256: launch_hash(settings).filter(|launch| {
                let same =
                    floating().filter(|(_, other)| launch_hash(other).as_ref() == Some(launch));
                same.count() == 1
            }),
        };
        let server = ServerPlan {
            action: "repin",
            connected_as: vec![pinned.name.clone()],
            turned_off: false,
            problem: None,
            after: Some(after),
            entry: json!({"package": pinned.to}),
        };
        Some((pinned, server))
    })
}

fn hash(text: &str) -> String {
    hex::encode(Sha256::digest(text.as_bytes()))
}

/// The digest of an entry's command, spelled the way a held package start is.
fn launch_hash(entry: &Map<String, Value>) -> Option<String> {
    let (command, args) = super::protocol::launch(entry)?;
    let tokens: Vec<String> = std::iter::once(command).chain(args).collect();
    Some(hash(&redacted_command(&tokens)))
}

/// Whether a spec is a package name with a tag or a range. A spec that names
/// an address or a folder says where the code comes from, which a version
/// number would silently change.
fn plain(spec: &str) -> bool {
    let tag = spec
        .strip_prefix(super::launch::package_name(spec))
        .unwrap_or(spec);
    !tag.contains(['/', ':', '\\'])
}

/// What to change in an entry that lets the driver's version float.
fn pin_note(driver: &Driver) -> String {
    format!(
        "This entry starts {package} without an exact version. A tag such as `@latest` or a \
         bare package name can start a version you never connected, so Guard asks each time \
         it starts. To pin it, change {package} to `{pinned}` (or another exact version) in \
         the entry's arguments, then connect again so Guard records that version.",
        package = driver.package(),
        pinned = driver.pinned
    )
}

/// A version chosen by hand while only entries Guard did not write start the
/// driver, none of them at that version of the driver's own package. Guard
/// re-pins only its own entry, so the person changes that entry by hand
/// instead of Guard rewriting it.
pub(super) fn held_elsewhere(
    server: ServerPlan,
    chosen: bool,
    started: &[Started],
    pin: &Pin,
    driver: &Driver,
) -> ServerPlan {
    if !chosen || server.action != "already_connected" || starts_at(started, driver, &pin.version) {
        return server;
    }
    let names = server.connected_as.join(", ");
    ServerPlan {
        action: "conflict",
        problem: Some(format!(
            "{names} already starts {label}, but not as {package}@{version}. Change that entry \
             to {package}@{version}, or remove it and connect again.",
            label = driver.label,
            package = driver.package(),
            version = pin.version
        )),
        after: None,
        ..server
    }
}

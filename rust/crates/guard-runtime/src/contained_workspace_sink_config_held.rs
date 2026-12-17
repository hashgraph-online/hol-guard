//! A repository configuration change the box could not write (GSB-T142,
//! ADR 0024).
//!
//! The box never writes repository configuration. ADR 0024 records a
//! branch's upstream on a closed path (see the upstream module) and makes
//! every other key a held crossing of class `host-trigger.write.held`.
//!
//! After a run whose output carries git's own "could not lock config file",
//! the sink reads the command Guard reviewed, never the run's output. When
//! that command is one plain `git config [--local] <key> <value>` or
//! `git config set [--local] <key> <value>` call, or one plain
//! `git remote add <name> <url>`, the change is bound to its diff: the
//! repository, the change and the current local values of the keys it
//! writes. An Allow once answer for that exact diff, an Always allow answer
//! for that change in that repository, or a mission grant applies it
//! on the host with the host's own git, which reads no system or global
//! configuration. Otherwise a review offering both choices is recorded,
//! previewed as the diff, and the identical command run again once it is
//! allowed applies it. On a host where nobody answers reviews, nothing is
//! recorded and git's error stands.
//!
//! A key that names a credential, a value that carries a control character
//! or a URL's user information or that git could read as an option, and a
//! key that already holds more than one value are never offered: git's
//! error stands with Guard's usual note.
//!
//! A remote that already exists is left to git's own error. Hooks and
//! attribute files are not handled here: the box never lets their
//! content through, so there is no diff to bind.

use std::path::Path;

use guard_contracts::{
    compute_effect_digest, compute_effect_key, EffectBindingV1, EffectClassId, EffectPreviewV1,
    EffectReviewKindV1, EffectTier, Sha256Hex, MAX_PREVIEW_TEXT,
};
use guard_egress_broker::{EffectRelease, HeldEffect, Release};
use sha2::{Digest, Sha256};

use super::upstream::{self, Git};

/// The line git prints when it could not write repository configuration.
const REFUSED: &[u8] = b"could not lock config file";

const CLASS: &str = "host-trigger.write.held";
const TARGET_DOMAIN: &str = "guard.repository-config.v1";
const MAX_KEY: usize = 256;
const MAX_VALUE: usize = 1024;

/// Key words that name a credential or where one is read from.
const CREDENTIAL_WORDS: &[&str] = &[
    "credential",
    "extraheader",
    "password",
    "pass",
    "token",
    "secret",
    "cookie",
    "sslkey",
    "sslcert",
    "proxyauth",
    "auth",
];

/// Whether the run's output says git could not write its configuration.
pub(super) fn refused(outputs: &[&[u8]]) -> bool {
    outputs.iter().any(|output| {
        output
            .windows(REFUSED.len())
            .any(|window| window == REFUSED)
    })
}

/// One configuration change the reviewed command asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Change {
    /// `git config [set] [--local] <key> <value>`. The key has its section
    /// and name in lower case, as git stores them.
    Set { key: String, value: String },
    /// `git remote add <name> <url>`: the remote's URL and git's default
    /// fetch mapping for it.
    AddRemote { name: String, url: String },
}

impl Change {
    /// What the notes name: the key, or the remote.
    fn subject(&self) -> String {
        match self {
            Change::Set { key, .. } => key.clone(),
            Change::AddRemote { name, .. } => format!("remote {name}"),
        }
    }

    /// The keys and values the change writes.
    fn lines(&self) -> Vec<(String, String)> {
        match self {
            Change::Set { key, value } => vec![(key.clone(), value.clone())],
            Change::AddRemote { name, url } => vec![
                (format!("remote.{name}.url"), url.clone()),
                (
                    format!("remote.{name}.fetch"),
                    format!("+refs/heads/*:refs/remotes/{name}/*"),
                ),
            ],
        }
    }

    /// The target the binding is keyed by, apart from the repository.
    fn target(&self) -> [&str; 3] {
        match self {
            Change::Set { key, value } => ["set", key, value],
            Change::AddRemote { name, url } => ["remote-add", name, url],
        }
    }

    /// The host git call that makes the change.
    fn arguments(&self) -> Vec<&str> {
        match self {
            Change::Set { key, value } => vec!["config", "--local", key, value],
            Change::AddRemote { name, url } => vec!["remote", "add", name, url],
        }
    }
}

/// The change `command` asks for, when it is one plain `git config` call
/// that sets one key in the repository's own file, or one plain
/// `git remote add <name> <url>`.
pub(super) fn request(command: &str) -> Option<Change> {
    let arguments = upstream::plain_git(command)?;
    let (verb, rest) = arguments.split_first()?;
    match verb.as_str() {
        "config" => set_request(rest),
        "remote" => remote_request(rest),
        _ => None,
    }
}

fn set_request(rest: &[String]) -> Option<Change> {
    let rest = match rest.split_first() {
        Some((first, tail)) if first == "set" => tail,
        _ => rest,
    };
    let rest = match rest.split_first() {
        Some((first, tail)) if first == "--local" => tail,
        _ => rest,
    };
    let [key, value] = rest else {
        return None;
    };
    let key = normalized(key)?;
    (offered_key(&key) && offered_value(value)).then(|| Change::Set {
        key,
        value: value.clone(),
    })
}

fn remote_request(rest: &[String]) -> Option<Change> {
    let [add, name, url] = rest else {
        return None;
    };
    let named = name.len() <= MAX_KEY
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && !name.contains("..")
        && !name.ends_with(".lock")
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    (add == "add" && named && offered_key(name) && offered_value(url)).then(|| Change::AddRemote {
        name: name.clone(),
        url: url.clone(),
    })
}

/// `key` as git stores it, when it is a valid key: the section and name in
/// lower case, the subsection as written.
fn normalized(key: &str) -> Option<String> {
    if key.len() > MAX_KEY || key.chars().any(char::is_control) {
        return None;
    }
    let (section, rest) = key.split_once('.')?;
    let (subsection, name) = match rest.rsplit_once('.') {
        Some((subsection, name)) => (Some(subsection), name),
        None => (None, rest),
    };
    let section_ok = section.starts_with(|c: char| c.is_ascii_alphanumeric())
        && section
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-');
    let name_ok = name.starts_with(|c: char| c.is_ascii_alphabetic())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
    if !section_ok || !name_ok || subsection.is_some_and(str::is_empty) {
        return None;
    }
    let subsection = subsection.map_or_else(String::new, |sub| format!("{sub}."));
    Some(format!(
        "{}.{subsection}{}",
        section.to_ascii_lowercase(),
        name.to_ascii_lowercase()
    ))
}

fn offered_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    !CREDENTIAL_WORDS.iter().any(|word| lower.contains(word)) && !key.chars().any(hidden)
}

/// A character the review card would draw as nothing, or that reorders
/// the text around it, so the preview could differ from what git writes.
fn hidden(character: char) -> bool {
    character.is_control()
        || matches!(
            character,
            '\u{061c}'
                | '\u{00ad}'
                | '\u{180e}'
                | '\u{200b}'..='\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2060}'..='\u{2069}'
                | '\u{feff}'
        )
}

fn offered_value(value: &str) -> bool {
    let user_information = value.split_once("://").is_some_and(|(_, rest)| {
        rest.split(['/', '?', '#'])
            .next()
            .unwrap_or("")
            .contains('@')
    });
    value.len() <= MAX_VALUE
        && !value.starts_with('-')
        && !value.chars().any(hidden)
        && !user_information
}

/// What happened to a change.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Outcome {
    /// Written on the host, or already in place.
    Applied,
    /// A review is waiting for the person's answer.
    Held,
    /// Left as git reported it.
    Refused,
}

/// Apply `change` on the host when a saved answer covers its diff, or
/// record a review for it.
pub(super) fn settle(
    git: &dyn Git,
    releaser: &dyn EffectRelease,
    session: &str,
    change: &Change,
) -> Outcome {
    let lines = change.lines();
    let Some(before) = baseline(git, &lines) else {
        return Outcome::Refused;
    };
    let unchanged = lines
        .iter()
        .zip(&before)
        .all(|((_, value), (_, values))| values.as_slice() == [value.as_str()]);
    if unchanged {
        return Outcome::Applied;
    }
    // A remote that exists is git's own error to report.
    if matches!(change, Change::AddRemote { .. }) && before.iter().any(|(_, v)| !v.is_empty()) {
        return Outcome::Refused;
    }
    if let Change::AddRemote { name, .. } = change {
        if !git.succeeds(&["check-ref-format", &format!("refs/remotes/{name}/x")]) {
            return Outcome::Refused;
        }
    }
    let Some(repository) = repository(git) else {
        return Outcome::Refused;
    };
    let (Some(binding), Some(preview)) = (
        binding(&repository, change, &before),
        preview(change, &before),
    ) else {
        return Outcome::Refused;
    };
    let effect = HeldEffect {
        session: session.to_owned(),
        kind: EffectReviewKindV1::Held,
        tier: EffectTier::HeldCrossing,
        binding,
        preview,
    };
    let release = releaser.release(&effect);
    if release.releases() {
        // The answer covers the diff from `before`: a value another git
        // process wrote since is kept, and the run reports git's refusal.
        if baseline(git, &lines).as_ref() != Some(&before) {
            releaser.settled(&effect, false);
            return Outcome::Refused;
        }
        let applied = git.succeeds(&change.arguments());
        releaser.settled(&effect, applied);
        return if applied {
            Outcome::Applied
        } else {
            Outcome::Refused
        };
    }
    if release == Release::Ask && !releaser.unattended() {
        releaser.ask(&effect);
        return Outcome::Held;
    }
    Outcome::Refused
}

/// Each key's current value, read whole: at most one, offered as it
/// would be for a write, and the one git acts on. `None` otherwise, so a
/// shadowed key or a credential in the value being replaced is git's to
/// report.
fn baseline(git: &dyn Git, lines: &[(String, String)]) -> Option<Vec<(String, Vec<String>)>> {
    lines
        .iter()
        .map(|(key, _)| {
            let values = upstream::unshadowed(git, key)?;
            (values.len() <= 1 && values.iter().all(|value| offered_value(value)))
                .then(|| (key.clone(), values))
        })
        .collect()
}

/// The repository's shared git directory, which names it in the binding.
fn repository(git: &dyn Git) -> Option<String> {
    let (code, text) = git.run(&["rev-parse", "--path-format=absolute", "--git-common-dir"])?;
    let text = text.trim_end_matches(['\n', '\r']);
    (code == 0 && !text.is_empty()).then(|| text.to_owned())
}

/// The binding: keyed by the repository and the change, so Always allow
/// covers exactly that setting; the payload is the values it replaces, so
/// Allow once covers exactly this diff.
fn binding(
    repository: &str,
    change: &Change,
    before: &[(String, Vec<String>)],
) -> Option<EffectBindingV1> {
    let class = EffectClassId::try_from(CLASS.to_owned()).ok()?;
    let [kind, first, second] = change.target();
    let target = digest(&[TARGET_DOMAIN, repository, kind, first, second])?;
    let key = compute_effect_key(&class, &target, None, &[]).ok()?;
    let mut replaced = vec!["before"];
    for (name, values) in before {
        replaced.push(name.as_str());
        replaced.push(if values.is_empty() { "unset" } else { "set" });
        replaced.extend(values.iter().map(String::as_str));
    }
    let payload = digest(&replaced)?;
    let digest = compute_effect_digest(&key, &payload).ok()?;
    Some(EffectBindingV1 { class, key, digest })
}

fn digest(parts: &[&str]) -> Option<Sha256Hex> {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part.as_bytes());
    }
    let hex: String = hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Sha256Hex::try_from(hex).ok()
}

/// The change as a diff of its keys' lines in the repository's own file;
/// `None` when a line would not fit the review whole.
pub(super) fn preview(
    change: &Change,
    before: &[(String, Vec<String>)],
) -> Option<EffectPreviewV1> {
    let mut items: Vec<String> = before
        .iter()
        .flat_map(|(key, values)| values.iter().map(move |value| format!("- {key} = {value}")))
        .collect();
    items.extend(
        change
            .lines()
            .iter()
            .map(|(key, value)| format!("+ {key} = {value}")),
    );
    let operation = match change {
        Change::Set { .. } => "set",
        Change::AddRemote { .. } => "remote add",
    };
    items
        .iter()
        .all(|item| item.len() <= MAX_PREVIEW_TEXT)
        .then(|| EffectPreviewV1::bounded("repository configuration", operation, &items))
}

/// Settle the change `command` asked for on the host and say what
/// happened, or print the denial note the run held back. Whether the
/// change is now in place, so the command did what it asked.
pub(super) fn record_refused(
    command: &str,
    workspace: &Path,
    scratch: &Path,
    guard_home: &Path,
    session: &str,
    output: &super::output::Shaping,
    held: Option<&str>,
) -> bool {
    let settled = request(command).and_then(|change| {
        let git = upstream::HostGit::new(workspace, scratch)?;
        let unattended =
            guard_egress_broker::gate::read(guard_home).is_some_and(|gate| gate.unattended);
        let releaser = crate::guard_store_effect_ops::StoreRelease::new(guard_home)
            .with_unattended(unattended);
        Some((settle(&git, &releaser, session, &change), change))
    });
    match settled {
        Some((Outcome::Applied, change)) => {
            output.err(applied_note(&change).as_bytes());
            true
        }
        Some((Outcome::Held, change)) => {
            output.err(held_note(&change).as_bytes());
            false
        }
        _ => {
            if let Some(held) = held {
                output.err(format!("\n[HOL Guard] {held}\n").as_bytes());
            }
            false
        }
    }
}

pub(super) fn applied_note(change: &Change) -> String {
    format!(
        "\n[HOL Guard] Set {} in the repository's configuration on the host, as allowed; the sandbox never writes repository configuration, so git's error about it can be ignored.\n",
        change.subject()
    )
}

pub(super) fn held_note(change: &Change) -> String {
    format!(
        "\n[HOL Guard] The sandbox never writes repository configuration. The change to {} waits for review in the Guard approval center; once it is allowed, run the identical command again and Guard applies it on the host.\n",
        change.subject()
    )
}

#[cfg(test)]
#[path = "contained_workspace_sink_config_held_tests.rs"]
mod tests;

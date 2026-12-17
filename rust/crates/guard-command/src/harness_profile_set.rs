//! The harness profiles built into Guard (`harness-profile.v1`, GSB-T170).
//!
//! A profile names how a harness delivers tool calls, where it keeps its
//! state, which hosts it talks to, how its own sandbox is switched off when
//! Guard's box is in force, and the typed arguments of its built-in tools.
//! Guard reads profiles only from this compiled-in set: no file on disk,
//! setting or extension can add one or widen one. A profile that fails to
//! parse, fails its bounds or names another harness is left out, and a
//! harness with no profile can never be labelled enforced.

use std::sync::OnceLock;

use guard_contracts::HarnessProfileV1;

/// Each built-in profile with the harness it must name.
const SOURCES: [(&str, &str); 9] = [
    (
        "claude-code",
        include_str!("harness_profiles/claude-code.v1.json"),
    ),
    ("codex", include_str!("harness_profiles/codex.v1.json")),
    ("cursor", include_str!("harness_profiles/cursor.v1.json")),
    ("devin", include_str!("harness_profiles/devin.v1.json")),
    ("grok", include_str!("harness_profiles/grok.v1.json")),
    ("omp", include_str!("harness_profiles/omp.v1.json")),
    (
        "opencode",
        include_str!("harness_profiles/opencode.v1.json"),
    ),
    ("qoder", include_str!("harness_profiles/qoder.v1.json")),
    ("zcode", include_str!("harness_profiles/zcode.v1.json")),
];

/// The profile in `text` when it parses, passes its bounds and names
/// `harness`.
#[must_use]
pub fn parse(text: &str, harness: &str) -> Option<HarnessProfileV1> {
    let profile: HarnessProfileV1 = serde_json::from_str(text).ok()?;
    (profile.check().is_ok() && profile.harness == harness).then_some(profile)
}

fn loaded() -> &'static [HarnessProfileV1] {
    static PROFILES: OnceLock<Vec<HarnessProfileV1>> = OnceLock::new();
    PROFILES.get_or_init(|| {
        SOURCES
            .iter()
            .filter_map(|(harness, text)| parse(text, harness))
            .collect()
    })
}

/// The harnesses Guard ships a profile for, in a fixed order.
#[must_use]
pub fn harnesses() -> Vec<&'static str> {
    SOURCES.iter().map(|(harness, _)| *harness).collect()
}

/// The built-in profile for `harness`, by its canonical name.
#[must_use]
pub fn profile(harness: &str) -> Option<&'static HarnessProfileV1> {
    loaded().iter().find(|profile| profile.harness == harness)
}

#[cfg(test)]
#[path = "harness_profile_set_tests.rs"]
mod tests;

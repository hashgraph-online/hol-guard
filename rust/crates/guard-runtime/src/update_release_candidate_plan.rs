//! Pure candidate ordering and bounded liveness plan for Guard's update channels.
//! This command never fetches release metadata or approves an installation.

use std::str::FromStr;

use pep440_rs::{PrereleaseKind, Version};
use serde::{Deserialize, Serialize};
use serde_json::json;

pub(crate) const COMMAND: &str = "update-release-candidate-plan";
pub(crate) const FEATURE: &str = "native-update-release-candidate-plan-v1";
pub(crate) const OVERVIEW_FEATURE: &str = "native-update-release-candidate-overview-v1";
const SCHEMA: &str = "guard.update-release-candidate-plan.v1";
const MAX_WIRE_BYTES: usize = 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    input: Input,
    goal: Goal,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Input {
    Published {
        // Encounter order matters for equivalent PEP 440 spellings.
        releases: Vec<(String, Vec<bool>)>,
        include_stable: bool,
        include_alpha: bool,
    },
    Explicit {
        // Comparable spelling and original presentation label are distinct.
        candidates: Vec<(String, String)>,
    },
}

#[derive(Clone, Copy, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Goal {
    Newest,
    FirstLive { lookups: usize },
    AllLive { lookups: usize },
    Overview { lookups: usize },
}

#[derive(Debug, PartialEq, Eq, Serialize)]
struct Step {
    label: String,
    check_liveness: bool,
}

fn python_trim(text: &str) -> &str {
    text.trim_matches(|character: char| {
        character.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&character)
    })
}

fn candidates(input: Input) -> Vec<(Version, String)> {
    match input {
        Input::Published {
            releases,
            include_stable,
            include_alpha,
        } => releases
            .into_iter()
            .filter_map(|(label, yanked)| {
                // A missing file isn't an available release. The caller only
                // carries flags from file objects, not other PyPI metadata.
                if yanked.into_iter().all(|flag| flag) {
                    return None;
                }
                let text = python_trim(&label);
                let version = Version::from_str(text).ok()?;
                let accepted = if version.any_prerelease() {
                    include_alpha
                        && version
                            .pre()
                            .is_some_and(|pre| pre.kind == PrereleaseKind::Alpha)
                } else {
                    include_stable
                };
                accepted.then(|| (version, text.to_owned()))
            })
            .collect(),
        Input::Explicit { candidates } => candidates
            .into_iter()
            .filter_map(|(comparable, label)| {
                Some((Version::from_str(python_trim(&comparable)).ok()?, label))
            })
            .collect(),
    }
}

fn ranked(input: Input) -> Vec<(Version, String)> {
    let mut candidates = candidates(input);
    // Rust's stable sort retains Python encounter order for equivalent versions.
    candidates.sort_by(|left, right| right.0.cmp(&left.0));
    candidates
}

fn live_plan(candidates: Vec<(Version, String)>, mut budget: usize, first: bool) -> Vec<Step> {
    let mut steps = Vec::new();
    for (version, label) in candidates {
        let check_liveness = version.any_prerelease();
        if check_liveness {
            if budget == 0 {
                continue;
            }
            budget -= 1;
        }
        steps.push(Step {
            label,
            check_liveness,
        });
        if !check_liveness && first {
            break;
        }
    }
    steps
}

fn plan(input: Input, goal: Goal) -> Result<serde_json::Value, String> {
    if let Goal::Overview { lookups } = goal {
        if !matches!(
            &input,
            Input::Published {
                include_stable: true,
                include_alpha: true,
                ..
            }
        ) {
            return Err("update_candidate_plan_invalid".to_owned());
        }
        let candidates = ranked(input);
        let newest_stable = candidates
            .iter()
            .find(|(v, _)| !v.any_prerelease())
            .map(|(_, label)| label.clone());
        let newest_alpha = candidates
            .iter()
            .find(|(v, _)| v.any_prerelease())
            .map(|(_, label)| label.clone());
        let steps = live_plan(candidates, lookups, true);
        return Ok(json!({
            "schema": SCHEMA,
            "result": "overview",
            "newest_stable": newest_stable,
            "newest_alpha": newest_alpha,
            "steps": steps,
        }));
    }
    let steps = plan_steps(input, goal);
    Ok(json!({"schema": SCHEMA, "result": "plan", "steps": steps}))
}

fn plan_steps(input: Input, goal: Goal) -> Vec<Step> {
    let candidates = ranked(input);
    match goal {
        Goal::Newest => candidates
            .into_iter()
            .take(1)
            .map(|(_, label)| Step {
                label,
                check_liveness: false,
            })
            .collect(),
        Goal::FirstLive { lookups } | Goal::Overview { lookups } => {
            live_plan(candidates, lookups, true)
        }
        Goal::AllLive { lookups } => live_plan(candidates, lookups, false),
    }
}

pub(crate) fn run(bytes: &[u8]) -> Result<Vec<u8>, String> {
    if bytes.len() > MAX_WIRE_BYTES {
        return serde_json::to_vec(&json!({"schema":SCHEMA,"result":"input_limit"}))
            .map_err(|_| "update_candidate_plan_reply_invalid".to_owned());
    }
    let invalid = || "update_candidate_plan_invalid".to_owned();
    let request: Request = serde_json::from_slice(bytes).map_err(|_| invalid())?;
    if request.schema != SCHEMA {
        return Err(invalid());
    }
    let reply = plan(request.input, request.goal)?;
    // Labels are only drawn from the bounded request, but the per-step JSON
    // envelope can enlarge the answer. Never expose a partial plan.
    let encoded =
        serde_json::to_vec(&reply).map_err(|_| "update_candidate_plan_reply_invalid".to_owned())?;
    if encoded.len() > MAX_WIRE_BYTES {
        serde_json::to_vec(&json!({"schema":SCHEMA,"result":"output_limit"}))
            .map_err(|_| "update_candidate_plan_reply_invalid".to_owned())
    } else {
        Ok(encoded)
    }
}

#[cfg(test)]
#[path = "update_release_candidate_plan_tests.rs"]
mod tests;

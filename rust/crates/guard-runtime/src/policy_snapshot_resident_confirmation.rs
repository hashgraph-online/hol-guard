//! Recheck the publisher's resident observations before accepting an ACK.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::{self, Metadata};
use std::path::{Component, Path, PathBuf};
use std::time::UNIX_EPOCH;

const SCOPE_PREFIX: &str = "resident-v3-";
const FOREIGN_METADATA: (i128, i64) = (-1, -1);

type Sample = (String, i128, i64);

pub(crate) const PROBE_COMMAND: &str = "policy-snapshot-resident-probe";
pub(crate) const PROBE_FEATURE: &str = "native-policy-snapshot-resident-probe-v1";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Probe {
    guard_home: PathBuf,
    runtime_identity: Option<String>,
    confirmation: Option<ResidentConfirmation>,
}

/// A lost consumer reply can be reconciled against exactly one live generation.
/// Read-only confirmation is diagnostic. Publication checks again under lock.
pub(crate) fn probe(input: &[u8]) -> Result<serde_json::Value, String> {
    let invalid = || "native_policy_snapshot_resident_probe_invalid".to_owned();
    let request: Probe = serde_json::from_slice(input).map_err(|_| invalid())?;
    if !request.guard_home.is_absolute() {
        return Err(invalid());
    }
    let state = request.guard_home.join(super::STATE_DIRECTORY);
    match (request.runtime_identity, request.confirmation) {
        (Some(identity), None)
            if identity.len() == 64 && identity.bytes().all(|b| b.is_ascii_hexdigit()) =>
        {
            Ok(serde_json::json!({"generation": live_generation(&state, &identity)}))
        }
        (None, Some(receipt)) => {
            Ok(serde_json::json!({"confirmed": receipt.matches(&state, false)}))
        }
        _ => Err(invalid()),
    }
}

pub(crate) fn live_generation(state: &Path, runtime_identity: &str) -> Option<u64> {
    let scope = state.join(live_scope(runtime_identity)?);
    let candidates = entries(&scope, "generation-")?;
    let mut generations = candidates
        .iter()
        .filter_map(|(name, path)| generation(name).filter(|_| fs::metadata(path).is_ok()));
    let generation = parse_generation(generations.next()?)?;
    generations.next().is_none().then_some(generation)
}

fn live_scope(runtime_identity: &str) -> Option<String> {
    Some(format!("{SCOPE_PREFIX}{}", runtime_identity.get(..16)?))
}

#[derive(Serialize)]
pub(crate) struct ResidentObservation {
    paths: Vec<Sample>,
    directory: Option<(i128, i64)>,
}

impl ResidentObservation {
    pub(crate) fn capture(state: &Path, runtime_identity: &str) -> Option<Self> {
        let live_scope = live_scope(runtime_identity)?;
        let mut paths = Vec::new();
        for (scope, path) in entries(state, SCOPE_PREFIX)? {
            if scope != live_scope {
                paths.push((scope, FOREIGN_METADATA.0, FOREIGN_METADATA.1));
                continue;
            }
            let Some((time, size)) = fs::metadata(&path)
                .ok()
                .and_then(|details| metadata(&details))
            else {
                continue;
            };
            paths.push((scope.clone(), time, size));
            for (name, entry) in entries(&path, "generation-")? {
                if let Some((time, size)) = fs::metadata(entry)
                    .ok()
                    .and_then(|details| metadata(&details))
                {
                    paths.push((format!("{scope}/{name}"), time, size));
                }
            }
        }
        let directory = fs::symlink_metadata(state)
            .ok()
            .filter(Metadata::is_dir)
            .and_then(|details| metadata(&details));
        Some(Self { paths, directory })
    }

    pub(crate) fn wire_value(self) -> Option<serde_json::Value> {
        let value = serde_json::to_value(self).ok()?;
        (value.to_string().len() <= guard_policy_snapshot::POLICY_SNAPSHOT_MAX_BYTES)
            .then_some(value)
    }
}

fn entries(directory: &Path, prefix: &str) -> Option<Vec<(String, PathBuf)>> {
    let Ok(entries) = fs::read_dir(directory) else {
        return Some(Vec::new());
    };
    let mut matching = Vec::new();
    for entry in entries {
        let entry = entry.ok()?;
        let name = entry.file_name();
        if name.to_string_lossy().starts_with(prefix) {
            matching.push((name.into_string().ok()?, entry.path()));
        }
    }
    matching.sort_unstable_by(|left, right| left.0.cmp(&right.0));
    Some(matching)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ResidentConfirmation {
    before: Vec<Sample>,
    observed: Vec<Sample>,
    directory: Option<(i128, i64)>,
    resident_generation: u64,
}

impl ResidentConfirmation {
    pub(super) fn matches(&self, state: &Path, observe_mode: bool) -> bool {
        if !self
            .before
            .iter()
            .chain(&self.observed)
            .all(|sample| valid_path(&sample.0))
            || !self.matches_generation()
        {
            return false;
        }
        // Observe-mode hook traffic can change metadata in place. Keep the
        // matching ACK when no resident path was added or removed.
        if observe_mode && paths(&self.before) == paths(&self.observed) {
            return true;
        }
        if !self.before.is_empty() && self.before != self.observed && !self.started_in_empty_roots()
        {
            return false;
        }
        let Some(directory) = self.directory else {
            return self.observed.is_empty();
        };
        fs::symlink_metadata(state)
            .is_ok_and(|details| details.is_dir() && metadata(&details) == Some(directory))
            && self.observed.iter().all(|(path, time, size)| {
                fs::symlink_metadata(state.join(path)).is_ok_and(|details| {
                    if (*time, *size) == FOREIGN_METADATA {
                        return details.is_dir();
                    }
                    (details.is_file() || details.is_dir())
                        && metadata(&details) == Some((*time, *size))
                })
            })
    }

    fn started_in_empty_roots(&self) -> bool {
        if self.before.iter().any(|(path, _, _)| path.contains('/')) {
            return false;
        }
        let before = self
            .before
            .iter()
            .map(|(path, _, _)| path)
            .collect::<BTreeSet<_>>();
        let after = self
            .observed
            .iter()
            .filter_map(|(path, _, _)| (!path.contains('/')).then_some(path))
            .collect::<BTreeSet<_>>();
        before == after
            && self
                .observed
                .iter()
                .any(|(path, _, _)| generation(path).is_some())
    }

    fn matches_generation(&self) -> bool {
        let mut newest = None;
        for (path, _, _) in &self.observed {
            let Some(text) = generation(path) else {
                continue;
            };
            let Some(generation) = parse_generation(text) else {
                return false;
            };
            newest = Some(newest.map_or(generation, |value: u64| value.max(generation)));
        }
        newest.is_none_or(|generation| generation == self.resident_generation)
    }
}

fn generation(path: &str) -> Option<&str> {
    path.rsplit('/')
        .next()?
        .strip_prefix("generation-")?
        .strip_suffix(".json")
}

fn parse_generation(text: &str) -> Option<u64> {
    if !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

fn paths(samples: &[Sample]) -> BTreeSet<&str> {
    samples.iter().map(|sample| sample.0.as_str()).collect()
}

fn valid_path(path: &str) -> bool {
    let mut parts = path.split('/');
    let normal = |part: &str| {
        let mut components = Path::new(part).components();
        !part.contains(['\\', ':', '\0'])
            && matches!(components.next(), Some(Component::Normal(_)))
            && components.next().is_none()
    };
    parts
        .next()
        .is_some_and(|scope| scope.starts_with(SCOPE_PREFIX) && normal(scope))
        && parts
            .next()
            .is_none_or(|entry| entry.starts_with("generation-") && normal(entry))
        && parts.next().is_none()
}

fn metadata(details: &Metadata) -> Option<(i128, i64)> {
    let modified = details.modified().ok()?;
    let nanos = match modified.duration_since(UNIX_EPOCH) {
        Ok(duration) => i128::try_from(duration.as_nanos()).ok()?,
        Err(error) => -i128::try_from(error.duration().as_nanos()).ok()?,
    };
    Some((nanos, i64::try_from(details.len()).ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCOPE: &str = "resident-v3-0111222333444555";
    const FOREIGN: &str = "resident-v3-aaaa000011112222";

    fn sample(state: &Path, path: &str) -> Sample {
        let (time, size) = metadata(&fs::symlink_metadata(state.join(path)).unwrap()).unwrap();
        (path.to_owned(), time, size)
    }

    fn expected(state: &Path, before: Vec<Sample>, observed: Vec<Sample>) -> ResidentConfirmation {
        ResidentConfirmation {
            before,
            observed,
            directory: metadata(&fs::symlink_metadata(state).unwrap()),
            resident_generation: 7,
        }
    }

    #[test]
    fn probe_binds_one_scope_and_rejects_changed_metadata() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join(super::super::STATE_DIRECTORY);
        fs::create_dir_all(state.join(SCOPE)).unwrap();
        let generation = format!("{SCOPE}/generation-7.json");
        fs::write(state.join(&generation), b"fixture").unwrap();
        let mut request = serde_json::json!({
            "guard_home": root.path(),
            "runtime_identity": "0111222333444555".repeat(4),
        });
        let read = |value: &serde_json::Value| probe(&serde_json::to_vec(value).unwrap());
        assert_eq!(read(&request).unwrap()["generation"], 7);
        request["confirmation"] = serde_json::json!({
            "directory": metadata(&fs::symlink_metadata(&state).unwrap()),
            "observed": [sample(&state, SCOPE), sample(&state, &generation)],
            "before": [],
            "resident_generation": 7,
        });
        assert!(read(&request).is_err());
        request.as_object_mut().unwrap().remove("runtime_identity");
        assert_eq!(read(&request).unwrap()["confirmed"], true);
        fs::write(state.join(&generation), b"changed after ACK").unwrap();
        assert_eq!(read(&request).unwrap()["confirmed"], false);
    }

    #[test]
    fn observes_one_live_generation_for_an_evidence_attempt() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path();
        let identity = "0111222333444555".repeat(4);
        let scope = state.join(SCOPE);
        fs::create_dir(&scope).unwrap();
        fs::create_dir(state.join(FOREIGN)).unwrap();
        fs::write(state.join(FOREIGN).join("generation-99.json"), b"foreign").unwrap();
        assert_eq!(live_generation(state, &identity), None);
        fs::write(scope.join("generation-7.json"), b"live").unwrap();
        assert_eq!(live_generation(state, &identity), Some(7));
        fs::write(scope.join("generation-8.json"), b"concurrent").unwrap();
        assert_eq!(live_generation(state, &identity), None);
        fs::remove_file(scope.join("generation-7.json")).unwrap();
        fs::rename(
            scope.join("generation-8.json"),
            scope.join("generation-+8.json"),
        )
        .unwrap();
        assert_eq!(live_generation(state, &identity), None);
    }

    #[test]
    fn accepts_an_acked_start_in_an_empty_scope() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path();
        fs::create_dir(state.join(SCOPE)).unwrap();
        let before = vec![sample(state, SCOPE)];
        let generation = format!("{SCOPE}/generation-7.json");
        fs::write(state.join(&generation), b"fixture").unwrap();
        let observed = vec![sample(state, SCOPE), sample(state, &generation)];
        let receipt = expected(state, before, observed);
        assert!(receipt.matches(state, false));
        fs::rename(
            state.join(&generation),
            state.join(SCOPE).join("generation-8.json"),
        )
        .unwrap();
        assert!(!receipt.matches(state, false));
    }

    #[test]
    fn preserves_watch_only_for_the_same_paths_and_ack_generation() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path();
        fs::create_dir(state.join(SCOPE)).unwrap();
        let generation = format!("{SCOPE}/generation-7.json");
        fs::write(state.join(&generation), b"fixture").unwrap();
        let before = vec![sample(state, SCOPE), sample(state, &generation)];
        fs::write(state.join(&generation), b"updated fixture").unwrap();
        let observed = vec![sample(state, SCOPE), sample(state, &generation)];
        let mut receipt = expected(state, before, observed);
        assert!(!receipt.matches(state, false));
        assert!(receipt.matches(state, true));
        receipt.resident_generation = 6;
        assert!(!receipt.matches(state, true));
        receipt.resident_generation = 7;
        receipt.observed[1].0 = format!("{SCOPE}/generation-8.json");
        assert!(!receipt.matches(state, true));
    }

    #[test]
    fn ignores_foreign_scope_traffic_but_requires_the_scope_directory() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path();
        fs::create_dir(state.join(SCOPE)).unwrap();
        fs::create_dir(state.join(FOREIGN)).unwrap();
        let generation = format!("{SCOPE}/generation-7.json");
        fs::write(state.join(&generation), b"fixture").unwrap();
        let observed = vec![
            sample(state, SCOPE),
            sample(state, &generation),
            (FOREIGN.to_owned(), FOREIGN_METADATA.0, FOREIGN_METADATA.1),
        ];
        let receipt = expected(state, observed.clone(), observed);
        fs::write(state.join(FOREIGN).join("generation-9.json"), b"foreign").unwrap();
        assert!(receipt.matches(state, false));
        fs::rename(state.join(FOREIGN), state.join("retired")).unwrap();
        assert!(!receipt.matches(state, false));
    }
}

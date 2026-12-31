//! The Blood packages of a whole project, compared with the signed lists that
//! are already on this machine. Nothing is sent and no project code runs.
use crate::blood_free_list::{
    clear_compiler_version, current_first, notice_covers, same_commit, Problem, ProblemList,
};
use crate::blood_index::VerifiedIndex;
use crate::blood_releases::{self, project_names, source_address, Policy};
use crate::local_supply_chain::SupplyChainStore;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[path = "blood_project_contents.rs"]
mod contents;
pub use contents::is_unrelated;
use contents::{warning, Contents, Outside};

pub const MANIFESTS: [&str; 2] = ["package.blood", "workspace.blood"];
pub const LOCK: &str = "package.lock";

struct Lists<'a> {
    index: Option<VerifiedIndex<'a>>,
    list: Option<ProblemList<'a>>,
    notices: Option<&'a Value>,
    policy: Policy,
    now: u64,
}

struct Reason {
    code: &'static str,
    message: String,
    decision: &'static str,
    severity: &'static str,
}

fn reason(code: &'static str, message: String) -> Reason {
    let (decision, severity) = match code {
        "blood_stop" | "blood_rule_stop" | "blood_unchecked" | "blood_hash_mismatch" => {
            ("block", "high")
        }
        "blood_compiler_notice" => ("warn", "medium"),
        _ => ("ask", "medium"),
    };
    Reason {
        code,
        message,
        decision,
        severity,
    }
}

fn rank(decision: &str) -> u8 {
    match decision {
        "allow" => 0,
        "warn" => 2,
        "ask" => 3,
        "block" => 4,
        _ => 1,
    }
}

impl Lists<'_> {
    /// Known problems, contents that differ and the rules of the workspace.
    /// "Nobody checked this version" alone is counted, not reported.
    /// A package that several projects use gets the strictest of their answers.
    fn reasons(&self, package: &Outside, root: &Path) -> (Vec<Reason>, Vec<String>) {
        let answers = package.folders().into_iter().map(|folder| {
            let mut names = project_names(Some(&root.join(folder)));
            names.extend(folder_name(root));
            self.reasons_in(package, &self.policy.for_projects(names))
        });
        answers
            .max_by_key(|(reasons, _)| (reasons.first().map(|r| rank(r.decision)), reasons.len()))
            .unwrap_or_default()
    }

    fn reasons_in(&self, package: &Outside, policy: &Policy) -> (Vec<Reason>, Vec<String>) {
        let mut reasons: Vec<Reason> = Vec::new();
        // The rules for a package hold without an index as well.
        let mut found =
            blood_releases::findings(self.index.as_ref(), &package.target, self.now, policy);
        for pin in &package.revisions {
            found.extend(blood_releases::revision_finding(
                &package.target,
                pin,
                policy,
            ));
        }
        for (code, message) in found {
            if blood_releases::in_project_check(code) && reasons.iter().all(|r| r.code != code) {
                reasons.push(reason(code, message));
            }
        }
        let mut pages = Vec::new();
        if let (Some(list), Some((repository, folder, kind, pin))) =
            (&self.list, source_address(&package.target))
        {
            let rows = list.package(&repository, &folder);
            let commit = package.commit.as_deref().or((kind == "rev").then_some(pin));
            let same = |row: &&Problem| match commit {
                Some(commit) => same_commit(&row.commit, commit) || row.commit == commit,
                None => kind == "tag" && row.tag == pin,
            };
            let known: Vec<_> = rows.iter().filter(same).collect();
            pages.extend(
                known
                    .iter()
                    .filter_map(|row| Some(format!("blood-answer:{}", row.id?))),
            );
            if let Some(problem) =
                crate::blood_free_list::most_serious(known.iter().map(|row| (*row).clone()))
            {
                let (code, message) = list.message(&problem, self.now);
                let weight = blood_releases::problem_weight(code);
                // One package gets one known problem, the most serious one.
                if reasons
                    .iter()
                    .all(|r| blood_releases::problem_weight(r.code) < weight)
                {
                    reasons.retain(|r| blood_releases::problem_weight(r.code) == 0);
                    reasons.push(reason(code, message));
                }
            }
            if known.is_empty()
                && commit.is_some()
                && kind == "tag"
                && rows.iter().any(|row| row.tag == pin)
            {
                reasons.push(reason(
                    "blood_commit_differs",
                    "The lock file names a different commit than the published version.".into(),
                ));
            }
        }
        pages.sort();
        pages.dedup();
        reasons.sort_by_key(|r| std::cmp::Reverse(rank(r.decision)));
        (reasons, pages)
    }

    fn is_public(&self, package: &Outside, listed: bool) -> bool {
        listed
            || self
                .index
                .as_ref()
                .is_some_and(|index| blood_releases::is_public(index, &package.target))
    }

    /// Published problems of the Blood version itself.
    fn compiler_row(&self, version: [u32; 3]) -> Option<Map<String, Value>> {
        let notices = self.notices?;
        let ids: BTreeSet<&str> = notices
            .as_array()?
            .iter()
            .filter(|notice| notice_covers(notice, version))
            .filter_map(|notice| notice["id"].as_str())
            .collect();
        if ids.is_empty() {
            return None;
        }
        let text = |[a, b, c]: [u32; 3]| format!("{a}.{b}.{c}");
        let clear = clear_compiler_version(notices, version).map(text);
        let version = text(version);
        let message = match &clear {
            Some(clear) => format!(
                "Blood {version} has published problems. Blood {clear} is the lowest later version without one."
            ),
            None => format!("Blood {version} has published problems."),
        };
        let mut result = row(
            "Blood",
            &version,
            &[reason("blood_compiler_notice", message)],
        );
        result.insert("recommendedFixVersion".into(), json!(clear));
        result.insert("relatedAdvisoryIds".into(), json!(ids));
        Some(result)
    }
}

fn row(name: &str, version: &str, reasons: &[Reason]) -> Map<String, Value> {
    let decision = reasons
        .iter()
        .map(|r| r.decision)
        .max_by_key(|decision| rank(decision))
        .unwrap_or("monitor");
    let reasons: Vec<Value> = reasons
        .iter()
        .map(|r| {
            json!({
                "code": r.code,
                "message": r.message,
                "severity": r.severity,
                "source": "guard-local",
            })
        })
        .collect();
    let row = json!({
        "decision": decision,
        "ecosystem": "blood",
        "name": name,
        "namespace": null,
        "requestedVersion": version,
        "resolvedVersion": version,
        "recommendedFixVersion": null,
        "riskScore": null,
        "ruleId": reasons.first().map(|r| r["code"].clone()),
        "reasons": reasons,
        "relatedAdvisoryIds": [],
    });
    match row {
        Value::Object(row) => row,
        _ => Map::new(),
    }
}

fn folder_name(folder: &Path) -> Option<String> {
    Some(folder.file_name()?.to_str()?.to_lowercase())
}

/// A name for a package HOL does not know. It stays the same for a project
/// and does not reveal the package outside this machine.
fn private_name(workspace: &Path, name: &str) -> String {
    let digest = Sha256::digest(format!("{}\0{name}", workspace.to_string_lossy()).as_bytes());
    format!("unlisted package {}", &hex::encode(digest)[..8])
}

/// Check the Blood files among the discovered paths. `before` leaves out the
/// packages an earlier copy of the project already had. `decision` is the
/// result of the other ecosystems, when there is one.
pub fn check(
    store: &dyn SupplyChainStore,
    workspace: &Path,
    before: Option<&Path>,
    manifests: &[String],
    locks: &[String],
    decision: Option<&str>,
    now: u64,
) -> Value {
    let root = workspace
        .canonicalize()
        .unwrap_or_else(|_| workspace.to_owned());
    let mut contents = Contents::read(&root, manifests, locks);
    if !contents.present {
        return json!({"present": false});
    }
    if let Some(before) = before.and_then(|path| path.canonicalize().ok()) {
        let old = Contents::read(&before, manifests, locks);
        contents
            .outside
            .retain(|key, _| !old.outside.contains_key(key));
        contents
            .versions
            .retain(|version| !old.versions.contains(version));
    }
    let raw_index = store.get_sync_payload(crate::blood_index::CACHE_KEY);
    let raw_list = store.get_sync_payload(crate::blood_free_list::CACHE_KEY);
    let index = raw_index.as_ref().and_then(|raw| {
        let id = store
            .get_cloud_workspace_id()
            .filter(|id| !id.trim().is_empty())?;
        let keys = store.get_sync_payload("supply_chain_bundle_keyring")?;
        crate::blood_index::verify(raw, &keys, &id, now, true)
    });
    let list = raw_list
        .as_ref()
        .and_then(|raw| crate::blood_free_list::verify(raw, now, true));
    let mut policy = blood_releases::workspace_policy(store, now, &[]);
    let own = index
        .as_ref()
        .zip(raw_index.as_ref())
        .and_then(|(own, raw)| {
            let rows = &raw["payload"]["index"]["compilerNotices"];
            rows.is_array().then_some((rows, own.expires_at))
        });
    let public = || list.as_ref().map(|l| (l.compiler_notices, l.expires_at));
    let notices = current_first(own, public, now).map(|(rows, _)| rows);
    if policy.requires_refresh() {
        contents.warnings.push(warning(
            "blood_rules_unavailable",
            "Guard could not read the rules of the workspace. This check leaves them out.",
            None,
        ));
    }
    if index.as_ref().is_none_or(|index| now >= index.expires_at) && policy.leave_out_unchecked() {
        contents.warnings.push(warning(
            "blood_checked_unavailable",
            "Guard has no current list of checked Blood versions. This check leaves out the rule about unchecked versions.",
            None,
        ));
    }
    if index.is_none()
        && list.is_none()
        && !(contents.outside.is_empty() && contents.versions.is_empty())
    {
        contents.warnings.push(warning(
            "blood_list_unavailable",
            "Guard has no current list of known Blood problems on this machine yet.",
            None,
        ));
    }
    let lists = Lists {
        index,
        list,
        notices,
        policy: policy.without_refresh(),
        now,
    };
    evaluate(&lists, &contents, &root, decision)
}

fn evaluate(lists: &Lists<'_>, contents: &Contents, root: &Path, decision: Option<&str>) -> Value {
    let mut rows: Vec<Map<String, Value>> = contents
        .versions
        .iter()
        .filter_map(|version| lists.compiler_row(*version))
        .collect();
    let mut private: BTreeMap<String, String> = BTreeMap::new();
    let mut stop = 0usize;
    let mut ask = 0usize;
    let mut unchecked = 0usize;
    for package in contents.outside.values() {
        if lists
            .index
            .as_ref()
            .is_some_and(|index| !blood_releases::is_checked(index, &package.target))
        {
            unchecked += 1;
        }
        let (reasons, pages) = lists.reasons(package, root);
        if reasons.is_empty() {
            continue;
        }
        let version = package
            .target
            .get("requested_specifier")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let name = source_address(&package.target).map_or_else(
            || {
                package
                    .target
                    .get("package_name")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown")
                    .to_owned()
            },
            |(repo, folder, _, _)| blood_releases::package_name(&repo, &folder),
        );
        let mut found = if lists.is_public(package, !pages.is_empty()) {
            row(&name, version, &reasons)
        } else {
            // Rows end up in receipts, which can be synced. The real name is
            // only in the summary that this machine shows.
            let shown = private_name(root, &name);
            private.insert(shown.clone(), name);
            row(&shown, version, &reasons)
        };
        if found["decision"] == "block" {
            stop += 1;
        } else {
            ask += 1;
        }
        found.insert("relatedAdvisoryIds".into(), json!(pages));
        rows.push(found);
    }
    rows.sort_by_key(|row| std::cmp::Reverse(rank(row["decision"].as_str().unwrap_or_default())));
    let worst = rows
        .first()
        .and_then(|row| row["decision"].as_str())
        .unwrap_or("monitor")
        .to_owned();
    let reasons: Vec<Value> = rows
        .iter()
        .filter_map(|row| row["reasons"].as_array())
        .flatten()
        .cloned()
        .collect();
    let compiler = rows.iter().any(|row| row["name"] == "Blood");
    let unknown = lists.index.is_none()
        && lists.list.is_none()
        && !(contents.outside.is_empty() && contents.versions.is_empty());
    let unread = contents.warnings.iter().any(|warning| {
        warning["code"]
            .as_str()
            .is_some_and(|code| code.ends_with("_parse_warning"))
    });
    let summary = if unread && rows.is_empty() {
        "Guard could not read every Blood file, so this check is incomplete.".to_owned()
    } else {
        summary(stop, ask, compiler, unknown)
    };
    let mut evaluation = Map::new();
    // Only a finding replaces the result of the other ecosystems.
    if decision.is_none_or(|current| rank(&worst) >= 2 && rank(&worst) > rank(current)) {
        let action = match worst.as_str() {
            "block" => "block",
            "ask" => "review",
            "warn" => "warn",
            _ => "allow",
        };
        let title = match worst.as_str() {
            "block" => "Blood packages to stop",
            "ask" => "Blood packages to look at",
            "warn" => "This Blood version has published problems",
            _ if unread => "Blood check incomplete",
            _ if unknown => "Blood packages not compared yet",
            _ => "No known Blood problem",
        };
        for (key, value) in [
            ("decision", json!(worst)),
            ("policy_action", json!(action)),
            ("risk_summary", json!(summary)),
            (
                "user_copy",
                json!({
                    "title": title,
                    "summary": summary,
                    "next_step": null,
                    "dashboard_url": null,
                    "harness_message": summary,
                }),
            ),
        ] {
            evaluation.insert(key.to_owned(), value);
        }
    }
    if decision.is_none() {
        for (key, value) in [
            ("enforcement", json!("free_local")),
            ("entitlement_state", json!("free")),
            ("cache_status", json!("miss")),
            ("workspace_fingerprint", Value::Null),
            ("matched_rule_id", Value::Null),
            ("exception_id", Value::Null),
            ("record_monitor_evidence", json!(false)),
            ("external_archive_source_hashes", json!([])),
            ("package_intent_hash", json!("")),
            ("policy_version", json!("local:none")),
            ("bundle_version", Value::Null),
            ("refresh_required", json!(false)),
            ("evidence_ids", json!([])),
        ] {
            evaluation.insert(key.to_owned(), value);
        }
    }
    json!({
        "present": true,
        "packages": rows,
        "reasons": reasons,
        "evaluation": evaluation,
        "warnings": contents.warnings,
        "summary": {
            "outside_packages": contents.outside.len(),
            "stop": stop,
            "take_a_look": ask,
            // Only the list of a workspace says which versions were checked.
            "not_checked": lists.index.is_some().then_some(unchecked),
            "unlisted_names": private,
            "message": summary,
        },
    })
}

fn summary(stop: usize, ask: usize, compiler: bool, unknown: bool) -> String {
    let count = |n: usize| {
        if n == 1 {
            "1 Blood package".to_owned()
        } else {
            format!("{n} Blood packages")
        }
    };
    let mut parts = Vec::new();
    if stop > 0 {
        parts.push(format!("{} to stop", count(stop)));
    }
    if ask > 0 {
        parts.push(format!("{} to look at", count(ask)));
    }
    if compiler {
        parts.push("published problems in the Blood version of this project".to_owned());
    }
    if parts.is_empty() && unknown {
        "Guard could not compare the Blood packages of this project. It has no current list of known problems yet.".to_owned()
    } else if parts.is_empty() {
        "Guard knows of no problem in the Blood packages of this project.".to_owned()
    } else {
        format!("Guard found {}.", parts.join(" and "))
    }
}

#[cfg(test)]
#[path = "blood_project_tests.rs"]
mod tests;

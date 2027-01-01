//! The rules and exceptions of a workspace that concern Blood packages.
use super::{package_address, package_name, source_address, Target};
use crate::supply_chain_bundle::{
    load_supply_chain_bundle_response, parse_iso_timestamp, SupplyChainBundlePolicyRule as Rule,
};
use serde_json::Value;

pub(super) const DEVICE: &str = "blood-device-v1";
/// An exception for one project. Older versions of Guard do not know the name
/// and leave the exception out.
pub(super) const PROJECT: &str = "blood-project-v1";

/// One allowed version of one package.
#[derive(Clone)]
pub(super) struct Exception {
    /// The folder name of the only project it holds for.
    project: Option<String>,
    package: String,
    version: String,
}

#[derive(Clone, Default)]
pub(crate) struct Policy {
    pub report: bool,
    pub(super) checked: bool,
    pub(super) refresh_required: bool,
    pub(super) days: u64,
    pub(super) access: bool,
    pub(super) exceptions: Vec<Exception>,
    /// The names of the projects around the package in question.
    pub(super) projects: Vec<String>,
    /// Rules for one package: name, version or every version, and stop or ask.
    pub(super) rules: Vec<(String, Option<String>, bool)>,
}

impl Policy {
    pub(crate) fn requires_refresh(&self) -> bool {
        self.refresh_required
    }

    /// The project check reports what is known and does not ask for a refresh.
    pub(crate) fn without_refresh(mut self) -> Self {
        self.refresh_required = false;
        self
    }

    /// The same rules for a package of other projects.
    pub(crate) fn for_projects(&self, projects: Vec<String>) -> Self {
        Self {
            projects,
            ..self.clone()
        }
    }

    /// Whether an exception allows exactly this version. Forty hexadecimal
    /// digits name a commit, which a tag cannot look like. Everything else
    /// names a tag.
    pub(super) fn allows(&self, target: &Target) -> bool {
        let Some((repo, folder, kind, pin)) = source_address(target) else {
            return false;
        };
        let name = package_name(&repo, &folder);
        let is_commit =
            |text: &str| text.len() == 40 && text.bytes().all(|b| b.is_ascii_hexdigit());
        self.exceptions.iter().any(|exception| {
            exception.package == name
                && exception
                    .project
                    .as_ref()
                    .is_none_or(|project| self.projects.contains(project))
                && match kind {
                    "rev" => is_commit(pin) && exception.version.eq_ignore_ascii_case(pin),
                    _ => !is_commit(pin) && exception.version == pin,
                }
        })
    }

    /// Without a current index Guard cannot say which versions were checked.
    /// Returns whether a rule had asked for that.
    pub(crate) fn leave_out_unchecked(&mut self) -> bool {
        std::mem::take(&mut self.checked)
    }

    /// The strictest rule for a package: `true` stops it, `false` asks. A rule
    /// for every version also covers an install that pins none.
    pub(super) fn package_rule(&self, target: &Target) -> Option<bool> {
        self.strictest(target, false)
    }

    /// The strictest rule that names exactly the pinned version.
    pub(super) fn version_rule(&self, target: &Target) -> Option<bool> {
        self.strictest(target, true)
    }

    fn strictest(&self, target: &Target, exact: bool) -> Option<bool> {
        if self.rules.is_empty() {
            return None;
        }
        let (repo, folder) = package_address(target)?;
        let pin = source_address(target).map(|(_, _, _, pin)| pin);
        let name = package_name(&repo, &folder);
        // GitHub reads owner and repository in any case, but a folder only as
        // it is written.
        let same = |package: &str| {
            let cut = package.len().min(repo.len());
            package.is_char_boundary(cut)
                && package[..cut].eq_ignore_ascii_case(&repo)
                && package[cut..] == name[repo.len()..]
        };
        self.rules
            .iter()
            .filter(|(package, version, _)| {
                same(package)
                    && match version.as_deref() {
                        Some(version) => Some(version) == pin,
                        None => !exact,
                    }
            })
            .map(|(_, _, stop)| *stop)
            .max()
    }
}

// This function is called only for a configured workspace. Missing or
// rejected policy cannot authorize exceptions, reporting or an install.
pub(crate) fn install_policy(
    workspace: &str,
    raw: Option<Value>,
    read: impl Fn(&str) -> Option<Value>,
    now: u64,
    projects: &[String],
) -> Policy {
    raw.as_ref()
        .and_then(|raw| policy(workspace, raw, read, now, projects))
        .unwrap_or_else(|| Policy {
            refresh_required: true,
            ..Default::default()
        })
}

pub(crate) fn workspace_policy(
    store: &dyn crate::local_supply_chain::SupplyChainStore,
    now: u64,
    projects: &[String],
) -> Policy {
    store
        .get_cloud_workspace_id()
        .filter(|id| !id.trim().is_empty())
        .map(|id| {
            install_policy(
                &id,
                store.get_cached_supply_chain_bundle(&id),
                |key| store.get_sync_payload(key),
                now,
                projects,
            )
        })
        .unwrap_or_default()
}

/// The names an exception for one project can refer to: the folder names of the
/// projects around an install. HOL knows a project by the name of its folder
/// only, so two projects with the same folder name share an exception.
pub(crate) fn project_names(folder: Option<&std::path::Path>) -> Vec<String> {
    folder
        .map(crate::package_intent_parser::blood::enclosing_projects)
        .unwrap_or_default()
        .iter()
        .filter_map(|dir| Some(dir.file_name()?.to_str()?.to_lowercase()))
        .collect()
}

pub(super) fn policy(
    workspace: &str,
    raw: &Value,
    read: impl Fn(&str) -> Option<Value>,
    now: u64,
    projects: &[String],
) -> Option<Policy> {
    let bundle = load_supply_chain_bundle_response(raw).ok()?;
    let keys = read("supply_chain_bundle_keyring")?;
    let entitlement = read("supply_chain_bundle_entitlement")?;
    if entitlement["workspace_id"] != workspace {
        return None;
    }
    let version = entitlement["bundle_version"].as_str()?;
    if !crate::supply_chain_bundle_cache_trust::validate_cached_supply_chain_bundle(
        &bundle,
        workspace,
        Some(now as f64),
        Some(&keys),
        Some(version),
    )
    .ok()?
    {
        return None;
    }
    Some(preferences(&bundle.bundle.policy_rules, now, projects))
}

fn inactive(rule: &Rule, now: u64) -> bool {
    rule.enabled == Some(false)
        || rule
            .expires_at
            .as_deref()
            .is_some_and(|s| parse_iso_timestamp(s, "expiresAt").is_ok_and(|t| t <= now as f64))
}

fn reporting_rule(rule: &Rule) -> bool {
    rule.rule_id == "blood-device-report-v1"
        && rule.action == "ask"
        && rule.expires_at.is_none()
        && rule.priority.is_none()
}

fn global_device_rule(rule: &Rule) -> bool {
    rule.ecosystem_selector.as_deref() == Some(DEVICE)
        && rule.harness_selector.is_none()
        && rule.version_range_selector.is_none()
        && rule.severity_threshold.is_none()
}

fn project_exception(rule: &Rule) -> bool {
    rule.ecosystem_selector.as_deref() == Some(PROJECT)
        && rule.harness_selector.is_some()
        && exception(rule)
}

fn exception(rule: &Rule) -> bool {
    rule.action == "allow"
        && rule.rule_id.starts_with("exception:")
        && rule.expires_at.is_some()
        && rule.severity_threshold.is_none()
}

/// A workspace rule for one package, made by hand.
fn package_rule(rule: &Rule) -> Option<(String, Option<String>, bool)> {
    let stop = match rule.action.as_str() {
        "block" => true,
        "ask" | "review" => false,
        _ => return None,
    };
    if rule.ecosystem_selector.as_deref() != Some("blood")
        || rule.harness_selector.is_some()
        || rule.severity_threshold.is_some()
    {
        return None;
    }
    let package = rule.package_selector.as_deref()?.trim();
    // Without a slash the rule names no repository.
    if !package.contains('/') || package.contains('*') {
        return None;
    }
    let version = rule
        .version_range_selector
        .as_deref()
        .map(|version| version.trim().trim_start_matches('='))
        .filter(|version| !matches!(*version, "" | "*"))
        .map(str::to_owned);
    Some((package.to_owned(), version, stop))
}

/// Whether the saved bundle names a live rule for Blood packages. Its signature
/// may be old, so this only ever raises a question.
pub(crate) fn names_blood_rule(raw: &Value, now: u64) -> bool {
    load_supply_chain_bundle_response(raw).is_ok_and(|saved| {
        saved.bundle.policy_rules.iter().any(|rule| {
            !inactive(rule, now)
                && (package_rule(rule).is_some()
                    || (global_device_rule(rule) && !reporting_rule(rule)))
        })
    })
}

pub(super) fn device_only(settings: &Policy, rules: &[Rule], now: u64) -> bool {
    settings.report
        && rules.iter().all(|r| {
            inactive(r, now)
                || project_exception(r)
                || r.enabled == Some(true)
                    && global_device_rule(r)
                    && match r.package_selector.as_deref() {
                        Some("report") => reporting_rule(r),
                        Some("unchecked") => settings.checked && r.action == "block",
                        Some("access") => settings.access && r.action == "ask",
                        Some(s) => {
                            settings.days > 0
                                && s == format!("recent-{}", settings.days)
                                && r.action == "ask"
                        }
                        None => false,
                    }
        })
}

pub(super) fn preferences(rules: &[Rule], now: u64, projects: &[String]) -> Policy {
    let mut policy = Policy {
        projects: projects.to_vec(),
        ..Default::default()
    };
    for rule in rules {
        if rule.enabled != Some(true)
            || rule
                .expires_at
                .as_deref()
                .is_some_and(|s| !parse_iso_timestamp(s, "expiresAt").is_ok_and(|t| t > now as f64))
        {
            continue;
        }
        // Only an exact, unexpired workspace exception can lift a preset.
        // Keep catalog findings and other direct-source checks independent.
        let everywhere =
            rule.ecosystem_selector.as_deref() == Some("blood") && rule.harness_selector.is_none();
        if exception(rule) && (everywhere || project_exception(rule)) {
            if let (Some(package), Some(tag)) =
                (&rule.package_selector, &rule.version_range_selector)
            {
                policy.exceptions.push(Exception {
                    project: rule.harness_selector.clone(),
                    package: package.clone(),
                    version: tag.trim_start_matches('=').to_owned(),
                });
            }
        }
        policy.rules.extend(package_rule(rule));
        if !global_device_rule(rule) {
            continue;
        }
        match rule.package_selector.as_deref().unwrap_or("") {
            "report" if reporting_rule(rule) => policy.report = true,
            "unchecked" if rule.action == "block" => policy.checked = true,
            "access" if rule.action == "ask" => policy.access = true,
            s if rule.action == "ask" => {
                if let Some(n) = s
                    .strip_prefix("recent-")
                    .and_then(|n| n.parse::<u64>().ok())
                    .filter(|n| (1..=365).contains(n))
                {
                    policy.days = policy.days.max(n);
                }
            }
            _ => {}
        }
    }
    policy
}

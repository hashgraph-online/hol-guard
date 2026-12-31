//! What the signed lists on this machine say about the Blood packages one
//! command installs.
use super::{option, verify, CACHE_KEY};
use crate::blood_releases::{
    install_findings, install_policy, names_blood_rule, project_names, Policy,
    POLICY_REFRESH_MESSAGE,
};
use serde_json::{json, Value};

/// One install or update, with the projects around the folder it runs in.
struct Step {
    updates: bool,
    projects: Vec<String>,
    targets: Vec<Value>,
}

impl Step {
    /// An update covers every folder of a Blood workspace. Each package counts
    /// once for every folder that pins it, so an exception for one project does
    /// not reach the others.
    fn by_user(mut self, folder: Option<&std::path::Path>) -> Vec<Self> {
        if !self.updates {
            return vec![self];
        }
        let users: Vec<_> = folder
            .map(crate::package_intent_parser::blood::update_users)
            .unwrap_or_default()
            .into_iter()
            .map(|(dir, pins)| (project_names(Some(&dir)), pins))
            .collect();
        let step = |projects: Vec<String>, target: &Value| Self {
            updates: true,
            projects,
            targets: vec![target.clone()],
        };
        let mut steps = Vec::new();
        for target in std::mem::take(&mut self.targets) {
            let spec = target["raw_spec"].as_str().unwrap_or_default();
            let before = steps.len();
            for (names, pins) in &users {
                let pinned = pins.iter().any(|pin| {
                    spec.strip_prefix(pin.raw_spec.as_str())
                        .is_some_and(|rest| rest.is_empty() || rest.starts_with(' '))
                });
                if pinned {
                    steps.push(step(names.clone(), &target));
                }
            }
            if steps.len() == before {
                steps.push(step(Vec::new(), &target));
            }
        }
        steps.insert(0, self);
        steps
    }
}

/// The standalone protect route already reviews direct sources and updates.
/// Include the local catalog reason without replacing that decision.
pub fn protect_warning(
    read: impl Fn(&str) -> Option<Value>,
    bundle: impl Fn(&str) -> Option<Value>,
    resolves_dependencies: bool,
    workspace_dir: Option<&std::path::Path>,
    targets: impl Iterator<Item = Value>,
) -> Option<(bool, String)> {
    let step = Step {
        updates: resolves_dependencies,
        projects: project_names(workspace_dir),
        targets: targets.collect(),
    };
    warning(read, bundle, step.by_user(workspace_dir), false)
}

/// The same answers for a shell command an agent is about to run. Only what is
/// known about a package and the rules of the workspace count here. A version
/// nobody has checked, or a command without a checksum, stays quiet. When the
/// rules of the workspace cannot be read, a saved Blood rule makes it a question.
pub fn command_warning(
    command: &str,
    cwd: Option<&std::path::Path>,
    home: Option<&std::path::Path>,
    read: impl Fn(&str) -> Option<Value>,
    bundle: impl Fn(&str) -> Option<Value>,
) -> Option<(bool, String)> {
    let installs = crate::package_intent_parser::blood_installs(command, cwd, home);
    if installs.is_empty() {
        return None;
    }
    let steps = installs
        .into_iter()
        .flat_map(|(intent, folder)| {
            Step {
                updates: intent.notes.iter().any(|note| note == "blood pkg update"),
                projects: project_names(folder.as_deref()),
                targets: intent
                    .targets
                    .into_iter()
                    .map(|target| {
                        json!({
                            "ecosystem": "blood",
                            "package_name": target.package_name,
                            "raw_spec": target.raw_spec,
                            "version": target.requested_specifier,
                            "source_url": target.source_url,
                            "source_invalid_reason": target.source_invalid_reason,
                        })
                    })
                    .collect(),
            }
            .by_user(folder.as_deref())
        })
        .collect();
    warning(read, bundle, steps, true)
}

fn warning(
    read: impl Fn(&str) -> Option<Value>,
    bundle: impl Fn(&str) -> Option<Value>,
    steps: Vec<Step>,
    command: bool,
) -> Option<(bool, String)> {
    let raw = read(CACHE_KEY);
    let now = crate::supply_chain_bundle::now_seconds() as u64;
    let index = raw.as_ref().and_then(|raw| {
        let scope = read("oauth_local_credentials")?;
        let workspace = scope["workspace_id"].as_str()?;
        let keys = read("supply_chain_bundle_keyring")?;
        verify(raw, &keys, workspace, now, true)
    });
    let saved_list = read(crate::blood_free_list::CACHE_KEY);
    let list = saved_list
        .as_ref()
        .and_then(|raw| crate::blood_free_list::verify(raw, now, true));
    let account = read("oauth_local_credentials").is_some_and(|scope| {
        scope["workspace_id"]
            .as_str()
            .is_some_and(|id| !id.trim().is_empty())
    });
    let policy_for = |projects: &[String]| {
        read("oauth_local_credentials")
            .and_then(|scope| {
                let id = scope["workspace_id"]
                    .as_str()
                    .filter(|id| !id.trim().is_empty())?;
                Some(install_policy(id, bundle(id), &read, now, projects))
            })
            .unwrap_or_default()
    };
    let mut unread = false;
    let mut unread_update = false;
    let mut resolves_dependencies = false;
    let mut policies: Vec<(Vec<String>, Policy)> = Vec::new();
    let mut items = Vec::new();
    for step in steps {
        let known = policies
            .iter()
            .position(|(names, _)| *names == step.projects);
        let number = known.unwrap_or_else(|| {
            let mut policy = match policies.first() {
                Some((_, policy)) => policy.for_projects(step.projects.clone()),
                None => policy_for(&step.projects),
            };
            if command && policy.requires_refresh() {
                unread = true;
                policy = Policy::default();
            }
            policies.push((step.projects, policy));
            policies.len() - 1
        });
        unread_update |= unread && step.updates;
        resolves_dependencies |= step.updates && policies[number].1.requires_refresh();
        items.extend(step.targets.into_iter().map(|target| (number, target)));
    }
    let mut outside = false;
    let mut warnings = Vec::new();
    let mut mismatch = None;
    let mut block = false;
    for (number, mut value) in items {
        if value["ecosystem"] != "blood"
            || value["artifact_type"] == "package_request" && value["package_name"].is_null()
            || value["source_url"]
                .as_str()
                .is_some_and(|s| s.starts_with("file:"))
        {
            continue;
        }
        outside = true;
        value["requested_specifier"] = value["version"].clone();
        let tokens = crate::shell_tokens(value["raw_spec"].as_str().unwrap_or_default(), false)
            .unwrap_or_default();
        let words: Vec<_> = tokens.iter().map(String::as_str).collect();
        if let Some(flag) = ["--tag", "--branch", "--rev"]
            .into_iter()
            .find(|key| option(&words, key).is_some())
        {
            value["source_revision_kind"] = flag.trim_start_matches('-').into();
        }
        let target = value.as_object()?;
        let found = install_findings(
            account,
            index.as_ref(),
            list.as_ref(),
            target,
            now,
            &policies[number].1,
        );
        let named = found
            .iter()
            .any(|(code, _)| matches!(*code, "blood_ask" | "blood_stop" | "blood_expired"));
        for (code, reason) in found {
            // The known problem already says why to review this version.
            if command && named && code == "blood_catalog_review" {
                continue;
            }
            let quiet = matches!(
                code,
                "blood_unknown"
                    | "blood_unknown_installed"
                    | "blood_missing_hash"
                    | "blood_no_checksum"
                    | "blood_review"
            );
            if command && quiet {
                continue;
            }
            let stop = matches!(
                code,
                "blood_unchecked" | "blood_stop" | "blood_rule_stop" | "blood_policy_unavailable"
            );
            if code == "blood_hash_mismatch" && mismatch.is_none() {
                mismatch = Some(format!(
                    "{}: {reason}",
                    value["package_name"].as_str().unwrap_or("Blood")
                ));
            }
            if stop && !block {
                warnings.clear();
            }
            block |= stop;
            if warnings.len() >= 4 || block != stop {
                continue;
            }
            let message = format!(
                "{}: {reason}",
                value["package_name"].as_str().unwrap_or("Blood")
            );
            if !warnings.contains(&message) {
                warnings.push(message);
            }
        }
    }
    if resolves_dependencies && !block {
        warnings.clear();
        warnings.push(POLICY_REFRESH_MESSAGE.to_owned());
        block = true;
    }
    // An update can bring in packages that no file names yet.
    if unread && (outside || unread_update) && warnings.is_empty() {
        let ruled = read("oauth_local_credentials")
            .and_then(|scope| bundle(scope["workspace_id"].as_str()?))
            .is_some_and(|raw| names_blood_rule(&raw, now));
        if ruled {
            warnings.push(POLICY_REFRESH_MESSAGE.to_owned());
        }
    }
    combine_warnings(block, warnings, mismatch)
}

fn combine_warnings(
    block: bool,
    mut warnings: Vec<String>,
    mismatch: Option<String>,
) -> Option<(bool, String)> {
    // A policy stop takes priority but cannot erase independent checksum evidence.
    if let (true, Some(message)) = (block, mismatch) {
        warnings.truncate(3);
        warnings.push(message);
    }
    (!warnings.is_empty()).then(|| (block, warnings.join(" ")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_refresh_keeps_checksum_warning() {
        let refresh = crate::blood_releases::POLICY_REFRESH_MESSAGE;
        let (block, message) = combine_warnings(
            true,
            vec![refresh.into()],
            Some("widgets: checksum differs".into()),
        )
        .unwrap();
        assert!(block);
        assert!(message.contains(refresh) && message.contains("checksum differs"));
    }

    #[test]
    fn missing_workspace_policy_holds_only_relevant_blood_targets() {
        let read = |key: &str| {
            (key == "oauth_local_credentials").then(|| json!({"workspace_id": "synthetic"}))
        };
        let blood = json!({
            "ecosystem": "blood",
            "package_name": "widgets",
            "source_url": "github:example-org/widgets",
            "raw_spec": "github:example-org/widgets --tag v2",
            "version": "v2",
        });
        let unrelated = json!({"ecosystem":"npm","package_name":"widgets"});
        let local = json!({
            "ecosystem":"blood","package_name":"widgets","source_url":"file:local"
        });
        let held =
            protect_warning(read, |_| None, false, None, [blood.clone()].into_iter()).unwrap();
        assert!(held.0);
        assert!(held
            .1
            .contains("Refresh the authenticated workspace policy"));
        assert!(protect_warning(|_| None, |_| None, false, None, [blood].into_iter()).is_none());
        assert!(
            protect_warning(read, |_| None, false, None, [unrelated, local].into_iter()).is_none()
        );
    }

    #[test]
    fn a_command_without_readable_rules_stays_quiet() {
        let read = |key: &str| {
            (key == "oauth_local_credentials").then(|| json!({"workspace_id": "synthetic"}))
        };
        let add = "blood pkg add github:example-org/widgets@v2";
        assert!(command_warning(add, None, None, read, |_| None).is_none());
        assert!(command_warning("blood test", None, None, read, |_| None).is_none());
    }

    #[test]
    fn a_command_names_every_install_and_no_removal() {
        let names = |command: &str| -> Vec<String> {
            crate::package_intent_parser::blood_installs(command, None, None)
                .into_iter()
                .flat_map(|(intent, _)| intent.targets)
                .map(|target| target.source_url.unwrap_or_default())
                .collect()
        };
        let bad = vec!["github:example-org/bad".to_owned()];
        for command in [
            "blood pkg add github:example-org/bad@v1",
            "blood pkg remove old && blood pkg add github:example-org/bad@v1",
            "npm test; blood pkg add github:example-org/bad --tag v1",
            "cd app && blood pkg add github:example-org/bad@v1",
            "sh -c 'blood pkg add github:example-org/bad@v1'",
            "exec blood pkg add github:example-org/bad@v1",
            "exec -a tool env A=1 nohup blood pkg add github:example-org/bad@v1",
            "timeout -k 5 60 nice -n 5 sh -c 'exec blood pkg add github:example-org/bad@v1'",
            "npm test && bash -lc \"cd app && blood pkg add github:example-org/bad@v1\"",
            "sudo /bin/bash -e -c 'sh -c \"blood pkg add github:example-org/bad@v1\"'",
        ] {
            assert_eq!(names(command), bad, "{command}");
        }
        let mut nested = "blood pkg add github:example-org/bad@v1".to_owned();
        for _ in 0..8 {
            let quoted = nested.replace('\\', "\\\\").replace('"', "\\\"");
            nested = format!("sh -c \"{quoted}\"");
        }
        assert_eq!(names(&nested), bad);
        assert!(names("blood pkg remove old && blood test").is_empty());
        assert!(names("sh -c 'blood pkg remove old' && bash run.sh").is_empty());
        // What follows the name of a script belongs to that script.
        for command in [
            "timeout 60 echo blood pkg add github:example-org/bad@v1",
            "sh script.sh -c 'blood pkg add github:example-org/bad@v1'",
            "bash -o errexit -- run.sh -c 'blood pkg add github:example-org/bad@v1'",
        ] {
            assert!(names(command).is_empty(), "{command}");
        }
        for options in [
            "-c -x",
            "-o errexit -c",
            "-ceo errexit",
            "+x -O extglob -c --",
        ] {
            let command = format!("bash {options} 'blood pkg add github:example-org/bad@v1'");
            assert_eq!(names(&command).len(), 1, "{command}");
        }
    }

    #[test]
    fn a_step_below_the_project_finds_its_files_and_its_name() {
        let root = tempfile::tempdir().unwrap();
        let shop = root.path().join("Shop");
        let below = shop.join("src/deep");
        std::fs::create_dir_all(&below).unwrap();
        std::fs::create_dir(shop.join(".git")).unwrap();
        std::fs::write(
            shop.join("package.blood"),
            "Package { deps: [Dep { name: \"bad\", source: .Git { url: \"https://github.com/example-org/bad\", tag: \"v1\" } }] }\n",
        )
        .unwrap();
        for (folder, command) in [
            (below.as_path(), "blood pkg update"),
            (root.path(), "cd Shop/src/deep && blood pkg update"),
        ] {
            let found = crate::package_intent_parser::blood_installs(command, Some(folder), None);
            assert_eq!(
                found[0].0.targets[0].requested_specifier.as_deref(),
                Some("v1"),
                "{command}"
            );
            assert_eq!(project_names(found[0].1.as_deref()), ["shop"]);
        }
    }

    #[test]
    fn an_update_asks_every_folder_that_pins_the_package() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join(".git")).unwrap();
        std::fs::write(
            root.path().join("workspace.blood"),
            "Workspace { members: [\"app1\", \"app2\"] }\n",
        )
        .unwrap();
        for (member, tag) in [("app1", "v1"), ("app2", "v1"), ("app2/x", "v10")] {
            let dir = root.path().join(member);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(
                dir.join("package.blood"),
                format!("Package {{ deps: [Dep {{ name: \"bad\", source: .Git {{ url: \"https://github.com/example-org/bad\", tag: \"{tag}\" }} }}] }}\n"),
            )
            .unwrap();
        }
        let folder = root.path().join("app1");
        let steps = |updates: bool| {
            Step {
                updates,
                projects: project_names(Some(&folder)),
                targets: vec![json!({
                    "raw_spec": crate::package_intent_parser::blood::update_users(&folder)[0].1[0]
                        .raw_spec.clone() + " --update",
                })],
            }
            .by_user(Some(&folder))
            .iter()
            .filter(|step| !step.targets.is_empty())
            .map(|step| step.projects[0].clone())
            .collect::<Vec<_>>()
        };
        assert_eq!(steps(true), ["app1", "app2"]);
        assert_eq!(steps(false), ["app1"]);
    }
}

//! Scoped backup preparation and sweep summaries for hook removal.

use std::path::Path;

use serde_json::{json, Value};

use super::{
    absolute, backup, invalid, split_candidates, sweep_results, Candidates, HarnessScope, Request,
    MAX_CANDIDATES,
};

pub(super) fn backup(request: &Request) -> Result<Value, String> {
    if request.path.is_some()
        || request.harness.is_some()
        || !request.entries.is_empty()
        || request.stamp.is_some()
        || request.dry_run
    {
        return Err(invalid());
    }
    let scope = request.scope.as_ref().ok_or_else(invalid)?;
    let directory = absolute(request.backup_dir.as_deref().ok_or_else(invalid)?)?;
    prepare_backup(scope, &directory, &request.skip, false)
}

fn prepare_backup(
    scope: &HarnessScope,
    directory: &Path,
    skip: &[String],
    record_recovery: bool,
) -> Result<Value, String> {
    let (files, _) = files_in_scope(scope)?;
    let names: Vec<String> = files.into_iter().map(|(name, _)| name).collect();
    backup::copy_candidates(directory, &scope.harness, &names, skip, record_recovery)
}

pub(super) fn summarize(request: &Request) -> Result<Value, String> {
    summarize_scope(request.scope.as_ref().ok_or_else(invalid)?, request.dry_run)
}

fn summarize_scope(scope: &HarnessScope, dry_run: bool) -> Result<Value, String> {
    let (files, links) = files_in_scope(scope)?;
    let mut removed = 0;
    let mut errors = Vec::new();
    for result in sweep_results(&files, &links, dry_run) {
        removed += result.removed;
        if let Some(error) = result.error {
            let path = Path::new(result.path);
            let name = path
                .file_name()
                .unwrap_or(path.as_os_str())
                .to_string_lossy();
            errors.push(format!("{name}:{error}"));
        }
    }
    Ok(json!({"swept_hook_count": removed, "sweep_errors": errors}))
}

/// Take the recoverable copy before either uninstall or sweep can edit a target.
pub(crate) fn remove_target(
    scope: &HarnessScope,
    directory: &Path,
    skip: &[String],
    uninstall: impl FnOnce() -> Value,
) -> Value {
    let skipped = |error| {
        json!({
            "result": { "adapter_uninstall": "skipped", "backup_error": error },
            "backups": [],
        })
    };
    let copies = match prepare_backup(scope, directory, skip, true) {
        Ok(reply) if reply["outcome"] == "ok" => reply,
        Ok(reply) => {
            return skipped(
                reply["error"]
                    .as_str()
                    .unwrap_or("backup_failed")
                    .to_owned(),
            )
        }
        Err(error) => return skipped(error),
    };
    let mut result = uninstall();
    let sweep = summarize_scope(scope, false).unwrap_or_else(
        |_| json!({ "swept_hook_count": 0, "sweep_errors": ["runtime_unavailable"] }),
    );
    result["swept_hook_count"] = sweep["swept_hook_count"].clone();
    result["sweep_errors"] = sweep["sweep_errors"].clone();
    json!({ "result": result, "backups": copies["entries"] })
}

fn files_in_scope(scope: &HarnessScope) -> Result<(Candidates, Candidates), String> {
    let (candidates, roots) = scope.candidates()?;
    if candidates.len() > MAX_CANDIDATES {
        return Err(invalid());
    }
    let (files, links, _) = split_candidates(candidates, &roots);
    Ok((files, links))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use serde_json::{json, Value};

    use super::super::tests::{claude_settings, run, GUARD_COMMAND, USER_COMMAND};
    use super::super::SCHEMA;
    use super::{remove_target, HarnessScope};

    #[test]
    fn managed_target_skips_failed_backups_and_sweeps_after_adapter_failure() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("home");
        let config = home.join(".claude/settings.json");
        fs::create_dir_all(config.parent().unwrap()).unwrap();
        let original = claude_settings().to_string();
        fs::write(&config, &original).unwrap();
        let scope = HarnessScope {
            harness: "claude-code".to_owned(),
            home: home.to_str().unwrap().to_owned(),
            workspace: None,
        };

        let invalid_destination = temp.path().join("file");
        fs::write(&invalid_destination, "occupied").unwrap();
        let skipped = remove_target(&scope, &invalid_destination, &[], || {
            panic!("uninstall ran without a backup")
        });
        assert_eq!(skipped["result"]["adapter_uninstall"], "skipped");
        assert_eq!(fs::read_to_string(&config).unwrap(), original);

        let destination = temp.path().join("backups");
        let removed = remove_target(&scope, &destination, &[], || {
            let record = fs::read_dir(&destination)
                .unwrap()
                .map(|entry| entry.unwrap())
                .find(|entry| {
                    entry
                        .file_name()
                        .to_string_lossy()
                        .starts_with(".recovery-")
                })
                .expect("backup mapping exists before uninstall");
            let mapping: Value = serde_json::from_slice(&fs::read(record.path()).unwrap()).unwrap();
            assert_eq!(mapping["harness"], "claude-code");
            assert_eq!(mapping["original_path"], config.to_str().unwrap());
            assert_eq!(
                fs::read_to_string(mapping["backup_path"].as_str().unwrap()).unwrap(),
                original
            );
            json!({ "adapter_uninstall": "error", "adapter_error": "test failure" })
        });
        assert_eq!(removed["result"]["adapter_uninstall"], "error");
        assert_eq!(removed["result"]["swept_hook_count"], 2);
        assert_eq!(removed["backups"].as_array().unwrap().len(), 1);
        let remaining = fs::read_to_string(&config).unwrap();
        assert!(!remaining.contains(GUARD_COMMAND));
        assert!(remaining.contains(USER_COMMAND));
    }

    #[test]
    fn scoped_actions_keep_the_first_backup_and_report_the_sweep() {
        let temp = tempfile::tempdir().expect("tempdir");
        let home = temp.path().join("home");
        let config = home.join(".claude/settings.json");
        fs::create_dir_all(config.parent().expect("config parent"))
            .expect("create config directory");
        let original = claude_settings().to_string();
        fs::write(&config, &original).expect("write config");
        let scope = json!({ "harness": "claude-code", "home": home });
        let mut backup = json!({
            "schema": SCHEMA,
            "op": "prepare-backup",
            "scope": scope,
            "backup_dir": temp.path().join("backups"),
        });
        let first = run(backup.clone()).expect("backup answer");
        assert_eq!(first["outcome"], "ok");
        let copy = first["entries"][0]["backup_path"]
            .as_str()
            .expect("backup path");
        assert_eq!(fs::read_to_string(copy).expect("read backup"), original);
        backup["skip"] = json!([config]);
        assert_eq!(run(backup).expect("duplicate backup")["entries"], json!([]));

        let summary = run(json!({ "schema": SCHEMA, "op": "sweep-summary", "scope": scope }))
            .expect("sweep answer");
        assert_eq!(
            summary,
            json!({ "swept_hook_count": 2, "sweep_errors": [] })
        );
        let current = fs::read_to_string(&config).expect("read config");
        assert!(!current.contains(GUARD_COMMAND));
        assert!(current.contains(USER_COMMAND));
        assert_eq!(
            fs::read_to_string(copy).expect("read original backup"),
            original
        );
    }
}

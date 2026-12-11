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
    let (files, _) = files_in_scope(scope)?;
    let names: Vec<String> = files.into_iter().map(|(name, _)| name).collect();
    backup::copy_candidates(&directory, &scope.harness, &names, &request.skip)
}

pub(super) fn summarize(request: &Request) -> Result<Value, String> {
    let (files, links) = files_in_scope(request.scope.as_ref().ok_or_else(invalid)?)?;
    let mut removed = 0;
    let mut errors = Vec::new();
    for result in sweep_results(&files, &links, request.dry_run) {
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

fn files_in_scope(scope: &HarnessScope) -> Result<(Candidates, Candidates), String> {
    let (candidates, roots) = scope.candidates()?;
    if candidates.len() > MAX_CANDIDATES {
        return Err(invalid());
    }
    Ok(split_candidates(candidates, &roots))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use serde_json::json;

    use super::super::tests::{claude_settings, run, GUARD_COMMAND, USER_COMMAND};
    use super::super::SCHEMA;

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

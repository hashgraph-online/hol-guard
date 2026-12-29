//! Directory resolution shared by the native sink and the packaged hook.
use crate::grok_executable_paths::strip_verbatim;
use serde_json::{json, Value};
use std::path::{Component, Path, PathBuf, Prefix};

/// Match the pre-tool rule before touching a path. A drive-relative name
/// would otherwise depend on the resident's own per-drive working directory.
fn local_absolute(path: &Path) -> bool {
    path.is_absolute()
        && path.components().all(|part| match part {
            Component::Prefix(prefix) => matches!(prefix.kind(), Prefix::Disk(_)),
            _ => true,
        })
}

/// The canonical directory `value` names: `Some(None)` for the session
/// directory, `None` for a value the sink refuses.
///
/// An empty value or a root of only slashes keeps the session directory, as
/// on the host. `~` and `~/x` expand to home and any other text is joined to
/// the session directory. Forms the host rewrites before resolving (`@` and
/// `:` prefixes, `file:` and other URLs, non-ASCII text, backslashes on Unix) are
/// refused, as native authority sends them to review.
pub(crate) fn requested(
    value: &Value,
    workspace: &Path,
    home: Option<&Path>,
) -> Option<Option<PathBuf>> {
    let value = value.as_str()?;
    if value.chars().all(|character| character == '/') {
        return Some(None);
    }
    if !value.is_ascii()
        || value.chars().any(|character| {
            character < ' ' || character == '\x7f' || (!cfg!(windows) && character == '\\')
        })
        || value.starts_with(['@', ':'])
        || value.starts_with("file:")
        || value.contains("://")
    {
        return None;
    }
    let path = if let Some(rest) = value.strip_prefix('~') {
        if !rest.is_empty() && !rest.starts_with(std::path::is_separator) {
            return None;
        }
        home?.join(rest.trim_start_matches(std::path::is_separator))
    } else {
        workspace.join(value)
    };
    if !local_absolute(&path) {
        return None;
    }
    let directory = std::fs::canonicalize(path).ok()?;
    let root = std::fs::canonicalize(workspace).ok()?;
    if !directory.is_dir() {
        return None;
    }
    Some((directory != root).then(|| strip_verbatim(directory)))
}

/// Older callers request only the directory. The packaged hook also needs
/// the reauthorization command and eligibility for a rooted recheck.
pub(crate) fn directory_request(input: &Value) -> Value {
    let answer = (|| {
        let workspace = Path::new(input.get("workspace")?.as_str()?);
        if !local_absolute(workspace) {
            return None;
        }
        let home = input.get("home").and_then(Value::as_str).map(Path::new);
        let workspace = strip_verbatim(workspace.canonicalize().ok()?);
        let directory = requested(input.get("cwd")?, &workspace, home)?;
        if let Some(command) = input.get("command") {
            let command = command.as_str()?;
            let root = match &directory {
                Some(path) => path.clone(),
                None => workspace.clone(),
            };
            let root_text = root.to_str()?;
            let bounded = root.starts_with(&workspace)
                || home
                    .and_then(|home| {
                        let plan = guard_command::pretool::contained_wrapper_plan(
                            "",
                            root_text,
                            Some(root_text),
                            Some(home.to_str()?),
                            Some(root_text),
                        );
                        Some(strip_verbatim(plan.project_root?.canonicalize().ok()?) == root)
                    })
                    .unwrap_or(false);
            return Some(json!({"value": {
                "root": root_text,
                "bounded": bounded,
                "command": changed_command(directory.as_deref(), command)?,
            }}));
        }
        Some(match directory {
            Some(path) => json!({ "value": [path.to_str()?] }),
            None => json!({ "value": [] }),
        })
    })();
    answer.unwrap_or_else(|| {
        json!({
            "reason_code": "contained_run_authorization_failed",
            "message": "Guard could not resolve the directory this command runs in.",
        })
    })
}

/// Resolve a single scope under the original receipt. A plain allow cannot
/// authorize either rewrite. The resulting command still needs a fresh ask.
pub(crate) fn receipt_scope(mut input: Value) -> Value {
    let plan = (|| {
        let fields = input.as_object_mut()?;
        let receipt = fields.remove("receipt")?;
        let route = guard_command::contained_expectation::route(receipt.as_object()?);
        if !matches!(route, "workspace" | "contained") || fields.contains_key("route") {
            return None;
        }
        match fields.remove("scope")?.as_str()? {
            "wrapper" => {
                fields.insert("route".into(), json!(route));
                Some(wrapper_scope(&input))
            }
            "directory" => {
                let mut answer = directory_request(&input);
                let value = answer.get_mut("value")?.as_object_mut()?;
                let bounded = value.remove("bounded")?.as_bool()?;
                value.insert(
                    "reauthorize_root".into(),
                    json!(bounded && route == "workspace"),
                );
                Some(answer)
            }
            _ => None,
        }
    })();
    plan.unwrap_or_else(|| {
        json!({
            "reason_code": "contained_run_authorization_failed",
            "message": "Guard could not authorize this contained run.",
        })
    })
}

/// Recompute the peel after the live answer. Never carry the wrapper's
/// receipt across a project boundary, even if the child is below workspace.
pub(crate) fn wrapper_scope(input: &Value) -> Value {
    wrapper_target(input).unwrap_or_else(|| {
        json!({
            "reason_code": "contained_run_authorization_failed",
            "message": "Guard could not verify the project this wrapped command runs in.",
        })
    })
}

fn wrapper_target(input: &Value) -> Option<Value> {
    let workspace = input.get("workspace")?.as_str()?;
    let supplied = strip_verbatim(PathBuf::from(input.get("directory")?.as_str()?));
    let directory = supplied.to_str()?;
    let cwd = input.get("cwd")?.as_str()?;
    let home = input.get("home").and_then(Value::as_str);
    let route = input.get("route")?.as_str()?;
    if !matches!(route, "contained" | "workspace")
        || ![workspace, directory, cwd]
            .into_iter()
            .chain(home)
            .all(|s| local_absolute(&strip_verbatim(PathBuf::from(s))))
    {
        return None;
    }
    let root = strip_verbatim(Path::new(workspace).canonicalize().ok()?);
    let target = strip_verbatim(Path::new(directory).canonicalize().ok()?);
    if !target.is_dir() || target != Path::new(directory) {
        return None;
    }
    let inside = target.starts_with(&root);
    let plan = guard_command::pretool::contained_wrapper_plan(
        input.get("command")?.as_str()?,
        workspace,
        Some(cwd),
        home,
        (!inside).then_some(directory),
    );
    let peeled = plan.plan?;
    if plan.refusal.is_some()
        || strip_verbatim(peeled.directory) != target
        || peeled.core != input.get("core")?.as_str()?
    {
        return None;
    }
    let project = if !inside {
        Some(plan.project_root?)
    } else if target != root {
        plan.nested_project
    } else {
        None
    };
    let (selected, retry) = match project {
        Some(path) => {
            let resolved = strip_verbatim(path.canonicalize().ok()?);
            if !target.starts_with(&resolved) || resolved != strip_verbatim(path) {
                return None;
            }
            (resolved, false)
        }
        None => (root, true),
    };
    let action = if route == "workspace" && target != selected {
        "workspace"
    } else if retry {
        "wrapped"
    } else {
        "core"
    };
    Some(
        json!({"value": {"workspace": if retry { workspace } else { selected.to_str()? }, "action": action}}),
    )
}

pub(crate) fn changed_command(directory: Option<&Path>, command: &str) -> Option<String> {
    let Some(directory) = directory else {
        return Some(command.to_owned());
    };
    let quoted = crate::mcp_proxy_shlex::quote(directory.to_str()?);
    Some(format!("cd {quoted} && {command}"))
}

/// Spell existing operands from the run folder for the wrapped recheck.
/// Keep lexical paths (including symlinks) so the check sees the actual argv.
pub(crate) fn anchor_request(input: &Value) -> Value {
    let answer = (|| {
        let base = Path::new(input.get("directory")?.as_str()?);
        let words = input.get("command")?.as_array()?;
        if !local_absolute(base) || !base.is_dir() || words.is_empty() {
            return None;
        }
        let mut result = Vec::new();
        let mut remaining = 2 * 1024 * 1024usize;
        for word in words {
            let word = word.as_str()?;
            if word.contains('\0') {
                return None;
            }
            let (prefix, value) = if word.starts_with('-') {
                word.find('=')
                    .map_or((word, ""), |at| word.split_at(at + 1))
            } else {
                ("", word)
            };
            let mut spelled = word.to_owned();
            if !value.is_empty() && !Path::new(value).is_absolute() {
                let candidate: PathBuf = base.join(value).components().collect();
                // A flag value need not be a valid path. Failed probes
                // leave it unchanged for the original authority check.
                if local_absolute(&candidate) && candidate.exists() {
                    spelled = format!("{prefix}{}", candidate.to_str()?);
                }
            }
            remaining = remaining.checked_sub(spelled.len() + 1)?;
            result.push(spelled);
        }
        Some(json!({"value":result}))
    })();
    answer.unwrap_or_else(|| {
        json!({
            "reason_code": "contained_run_authorization_failed",
            "message": "Guard could not bind the command to its run directory.",
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directory_plan_uses_one_resolution_for_both_forms() {
        let temp = tempfile::tempdir().unwrap();
        let root = strip_verbatim(temp.path().canonicalize().unwrap());
        let child = root.join("my dir");
        std::fs::create_dir(&child).unwrap();
        let plan = |cwd: &str| {
            directory_request(&json!({
                "workspace": root, "command": "pytest -q", "cwd": cwd
            }))
        };
        assert_eq!(
            plan("my dir")["value"],
            json!({
                "root": child, "bounded": true, "command": format!("cd '{}' && pytest -q", child.display())
            })
        );
        assert_eq!(plan("/")["value"]["command"], "pytest -q");
        assert_eq!(plan("..")["value"]["bounded"], false);
        assert_eq!(
            plan("~user")["reason_code"],
            "contained_run_authorization_failed"
        );
    }

    #[test]
    fn only_existing_operands_and_flag_values_are_anchored() {
        let temp = tempfile::tempdir().unwrap();
        let base = strip_verbatim(temp.path().canonicalize().unwrap());
        let file = base.join("tsconfig.json");
        std::fs::write(&file, "{}").unwrap();
        let answer = anchor_request(&json!({"directory":base,
            "command":["vite","build","--target","es2020","--module=esnext","-p","./tsconfig.json","--config=tsconfig.json",file]}));
        assert_eq!(
            answer["value"],
            json!([
                "vite",
                "build",
                "--target",
                "es2020",
                "--module=esnext",
                "-p",
                file,
                format!("--config={}", file.display()),
                file
            ])
        );
        assert!(
            anchor_request(&json!({"directory":"relative", "command":["vite"]}))
                .get("value")
                .is_none()
        );
    }

    #[test]
    fn failed_probe_preserves_the_word_and_later_operands() {
        let temp = tempfile::tempdir().unwrap();
        let base = strip_verbatim(temp.path().canonicalize().unwrap());
        let file = base.join("file");
        std::fs::write(&file, "").unwrap();
        let answer = anchor_request(&json!({"directory":base, "command":["--out=file/x", "file"]}));
        assert_eq!(answer["value"], json!(["--out=file/x", file]));
    }

    #[cfg(windows)]
    #[test]
    fn only_local_drive_roots_can_be_probed() {
        assert!(local_absolute(Path::new(r"C:\work")));
        for name in [r"C:work", r"\\host\share\work", r"\\?\C:\work"] {
            assert!(!local_absolute(Path::new(name)));
        }
    }

    #[test]
    fn only_windows_reads_backslash_separators() {
        let temp = tempfile::tempdir().unwrap();
        let root = strip_verbatim(temp.path().canonicalize().unwrap());
        let child = root.join("sub").join("dir");
        std::fs::create_dir_all(&child).unwrap();
        for name in [r"sub\dir", r"~\sub\dir"] {
            let answer = requested(&json!(name), &root, Some(&root));
            assert_eq!(answer, cfg!(windows).then_some(Some(child.clone())));
        }
    }
}

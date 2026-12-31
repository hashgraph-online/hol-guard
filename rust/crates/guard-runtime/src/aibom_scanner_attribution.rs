//! Local, read-only scanner evidence attribution for a complete inventory batch.

use std::cell::Cell;
use std::fs::{self, Metadata};
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::aibom_paths::{py_path, resolve};

pub(crate) const COMMAND: &str = "aibom-scanner-attribution";
pub(crate) const FEATURE: &str = "native-aibom-scanner-attribution-v1";
const SCHEMA: &str = "guard.aibom-scanner-attribution.v1";
const MAX_BYTES: usize = 512 * 1024;
const MAX_OUTPUT: usize = 4 * 1024 * 1024;
const UNSUPPORTED: &str = "native_aibom_attribution_path_unsupported";
const BUDGET: &str = "native_aibom_attribution_probe_budget";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Artifact {
    item_kind: String,
    artifact_type: Option<String>,
    config_path: Option<String>,
    name: Option<String>,
    artifact_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Run {
    source: String,
    config_path: Option<String>,
    target_path: Option<String>,
    finding_paths: Vec<Option<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    cwd: String,
    workspace: Option<String>,
    artifacts: Vec<Artifact>,
    runs: Vec<Run>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
struct Finding {
    index: usize,
    file: String,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
struct Answer {
    root: Option<String>,
    run_indices: Vec<usize>,
    findings: Vec<Finding>,
}

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum Entry {
    Ok { projection: Answer },
    Unsupported,
    BudgetExhausted,
}

fn unsupported_raw(s: &str) -> bool {
    s.contains('\0') || (cfg!(unix) && s.starts_with("//") && !s.starts_with("///"))
}

fn raw_path(raw: Option<&str>) -> Option<PathBuf> {
    raw.filter(|s| {
        !s.trim_matches(|c: char| c.is_whitespace() || matches!(c, '\u{1c}'..='\u{1f}'))
            .is_empty()
    })
    .map(py_path)
}

fn name(path: &Path) -> &str {
    match path.components().next_back() {
        Some(Component::ParentDir) => "..",
        Some(Component::Normal(n)) => n.to_str().unwrap_or(""),
        _ => "",
    }
}

fn text(path: &Path) -> Result<String, &'static str> {
    let s = path.to_str().ok_or(UNSUPPORTED)?;
    Ok(if s.is_empty() { "." } else { s }.to_owned())
}

fn comparison(path: &Path) -> Result<PathBuf, &'static str> {
    let s = path.to_str().ok_or(UNSUPPORTED)?;
    if cfg!(windows) {
        Ok(PathBuf::from(s.replace('/', "\\").to_lowercase()))
    } else {
        Ok(path.to_path_buf())
    }
}

struct Paths<'a> {
    cwd: &'a Path,
    workspace: Option<&'a Path>,
    remaining: Cell<usize>,
}

impl Paths<'_> {
    fn absolute(&self, path: &Path) -> Result<PathBuf, &'static str> {
        if path.to_str().is_none_or(unsupported_raw) || !self.cwd.is_absolute() {
            return Err(UNSUPPORTED);
        }
        if path.is_absolute() {
            return Ok(path.to_path_buf());
        }
        if path.has_root() || matches!(path.components().next(), Some(Component::Prefix(_))) {
            return Err(UNSUPPORTED);
        }
        Ok(self.cwd.join(path))
    }

    fn spend(&self, path: &Path) -> Result<(), &'static str> {
        let cost = path.components().count().max(1);
        self.remaining
            .set(self.remaining.get().checked_sub(cost).ok_or(BUDGET)?);
        Ok(())
    }

    fn metadata(&self, path: &Path) -> Result<Option<Metadata>, &'static str> {
        let path = self.absolute(path)?;
        self.spend(&path)?;
        match fs::metadata(path) {
            Ok(m) => Ok(Some(m)),
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
                Ok(None)
            }
            Err(_) => Err(UNSUPPORTED),
        }
    }

    fn file(&self, path: &Path) -> Result<bool, &'static str> {
        Ok(self.metadata(path)?.is_some_and(|m| m.is_file()))
    }

    fn directory(&self, path: &Path) -> Result<bool, &'static str> {
        Ok(self.metadata(path)?.is_some_and(|m| m.is_dir()))
    }

    fn resolved(&self, path: &Path) -> Result<PathBuf, &'static str> {
        let path = self.absolute(path)?;
        self.spend(&path)?;
        let resolved = resolve(&path).map_err(|()| UNSUPPORTED)?;
        #[cfg(windows)]
        let resolved = PathBuf::from(crate::claude_hook_bridge_url::resolve_absolute(
            resolved.to_str().ok_or(UNSUPPORTED)?,
        ));
        resolved.to_str().ok_or(UNSUPPORTED)?;
        Ok(resolved)
    }

    fn related(&self, left: &Path, right: &Path) -> Result<bool, &'static str> {
        let l = comparison(&self.resolved(left)?)?;
        let r = comparison(&self.resolved(right)?)?;
        Ok(l.starts_with(&r) || r.starts_with(&l))
    }
}

fn parent(path: &Path) -> &Path {
    path.parent().unwrap_or(Path::new(""))
}

fn root(a: &Artifact, p: &Paths<'_>) -> Result<Option<PathBuf>, &'static str> {
    let Some(path) = raw_path(a.config_path.as_deref()) else {
        return Ok(None);
    };
    if p.metadata(&path)?.is_none() {
        return Ok(None);
    }
    match a.item_kind.as_str() {
        "skill" => {
            let document = name(&path).to_lowercase() == "skill.md";
            let skill_dir = if document { parent(&path) } else { &path };
            for candidate in skill_dir.ancestors() {
                if p.file(&candidate.join(".codex-plugin/plugin.json"))?
                    || (!document && p.file(&candidate.join("SKILL.md"))?)
                {
                    return Ok(Some(candidate.to_path_buf()));
                }
                let root_name = name(candidate);
                let named = a.name.as_deref().is_some_and(|s| {
                    s == root_name
                        || s.strip_prefix(root_name)
                            .is_some_and(|tail| tail.starts_with('/'))
                }) || a
                    .artifact_id
                    .as_deref()
                    .is_some_and(|s| s.contains(&format!(":{root_name}:")));
                if a.artifact_type.as_deref() == Some("skill_file")
                    && candidate
                        .parent()
                        .is_some_and(|parent| name(parent).to_lowercase() == "skills")
                    && (p.file(&candidate.join("README.md"))?
                        || p.file(&candidate.join("SECURITY.md"))?)
                    && named
                {
                    return Ok(Some(candidate.to_path_buf()));
                }
                if let Some(workspace) = p.workspace {
                    if comparison(&p.resolved(candidate)?)? == comparison(&p.resolved(workspace)?)?
                    {
                        break;
                    }
                }
            }
            Ok(p.directory(skill_dir)?.then(|| skill_dir.to_path_buf()))
        }
        "mcp_server" | "mcp_tool" => {
            if p.file(&path)? {
                Ok(Some(parent(&path).to_path_buf()))
            } else {
                Ok(p.directory(&path)?.then_some(path))
            }
        }
        "plugin" => {
            if p.directory(&path)? {
                return Ok(Some(path));
            }
            Ok(p.directory(parent(&path))?
                .then(|| parent(&path).to_path_buf()))
        }
        "agent" | "daemon_plugin" | "hook" | "overlay" | "policy" | "prompt_pack" => {
            Ok(p.file(&path)?.then_some(path))
        }
        _ => Ok(None),
    }
}

fn mcp_match(a: &Artifact, r: &Run, p: &Paths<'_>) -> Result<bool, &'static str> {
    let Some(config) = raw_path(a.config_path.as_deref()) else {
        return Ok(false);
    };
    if let Some(target) = raw_path(r.config_path.as_deref()) {
        return p.related(&config, &target);
    }
    let Some(target) = raw_path(r.target_path.as_deref()) else {
        return Ok(false);
    };
    let is_file = p.file(&config)?;
    if p.related(&config, &target)? {
        return Ok(true);
    }
    if is_file {
        return p.related(parent(&config), &target);
    }
    Ok(false)
}

fn relative(root: &Path, path: &Path, p: &Paths<'_>) -> Result<Option<String>, &'static str> {
    let root = p.resolved(root)?;
    let resolved = p.resolved(path)?;
    let rl = comparison(&root)?;
    let fl = comparison(&resolved)?;
    if fl.starts_with(&rl) {
        let tail: PathBuf = resolved
            .components()
            .skip(root.components().count())
            .collect();
        return Ok(Some(text(&tail)?));
    }
    Ok(rl.starts_with(&fl).then(|| name(path).to_owned()))
}

fn project(a: &Artifact, runs: &[Run], p: &Paths<'_>) -> Result<Answer, &'static str> {
    if !matches!(
        a.item_kind.as_str(),
        "skill"
            | "plugin"
            | "mcp_server"
            | "mcp_tool"
            | "agent"
            | "daemon_plugin"
            | "hook"
            | "overlay"
            | "policy"
            | "prompt_pack"
    ) {
        return Ok(Answer {
            root: None,
            run_indices: Vec::new(),
            findings: Vec::new(),
        });
    }
    if a.config_path.as_deref().is_some_and(unsupported_raw) {
        return Err(UNSUPPORTED);
    }
    let root = root(a, p)?;
    let mcp = matches!(a.item_kind.as_str(), "mcp_server" | "mcp_tool");
    let skill = matches!(a.item_kind.as_str(), "skill" | "plugin");
    let mut indices = Vec::new();
    for (index, r) in runs.iter().enumerate() {
        let relevant = (skill && r.source == "cisco-skill-scanner")
            || (mcp && r.source == "cisco-mcp-scanner");
        if !relevant {
            continue;
        }
        if [r.target_path.as_deref(), r.config_path.as_deref()]
            .into_iter()
            .flatten()
            .any(unsupported_raw)
        {
            return Err(UNSUPPORTED);
        }
        let matches = if skill {
            match (root.as_deref(), raw_path(r.target_path.as_deref())) {
                (Some(root), Some(target)) => p.related(root, &target)?,
                _ => false,
            }
        } else {
            mcp_match(a, r, p)?
        };
        if matches {
            indices.push(index);
        }
    }
    let mut findings = Vec::new();
    let mut finding_bytes = 0usize;
    let security = (a.item_kind == "skill" && a.artifact_type.as_deref() == Some("skill"))
        || (mcp && matches!(a.artifact_type.as_deref(), Some("mcp_server" | "mcp_tool")));
    if let (true, Some(root), Some(&index)) = (security, root.as_deref(), indices.first()) {
        let r = &runs[index];
        let scan = if mcp {
            raw_path(r.target_path.as_deref()).unwrap_or_else(|| root.to_path_buf())
        } else {
            root.to_path_buf()
        };
        for (index, raw) in r.finding_paths.iter().enumerate() {
            if raw.as_deref().is_some_and(unsupported_raw) {
                return Err(UNSUPPORTED);
            }
            let file = if let Some(path) = raw_path(raw.as_deref()) {
                let path = if mcp && !path.is_absolute() {
                    scan.join(path)
                } else {
                    path
                };
                relative(&scan, &path, p)?
            } else {
                Some(if mcp { ".mcp.json" } else { "SKILL.md" }.to_owned())
            };
            if let Some(file) = file {
                // The caller may supply thousands of findings. Reserve a
                // conservative JSON size before retaining each relative name.
                finding_bytes =
                    finding_bytes.saturating_add(file.len().saturating_mul(6).saturating_add(64));
                if finding_bytes > MAX_OUTPUT {
                    return Err(BUDGET);
                }
                findings.push(Finding { index, file });
            }
        }
    }
    Ok(Answer {
        root: root.as_deref().map(text).transpose()?,
        run_indices: indices,
        findings,
    })
}

/// Keep completed entries when the read-only projection hits a work or output
/// limit. A bound budget refusal is distinct from transport failure and carries
/// no claim. The caller may use its compatibility attribution for that entry.
fn project_entries(
    artifacts: &[Artifact],
    runs: &[Run],
    paths: &Paths<'_>,
    output_limit: usize,
) -> Result<Vec<Entry>, String> {
    let marker_bytes = serde_json::to_vec(&Entry::BudgetExhausted)
        .map_err(|_| "native_aibom_attribution_invalid_result".to_owned())?
        .len()
        + 1;
    let reserved = 256usize.saturating_add(artifacts.len().saturating_mul(marker_bytes));
    let mut remaining = output_limit
        .checked_sub(reserved)
        .ok_or_else(|| "native_aibom_attribution_result_too_large".to_owned())?;
    let mut entries = Vec::with_capacity(artifacts.len());
    for artifact in artifacts {
        let entry = match project(artifact, runs, paths) {
            Ok(projection) => Entry::Ok { projection },
            Err(UNSUPPORTED) => Entry::Unsupported,
            Err(BUDGET) => Entry::BudgetExhausted,
            Err(error) => return Err(error.to_owned()),
        };
        let encoded = serde_json::to_vec(&entry)
            .map_err(|_| "native_aibom_attribution_invalid_result".to_owned())?;
        let extra = (encoded.len() + 1).saturating_sub(marker_bytes);
        if extra > remaining {
            entries.push(Entry::BudgetExhausted);
        } else {
            remaining -= extra;
            entries.push(entry);
        }
    }
    Ok(entries)
}

pub(crate) fn project_batch(bytes: &[u8]) -> Result<serde_json::Value, String> {
    if bytes.len() > MAX_BYTES {
        return Err("native_aibom_attribution_request_too_large".to_owned());
    }
    let request: Request = serde_json::from_slice(bytes)
        .map_err(|_| "native_aibom_attribution_invalid_request".to_owned())?;
    let finding_count = request
        .runs
        .iter()
        .map(|r| r.finding_paths.len())
        .sum::<usize>();
    if request.schema != SCHEMA
        || request.artifacts.len() > 512
        || request.runs.len() > 256
        || finding_count > 8192
        || request.artifacts.len().saturating_mul(finding_count) > 32768
        || request.artifacts.len().saturating_mul(request.runs.len()) > 32768
        || !Path::new(&request.cwd).is_absolute()
        || request.cwd.contains('\0')
        || request
            .workspace
            .as_deref()
            .is_some_and(|path| path.contains('\0'))
    {
        return Err("native_aibom_attribution_invalid_request".to_owned());
    }
    // A POSIX double-root spelling has different lexical semantics in Python.
    // No projection or filesystem probe occurs in that case. The caller may
    // take the explicit compatibility path for these request-bound rows.
    let entries = if unsupported_raw(&request.cwd)
        || request.workspace.as_deref().is_some_and(unsupported_raw)
    {
        (0..request.artifacts.len())
            .map(|_| Entry::Unsupported)
            .collect()
    } else {
        let cwd = py_path(&request.cwd);
        let workspace = request.workspace.as_deref().map(py_path);
        let paths = Paths {
            cwd: &cwd,
            workspace: workspace.as_deref(),
            remaining: Cell::new(100_000),
        };
        project_entries(&request.artifacts, &request.runs, &paths, MAX_OUTPUT)?
    };
    Ok(serde_json::json!({
        "schema": SCHEMA,
        "request_sha256": hex::encode(Sha256::digest(bytes)),
        "entries": entries,
    }))
}

#[cfg(test)]
#[path = "aibom_scanner_attribution_tests.rs"]
mod tests;

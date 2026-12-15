//! `hook-removal-sweep --stdin`: find and strip Guard-owned hook handlers
//! from harness config files. The caller supplies the harness and its roots.
//!
//! The per-harness adapters remove what Guard recorded at install time. This
//! sweep is the backstop for hooks the store no longer knows about: it scans
//! each candidate JSON or TOML file for hook handlers whose command carries a
//! Guard signature and removes only those handlers.
//!
//! - JSON is rewritten as `json.dumps(payload, indent=2)` renders it.
//! - TOML is edited in place, so comments and every unrelated line stay as
//!   they were. The edit is kept only when the re-parsed file equals the
//!   pruned payload; anything else is refused as `rewrite_not_lossless`.
//! - A symlinked config is reported, never edited through the link.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

use serde::Deserialize;
use serde_json::{json, Value};
use toml_edit::DocumentMut;

use crate::encrypted_secret_store::random_bytes;
use crate::hook_removal_prune::{
    prune_document, prune_guard_hooks, same, table_value, write_indented,
};
use crate::pyjson::{parse, parse_mapping_lone_surrogates, PyVal};

const SCHEMA: &str = "hook-removal-sweep.v1";
const REINSTALL_COMMAND: &str = "hol-guard install --all";
pub(crate) const DISCOVERY_FEATURE: &str = "native-hook-removal-discovery-v1";
pub(crate) const PLAN_FEATURE: &str = "native-hook-removal-plan-v1";
pub(crate) const REPORT_FEATURE: &str = "native-hook-removal-report-v1";
pub(crate) const FULL_REPORT_FEATURE: &str = "native-hook-removal-full-report-v1";
pub(crate) const FINISH_REPORT_FEATURE: &str = "native-hook-removal-finish-report-v1";
pub(crate) const SCOPED_ACTIONS_FEATURE: &str = "native-hook-removal-scoped-actions-v1";
const MAX_REQUEST_BYTES: u64 = 1024 * 1024;
const MAX_CANDIDATES: usize = 512;
const MAX_CONFIG_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    op: String,
    #[serde(default)]
    candidates: Vec<String>,
    #[serde(default)]
    roots: Vec<String>,
    scope: Option<HarnessScope>,
    plan: Option<plan::PlanRequest>,
    report: Option<plan::ReportRequest>,
    finish_report: Option<plan::FinishReport>,
    next_target: Option<progress::Progress>,
    target_answer: Option<Value>,
    summary: Option<summary::Report>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    dry_run: bool,
    #[serde(default)]
    harness: Option<String>,
    #[serde(default)]
    backup_dir: Option<String>,
    #[serde(default)]
    skip: Vec<String>,
    #[serde(default)]
    entries: Vec<backup::BackupEntry>,
    #[serde(default)]
    stamp: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HarnessScope {
    pub(crate) harness: String,
    pub(crate) home: String,
    pub(crate) workspace: Option<String>,
}

pub(crate) use scoped::remove_target;

impl HarnessScope {
    fn candidates(&self) -> Result<(Candidates, Vec<PathBuf>), String> {
        let home = absolute(&self.home)?;
        let workspace = self.workspace.as_deref().map(absolute).transpose()?;
        let extra: &[&str] = match self.harness.as_str() {
            "codex" => &["~/.codex/hooks.json"],
            "claude-code" => &["~/.claude/settings.json", "~/.claude/settings.local.json"],
            "copilot" => &["~/.copilot/hooks.json", "~/.copilot/config.json"],
            _ => &[],
        };
        let contract =
            crate::harness_contract_registry::config_paths(&self.harness).unwrap_or_default();
        let mut paths = Vec::new();
        for spec in contract
            .iter()
            .map(String::as_str)
            .chain(extra.iter().copied())
        {
            let path = Path::new(spec);
            let mut parts = path.components();
            if matches!(parts.next(), Some(Component::Normal(first)) if first == "~") {
                paths.push(home.join(parts.as_path()));
            } else if path.is_absolute() {
                paths.push(path.to_path_buf());
            } else {
                paths.push(home.join(path));
                if let Some(workspace) = &workspace {
                    paths.push(workspace.join(path));
                }
            }
        }
        if let Some(workspace) = &workspace {
            let workspace_extra: &[&str] = match self.harness.as_str() {
                "codex" => &[".codex/config.toml", ".codex/hooks.json"],
                "claude-code" => &[".claude/settings.json", ".claude/settings.local.json"],
                "cursor" => &[".cursor/hooks.json"],
                "devin" => &[".devin/hooks.v1.json"],
                "muse" => &[".muse/settings.json"],
                _ => &[],
            };
            paths.extend(workspace_extra.iter().map(|spec| workspace.join(spec)));
        }
        let candidates = paths
            .into_iter()
            .map(|path| (path.to_string_lossy().into_owned(), path))
            .collect();
        Ok((candidates, std::iter::once(home).chain(workspace).collect()))
    }
}

impl Request {
    fn has_backup_fields(&self) -> bool {
        self.harness.is_some()
            || self.backup_dir.is_some()
            || !self.skip.is_empty()
            || !self.entries.is_empty()
            || self.stamp.is_some()
    }
}

pub(crate) fn is_command(command: &str) -> bool {
    command == "hook-removal-sweep"
}

pub(crate) fn run_command(reader: impl Read) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    reader
        .take(MAX_REQUEST_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "hook_removal_sweep_request_unreadable".to_owned())?;
    if bytes.len() as u64 > MAX_REQUEST_BYTES {
        return Err("hook_removal_sweep_request_too_large".to_owned());
    }
    let request: Request = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    answer(&request).map(|value| value.to_string().into_bytes())
}

fn invalid() -> String {
    "hook_removal_sweep_request_invalid".to_owned()
}

fn absolute(value: &str) -> Result<PathBuf, String> {
    let path = PathBuf::from(value);
    if path.is_absolute() {
        Ok(path)
    } else {
        Err(invalid())
    }
}

fn answer(request: &Request) -> Result<Value, String> {
    if request.schema != SCHEMA
        || request.plan.is_some() != matches!(request.op.as_str(), "plan" | "preflight")
        || request.report.is_some() != (request.op == "report")
        || request.finish_report.is_some() != (request.op == "finish-report")
        || request.next_target.is_some() != (request.op == "next-target")
        || (request.target_answer.is_some() && request.next_target.is_none())
        || request.summary.is_some() != (request.op == "render-summary")
        || (request.scope.is_some()
            && (!matches!(
                request.op.as_str(),
                "files" | "sweep" | "prepare-backup" | "sweep-summary"
            ) || !request.candidates.is_empty()
                || !request.roots.is_empty()))
    {
        return Err(invalid());
    }
    match request.op.as_str() {
        "prepare-backup" => scoped::backup(request),
        "backup" if request.path.is_none() && request.roots.is_empty() && !request.dry_run => {
            backup::backup(request)
        }
        "finalize-backups"
            if request.path.is_none() && request.roots.is_empty() && !request.dry_run =>
        {
            backup::finalize(request)
        }
        _ if request.has_backup_fields() => Err(invalid()),
        "render-summary" => summary::answer(request),
        "next-target"
            if request.path.is_none()
                && request.candidates.is_empty()
                && request.roots.is_empty()
                && !request.dry_run =>
        {
            request
                .next_target
                .as_ref()
                .ok_or_else(invalid)?
                .target_request(request.target_answer.as_ref())
        }
        "plan" | "preflight" | "report" | "finish-report"
            if request.path.is_none()
                && request.candidates.is_empty()
                && request.roots.is_empty()
                && (!request.dry_run || request.op == "preflight") =>
        {
            if let Some(finish) = &request.finish_report {
                plan::finish(finish)
            } else if let Some(plan) = &request.plan {
                plan::answer(plan, (request.op == "preflight").then_some(request.dry_run))
            } else {
                plan::report(request.report.as_ref().ok_or_else(invalid)?)
            }
        }
        "sweep-file" if request.candidates.is_empty() && request.roots.is_empty() => {
            let path = absolute(request.path.as_deref().ok_or_else(invalid)?)?;
            let text = request.path.clone().unwrap_or_default();
            Ok(json!({ "file": sweep_config_file(&text, &path, request.dry_run).to_json() }))
        }
        "sweep-summary" if request.path.is_none() => scoped::summarize(request),
        "files" | "sweep" if request.path.is_none() => {
            if request.candidates.len() > MAX_CANDIDATES || request.roots.len() > 2 {
                return Err(invalid());
            }
            let (candidates, roots) = match &request.scope {
                Some(scope) => scope.candidates()?,
                None => {
                    let candidates = request
                        .candidates
                        .iter()
                        .map(|text| absolute(text).map(|path| (text.clone(), path)))
                        .collect::<Result<Vec<_>, _>>()?;
                    let roots = request
                        .roots
                        .iter()
                        .map(|text| absolute(text))
                        .collect::<Result<Vec<_>, _>>()?;
                    (candidates, roots)
                }
            };
            if candidates.len() > MAX_CANDIDATES {
                return Err(invalid());
            }
            let (files, links, _) = split_candidates(candidates, &roots);
            if request.op == "files" {
                let names: Vec<&str> = files.iter().map(|(text, _)| text.as_str()).collect();
                return Ok(json!({ "files": names }));
            }
            let results: Vec<Value> = sweep_results(&files, &links, request.dry_run)
                .map(|result| result.to_json())
                .collect();
            Ok(json!({ "files": results }))
        }
        _ => Err(invalid()),
    }
}

/// Candidate paths, each with the text the request spelled it as.
type Candidates = Vec<(String, PathBuf)>;

fn sweep_results<'a>(
    files: &'a Candidates,
    links: &'a Candidates,
    dry_run: bool,
) -> impl Iterator<Item = SweepResult<'a>> {
    files
        .iter()
        .map(move |(text, path)| sweep_config_file(text, path, dry_run))
        .chain(links.iter().filter_map(move |(text, path)| {
            plan::inspect_symlinked(text, path, dry_run).ok().flatten()
        }))
}

/// Existing candidates with a sweepable suffix, split into regular files
/// inside a root and symlinks, each kept once in request order. The last
/// result records a filesystem error that prevented checking the scope.
fn split_candidates(candidates: Candidates, roots: &[PathBuf]) -> (Candidates, Candidates, bool) {
    let mut incomplete = false;
    let roots: Vec<PathBuf> = roots
        .iter()
        .filter_map(|root| match fs::canonicalize(root) {
            Ok(resolved) => Some(resolved),
            Err(error) => {
                incomplete |= error.kind() != std::io::ErrorKind::NotFound;
                None
            }
        })
        .collect();
    let mut files: Candidates = Vec::new();
    let mut links: Candidates = Vec::new();
    for (text, path) in candidates {
        let sweepable = matches!(
            path.extension().and_then(|suffix| suffix.to_str()),
            Some("json" | "toml")
        );
        let seen = files.iter().chain(&links).any(|(_, known)| *known == path);
        if !sweepable || seen {
            continue;
        }
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_symlink() => links.push((text, path)),
            Ok(metadata) if metadata.is_file() => match fs::canonicalize(&path) {
                Ok(resolved) if roots.iter().any(|root| resolved.starts_with(root)) => {
                    files.push((text, path));
                }
                Err(_) => incomplete = true,
                Ok(_) => {}
            },
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => incomplete = true,
            _ => {}
        }
    }
    (files, links, incomplete)
}

struct SweepResult<'a> {
    path: &'a str,
    removed: usize,
    wrote: bool,
    error: Option<&'static str>,
    events: Vec<String>,
}

impl<'a> SweepResult<'a> {
    fn failed(path: &'a str, error: &'static str) -> Self {
        Self {
            path,
            removed: 0,
            wrote: false,
            error: Some(error),
            events: Vec::new(),
        }
    }

    fn to_json(&self) -> Value {
        json!({
            "path": self.path,
            "removed": self.removed,
            "wrote": self.wrote,
            "error": self.error,
            "event_names": self.events,
        })
    }
}

enum Config {
    Json(PyVal, String),
    Toml(DocumentMut),
}

impl Config {
    fn payload(&self) -> PyVal {
        match self {
            Config::Json(payload, _) => payload.clone(),
            Config::Toml(document) => table_value(document.as_table()),
        }
    }
}

fn load(path: &Path) -> Result<Config, &'static str> {
    let metadata = fs::symlink_metadata(path).map_err(|_| "unreadable")?;
    if !metadata.is_file() {
        return Err("not_regular_file");
    }
    if metadata.len() > MAX_CONFIG_BYTES {
        return Err("too_large");
    }
    let raw = fs::read(path).map_err(|_| "unreadable")?;
    let text = String::from_utf8(raw).map_err(|_| "unparseable")?;
    if is_toml(path) {
        return text
            .parse::<DocumentMut>()
            .map(Config::Toml)
            .map_err(|_| "unparseable");
    }
    // CPython also decodes a lone surrogate escape in a key; the mapping
    // parser reads such a file so the sweep can find the hooks, and
    // `render` then refuses to write it back.
    let parsed = parse(&text).or_else(|_| {
        parse_mapping_lone_surrogates(&text)
            .ok()
            .filter(|parsed| parsed.mapped)
            .map(|parsed| parsed.value)
            .ok_or("unparseable")
    });
    match parsed {
        Ok(payload @ PyVal::Dict(_)) => Ok(Config::Json(payload, text)),
        Ok(_) => Err("unexpected_shape"),
        Err(_) => Err("unparseable"),
    }
}

fn is_toml(path: &Path) -> bool {
    path.extension().and_then(|suffix| suffix.to_str()) == Some("toml")
}

/// Distinct, non-empty event names in sorted order.
fn event_names(removed: &[String]) -> Vec<String> {
    let mut names: Vec<String> = removed
        .iter()
        .filter(|name| !name.is_empty())
        .cloned()
        .collect();
    names.sort();
    names.dedup();
    names
}

fn sweep_config_file<'a>(text: &'a str, path: &Path, dry_run: bool) -> SweepResult<'a> {
    let config = match load(path) {
        Ok(config) => config,
        Err(error) => return SweepResult::failed(text, error),
    };
    let mut result = SweepResult {
        path: text,
        removed: 0,
        wrote: false,
        error: None,
        events: Vec::new(),
    };
    let Some((pruned, removed)) = prune_guard_hooks(&config.payload()) else {
        return result;
    };
    result.events = event_names(&removed);
    if dry_run {
        result.removed = removed.len();
        return result;
    }
    match render(config, &pruned, removed.len()) {
        None => result.error = Some("rewrite_not_lossless"),
        Some(rendered) if replace(path, rendered.as_bytes()).is_err() => {
            result.error = Some("write_failed");
        }
        Some(_) => {
            result.removed = removed.len();
            result.wrote = true;
        }
    }
    result
}

fn render(config: Config, pruned: &PyVal, removed: usize) -> Option<String> {
    match config {
        Config::Json(_, text) => {
            // CPython keeps a lone surrogate escape, in a key or a value, and
            // writes it back; the decoder here cannot, so such a file is left
            // alone.
            if parse_mapping_lone_surrogates(&text).ok()?.mapped {
                return None;
            }
            let mut out = Vec::new();
            write_indented(pruned, 0, &mut out)?;
            out.push(b'\n');
            String::from_utf8(out).ok()
        }
        Config::Toml(mut document) => {
            if prune_document(&mut document) != removed {
                return None;
            }
            let rendered = document.to_string();
            let reparsed = rendered.parse::<DocumentMut>().ok()?;
            same(&table_value(reparsed.as_table()), pruned).then_some(rendered)
        }
    }
}

/// Write `bytes` beside `path` and rename it over the original, keeping the
/// original's permissions.
fn replace(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    let parent = path.parent().ok_or(std::io::ErrorKind::InvalidInput)?;
    let name = path
        .file_name()
        .ok_or(std::io::ErrorKind::InvalidInput)?
        .to_string_lossy();
    let temporary = parent.join(format!(".{name}.{}.tmp", hex::encode(random_bytes(8))));
    let result = write_temporary(&temporary, bytes, metadata.permissions())
        .and_then(|()| fs::rename(&temporary, path));
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn write_temporary(
    temporary: &Path,
    bytes: &[u8],
    permissions: fs::Permissions,
) -> std::io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    // Owner-only until the rewrite is complete, as `mkstemp` created it.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(temporary)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::set_permissions(temporary, permissions)
}

#[path = "hook_removal_backup.rs"]
mod backup;
#[path = "hook_removal_plan.rs"]
mod plan;
pub(crate) use plan::{preflight::FEATURE as PREFLIGHT_FEATURE, PlanRequest};
#[path = "hook_removal_progress.rs"]
pub(crate) mod progress;
#[path = "hook_removal_scoped.rs"]
mod scoped;
#[path = "hook_removal_summary.rs"]
pub(crate) mod summary;

#[cfg(test)]
#[path = "hook_removal_sweep_tests.rs"]
mod tests;

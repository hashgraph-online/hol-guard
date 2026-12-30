//! Hermes skill discovery: `<home>/skills/<category>/<skill>/SKILL.md` and the
//! scannable files below each skill's `references`, `templates`, `scripts` and
//! `assets` directories.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};

use super::aibom_paths::{is_dir, is_file};
use super::aibom_skills::{directory_identity, DirectoryIdentity};
use super::hermes_detect::Found;
use super::hermes_inspect::{inspect_text_file, FileInspection};
use super::hermes_text::{code_blocks, env_mentions, frontmatter, is_scannable, plain_markdown};
use super::zcode_artifacts::{Fields, Scope};
use super::zcode_detect::sort_key;

const SKILL_SUBDIRS: [&str; 4] = ["references", "templates", "scripts", "assets"];
const ERR_NAME: &str = "native_runner_authority_hermes_non_utf8_path";
const ERR_IDENTITY: &str = "native_runner_authority_hermes_skill_identity_invalid";
const PLAIN_TEXT_LIMIT: usize = 2048;
const DESCRIPTION_LIMIT: usize = 200;
/// Deterministic per-document cap on serialized JSON bytes for extracted
/// code-block + plain-text `args` so large Hermes skill documents stay well
/// below the 2 MiB native wire cap without omitting skills or making one
/// skill's hash depend on another.
const SKILL_RISK_ARGS_BYTE_LIMIT: usize = 4 * 1024;
const SKILL_FILE_RISK_ARGS_BYTE_LIMIT: usize = 1024;
const MAX_RISK_ARGS_ITEMS: usize = 32;

const SCOPE: Scope<'static> = Scope {
    harness: "hermes",
    scope: "global",
};

/// Finished identities a caller supplies where no native walk exists, keyed by
/// the `SKILL.md` path.
pub(crate) type Identities<'a> = Option<&'a Map<String, Value>>;

/// Directory children sorted by name, or nothing when the directory cannot be
/// read. A name that is not UTF-8 refuses when it is a directory (it would be
/// walked and reported) and is skipped otherwise.
fn children(dir: &Path) -> Result<Vec<(String, PathBuf)>, &'static str> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Ok(Vec::new());
    };
    let mut named: Vec<(String, String, PathBuf)> = Vec::new();
    for entry in entries {
        let Ok(entry) = entry else {
            return Ok(Vec::new());
        };
        let path = entry.path();
        match entry.file_name().into_string() {
            Ok(name) => named.push((sort_key(&name), name, path)),
            Err(_) if is_dir(&path) => return Err(ERR_NAME),
            Err(_) => {}
        }
    }
    named.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(named
        .into_iter()
        .map(|(_, name, path)| (name, path))
        .collect())
}

fn inspection_entries(inspection: &FileInspection) -> Result<Vec<(String, Value)>, &'static str> {
    inspection
        .metadata()
        .into_iter()
        .map(|(key, value)| Ok((key, value.to_json().ok_or(ERR_IDENTITY)?)))
        .collect()
}

/// `_inspection_signals`.
fn inspection_signals(inspection: &FileInspection, label: &str) -> Vec<String> {
    if !inspection.complete {
        let reason = inspection.reason.unwrap_or("unknown");
        return vec![format!(
            "{label} inspection is incomplete ({reason}); unseen content cannot be treated as safe."
        )];
    }
    if inspection.analysis_truncated {
        return vec![format!(
            "{label} risk preview is truncated; review the complete content before approval."
        )];
    }
    Vec::new()
}

fn truncate_utf8(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

fn json_string_wire_len(text: &str) -> usize {
    serde_json::to_string(text).map_or(text.len() + 2, |encoded| encoded.len()) + 1
}

fn risk_args(content: &str, max_bytes: usize) -> (Vec<String>, bool, bool) {
    let blocks = code_blocks(content);
    let has_blocks = !blocks.is_empty();
    let mut args = Vec::new();
    let mut used_bytes = 2usize; // "[]"
    let mut truncated = false;
    for block in blocks {
        if args.len() >= MAX_RISK_ARGS_ITEMS || used_bytes + 3 >= max_bytes {
            truncated = true;
            break;
        }
        let item_len = json_string_wire_len(&block);
        if used_bytes + item_len > max_bytes {
            let remaining = max_bytes.saturating_sub(used_bytes + 3);
            let clipped = truncate_utf8(&block, remaining);
            if !clipped.is_empty() && used_bytes + json_string_wire_len(clipped) <= max_bytes {
                used_bytes += json_string_wire_len(clipped);
                args.push(clipped.to_owned());
            }
            truncated = true;
            break;
        }
        used_bytes += item_len;
        args.push(block);
    }
    let plain = plain_markdown(content, PLAIN_TEXT_LIMIT);
    if !plain.is_empty() {
        if args.len() >= MAX_RISK_ARGS_ITEMS || used_bytes + 3 >= max_bytes {
            truncated = true;
        } else {
            let item_len = json_string_wire_len(&plain);
            if used_bytes + item_len > max_bytes {
                let remaining = max_bytes.saturating_sub(used_bytes + 3);
                let clipped = truncate_utf8(&plain, remaining);
                if !clipped.is_empty() && used_bytes + json_string_wire_len(clipped) <= max_bytes {
                    args.push(clipped.to_owned());
                }
                truncated = true;
            } else {
                args.push(plain);
            }
        }
    }
    (args, has_blocks, truncated)
}

fn identity(
    skill_md: &Path,
    scope_root: &Path,
    label: &str,
    supplied: Identities<'_>,
) -> Result<DirectoryIdentity, &'static str> {
    let key = skill_md.to_string_lossy();
    if let Some(entry) = supplied.and_then(|map| map.get(key.as_ref())) {
        let entry = entry.as_object().ok_or(ERR_IDENTITY)?;
        return Ok(DirectoryIdentity {
            metadata: entry
                .get("metadata")
                .and_then(Value::as_object)
                .ok_or(ERR_IDENTITY)?
                .clone(),
            complete: entry
                .get("complete")
                .and_then(Value::as_bool)
                .ok_or(ERR_IDENTITY)?,
            failure_reason: match entry.get("failure_reason") {
                None | Some(Value::Null) => None,
                Some(Value::String(reason)) => Some(reason.clone()),
                Some(_) => return Err(ERR_IDENTITY),
            },
        });
    }
    directory_identity(skill_md, scope_root, label)
}

/// `_scan_skills_dir`.
pub(crate) fn scan_skills(
    skills_dir: &Path,
    found: &mut Found,
    supplied: Identities<'_>,
) -> Result<(), &'static str> {
    if !is_dir(skills_dir) {
        return Ok(());
    }
    for (category, category_dir) in children(skills_dir)? {
        if !is_dir(&category_dir) {
            continue;
        }
        for (skill, skill_dir) in children(&category_dir)? {
            if !is_dir(&skill_dir) {
                continue;
            }
            let skill_md = skill_dir.join("SKILL.md");
            if !is_file(&skill_md) {
                continue;
            }
            found.paths.push(skill_md.to_string_lossy().into_owned());
            scan_skill(
                &category, &skill, &skill_dir, &skill_md, skills_dir, found, supplied,
            )?;
        }
    }
    Ok(())
}

fn scan_skill(
    category: &str,
    skill: &str,
    skill_dir: &Path,
    skill_md: &Path,
    scope_root: &Path,
    found: &mut Found,
    supplied: Identities<'_>,
) -> Result<(), &'static str> {
    let inspection = inspect_text_file(skill_md, Some(skill_dir), None);
    let content = inspection.preview.as_str();
    let front = frontmatter(content)?;
    let (args, has_blocks, args_truncated) = risk_args(content, SKILL_RISK_ARGS_BYTE_LIMIT);

    let name = front
        .flat("name")
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| skill.to_owned());
    let description = front.flat("description").unwrap_or_default();
    let related = front.flat("related_skills").unwrap_or_default();

    let identity = identity(
        skill_md,
        scope_root,
        &format!("{category}/{skill}"),
        supplied,
    )?;
    let mut metadata = identity.metadata.clone();
    metadata.insert("category".to_owned(), json!(category));
    metadata.insert(
        "description".to_owned(),
        json!(description
            .chars()
            .take(DESCRIPTION_LIMIT)
            .collect::<String>()),
    );
    metadata.insert("has_code_blocks".to_owned(), json!(has_blocks));
    metadata.insert("related_skills".to_owned(), json!(related));
    metadata.insert(
        "env_mentions".to_owned(),
        json!(env_mentions(content).into_iter().collect::<Vec<_>>()),
    );
    for (key, value) in inspection_entries(&inspection)? {
        metadata.insert(key, value);
    }
    let mut signals = inspection_signals(&inspection, "Hermes skill");
    if args_truncated {
        metadata.insert("analysis_truncated".to_owned(), json!(true));
        if !inspection.analysis_truncated {
            signals.push(
                "Hermes skill risk preview is truncated; review the complete content before approval."
                    .to_owned(),
            );
        }
    }
    if !identity.complete {
        signals
            .push("Hermes skill directory identity is incomplete; review is required.".to_owned());
        let reason = identity.failure_reason.as_deref().unwrap_or("unknown");
        found.warnings.push(format!(
            "Hermes skill directory identity is incomplete ({reason}); approval reuse is disabled."
        ));
    }
    if !signals.is_empty() {
        metadata.insert("runtime_request_signals".to_owned(), json!(signals));
    }
    let skill_path = skill_md.to_string_lossy();
    found.artifacts.push(SCOPE.wire(
        format!("hermes:skill:{category}:{skill}"),
        &name,
        "skill",
        skill_md,
        Fields {
            command: Some(&skill_path),
            args,
            ..Fields::default()
        },
        metadata,
    ));

    for subdir_name in SKILL_SUBDIRS {
        let subdir = skill_dir.join(subdir_name);
        if !is_dir(&subdir) {
            continue;
        }
        for (relative, file_path) in subdirectory_files(&subdir)? {
            let rel = relative.join(std::path::MAIN_SEPARATOR_STR);
            let file_inspection = inspect_text_file(&file_path, Some(skill_dir), None);
            let file_content = file_inspection.preview.as_str();
            let (file_args, file_blocks, file_args_truncated) =
                risk_args(file_content, SKILL_FILE_RISK_ARGS_BYTE_LIMIT);
            let mut file_metadata = Map::new();
            file_metadata.insert("parent_skill".to_owned(), json!(name));
            file_metadata.insert("subdir".to_owned(), json!(subdir_name));
            file_metadata.insert("has_code_blocks".to_owned(), json!(file_blocks));
            file_metadata.insert(
                "env_mentions".to_owned(),
                json!(env_mentions(file_content).into_iter().collect::<Vec<_>>()),
            );
            for (key, value) in inspection_entries(&file_inspection)? {
                file_metadata.insert(key, value);
            }
            let mut file_signals = inspection_signals(&file_inspection, "Hermes skill file");
            if file_args_truncated {
                file_metadata.insert("analysis_truncated".to_owned(), json!(true));
                if !file_inspection.analysis_truncated {
                    file_signals.push(
                        "Hermes skill file risk preview is truncated; review the complete content before approval."
                            .to_owned(),
                    );
                }
            }
            if !file_signals.is_empty() {
                file_metadata.insert("runtime_request_signals".to_owned(), json!(file_signals));
            }
            let command = file_path.to_string_lossy();
            found.artifacts.push(SCOPE.wire(
                format!("hermes:skill:{category}:{skill}:{rel}"),
                &format!("{name}/{rel}"),
                "skill_file",
                &file_path,
                Fields {
                    command: Some(&command),
                    args: file_args,
                    ..Fields::default()
                },
                file_metadata,
            ));
        }
    }
    Ok(())
}

/// `sorted(subdir.rglob("*"))` filtered to scannable regular files: every
/// entry at any depth, never descending a directory link, unreadable
/// directories skipped, ordered by path parts relative to the subdirectory.
fn subdirectory_files(subdir: &Path) -> Result<Vec<(Vec<String>, PathBuf)>, &'static str> {
    let mut entries: Vec<(Vec<String>, PathBuf)> = Vec::new();
    let mut pending: Vec<(PathBuf, Vec<String>)> = vec![(
        subdir.to_path_buf(),
        vec![subdir
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default()],
    )];
    while let Some((directory, relative)) = pending.pop() {
        let Ok(listing) = fs::read_dir(&directory) else {
            continue;
        };
        for entry in listing.filter_map(Result::ok) {
            let path = entry.path();
            let real_dir = entry.file_type().is_ok_and(|kind| kind.is_dir());
            let name = match entry.file_name().into_string() {
                Ok(name) => name,
                Err(raw) => {
                    let _ = raw;
                    if real_dir || (is_file(&path) && is_scannable(&path)) {
                        return Err(ERR_NAME);
                    }
                    continue;
                }
            };
            let mut parts = relative.clone();
            parts.push(name);
            if real_dir {
                pending.push((path.clone(), parts.clone()));
            }
            entries.push((parts, path));
        }
    }
    entries.sort_by(|left, right| {
        let key = |item: &(Vec<String>, PathBuf)| -> Vec<String> {
            item.0.iter().map(|part| sort_key(part)).collect()
        };
        key(left).cmp(&key(right))
    });
    Ok(entries
        .into_iter()
        .filter(|(_, path)| is_file(path) && is_scannable(path))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn risk_args_caps_large_code_blocks_deterministically() {
        let huge = format!("```sh\n{}\n```\nbody text", "a".repeat(20_000));
        let (args, has_blocks, truncated) = risk_args(&huge, SKILL_RISK_ARGS_BYTE_LIMIT);
        assert!(has_blocks);
        assert!(truncated);
        let total: usize = args.iter().map(String::len).sum();
        assert!(total <= SKILL_RISK_ARGS_BYTE_LIMIT);

        let (file_args, _, file_truncated) = risk_args(&huge, SKILL_FILE_RISK_ARGS_BYTE_LIMIT);
        assert!(file_truncated);
        let file_total: usize = file_args.iter().map(String::len).sum();
        assert!(file_total <= SKILL_FILE_RISK_ARGS_BYTE_LIMIT);
    }

    #[test]
    fn scan_skills_keeps_large_skill_trees_under_two_mib_without_omitting_skills() {
        let root = std::env::temp_dir().join(format!(
            "hol-guard-hermes-budget-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let skills = root.join("skills");
        let big_block = format!("```sh\n{}\n```\n", "x".repeat(12_000));
        for idx in 0..160 {
            let dir = skills.join("cat").join(format!("skill-{idx:03}"));
            let refs = dir.join("references");
            fs::create_dir_all(&refs).unwrap();
            fs::write(
                dir.join("SKILL.md"),
                format!("---\nname: skill-{idx:03}\n---\n{big_block}"),
            )
            .unwrap();
            for r in 0..2 {
                fs::write(refs.join(format!("ref-{r}.md")), &big_block).unwrap();
            }
        }
        let mut found = Found::default();
        scan_skills(&skills, &mut found, None).unwrap();
        assert_eq!(found.artifacts.len(), 160 * 3);
        let bytes = serde_json::to_vec(&found.artifacts).unwrap().len();
        assert!(
            bytes < 2 * 1024 * 1024,
            "hermes artifacts exceeded 2 MiB: {bytes}"
        );
        let _ = fs::remove_dir_all(&root);
    }
}

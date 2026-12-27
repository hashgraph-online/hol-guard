//! Files a skill's own tooling leaves beside its documents and scripts.
//!
//! A skill folder is written by an installer or by the person who wrote the
//! skill, and real folders carry more than `SKILL.md` and `scripts/*.sh`:
//! Finder drops `.DS_Store` into every folder it opens, Python caches each
//! helper it runs under `__pycache__`, Codex reads the skill's display
//! metadata from `agents/openai.yaml`, and a helper meant to be run by name
//! is often an extensionless file that starts with `#!`. One such file sent
//! every search of the folder to review, because a search must never print a
//! file its own direct read would ask about.
//!
//! Each shape is admitted by what it is, never by its extension alone:
//! a `.pyc` only beside the `.py` it was compiled from, a YAML file only at
//! the one path Codex reads beside the skill's `SKILL.md`, an extensionless
//! file only inside that skill's own `scripts/` and only when it opens with
//! an interpreter line. A `config.json`, a `.env`, a
//! key or an archive in the same folder keeps its review, and every caller
//! still runs its credential-name and sensitive-family screens first.

use std::path::Path;

/// The largest companion file admitted; a larger one is not what these
/// shapes describe.
const MAX_COMPANION_BYTES: u64 = 1024 * 1024;

pub(super) fn agent_skill_companion(canonical: &Path, home_dir: Option<&str>) -> bool {
    let canonical: &Path = &super::plain(canonical);
    let Some(home) = home_dir.and_then(super::canonical_root) else {
        return false;
    };
    let (Some(name), Some(folder)) = (
        canonical.file_name().and_then(|name| name.to_str()),
        canonical.parent(),
    ) else {
        return false;
    };
    if !std::fs::symlink_metadata(canonical)
        .is_ok_and(|metadata| metadata.is_file() && metadata.len() <= MAX_COMPANION_BYTES)
    {
        return false;
    }
    let folder_name = folder.file_name().and_then(|name| name.to_str());
    match name {
        ".DS_Store" => super::skill_folder(folder, &home),
        "openai.yaml" => {
            folder_name == Some("agents")
                && folder
                    .parent()
                    .is_some_and(|skill| skill_root(skill, &home))
        }
        _ if folder_name == Some("__pycache__") => compiled_helper(name, folder, home_dir),
        _ if folder_name == Some("scripts") => {
            !name.starts_with('.')
                && !name.contains('.')
                && folder
                    .parent()
                    .is_some_and(|skill| skill_root(skill, &home))
                && interpreter_line(canonical)
        }
        _ => false,
    }
}

/// A skill's own folder in a home skill tree: the one that holds its
/// `SKILL.md`, not the tree's root or a folder further down.
fn skill_root(folder: &Path, home: &Path) -> bool {
    super::skill_folder(folder, home)
        && std::fs::symlink_metadata(folder.join("SKILL.md"))
            .is_ok_and(|metadata| metadata.is_file())
}

/// `__pycache__/<stem>.<tag>[.opt-N].pyc`, compiled from a `<stem>.py` the
/// script allowance admits in the folder above. Its constants are that
/// script's. The stem may hold dots of its own (`release.notes.py`), so the
/// tag is the last dotted part once any optimization suffix is removed.
fn compiled_helper(name: &str, cache: &Path, home_dir: Option<&str>) -> bool {
    let Some(rest) = name.strip_suffix(".pyc") else {
        return false;
    };
    let rest = match rest.rsplit_once('.') {
        Some((head, level))
            if level.strip_prefix("opt-").is_some_and(|digits| {
                !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
            }) =>
        {
            head
        }
        _ => rest,
    };
    let Some((stem, tag)) = rest.rsplit_once('.') else {
        return false;
    };
    if tag.is_empty() {
        return false;
    }
    !stem.is_empty()
        && !stem.starts_with('.')
        && cache.parent().is_some_and(|folder| {
            let source = folder.join(format!("{stem}.py"));
            std::fs::symlink_metadata(&source).is_ok_and(|metadata| metadata.is_file())
                && super::agent_skill_script(&source, home_dir)
        })
}

/// The file opens with `#!`, the line a shell reads to pick its interpreter.
fn interpreter_line(path: &Path) -> bool {
    use std::io::Read;
    let mut head = [0_u8; 2];
    std::fs::File::open(path)
        .and_then(|mut file| file.read_exact(&mut head))
        .is_ok()
        && head == *b"#!"
}

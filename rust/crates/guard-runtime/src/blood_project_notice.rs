//! Local preflight. No compiler, project script or network request runs here.
use super::{launched, raise_notice, GuardHookEnvelopeV2, Path, PreToolResultV1, Value};
use crate::claim_reuse_binding::sync_state_payload;
use crate::local_store_read::{open_read_only, STORE_FILE_NAME};
use crate::workspace_snapshot_file::{hash_stable, DirHandle, Kind};
use std::ffi::OsStr;
use std::sync::LazyLock;
use std::time::{SystemTime, UNIX_EPOCH};

fn notices(home: &Path) -> Option<Value> {
    let db = open_read_only(&home.join(STORE_FILE_NAME)).ok()??;
    let read = |key| -> Option<Value> {
        let text = sync_state_payload(&db, key).ok()??;
        serde_json::from_str(&text).ok()
    };
    let scope = read("oauth_local_credentials")?;
    let raw = read(guard_command::blood_index::CACHE_KEY)?;
    let keys = read("supply_chain_bundle_keyring")?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    guard_command::blood_index::verify(&raw, &keys, scope["workspace_id"].as_str()?, now, true)?;
    Some(raw["payload"]["index"]["compilerNotices"].clone())
}

fn linked(mut dir: DirHandle, remaining: &mut usize, depth: usize) -> bool {
    for name in dir.names_up_to(*remaining).into_iter().flatten() {
        if *remaining == 0 {
            break;
        }
        *remaining -= 1;
        let Some(node) = dir.stat(&name) else {
            continue;
        };
        if node.kind == Kind::Symlink {
            return true;
        }
        if node.kind == Kind::Directory && depth < 6 {
            if let Ok(child) = dir.open_dir(&name, &node) {
                if linked(child, remaining, depth + 1) {
                    return true;
                }
            }
        }
    }
    false
}

fn store_link(root: &DirHandle) -> bool {
    let name = OsStr::new(".blood");
    let Some(node) = root.stat(name) else {
        return false;
    };
    node.kind == Kind::Symlink
        || (node.kind == Kind::Directory
            && root
                .open_dir(name, &node)
                .is_ok_and(|dir| linked(dir, &mut 256, 0)))
}

fn manifest(root: &DirHandle) -> Option<String> {
    let name = OsStr::new("package.blood");
    let node = root.stat(name)?;
    if node.kind != Kind::File || node.len > 131072 {
        return None;
    }
    let mut data = Vec::new();
    hash_stable(root.open_file(name)?, &node, 131072, Some(&mut data)).ok()?;
    String::from_utf8(data).ok()
}

fn version(value: &str) -> Option<[u32; 3]> {
    let mut parts = value.trim_start_matches('v').split('.');
    let v = [
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
    ];
    parts.next().is_none().then_some(v)
}

// A compiler hint must not change an independent review or make it grantable.
pub(super) fn hint(mut result: PreToolResultV1, v: [u32; 3]) -> PreToolResultV1 {
    let message=format!("Blood {}.{}.{} has published compiler notices. Update the compiler before using this project.",v[0],v[1],v[2]);
    if result.minimum_action == "allow" {
        return raise_notice(result, message, "warn", false);
    }
    result.reason = format!("{message} {}", result.reason);
    result
}

pub(super) fn check(
    envelope: &GuardHookEnvelopeV2,
    command: &str,
    result: PreToolResultV1,
    action: &str,
    observe: bool,
) -> PreToolResultV1 {
    let source = &envelope.source;
    let Some(cwd) = source
        .cwd
        .as_deref()
        .map(Path::new)
        .filter(|p| p.is_absolute())
    else {
        return result;
    };
    let home = Path::new(&source.home_dir);
    let model = guard_command::command_model::parse_shell_command(
        command,
        Some(cwd),
        Some(home),
        "posix",
        "shell_string",
        "guard-shell",
        true,
    );
    let Some((exe, _)) = model
        .segments
        .first()
        .and_then(launched)
        .filter(|(exe, args)| {
            matches!(
                Path::new(exe).file_name().and_then(OsStr::to_str),
                Some("blood" | "blood.exe")
            ) && matches!(
                args.first().map(String::as_str),
                Some("check" | "test" | "run" | "build")
            )
        })
    else {
        return result;
    };
    let Some(root) = DirHandle::open_root(cwd) else {
        return result;
    };
    let Some(data) = notices(Path::new(&source.guard_home)) else {
        return result;
    };
    let Some(rows) = data.as_array() else {
        return result;
    };
    let known = |shape| rows.iter().any(|r| r["shape"].as_str() == Some(shape));
    let package = manifest(&root).unwrap_or_default();
    static LINKER: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r#"(?m)^\s*(?:[^/\n]*?\b)?(?:ld_flags|linker|link_args|link_flags)\s*:[^}\n]*"[^"\n]*(?:\./|@(?:loader_path|rpath)|[a-zA-Z0-9_-]+/|\.o"|\.a")"#).expect("link flag")
    });
    let problem = if known("link inside the package store") && store_link(&root) {
        Some("a link in the package store")
    } else if known("project-relative linker file") && LINKER.is_match(&package) {
        Some("a project file in its linker settings")
    } else if known("bundled standard library")
        && root
            .stat(OsStr::new("std"))
            .is_some_and(|node| node.kind == Kind::Directory)
    {
        Some("a bundled standard library")
    } else {
        None
    };
    if let Some(shape) = problem {
        return raise_notice(result,format!("This Blood project has {shape}. Check it against the published compiler notices before running the command."),action,observe);
    }
    static PIN: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r#"(?m)^\s*[^/\n]*?\btoolchain\s*:\s*"v?(\d+\.\d+\.\d+)""#).expect("pin")
    });
    let selected = PIN
        .captures(&package)
        .and_then(|cap| version(&cap[1]))
        .or_else(|| {
            let path = super::resolve(
                exe,
                Some(cwd),
                source
                    .execution_environment
                    .as_ref()
                    .map(|e| e.path.as_str()),
            )?;
            let resolved = path.canonicalize().ok()?;
            let dir = resolved.parent()?;
            if dir.parent()?.file_name()? != "toolchains" {
                return None;
            }
            version(dir.file_name()?.to_str()?)
        });
    if let Some(v) = selected {
        if rows.iter().any(|row| {
            row["affected"]
                .as_str()
                .and_then(|s| s.strip_prefix("<= "))
                .and_then(version)
                .is_some_and(|last| v <= last)
        }) {
            return hint(result, v);
        }
    }
    result
}

//! Local preflight. No compiler, project script or network request runs here.
use super::{launched, raise_notice, GuardHookEnvelopeV2, Path, PreToolResultV1, Value};
use crate::claim_reuse_binding::sync_state_payload;
use crate::local_store_read::{open_read_only, STORE_FILE_NAME};
use crate::workspace_snapshot_file::{hash_stable, DirHandle, Kind};
use guard_command::blood_free_list::{self, compiler_version, notice_covers};
use std::ffi::OsStr;
use std::sync::LazyLock;
use std::time::{SystemTime, UNIX_EPOCH};

/// Present once Guard has said that it downloads the public list.
const LIST_NOTICE: &str = "blood-list-notice";
const LIST_NOTICE_TEXT: &str = "Guard downloads a list of known Blood problems from hol.org and checks it on this machine. It does not send what you install.";

/// The published compiler notices: the workspace's list with an account, the
/// public one otherwise. The flag tells whether this machine has an account.
fn notices(home: &Path) -> (Option<Value>, bool) {
    let Ok(Some(db)) = open_read_only(&home.join(STORE_FILE_NAME)) else {
        return (None, false);
    };
    let read = |key| -> Option<Value> {
        let text = sync_state_payload(&db, key).ok()??;
        serde_json::from_str(&text).ok()
    };
    let workspace = read("oauth_local_credentials")
        .and_then(|scope| Some(scope["workspace_id"].as_str()?.trim().to_owned()))
        .filter(|id| !id.is_empty());
    let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return (None, workspace.is_some());
    };
    let now = now.as_secs();
    let own = workspace.as_deref().and_then(|id| {
        let raw = read(guard_command::blood_index::CACHE_KEY)?;
        let keys = read("supply_chain_bundle_keyring")?;
        guard_command::blood_index::verify(&raw, &keys, id, now, true)?;
        Some(raw["payload"]["index"]["compilerNotices"].clone())
    });
    let rows = own.or_else(|| {
        let raw = read(blood_free_list::CACHE_KEY)?;
        Some(
            blood_free_list::verify(&raw, now, true)?
                .compiler_notices
                .clone(),
        )
    });
    (rows, workspace.is_some())
}

/// Whether this machine has Blood, so the public list is of use to it.
pub(crate) fn uses_blood(guard_home: &Path) -> bool {
    let on_path = || {
        let name = if cfg!(windows) { "blood.exe" } else { "blood" };
        std::env::var_os("PATH").is_some_and(|path| {
            std::env::split_paths(&path).any(|dir| dir.is_absolute() && dir.join(name).is_file())
        })
    };
    guard_home.join(LIST_NOTICE).exists()
        || dirs_home().is_some_and(|home| home.join(".blood").is_dir())
        || on_path()
}

fn dirs_home() -> Option<std::path::PathBuf> {
    let name = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    std::env::var_os(name)
        .map(std::path::PathBuf::from)
        .filter(|home| home.is_absolute())
}

/// Say once, on the first Blood command without an account, what Guard
/// downloads. It never changes the decision about the command.
fn announce(guard_home: &Path, result: PreToolResultV1) -> PreToolResultV1 {
    let first = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(guard_home.join(LIST_NOTICE))
        .is_ok();
    if first {
        tell(result, LIST_NOTICE_TEXT.to_owned())
    } else {
        result
    }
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

// A compiler hint must not change an independent review or make it grantable.
pub(super) fn hint(result: PreToolResultV1, v: [u32; 3]) -> PreToolResultV1 {
    let message=format!("Blood {}.{}.{} has published compiler notices. Update the compiler before using this project.",v[0],v[1],v[2]);
    tell(result, message)
}

/// Add a sentence without changing what was decided.
fn tell(mut result: PreToolResultV1, message: String) -> PreToolResultV1 {
    if result.minimum_action == "allow" {
        return raise_notice(result, message, "warn", false);
    }
    result.reason = format!("{message} {}", result.reason);
    result
}

// Resolve only fixed path prefixes from the hook context. No shell expansion.
pub(super) fn cd_target(dir: &Path, home: &Path, path: &str) -> Option<std::path::PathBuf> {
    let (prefix, tail) = path.split_once('/').unwrap_or((path, ""));
    let (base, suffix) = match prefix {
        "$PWD" | "${PWD}" => (dir, tail.trim_start_matches('/')),
        "~" | "$HOME" | "${HOME}" if home.is_absolute() => (home, tail.trim_start_matches('/')),
        _ if path.starts_with('-') => return None,
        _ => (dir, path),
    };
    if suffix.contains(['$', '`', '*', '?', '[']) {
        return None;
    }
    Some(base.join(suffix))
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
    #[derive(Clone)]
    struct Shell {
        known: super::Known,
        dir: std::path::PathBuf,
        options: guard_command::command_model::PipelineOptions,
        uncertain: bool,
    }
    let mut outer = Shell {
        known: super::Known::default(),
        dir: cwd.to_owned(),
        options: guard_command::command_model::PipelineOptions::from_wrappers(&model.wrapper_chain),
        uncertain: false,
    };
    let mut children = std::collections::BTreeMap::new();
    let mut incomplete = false;
    let mut launches = Vec::new();
    let mut used = false;
    let chars: Vec<_> = model.normalized_text.chars().collect();
    // The parser appends embedded commands. Visit them at their source position
    // so each child inherits the directory at launch and keeps its own changes.
    let mut ordered: Vec<_> = model.segments.iter().enumerate().collect();
    ordered.sort_by_key(|(_, segment)| segment.start);
    for (index, segment) in ordered {
        if model.syntax_only_heredoc(segment) {
            continue;
        }
        let context = segment
            .execution_context
            .rsplit_once(':')
            .map_or("top", |(key, _)| key);
        let shell = if context == "top" {
            &mut outer
        } else {
            children.entry(context).or_insert_with(|| outer.clone())
        };
        let directory = &shell.dir;
        let env = segment.env_launch(directory);
        let launch = match &env {
            Some((argv, _, _)) => argv.split_first().map(|(exe, args)| (exe.as_str(), args)),
            None => launched(segment),
        };
        if let Some((exe, args)) = launch {
            let blood = matches!(
                Path::new(exe).file_name().and_then(OsStr::to_str),
                Some("blood" | "blood.exe")
            );
            used |= blood;
            if blood
                && matches!(
                    args.first().map(String::as_str),
                    Some("check" | "test" | "run" | "build")
                )
            {
                let dir = env.as_ref().map_or(directory, |(_, dir, _)| dir);
                if shell.uncertain || launches.len() >= super::MAX_LAUNCHES {
                    incomplete = true;
                    break;
                }
                launches.push((
                    exe.to_owned(),
                    dir.clone(),
                    shell.known.path
                        && !segment.path_overridden
                        && env.as_ref().is_none_or(|(_, _, inherit)| *inherit),
                ));
            }
        }
        let pipeline = &mut shell.options;
        let parent =
            (segment.pipeline_index == 0 || pipeline.last_in_parent() || pipeline.uncertain)
                && model
                    .segments
                    .get(index + 1)
                    .is_none_or(|next| next.execution_context != segment.execution_context);
        if !parent {
            continue;
        }
        let conditional =
            guard_command::command_model::PipelineOptions::conditional(&chars, segment.start);
        pipeline.observe(
            segment.executable.as_deref().unwrap_or_default(),
            &segment.arguments,
            conditional,
        );
        match segment.executable.as_deref() {
            Some("cd") if conditional || (pipeline.uncertain && segment.pipeline_index != 0) => {
                shell.uncertain = true
            }
            Some("cd") => match segment.arguments.as_slice() {
                [path] => match cd_target(directory, home, path) {
                    Some(next) => {
                        // The shell can follow links that the inspector refuses.
                        if DirHandle::open_root(&next).is_some() {
                            shell.uncertain &= !Path::new(path).is_absolute();
                            shell.dir = next;
                        } else {
                            shell.uncertain = true;
                        }
                    }
                    None => shell.uncertain = true,
                },
                _ => shell.uncertain = true,
            },
            Some("pushd" | "popd" | "source" | "." | "eval") => shell.uncertain = true,
            _ => (),
        }
        shell.known = shell.known.after(segment);
    }
    if !used {
        return result;
    }
    let guard_home = Path::new(&source.guard_home);
    let (data, account) = notices(guard_home);
    let result = if account {
        result
    } else {
        announce(guard_home, result)
    };
    if launches.is_empty() && !incomplete {
        return result;
    }
    let Some(data) = data else {
        return result;
    };
    let Some(rows) = data.as_array() else {
        return result;
    };
    let mut problem = None;
    let mut old = None;
    let known = |shape| rows.iter().any(|r| r["shape"].as_str() == Some(shape));
    for (exe, dir, path_known) in launches {
        let cwd = dir.as_path();
        let Some(root) = DirHandle::open_root(cwd) else {
            incomplete = true;
            continue;
        };
        let package = manifest(&root).unwrap_or_default();
        static LINKER: LazyLock<regex::Regex> = LazyLock::new(|| {
            regex::Regex::new(r#"(?m)^[^/\n]*?\b(?:ld_flags|linker|link_args|link_flags)\s*:\s*(?:\[[^\]]*?)?"(?:-L|-Wl,-rpath,)?(?:\./|@(?:loader_path|rpath)|[a-zA-Z0-9_-]+/|[\w.-]+\.(?:o|a)")"#).expect("link flag")
        });
        problem = problem.or_else(|| {
            if known("link inside the package store") && store_link(&root) {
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
            }
        });
        static PIN: LazyLock<regex::Regex> = LazyLock::new(|| {
            regex::Regex::new(r#"(?m)^\s*[^/\n]*?\btoolchain\s*:\s*"v?(\d+\.\d+\.\d+)""#)
                .expect("pin")
        });
        let selected = PIN
            .captures(&package)
            .and_then(|cap| compiler_version(&cap[1]))
            .or_else(|| {
                let path = super::resolve(
                    &exe,
                    Some(cwd),
                    source
                        .execution_environment
                        .as_ref()
                        .filter(|_| path_known)
                        .map(|e| e.path.as_str()),
                )?;
                let resolved = path.canonicalize().ok()?;
                let dir = resolved.parent()?;
                if dir.parent()?.file_name()? != "toolchains" {
                    return None;
                }
                compiler_version(dir.file_name()?.to_str()?)
            });
        if let Some(v) = selected {
            if rows.iter().any(|row| notice_covers(row, v)) {
                old = Some(v);
            }
        }
    }
    let mut result = result;
    let message = match problem {
        Some(shape) => Some(format!("This Blood project has {shape}. Check it against the published compiler notices before running the command.")),
        None if incomplete && (known("link inside the package store") || known("project-relative linker file") || known("bundled standard library")) =>
            Some("Guard could not determine the Blood project directory to check the published compiler notices. Run the command from the project directory.".to_owned()),
        None => None,
    };
    if let Some(message) = message {
        let prior = result.reason.clone();
        result = raise_notice(result, message.clone(), action, observe);
        if !result.reason.contains(&message) {
            result.reason = format!("{message} {}", result.reason);
        }
        if !prior.is_empty() && !result.reason.contains(&prior) {
            result.reason.push_str(&format!(" {prior}"));
        }
        if result.minimum_action == "review" && result.reason_code == super::FINDING {
            result.reason_code = super::FINDING_WITH_REVIEW.into();
        }
    }
    if let Some(v) = old {
        return hint(result, v);
    }
    result
}

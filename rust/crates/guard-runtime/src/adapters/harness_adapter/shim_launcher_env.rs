//! Import and native binding environment installed in managed harness shims.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use super::{caller, path_text, Ctx, Failure, Step};

#[path = "shim_launcher_paths.rs"]
mod launcher_paths;

pub(super) fn build(ctx: &Ctx, strict_link_loops: bool) -> Step<Vec<(String, String)>> {
    let separator = if ctx.windows { ';' } else { ':' };
    let inherited = ctx.env("PYTHONPATH").unwrap_or("");
    let mut dirs = Vec::new();
    let mut seen = HashSet::new();
    let mut budget = launcher_paths::Budget::default();
    for path in inherited
        .split(separator)
        .map(str::trim)
        .filter(|p| !p.is_empty())
    {
        let expanded = expand_home(ctx, path)?;
        let normalized = if Path::new(&expanded).is_absolute() {
            pure_path(ctx, &expanded)
        } else if let Some(cwd) = &ctx.cwd {
            let candidate = launcher_paths::relative_candidate(cwd, Path::new(&expanded));
            let resolved = match launcher_paths::resolve(&candidate, &mut budget, strict_link_loops)
            {
                Ok(resolved) => resolved,
                Err(
                    launcher_paths::ResolveError::Loop | launcher_paths::ResolveError::Unresolved,
                ) if !strict_link_loops => super::resolve_lenient(&candidate),
                Err(_) => {
                    return Err(Failure::Runtime(
                        "Could not resolve a launcher import path".to_owned(),
                    ))
                }
            };
            path_text(&resolved)
        } else {
            continue;
        };
        if seen.insert(normalized.clone()) {
            dirs.push(normalized);
        }
    }

    let mut env = Vec::new();
    if !dirs.is_empty() {
        env.push(("PYTHONPATH".to_owned(), dirs.join(&separator.to_string())));
    }
    env.extend(caller::launcher_bindings(ctx));
    Ok(env)
}

fn pure_path(ctx: &Ctx, entry: &str) -> String {
    let normalized = path_text(&Path::new(entry).components().collect::<PathBuf>());
    if ctx.windows {
        normalized.replace('/', "\\")
    } else if entry.starts_with("//") && !entry.starts_with("///") {
        format!("/{normalized}")
    } else {
        normalized
    }
}

fn expand_home(ctx: &Ctx, value: &str) -> Step<String> {
    let Some(tail) = value.strip_prefix('~') else {
        return Ok(value.to_owned());
    };
    let separator = |ch| ch == '/' || (ctx.windows && ch == '\\');
    let (user, rest) = tail
        .find(separator)
        .map_or((tail, ""), |i| tail.split_at(i));
    let home = if user.is_empty() {
        ctx.user_home.clone()
    } else {
        named_home(ctx, user).ok_or_else(|| {
            Failure::Runtime(
                "Could not determine a launcher import path's home directory".to_owned(),
            )
        })?
    };
    if rest.is_empty() {
        return Ok(path_text(&home));
    }
    Ok(format!(
        "{}{rest}",
        path_text(&home).trim_end_matches(separator)
    ))
}

#[cfg(unix)]
fn named_home(_ctx: &Ctx, name: &str) -> Option<PathBuf> {
    Some(nix::unistd::User::from_name(name).ok()??.dir)
}

#[cfg(windows)]
fn named_home(ctx: &Ctx, name: &str) -> Option<PathBuf> {
    let current = ctx.env("USERNAME")?;
    if name == current {
        return Some(ctx.user_home.clone());
    }
    (ctx.user_home.file_name()?.to_str()? == current).then(|| ctx.user_home.with_file_name(name))
}

#[cfg(not(any(unix, windows)))]
fn named_home(_ctx: &Ctx, _name: &str) -> Option<PathBuf> {
    None
}

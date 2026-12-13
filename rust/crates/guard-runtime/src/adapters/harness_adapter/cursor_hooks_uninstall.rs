//! Removing Guard's Cursor hooks: restore the backed-up config, or strip
//! Guard's entries and keep the third-party hooks.

use std::path::Path;

use super::copilot_install::rendered;
use super::cursor::{self, Ask, HookFormat};
use super::cursor_files::{
    disk_format, owns_legacy_script, read_text, recorded_format, registered_script_path, restore,
    unlink, unlink_file, write_authorized,
};
use super::cursor_hooks::without_managed;
use super::files::{self, within_root, Doc};
use super::{path_text, Step};
use crate::pyjson::{self, PyVal};

/// `uninstall_cursor_hooks`.
pub(super) fn uninstall(ask: &Ask) -> Step<Doc> {
    let ctx = ask.ctx;
    let hooks = cursor::hooks_path(ctx);
    let script = cursor::script_path(ctx, HookFormat::Legacy);
    let managed = cursor::managed_script_path(ctx, HookFormat::Legacy);
    let descriptor = cursor::script_path(ctx, HookFormat::Descriptor);
    let managed_descriptor = cursor::managed_script_path(ctx, HookFormat::Descriptor);
    within_root(ctx, &ctx.home, &hooks, "Cursor hooks")?;
    let backup = cursor::digest_path(ctx, &hooks, "hooks-", "backup");
    let state = cursor::digest_path(ctx, &hooks, "hooks-", "state");
    within_root(ctx, &ctx.guard_home, &backup, "Cursor hook backup")?;
    within_root(ctx, &ctx.guard_home, &state, "Cursor hook state")?;
    let recorded = recorded_format(ctx, &state);
    let format = recorded.unwrap_or_else(|| disk_format(ctx));
    // A descriptor leaf can identify which registrations to strip even when
    // damaged. Only installed state or an owned descriptor can relax the
    // legacy path checks.
    let require_legacy_containment = format == HookFormat::Legacy
        || (recorded.is_none()
            && crate::cursor_hook_descriptor::read(&ctx.absolute(&descriptor)).is_none_or(
                |installed| {
                    Path::new(&installed.constants.guard_home) != ctx.absolute(&ctx.guard_home)
                },
            ));
    if require_legacy_containment {
        within_root(ctx, &ctx.home, &script, "Cursor hook script")?;
        within_root(ctx, &ctx.guard_home, &managed, "Cursor managed hook script")?;
    }
    // A descriptor installation can leave a regular legacy copy to clean up.
    // An unrelated link at the old path must survive the descriptor uninstall.
    let check_legacy_script = require_legacy_containment
        || (ctx
            .absolute(&script)
            .symlink_metadata()
            .is_ok_and(|metadata| metadata.is_file())
            && within_root(ctx, &ctx.home, &script, "Cursor hook script").is_ok());
    // Strip Guard's own entries first: the file may hold hooks the user added
    // after install, which a restore of the pre-install backup would discard.
    // The backup is the fallback only when the hooks file is missing or
    // unreadable. A readable file without Guard's entries (removed by hand, or
    // cleaned by an earlier uninstall that could not delete the backup) is
    // already the user's file and is left as it is.
    let outcome = if ctx.absolute(&hooks).is_file() {
        remove_managed(ask, &hooks, &registered_script_path(ctx, format), &backup)?
    } else {
        Removal::Unreadable
    };
    let restored = match outcome {
        Removal::Removed => true,
        Removal::AlreadyClean => false,
        Removal::Unreadable => restore(ctx, &backup, &hooks, "The Cursor hooks backup")?,
    };
    if restored || outcome == Removal::AlreadyClean {
        unlink_file(ctx, &backup)?;
        unlink_file(ctx, &state)?;
    }
    if check_legacy_script
        && ctx.absolute(&script).is_file()
        && read_text(ctx, &script, "The Cursor hook script")
            .is_ok_and(|source| source.is_some_and(|text| owns_legacy_script(text.as_bytes())))
    {
        unlink(ctx, &script)?;
    }
    if super::cursor_files::live_script(ctx, &managed)
        && (require_legacy_containment
            || within_root(ctx, &ctx.guard_home, &managed, "Cursor managed hook script").is_ok())
        && read_text(ctx, &managed, "The Cursor managed hook script")
            .is_ok_and(|source| source.is_some_and(|text| owns_legacy_script(text.as_bytes())))
    {
        unlink(ctx, &managed)?;
    }
    for (root, path, label) in [
        (&ctx.home, &descriptor, "Cursor hook descriptor"),
        (
            &ctx.guard_home,
            &managed_descriptor,
            "Cursor managed hook descriptor",
        ),
    ] {
        if crate::cursor_hook_descriptor::read(&ctx.absolute(path)).is_some() {
            within_root(ctx, root, path, label)?;
            unlink(ctx, path)?;
        }
    }
    let descriptor_is_file = ctx
        .absolute(&descriptor)
        .symlink_metadata()
        .is_ok_and(|metadata| metadata.is_file());
    let legacy_script_is_file = check_legacy_script && ctx.absolute(&script).is_file();
    let mut result = Doc::default();
    result
        .set("managed_hooks_path", files::path_value(&hooks))
        .set("restored", PyVal::Bool(restored))
        .set(
            "removed_hook_script",
            PyVal::Bool(!(descriptor_is_file || legacy_script_is_file)),
        );
    Ok(result)
}

/// What uninstall found in the hooks file.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Removal {
    /// Guard's entries were removed, or the backup was restored in their place.
    Removed,
    /// The file is readable and holds none of Guard's entries.
    AlreadyClean,
    /// The file could not be read or parsed.
    Unreadable,
}

/// `_remove_managed_hook_entries`. When nothing but Guard's hooks remain,
/// the pre-install backup (if any) is the user's file and is restored in
/// place of deleting it.
fn remove_managed(ask: &Ask, hooks: &Path, script: &Path, backup: &Path) -> Step<Removal> {
    let ctx = ask.ctx;
    let Ok(text) = std::fs::read_to_string(ctx.absolute(hooks)) else {
        return Ok(Removal::Unreadable);
    };
    let Ok(payload) = pyjson::parse(&text) else {
        return Ok(Removal::Unreadable);
    };
    let (cleaned, removed) = without_managed(ask, &payload, &path_text(script))?;
    if !removed {
        return Ok(Removal::AlreadyClean);
    }
    match cleaned {
        None if ctx.absolute(backup).is_file() => {
            if !restore(ctx, backup, hooks, "The Cursor hooks backup")? {
                unlink(ctx, hooks)?;
            }
        }
        None => unlink(ctx, hooks)?,
        Some(cleaned) => write_authorized(ctx, hooks, &rendered(&cleaned)?)?,
    }
    Ok(Removal::Removed)
}

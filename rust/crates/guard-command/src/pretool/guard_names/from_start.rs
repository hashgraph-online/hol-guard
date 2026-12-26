//! Relative Git, `gh` and directory-change arguments judged from the
//! directory the command started in, which the other screens never see.

use super::{
    components, guard_program, option_value, path_names_guard, relative, remote_url, Moved,
};

/// Whether a relative `argument` that itself names a Guard program, such as
/// `hol-guard/config.toml`, reaches Guard from the directory the command
/// started in (`/etc`, `~/.local/pipx/venvs`). A relative path that names no
/// Guard program (`.`, `src/app.rs`) is left alone, so a checkout that
/// happens to sit below such a directory keeps its Allow.
///
/// When the starting directory is unknown, such an argument could be
/// anywhere, so it counts as naming Guard, as the plain name screen did.
pub(in crate::pretool) fn names_guard_from_start(argument: &str, start: Option<&str>) -> bool {
    let lowered = argument.to_ascii_lowercase().replace('\\', "/");
    let value = option_value(&lowered);
    if value.is_empty() || !relative(value) || remote_url(value) {
        return false;
    }
    if !components(value)
        .iter()
        .any(|component| guard_program(component))
    {
        return false;
    }
    let Some(start) = start else {
        return true;
    };
    let start = start.to_ascii_lowercase().replace('\\', "/");
    path_names_guard(
        &format!("{}/{value}", start.trim_end_matches('/')),
        &Moved::default(),
    )
}

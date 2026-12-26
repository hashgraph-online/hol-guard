use super::*;

/// Every redirect names a literal path or is a quoted heredoc fed to `cat`,
/// or to `python3 -` as a builtin-only program, and
/// the rest substitutes nothing and, when a redirect names a file other than
/// `/dev/null`, makes no link that redirect could follow. A plain home target
/// such as `~/pr.json` names the literal path the shell expands it to (see
/// `home`).
pub(super) fn literal_redirects_only(text: &str) -> bool {
    redirects_only_reading(text, false)
}

/// [`literal_redirects_only`] with each inert `${NAME...}` left after the
/// redirects are removed read as `$NAME`, the way the expansion arm reads the
/// text without them. `id=${t%%:*}` copies a parameter exactly as `id=$t`
/// does, yet beside a `>/dev/null` it counted as data moving, so an ordinary
/// loop blocked outright with no approval left to give it. A redirect target
/// is never rewritten: the projection has already refused a computed one.
pub(super) fn bare_literal_redirects_only(text: &str) -> bool {
    redirects_only_reading(text, true)
}

/// [`literal_redirects_only`] for one simple command that reads one file and
/// may make a link: the file is open before the link exists.
pub(super) fn one_file_read_before_a_link(written: &str) -> bool {
    link_makers::one_command_reading_one_file(written)
        && workspace_redirects::project_naming_files(written).is_some_and(|(projected, _)| {
            !moves_data(&unquoted_literal(&projected).replace(['<', '>'], " "))
        })
}

fn redirects_only_reading(text: &str, bare: bool) -> bool {
    let homed = home::with_plain_home_targets(text);
    let text = homed.as_deref().unwrap_or(text);
    workspace_redirects::project_naming_files(text).is_some_and(|(projected, names_files)| {
        let projected = if bare {
            expansion::as_bare_parameters(&projected)
        } else {
            projected
        };
        // `2>&1>log` keeps the descriptor copy in the projected text. That
        // copy is not a file write, so it does not by itself move data.
        let projected = projected.replace("2>&1", " ").replace("2>/dev/null", " ");
        // The projection removed every redirect the shell would act on, or it
        // reported nothing to project. An angle bracket still standing in it is
        // quoted or escaped text the shell passes through as an argument: the
        // `<address>` of a commit trailer, an HTML tag, a comparison. Reading
        // those as data movement blocked an ordinary heredoc file write
        // outright, with no approval left to give it.
        let literal = unquoted_literal(&projected).replace(['<', '>'], " ");
        !(moves_data(&literal)
            || (names_files && link_precedes_a_write(text, &literal))
            || (names_files && holds_a_stopped_command(&projected)))
    })
}

/// Whether a command left after the redirects are removed is one Guard always
/// stops. `while read -r n; do hol-guard uninstall; done` blocks, yet the same
/// loop with its output sent to a file was only reviewed: the redirect kept the
/// loop from being read, so the stop never saw the command.
fn holds_a_stopped_command(projected: &str) -> bool {
    command_pieces(projected)
        .into_iter()
        .filter_map(compound::past_reserved_words)
        .any(|piece| {
            let command = crate::critical_floor_context::parse_floor_command(piece, None, None);
            crate::command_critical_floors::command_critical_floor_factors(&command, None, &[])
                .iter()
                .any(|factor| {
                    factor.basis.action_floor == crate::effect_decision::GuardAction::Block
                })
        })
}

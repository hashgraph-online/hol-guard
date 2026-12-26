//! The read screen for a host tool that opens the path it is given literally.
//!
//! `[slug]` in a Next.js route is a folder name there, not a glob, and
//! `$postId` in a Remix or TanStack Router route file is part of the name, not
//! a variable. Both count as names only when the exact spelling resolves to an
//! existing file, and the resolved file still answers every location and
//! private-file screen.

use super::{bounded_read_target_with_brackets, ReadScreen};

/// A structured read tool opens its path literally, so `[slug]` in a Next.js
/// route is a directory name, not a glob. Brackets and route parameters are
/// accepted only when the exact spelling resolves to an existing regular file;
/// every other glob metacharacter, and any unresolved path of that kind, stays
/// rejected.
pub(in super::super) fn bounded_structured_file_read_target(
    value: &str,
    home_dir: Option<&str>,
    cwd: Option<&str>,
) -> bool {
    bounded_read_target_with_brackets(
        value,
        home_dir,
        cwd,
        ReadScreen {
            literal_brackets: true,
            route_parameters: true,
            directory_listing: true,
            request_profile: true,
            ..ReadScreen::default()
        },
    )
}

/// Whether every `$` in `path` is written the way a route file writes a
/// parameter: at the start of a name or of one of its dotted parts, followed
/// by a lowercase letter or by nothing more of that part (`$postId.tsx`,
/// `blog.$slug.tsx`, `files.$.tsx`). A capital or an underscore after it reads
/// like an environment variable, and `::$DATA` names an NTFS stream, so both
/// keep their review.
pub(super) fn only_route_parameters(path: &str) -> bool {
    path.match_indices('$').all(|(at, _)| {
        let opens = path[..at]
            .chars()
            .next_back()
            .is_none_or(|before| matches!(before, '/' | '\\' | '.' | '('));
        let names = path[at + 1..]
            .chars()
            .next()
            .is_none_or(|after| matches!(after, '/' | '\\' | '.') || after.is_ascii_lowercase());
        opens && names
    })
}

#[cfg(test)]
#[path = "structured_read_targets_tests.rs"]
mod tests;

//! Git reads of a source file whose name carries a credential word, such as
//! `git show HEAD:src/password_reset.py` or `git log -p -- src/secrets.ts`.
//! The word names code, as it does for `cat` of the same file, so the
//! sensitive-text screens set the path aside the way they set aside a search
//! pattern. Each argument is judged on its own: credential-family paths
//! (`.env`, key files), globs and option values stay in view.

use super::plain_source_code_path;
use super::sensitive_command;

/// Positions in `arguments`, the tokens after `git`, of the plain source-code
/// paths a `show`, `log`, `diff`, `blame` or `cat-file` read names, alone or
/// after a plain `REV:` prefix (`:` alone for the staged copy).
pub(crate) fn source_path_positions(arguments: &[String]) -> Vec<usize> {
    let Some(start) = super::super::git_search_text::subcommand_position(arguments) else {
        return Vec::new();
    };
    if !matches!(
        arguments[start].as_str(),
        "show" | "log" | "diff" | "blame" | "cat-file"
    ) {
        return Vec::new();
    }
    let mut after_separator = false;
    let mut positions = Vec::new();
    for (offset, argument) in arguments[start + 1..].iter().enumerate() {
        if !after_separator && argument == "--" {
            after_separator = true;
            continue;
        }
        if (after_separator || !argument.starts_with('-'))
            && source_path_token(argument, after_separator)
        {
            positions.push(start + 1 + offset);
        }
    }
    positions
}

/// A plain source path, or `REV:path` before `--` where the revision is a
/// plain word with no credential text of its own, or empty for the staged
/// copy (`:path`).
fn source_path_token(argument: &str, after_separator: bool) -> bool {
    if plain_source_code_path(argument) {
        return true;
    }
    if after_separator {
        return false;
    }
    argument
        .split_once(':')
        .is_some_and(|(revision, path)| plain_revision(revision) && plain_source_code_path(path))
}

fn plain_revision(revision: &str) -> bool {
    !revision.starts_with('-')
        && revision.chars().all(|character| {
            character.is_ascii_alphanumeric()
                || matches!(character, '~' | '^' | '.' | '_' | '-' | '/')
        })
        && !sensitive_command(revision)
}

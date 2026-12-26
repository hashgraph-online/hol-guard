//! A headless browser that saves one screenshot or PDF of a local page and exits.
//!
//! `chromium --headless=new --user-data-dir=/tmp/run
//! --screenshot=shots/home.png http://127.0.0.1:3000` is how a session checks
//! what a dev server renders when the DOM alone does not show it. It carries
//! the same browser risk as the `--dump-dom` launch in
//! [`super::headless_browser_reads`], and this screen closes it the same way:
//! a named throwaway profile under `/tmp`, every word on a short list, and one
//! loopback `http` or `https` target. A page in a file is not admitted here.
//!
//! The one difference is the file the browser writes. `--screenshot=PATH`
//! and `--print-to-pdf=PATH` are read in that one spelling, so the bare
//! switch, which writes into whatever directory the browser starts in, keeps
//! the review. The path has to name an image (`.png`, `.jpg`, `.jpeg` or
//! `.webp`) or a `.pdf`, and it has to pass the screens a plain file write
//! passes: inside the workspace or a linked worktree of the same repository,
//! or a private temporary directory this user owns. Harness configuration,
//! hidden tool state and every other protected name inside the workspace keep
//! the review, as they do for any write.

/// Switches that only change how a PDF is laid out.
const PDF_LAYOUT_SWITCHES: &[&str] = &["--no-pdf-header-footer", "--print-to-pdf-no-header"];

const IMAGE_EXTENSIONS: &[&str] = &[".png", ".jpg", ".jpeg", ".webp"];

/// A headless screenshot or PDF of one loopback page on a temporary profile,
/// written inside the workspace or a private temporary directory.
pub(super) fn safe_headless_browser_capture(
    basename: &str,
    arguments: &[String],
    context: super::PathContext<'_>,
) -> bool {
    use super::headless_browser_reads as reads;
    if !reads::BROWSERS.contains(&basename) {
        return false;
    }
    let mut headless = false;
    let mut captures = 0;
    let mut profiles = 0;
    let mut targets = 0;
    for argument in arguments {
        let word = argument.as_str();
        let accepted = match word {
            "--headless" | "--headless=new" | "--headless=old" => {
                headless = true;
                true
            }
            _ if reads::INERT_SWITCHES.contains(&word) || PDF_LAYOUT_SWITCHES.contains(&word) => {
                true
            }
            _ => {
                if let Some(directory) = word.strip_prefix("--user-data-dir=") {
                    profiles += 1;
                    reads::temporary_profile(directory)
                } else if let Some(size) = word.strip_prefix("--window-size=") {
                    reads::window_size(size)
                } else if let Some(value) = word
                    .strip_prefix("--virtual-time-budget=")
                    .or_else(|| word.strip_prefix("--timeout="))
                {
                    reads::plain_number(value)
                } else if let Some(path) = word.strip_prefix("--screenshot=") {
                    captures += 1;
                    named_like(path, IMAGE_EXTENSIONS) && output_target(path, context)
                } else if let Some(path) = word.strip_prefix("--print-to-pdf=") {
                    captures += 1;
                    named_like(path, &[".pdf"]) && output_target(path, context)
                } else {
                    targets += 1;
                    reads::loopback_address(word)
                }
            }
        };
        if !accepted {
            return false;
        }
    }
    headless && captures == 1 && profiles == 1 && targets == 1
}

/// Whether the file name ends in one of `extensions`, in any letter case.
pub(super) fn named_like(path: &str, extensions: &[&str]) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
    extensions
        .iter()
        .any(|extension| name.len() > extension.len() && name.ends_with(extension))
}

/// The workspace, a linked worktree, or a private temporary directory. The
/// browser does not expand a leading `~`, so such a path names a different
/// file from the one the write check would read and is refused.
pub(super) fn output_target(path: &str, context: super::PathContext<'_>) -> bool {
    !path.starts_with('~')
        && (super::safe_writes::bounded_file_write_target(path, context.home_dir, context.cwd)
            || (private_parent(path)
                && super::safe_writes::bounded_temporary_copy_target(path, context)))
}

/// The folder the output lands in is not group- or world-writable. A file
/// straight in a shared root such as `/tmp` is not private: another user can
/// plant that name first.
#[cfg(unix)]
fn private_parent(path: &str) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::path::Path::new(path)
        .parent()
        .and_then(|parent| std::fs::canonicalize(parent).ok())
        .and_then(|parent| parent.metadata().ok())
        .is_some_and(|metadata| metadata.is_dir() && metadata.mode() & 0o022 == 0)
}

/// Folder permissions are not probed off Unix, so a capture into a temporary
/// folder stays reviewed there.
#[cfg(not(unix))]
fn private_parent(_path: &str) -> bool {
    false
}

#[cfg(test)]
#[path = "headless_browser_captures_tests.rs"]
mod tests;

//! Launch-environment checks for the connected-driver allow: whether the
//! shell may run a package launch with npm settings other than the ones Guard
//! read.

use super::*;

/// Whether a command runs before the launch at `index` in the same line. Any
/// earlier command may change what the launch inherits or reads: an
/// assignment or `export`, and also a command that writes npm's config
/// (`npm config set`, a redirect into `.npmrc`, a copy over it) or a `cd`
/// into a folder with another `.npmrc`. Guard reads the config before the
/// line runs, so the connected-driver allow holds only for a launch that runs
/// first.
pub(super) fn earlier_segment_may_change_environment(
    segments: &[ShellExecutionSegment],
    index: usize,
) -> bool {
    !segments.is_empty() && index > 0
}

/// Whether a `sudo` wrapper runs the launch, which then reads another user's
/// npm configuration.
pub(super) fn launch_runs_as_another_user(raw: &[String]) -> bool {
    raw.iter()
        .map(|word| {
            Path::new(word)
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or(word)
        })
        .take_while(|name| *name != "npx")
        .any(|name| name == "sudo")
}

/// The index after `sudo`'s options, or `None` when an option moves or hides the launch.
pub(crate) fn skip_sudo(tokens: &[String], mut index: usize) -> Option<usize> {
    const VALUE_OPTIONS: [&str; 7] = ["-u", "-g", "-h", "-p", "-r", "-t", "-C"];
    while index < tokens.len() && tokens[index].starts_with('-') {
        let token = &tokens[index];
        if VALUE_OPTIONS.contains(&token.as_str()) {
            if index + 1 >= tokens.len() {
                return None;
            }
            index += 2;
            continue;
        }
        // `-D`/`-R` move the launch to another folder or root.
        if matches!(token.as_str(), "-D" | "-R")
            || token.starts_with("--chdir")
            || token.starts_with("--chroot")
            || token.starts_with("--")
                && !token.contains('=')
                && !matches!(token.as_str(), "--" | "--preserve-env" | "--login")
        {
            return None;
        }
        index += 1;
    }
    Some(index)
}

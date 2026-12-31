//! The filter proof's answers shared within one evaluation.

use super::{sources, GitQuery, Scope};
use std::path::Path;
use std::time::Instant;

/// Everything the filter answer depends on besides the repository itself:
/// the Git that answers, its leading options, the directories and the
/// configuration locations it reads, and the question asked. A path that is
/// not text is never shared.
#[allow(clippy::too_many_arguments)]
pub(super) fn memo_key(
    binary: &Path,
    leading: &[String],
    cwd: &Path,
    home: &Path,
    environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
    named: &[&str],
    scope: Scope,
    tracked_only: Option<&[String]>,
) -> Option<super::super::super::git_probe::MemoKey> {
    let configuration = match environment {
        Some(value) => format!(
            "{}\0{}",
            value.xdg_config_home.as_deref().unwrap_or_default(),
            value.git_config_no_system
        ),
        None => format!(
            "ambient\0{}",
            std::env::var_os("XDG_CONFIG_HOME")
                .map(|directory| directory.into_string())
                .transpose()
                .ok()?
                .unwrap_or_default()
        ),
    };
    let mut arguments = leading.to_vec();
    // A leading option holds no NUL, so the question cannot read as one.
    arguments.push("\0named".to_owned());
    arguments.extend(named.iter().map(|path| (*path).to_owned()));
    Some((
        format!(
            "{}\0filters-unused\0{scope:?}\0{tracked_only:?}\0{configuration}",
            binary.to_str()?
        ),
        arguments,
        Some(home.to_str()?.to_owned()),
        Some(cwd.to_str()?.to_owned()),
        false,
    ))
}

/// [`sources::none_named`], asked once for all the reads of one command. It
/// reads the same attributes files whichever read is being proven, so only
/// what [`memo_key`] says about the repository tells two of them apart. An
/// answer that did not show it is asked for again.
pub(super) fn none_named_shared(
    binary: &Path,
    leading: &[String],
    cwd: &Path,
    home: &Path,
    environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
    query: &GitQuery<'_>,
    deadline: Instant,
) -> bool {
    use super::super::super::git_probe::{memoized, proven};
    let ask = || sources::none_named(query, deadline);
    let scope = Scope::Ordinary;
    match memo_key(binary, leading, cwd, home, environment, &[], scope, None) {
        Some(mut key) => {
            key.0.push_str("\0sources");
            proven(&key) || (ask() && memoized(key, || Some(true)) == Some(true))
        }
        None => ask(),
    }
}

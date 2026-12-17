//! `git commit -S`: Git signs the commit with the program `gpg.format`
//! picks, `gpg` for OpenPGP, `gpgsm` for X.509 or `ssh-keygen` for SSH,
//! unless `gpg.<format>.program` (or `gpg.program`) names another. Signing
//! is the user's own choice when that program is theirs: the repository sets
//! no `gpg.*` key, SSH signing names no `defaultKeyCommand` to run, and every
//! program the configuration could pick resolves to an installed executable
//! in a trusted location, outside home, the working directory and temp.

use super::super::git_remote_config::GitConfig;
use guard_contracts::GuardExecutionEnvironmentV1;
use std::path::Path;

const GPG: [&str; 3] = [
    "/usr/bin/gpg",
    "/usr/local/bin/gpg",
    "/opt/homebrew/bin/gpg",
];

pub(super) fn explain(
    result: &mut guard_contracts::PreToolResultV1,
    effective: &GitConfig,
    probe: &super::Probe,
    env: Option<&GuardExecutionEnvironmentV1>,
) {
    if result.reason_code != "native_command_review_required"
        || values(effective, "gpg.format")
            .iter()
            .any(|format| format != "openpgp")
    {
        return;
    }
    if let Some(gpg) = GPG
        .iter()
        .find(|program| installed_gpg(program, &probe.home, &probe.cwd, env))
    {
        result.reason = format!(
            "HOL Guard could not verify the configured Git signing helper. Keep it pending. \
             If direct OpenPGP signing is authorized, use the same verified identity and hooks \
             with `git -c gpg.format=openpgp -c gpg.program={gpg} commit -S -m 'subject'` \
             in the target checkout. Never disable signing."
        );
    }
}

/// Advice only. Never read a message file or treat it as an inline message.
pub(super) fn explain_message_file(
    result: &mut guard_contracts::PreToolResultV1,
    model: &crate::CanonicalCommandV1,
) {
    if result.reason_code == "native_command_review_required"
        && result.minimum_action == "review"
        && file_message(model)
    {
        result.reason.insert_str(0, super::super::GIT_MESSAGE_FILE);
    }
}

fn file_message(model: &crate::CanonicalCommandV1) -> bool {
    if model.confidence != "exact" || model.path_overridden || !model.wrapper_chain.is_empty() {
        return false;
    }
    let git = match model.segments.as_slice() {
        [git] => git,
        [cd, git]
            if cd.executable.as_deref() == Some("cd")
                && super::super::worktree_add::separator_between(model, 0, 1)
                    .is_some_and(|sep| sep.trim() == "&&") =>
        {
            git
        }
        _ => return false,
    };
    if git.executable.as_deref() != Some("git") {
        return false;
    }
    let mut args = git.arguments.iter().map(String::as_str);
    loop {
        match args.next() {
            Some("commit") => break,
            Some("-C") if args.next().is_some() => {}
            Some("-c") if args.next().is_some_and(|setting| {
                super::forms::names_the_author(setting)
                    || setting == "gpg.format=openpgp"
                    || matches!(setting.split_once('='), Some(("gpg.program" | "gpg.openpgp.program", path)) if GPG.contains(&path))
            }) => {}
            _ => return false,
        }
    }
    let mut found = false;
    while let Some(word) = args.next() {
        if matches!(
            word,
            "-S" | "--gpg-sign" | "-s" | "--signoff" | "-q" | "--quiet"
        ) {
            continue;
        }
        let file = match word {
            "-F" | "--file" => args.next(),
            _ => word
                .strip_prefix("-F")
                .or_else(|| word.strip_prefix("--file=")),
        };
        if found || !file.is_some_and(|value| !value.is_empty() && value != "-") {
            return false;
        }
        found = true;
    }
    found
}

/// A single commit can select the installed GnuPG directly instead of
/// executing a checkout's signing wrapper. Git reads command scope last.
/// Require both the format and the executable. Only the literal builtin
/// `commit` qualifies. Git ignores an outer alias with that exact name.
/// Keep the repository alias, route, permission, hook and environment checks.
pub(super) fn pinned_commit(
    model: &crate::CanonicalCommandV1,
) -> Option<(crate::CanonicalCommandV1, &str)> {
    // Preserve the cd and its spans so route() still has to prove the target
    // directory before checking the repository's hooks and configuration.
    let (index, original, filters) = match model.segments.as_slice() {
        [cd, git, filters @ ..]
            if cd.executable.as_deref() == Some("cd")
                && super::super::worktree_add::separator_between(model, 0, 1)?.trim() == "&&" =>
        {
            (1, git, filters)
        }
        [git, filters @ ..] => (0, git, filters),
        _ => return None,
    };
    if !cfg!(unix) || original.executable.as_deref() != Some("git") {
        return None;
    }
    // The signer applies to exactly one commit. Keep every output filter in
    // the model for the ordinary segment, extension and environment checks.
    for (offset, filter) in filters.iter().enumerate() {
        let previous = index + offset;
        if super::super::worktree_add::separator_between(model, previous, previous + 1)?.trim()
            != "|"
            || !matches!(filter.executable.as_deref(), Some("head" | "tail"))
            || !super::super::segment_proof::stdin_filter_segment(filter)
        {
            return None;
        }
    }
    let stripped = super::super::segment_proof::without_quiet_stderr(original);
    let segment = stripped.as_ref().unwrap_or(original);
    let args = &original.arguments[..segment.arguments.len()];
    let offset = segment.tokens.len().checked_sub(args.len())?;
    if segment.tokens[offset..] != args[..] {
        return None;
    }
    let mut directory = None;
    let mut format = false;
    let mut program = None;
    let mut start = 0;
    while let [flag, setting, ..] = &args[start..] {
        match flag.as_str() {
            "-C" if index == 0 && directory.is_none() => directory = Some(setting),
            "-c" if super::forms::names_the_author(setting) => {}
            "-c" => {
                let (key, value) = setting.split_once('=')?;
                // Git subsection names are case sensitive.
                match key {
                    "gpg.format" if !format && value == "openpgp" => format = true,
                    "gpg.program" | "gpg.openpgp.program" if program.is_none() => {
                        program = Some(value);
                    }
                    _ => return None,
                }
            }
            _ => break,
        }
        start += 2;
    }
    let program = program?;
    if !format || !GPG.contains(&program) || args.get(start)?.as_str() != "commit" {
        return None;
    }
    // Only the explicit signed message form. No hook or signing overrides.
    let mut signed = false;
    let mut rest = &args[start + 1..];
    while let Some((word, tail)) = rest.split_first() {
        match word.as_str() {
            "-S" | "--gpg-sign" => signed = true,
            "-m" | "--message" => {
                rest = tail.get(1..)?;
                continue;
            }
            _ => return None,
        }
        rest = tail;
    }
    if !signed {
        return None;
    }
    let mut projected = model.clone();
    let step = &mut projected.segments[index];
    if let Some(stripped) = stripped {
        *step = stripped;
    }
    let route = directory
        .into_iter()
        .flat_map(|dir| ["-C".to_owned(), dir.clone()]);
    step.arguments.splice(..start, route.clone());
    step.tokens.splice(offset..offset + start, route);
    Some((projected, program))
}

pub(super) fn permitted(
    signs: bool,
    pinned: Option<&str>,
    effective: &GitConfig,
    repository: &GitConfig,
    probe: &super::Probe,
    env: Option<&GuardExecutionEnvironmentV1>,
) -> bool {
    match pinned {
        Some(program) => signs && installed_gpg(program, &probe.home, &probe.cwd, env),
        None => !signs || trusted(effective, repository, &probe.home, &probe.cwd, env),
    }
}

fn installed_gpg(
    program: &str,
    home: &Path,
    cwd: &Path,
    env: Option<&GuardExecutionEnvironmentV1>,
) -> bool {
    super::super::git_config::trusted_command(program, home, cwd, env).is_some_and(|path| {
        path.is_file()
            && path
                .file_name()
                .is_some_and(|name| name == "gpg" || name == "gpg2")
    })
}

/// Whether a signed commit starts only the user's installed signing program.
pub(super) fn trusted(
    effective: &GitConfig,
    repository: &GitConfig,
    home: &Path,
    cwd: &Path,
    execution_environment: Option<&GuardExecutionEnvironmentV1>,
) -> bool {
    if repository
        .keys()
        .any(|key| key.to_ascii_lowercase().starts_with("gpg."))
    {
        return false;
    }
    let setting = |key: &str| values(effective, key);
    // Every format any scope names could be the one Git reads last.
    let formats = setting("gpg.format");
    let formats: Vec<&str> = if formats.is_empty() {
        vec!["openpgp"]
    } else {
        formats.iter().map(|value| value.trim()).collect()
    };
    formats.iter().all(|format| {
        // Git matches the format name exactly.
        let (default, legacy) = match *format {
            "openpgp" => ("gpg", setting("gpg.program")),
            "x509" => ("gpgsm", &[][..]),
            // With no signing key, SSH signing runs this command to pick one.
            "ssh" if setting("gpg.ssh.defaultkeycommand").is_empty() => ("ssh-keygen", &[][..]),
            _ => return false,
        };
        let configured: Vec<&String> = setting(&format!("gpg.{format}.program"))
            .iter()
            .chain(legacy)
            .collect();
        let programs: Vec<&str> = if configured.is_empty() {
            vec![default]
        } else {
            configured.into_iter().map(String::as_str).collect()
        };
        programs.into_iter().all(|program| {
            // Git expands a leading `~` in this path; the proof does not.
            !program.is_empty()
                && !program.starts_with('~')
                && super::super::git_config::trusted_command(
                    program,
                    home,
                    cwd,
                    execution_environment,
                )
                .is_some()
        })
    })
}

fn values<'a>(config: &'a GitConfig, key: &str) -> &'a [String] {
    config.get(key).map(Vec::as_slice).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::trusted;
    use std::path::Path;

    fn config(pairs: &[(&str, &str)]) -> super::GitConfig {
        let mut config = super::GitConfig::new();
        for (key, value) in pairs {
            config
                .entry((*key).to_owned())
                .or_default()
                .push((*value).to_owned());
        }
        config
    }

    #[test]
    fn repository_signing_settings_and_key_commands_are_refused() {
        let (home, cwd) = (
            Path::new("/nonexistent/home"),
            Path::new("/nonexistent/cwd"),
        );
        for (effective, repository) in [
            (
                config(&[("gpg.program", "/usr/bin/true")]),
                config(&[("gpg.program", "/usr/bin/true")]),
            ),
            (
                config(&[("gpg.format", "ssh")]),
                config(&[("gpg.format", "ssh")]),
            ),
            (
                config(&[
                    ("gpg.format", "ssh"),
                    ("gpg.ssh.defaultkeycommand", "ssh-add -L"),
                ]),
                config(&[]),
            ),
            (config(&[("gpg.format", "pkcs7")]), config(&[])),
            (config(&[("gpg.program", "~/bin/gpg")]), config(&[])),
            (config(&[("gpg.openpgp.program", "")]), config(&[])),
        ] {
            assert!(
                !trusted(&effective, &repository, home, cwd, None),
                "{effective:?} {repository:?}"
            );
        }
    }
}

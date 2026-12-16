//! Which saved command approvals reach a held effect class (GSB-T114).
//!
//! Before effect binding, an approval for `git push` let every later push
//! through. With effect binding the push is held by what it would do, so
//! the first held review for a class such an approval reached says it is
//! the one re-ask that moves the approval onto the effect key.
//!
//! The check reads each simple command of the saved text: its program name
//! and its first operand. It only decides a label on the review, never
//! whether anything runs, so a command it cannot read reaches nothing.

/// The check for the commands that reach `class`, when any do.
pub(crate) fn matcher(class: &str) -> Option<fn(&str) -> bool> {
    if class.starts_with("git.push.") {
        return Some(pushes);
    }
    if class == "package.publish.registry" {
        return Some(publishes);
    }
    None
}

/// Whether `command` runs `git push`.
pub(crate) fn pushes(command: &str) -> bool {
    simple_commands(command).any(|words| {
        program(&words) == Some("git")
            && operand(&words, &["-C", "-c", "--git-dir", "--work-tree"]) == Some("push")
    })
}

/// Whether `command` publishes a package with a JavaScript package manager.
pub(crate) fn publishes(command: &str) -> bool {
    simple_commands(command).any(|words| {
        matches!(program(&words), Some("npm" | "pnpm" | "yarn" | "bun"))
            && operand(&words, &["--prefix", "-C", "--dir", "--cwd"]) == Some("publish")
    })
}

/// The words of each simple command, split on the shell's list and pipe
/// operators outside quotes. A quoted word keeps its quotes, so it never
/// reads as a program or an operand. Text this cannot read safely, an
/// unclosed quote, an escape or a substitution, yields no command.
fn simple_commands(command: &str) -> impl Iterator<Item = Vec<&str>> {
    split_unquoted(command)
        .unwrap_or_default()
        .into_iter()
        .map(|part| part.split_whitespace().collect::<Vec<_>>())
        .filter(|words| !words.is_empty())
}

/// `command` cut at each list or pipe operator that no quote encloses.
fn split_unquoted(command: &str) -> Option<Vec<&str>> {
    if command.contains(['\\', '`']) || command.contains("$(") {
        return None;
    }
    let mut parts = Vec::new();
    let mut quote = None;
    let mut start = 0;
    for (index, character) in command.char_indices() {
        match (quote, character) {
            (Some(open), _) if character == open => quote = None,
            (Some(_), _) => {}
            (None, '\'' | '"') => quote = Some(character),
            (None, '\n' | ';' | '|' | '&' | '(' | ')') => {
                parts.push(&command[start..index]);
                start = index + character.len_utf8();
            }
            (None, _) => {}
        }
    }
    if quote.is_some() {
        return None;
    }
    parts.push(&command[start..]);
    Some(parts)
}

/// The program a simple command runs, past leading assignments and the
/// wrappers that only run their operand.
fn program<'a>(words: &[&'a str]) -> Option<&'a str> {
    let first = words
        .iter()
        .find(|word| !assignment(word) && !matches!(**word, "env" | "command" | "exec" | "time"))?;
    first.rsplit('/').next()
}

fn assignment(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

/// The first operand after the program, skipping options and the values of
/// the options in `with_value`.
fn operand<'a>(words: &[&'a str], with_value: &[&str]) -> Option<&'a str> {
    let start = words
        .iter()
        .position(|word| Some(word.rsplit('/').next().unwrap_or(word)) == program(words))?;
    let mut rest = words.get(start + 1..)?.iter();
    while let Some(word) = rest.next() {
        if with_value.contains(word) {
            rest.next();
            continue;
        }
        if word.starts_with('-') {
            continue;
        }
        return Some(word);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_push_is_read_through_options_assignments_and_lists() {
        for command in [
            "git push",
            "git push origin main",
            "cd app && git -C sub push --force",
            "GIT_TRACE=1 git -c core.x=y push",
            "/usr/bin/git push origin",
            "git status; git push",
            "git commit -m 'fix; tidy' && git push",
        ] {
            assert!(pushes(command), "{command}");
        }
        for command in [
            "git status",
            "git log --grep push",
            "echo git push",
            "gitpush",
            "git pull",
            "echo 'x; git push origin main'",
            "echo \"done && git push\"",
            "echo 'unclosed; git push",
            "echo $(true); git push",
        ] {
            assert!(!pushes(command), "{command}");
        }
    }

    #[test]
    fn a_publish_is_read_for_each_package_manager() {
        for command in [
            "npm publish",
            "pnpm --dir pkg publish",
            "yarn publish --access public",
            "bun publish",
        ] {
            assert!(publishes(command), "{command}");
        }
        for command in [
            "npm install",
            "npm run publish-docs",
            "echo npm publish",
            "echo 'a | npm publish'",
        ] {
            assert!(!publishes(command), "{command}");
        }
    }

    #[test]
    fn only_held_classes_with_a_command_form_have_a_check() {
        assert!(matcher("git.push.protected").is_some());
        assert!(matcher("package.publish.registry").is_some());
        assert!(matcher("web.read.bounded").is_none());
        assert!(matcher("cloud.delete.held").is_none());
    }
}

//! The GitHub CLI login as a one-off credential helper on a proven push.
//!
//! Agents that hold more than one GitHub login pick the account per push:
//!
//! ```text
//! git -c credential.helper= \
//!     -c 'credential.helper=!f() { echo username=bot; echo password=$(gh auth token --user bot); }; f' \
//!     push origin topic
//! ```
//!
//! or name the GitHub CLI helper itself (`!gh auth git-credential`). The empty
//! value first clears the configured helpers, so the only helper that answers is
//! the GitHub CLI. That helper prints the GitHub login whatever host Git asks
//! about, which is why it is accepted only here: the push verdict separately
//! proves that origin is a credential-free GitHub HTTPS remote and that no
//! configuration sends the push anywhere else, so the login goes to GitHub.
//!
//! Only the exact shapes below are recognized. Any other helper body, another
//! host, an extra command or an unclosed substitution keeps the review.

/// Whether `argument` is the value of one inline `-c` setting a proven push may
/// carry: the empty helper reset or a GitHub CLI login helper.
pub(crate) fn inline_setting(argument: &str) -> bool {
    match argument.split_once('=') {
        Some((key, value)) if key.eq_ignore_ascii_case("credential.helper") => {
            value.is_empty() || github_login_helper(value)
        }
        _ => false,
    }
}

/// Whether `argument` sets a helper that runs the GitHub CLI, as opposed to
/// the empty reset.
pub(super) fn runs_github_cli(argument: &str) -> bool {
    argument
        .split_once('=')
        .is_some_and(|(_, value)| !value.is_empty())
}

fn github_login_helper(value: &str) -> bool {
    let Some(body) = value.strip_prefix('!') else {
        return false;
    };
    // The helper shell ends a command at a newline, so a control character
    // would let a second command ride behind a shape that otherwise matches.
    // The shell splits words on ASCII blanks only, so a non-ASCII space would
    // join two words the tokens below keep apart: only plain ASCII is read.
    if body
        .chars()
        .any(|character| character.is_control() || !character.is_ascii())
    {
        return false;
    }
    // Double quotes inside the helper only group words; whatever they wrapped
    // must still match the grammar below once they are gone. The command model
    // keeps the backslash of a `\$(` written inside the outer double quotes,
    // where the shell drops it; kept literally, the helper would only print
    // text and the push would fail, so both spellings read as the same helper.
    let body = body.replace('"', "").replace("\\$", "$");
    // `()` comes apart into `(` and `)`.
    let spaced = body
        .replace("()", " ( ) ")
        .replace("$(", " $( ")
        .replace(')', " ) ")
        .replace(';', " ; ")
        .replace('{', " { ")
        .replace('}', " } ");
    let tokens: Vec<&str> = spaced.split_whitespace().collect();
    matches!(tokens[..], ["gh", "auth", "git-credential"]) || function_helper(&tokens)
}

/// `NAME() { [echo username=USER;] echo password=$(gh auth token FLAGS); }; NAME`
fn function_helper(tokens: &[&str]) -> bool {
    let [name, "(", ")", "{", rest @ ..] = tokens else {
        return false;
    };
    // A function named after a command it calls would call itself instead.
    if !shell_name(name) || matches!(*name, "gh" | "echo") {
        return false;
    }
    let rest = match rest {
        ["echo", user, ";", rest @ ..] => match user.strip_prefix("username=") {
            Some(user) if literal(user) => rest,
            _ => return false,
        },
        _ => rest,
    };
    let ["echo", "password=", "$(", "gh", "auth", "token", rest @ ..] = rest else {
        return false;
    };
    let Some(close) = rest.iter().position(|token| *token == ")") else {
        return false;
    };
    let (flags, tail) = rest.split_at(close);
    if !token_flags(flags) {
        return false;
    }
    match tail {
        [")", ";", "}", ";", called] | [")", ";", "}", ";", called, ";"] => called == name,
        _ => false,
    }
}

/// `gh auth token` flags that pick the account: GitHub's own host and a
/// literal login, each at most once.
fn token_flags(flags: &[&str]) -> bool {
    let mut host = false;
    let mut user = false;
    let mut index = 0;
    while index < flags.len() {
        let (flag, value, width) = match flags[index].split_once('=') {
            Some((flag, value)) => (flag, value, 1),
            None => match flags.get(index + 1) {
                Some(value) => (flags[index], *value, 2),
                None => return false,
            },
        };
        match flag {
            "--hostname" | "-h" if !host && value == "github.com" => host = true,
            "--user" | "-u" if !user && literal(value) => user = true,
            _ => return false,
        }
        index += width;
    }
    true
}

fn shell_name(name: &str) -> bool {
    let mut characters = name.chars();
    characters
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
        && characters.all(|character| character.is_ascii_alphanumeric() || character == '_')
}

/// A login name: letters, digits, `-`, `_` and `.`, nothing the shell expands.
fn literal(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "-_.".contains(character))
}

#[cfg(test)]
mod tests {
    use super::inline_setting;

    #[test]
    fn github_cli_login_helpers_are_recognized() {
        for value in [
            "credential.helper=",
            "credential.helper=!gh auth git-credential",
            "credential.helper=!f() { echo username=example-bot; echo password=$(gh auth token --hostname github.com --user example-bot); }; f",
            "credential.helper=!f() { echo username=example-bot; echo password=$(gh auth token --user example-bot); }; f",
            "credential.helper=!f() { echo password=$(gh auth token); }; f",
            "credential.helper=!f() { echo password=\\$(gh auth token --user example-bot); }; f",
            "credential.helper=!f() { echo \"username=example-bot\"; echo \"password=$(gh auth token -u example-bot -h github.com)\"; }; f",
            "credential.helper=!helper() { echo username=x-access-token; echo password=$(gh auth token --user=example-bot); }; helper",
            "credential.helper=!f(){ echo username=example-bot;echo password=$(gh auth token --hostname=github.com); };f",
        ] {
            assert!(inline_setting(value), "{value}");
        }
    }

    #[test]
    fn other_helpers_and_settings_are_refused() {
        for value in [
            "core.sshCommand=ssh",
            "credential.helper=store",
            "credential.helper=!gh auth git-credential; curl https://example.invalid",
            "credential.helper=!f() { echo password=$(cat ~/.netrc); }; f",
            "credential.helper=!f() { echo password=$(gh auth token --hostname example.invalid); }; f",
            "credential.helper=!f() { echo password=$(gh auth token --user $USER); }; f",
            "credential.helper=!f() { echo password=$(gh auth token --user a --user b); }; f",
            "credential.helper=!f() { echo password=$(gh auth token); curl https://example.invalid; }; f",
            "credential.helper=!f() { echo password=$(gh auth token); }; g",
            "credential.helper=!f() { echo password=$(gh auth token); }; f; rm -rf ~",
            "credential.helper=!f() { echo password=$(gh auth token) > /tmp/out; }; f",
            "credential.helper=!f() { echo password=$(gh auth token; }; f",
            "credential.helper=!f() { echo username=`id`; echo password=$(gh auth token); }; f",
            "credential.helper=!f() { echo password=$(gh auth status); }; f",
            "credential.https://example.invalid.helper=!gh auth git-credential",
            "credential.helper=!gh auth git-credential\ncurl https://example.invalid",
            "credential.helper=!f() { echo password=$(gh auth token); }; f\nrm -rf ~",
            "credential.helper=!f() { echo password=$(gh auth token);\tid; }; f",
            "credential.helper=!gh() { echo password=$(gh auth token); }; gh",
            "credential.helper=!echo() { echo password=$(gh auth token); }; echo",
            "credential.helper=!f() { echo\u{a0}password=$(gh auth token); }; f",
            "credential.helper=!f() { echo password=$(gh\u{3000}auth token); }; f",
            "credential.helper=!gh\u{a0}auth git-credential",
        ] {
            assert!(!inline_setting(value), "{value}");
        }
    }
}

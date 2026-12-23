//! `GH_TOKEN=$(gh auth token) gh pr view 12`: a login the GitHub CLI already
//! holds, handed to the programs beside it.
//!
//! An assignment in front of a command, or an `export`, puts a value in the
//! environment of what runs next, where most names choose a host, a
//! repository or code to load. The two GitHub login names choose only which
//! stored account signs the request, and `gh auth token` prints nothing but
//! one of those logins. The programs that follow act on the target their own
//! words name, so the command is one a person can read and answer, and its
//! floor stays the review the token read and those programs reach.

use super::super::is_assignment;

const LOGIN_NAMES: &[&str] = &["GH_TOKEN", "GITHUB_TOKEN"];

/// Stands in for a stored login. The output of any other command kept under
/// these names is `OUTPUT`, which `keeps_substituted_output` refuses.
pub(super) const STORED: &str = "guard_stored_login";

/// Whether an assignment, read with its substitution replaced, holds a login
/// `keeps_the_forge_login` recognized and nothing else.
pub(in super::super) fn holds_a_stored_login(name: &str, value: &str) -> bool {
    LOGIN_NAMES.contains(&name) && value.trim_matches('"') == STORED
}

/// Whether `word` opens a login assignment that puts the output of `inner`
/// in the environment, and `inner` is `gh auth token` for a stored account.
pub(super) fn keeps_the_forge_login(
    words: &[String],
    quoted: &[bool],
    word: &str,
    inner: &str,
) -> bool {
    let Some((name, value)) = word.split_once('=') else {
        return false;
    };
    LOGIN_NAMES.contains(&name)
        && value.is_empty()
        && words.iter().zip(quoted).all(|(word, quoted)| {
            is_assignment(word)
                || !quoted && matches!(word.as_str(), "do" | "then" | "else" | "elif" | "export")
        })
        && prints_a_stored_login(inner)
}

fn prints_a_stored_login(inner: &str) -> bool {
    let words: Vec<&str> = inner
        .split_whitespace()
        .filter(|word| !matches!(*word, "2>/dev/null" | "2>&1"))
        .collect();
    // `gh auth status --show-token` prints the same logins among other
    // lines, for every host unless it names one.
    let (options, status) = match words.as_slice() {
        ["gh", "auth", "token", options @ ..] => (options, false),
        ["gh", "auth", "status", options @ ..] => (options, true),
        _ => return false,
    };
    let (mut account, mut host) = (false, false);
    let mut rest = options.iter();
    while let Some(option) = rest.next() {
        if status && matches!(*option, "-t" | "--show-token" | "-a" | "--active") {
            continue;
        }
        let (name, value) = match option.split_once('=') {
            Some((name, value)) if name.starts_with("--") => (name, Some(value)),
            _ => (*option, rest.next().copied()),
        };
        let Some(value) = value else {
            return false;
        };
        let (seen, known) = match name {
            "-u" | "--user" if !status => (&mut account, account_name(value)),
            // Any other host has a login of its own, which `GH_TOKEN` would
            // then send to github.com.
            "-h" | "--hostname" => (&mut host, value.trim_matches('"') == "github.com"),
            _ => return false,
        };
        if std::mem::replace(seen, true) || !known {
            return false;
        }
    }
    !status || host
}

fn account_name(account: &str) -> bool {
    let account = account.trim_matches('"');
    let name = account.strip_prefix('$').unwrap_or(account);
    !name.is_empty()
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

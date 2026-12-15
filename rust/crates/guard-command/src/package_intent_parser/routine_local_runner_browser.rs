//! Browser test runners as routine local runners.
//!
//! `npx playwright test`, `npx cypress run` and `npx wdio run wdio.conf.ts`
//! start a browser against the project's own app. The same executables also
//! download things: `playwright install` fetches browser builds, `cypress
//! install` fetches the Cypress binary, and `wdio config` installs packages.
//! So a browser runner counts as routine only for its run subcommand, and
//! only while every address named on the command line is loopback. Any
//! other subcommand, or a public `--baseUrl`, leaves the package review in
//! place. `--browser` must name a browser, not a path: Cypress starts any
//! executable that option points at. Vitest's browser mode needs nothing
//! here: `vitest --browser` is the `vitest` runner already on the list.
//!
//! The addresses a runner's own config file names are not read here. The
//! config is the project's checked-in file, so it is the project's choice,
//! the same way a test suite's own network calls are.

/// The run subcommand for each browser runner.
const RUN_SUBCOMMANDS: [(&str, &str); 3] =
    [("playwright", "test"), ("cypress", "run"), ("wdio", "run")];

/// Whether a browser runner's words name its run subcommand, a browser by
/// name, and only loopback addresses. A runner that is not a browser runner
/// passes.
pub(super) fn browser_runner_arguments(package_name: &str, tokens: &[String]) -> bool {
    let Some((_, subcommand)) = RUN_SUBCOMMANDS
        .iter()
        .find(|(name, _)| *name == package_name)
    else {
        return true;
    };
    let Some(position) = tokens
        .iter()
        .skip(1)
        .position(|token| token == package_name)
    else {
        return false;
    };
    let rest = &tokens[position + 2..];
    rest.first().is_some_and(|word| word == subcommand)
        && rest.iter().all(|word| loopback_only(word))
        && browser_names(rest)
}

/// Whether every `--browser` or `-b` value is a plain browser name.
fn browser_names(words: &[String]) -> bool {
    let mut value_next = false;
    for word in words {
        let value = if value_next {
            value_next = false;
            Some(word.as_str())
        } else if word == "--browser" || word == "-b" {
            value_next = true;
            None
        } else {
            word.strip_prefix("--browser=")
                .or_else(|| word.strip_prefix("-b="))
        };
        if value.is_some_and(|name| !plain_browser_name(name)) {
            return false;
        }
    }
    !value_next
}

/// `chromium`, `chrome:beta`, `msedge-dev`, `all`: never a path.
fn plain_browser_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b':' | b'_'))
}

/// Whether every address in one word is loopback. A word with no `://`
/// names no address.
fn loopback_only(word: &str) -> bool {
    let mut remaining = word;
    while let Some(at) = remaining.find("://") {
        let after = &remaining[at + 3..];
        let end = after
            .find(|c: char| matches!(c, '/' | '?' | '#' | ',' | ' ' | '"' | '\''))
            .unwrap_or(after.len());
        if !loopback_authority(&after[..end]) {
            return false;
        }
        remaining = &after[end..];
    }
    true
}

/// `localhost`, `127.0.0.1` or `[::1]`, with an optional port and no user.
fn loopback_authority(authority: &str) -> bool {
    let (host, port) = match authority.strip_prefix('[') {
        Some(rest) => match rest.split_once(']') {
            Some((host, after)) => (host, after.strip_prefix(':').or(Some(after))),
            None => return false,
        },
        None => match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        },
    };
    let port_ok = match port {
        None => true,
        Some("") => !authority.ends_with(':'),
        Some(port) => port.len() <= 5 && port.bytes().all(|b| b.is_ascii_digit()),
    };
    port_ok
        && (host.eq_ignore_ascii_case("localhost")
            || host == "127.0.0.1"
            || (authority.starts_with('[') && host == "::1"))
}

#[cfg(test)]
#[path = "routine_local_runner_browser_tests.rs"]
mod tests;

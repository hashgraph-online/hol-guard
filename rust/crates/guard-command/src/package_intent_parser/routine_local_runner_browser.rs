//! Browser test runners as routine local runners.
//!
//! `npx playwright test`, `npx cypress run` and `npx wdio run wdio.conf.ts`
//! start a browser against the project's own app. The same executables also
//! download things: `playwright install` fetches browser builds, `cypress
//! install` fetches the Cypress binary, and `wdio config` installs packages.
//! So a browser runner counts as routine only for its run subcommand, and
//! only while every address named on the command line is loopback. Any
//! other subcommand, a public `--baseUrl`, or a `--hostname` that is not
//! loopback leaves the package review in place. `--browser` must name a
//! browser, not a path: Cypress starts any executable that option points at.
//! Vitest's browser mode needs nothing here: `vitest --browser` is the
//! `vitest` runner already on the list.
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
        && option_values_hold(rest)
}

/// Checks one option value.
type ValueCheck = fn(&str) -> bool;

/// Options whose value is checked: a browser must be named, not a path, and
/// a host must be loopback.
const VALUE_OPTIONS: [(&str, char, ValueCheck); 2] = [
    ("--browser", 'b', plain_browser_name),
    ("--hostname", 'h', loopback_host),
];

/// Whether every checked option value holds, in the separate (`-b chrome`),
/// equals (`--browser=chrome`) and attached (`-bchrome`, `-qbchrome`) forms.
/// A short-option cluster is read the way the runners' option parsers read
/// it: the first checked letter takes the rest of the word as its value.
fn option_values_hold(words: &[String]) -> bool {
    let mut pending: Option<ValueCheck> = None;
    for word in words {
        if let Some(check) = pending.take() {
            if !check(word) {
                return false;
            }
            continue;
        }
        let Some((value, check)) = option_value(word) else {
            continue;
        };
        match value {
            Some(value) if !check(value) => return false,
            Some(_) => {}
            None => pending = Some(check),
        }
    }
    pending.is_none()
}

/// The checked option one word sets, with its attached value when the word
/// carries one.
fn option_value(word: &str) -> Option<(Option<&str>, ValueCheck)> {
    for (long, _, check) in VALUE_OPTIONS {
        if word == long {
            return Some((None, check));
        }
        if let Some(value) = word.strip_prefix(long).and_then(|v| v.strip_prefix('=')) {
            return Some((Some(value), check));
        }
    }
    let cluster = word.strip_prefix('-').filter(|c| !c.starts_with('-'))?;
    let (index, check) = cluster.char_indices().find_map(|(index, letter)| {
        VALUE_OPTIONS
            .iter()
            .find(|(_, short, _)| *short == letter)
            .map(|(_, _, check)| (index, *check))
    })?;
    let attached = &cluster[index + 1..];
    let attached = attached.strip_prefix('=').unwrap_or(attached);
    Some(((!attached.is_empty()).then_some(attached), check))
}

/// `chromium`, `chrome:beta`, `msedge-dev`, `all`: never a path. A drive
/// prefix such as `C:` reads as a path on Windows, so it is refused.
fn plain_browser_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !name.is_empty()
        && name.len() <= 32
        && !(bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b':' | b'_'))
}

/// Whether every address in one word is loopback. A word with no `://`
/// names no address. The authority runs to the next `/`, `?` or `#`, and any
/// character a loopback authority cannot hold (a quote, a comma, `@` for a
/// user) refuses the word rather than ending the authority early.
fn loopback_only(word: &str) -> bool {
    let mut remaining = word;
    while let Some(at) = remaining.find("://") {
        let after = &remaining[at + 3..];
        let end = after.find(['/', '?', '#']).unwrap_or(after.len());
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

/// A host option's value: `localhost`, `127.0.0.1`, `::1` or `[::1]`.
fn loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost") || matches!(host, "127.0.0.1" | "::1" | "[::1]")
}

#[cfg(test)]
#[path = "routine_local_runner_browser_tests.rs"]
mod tests;

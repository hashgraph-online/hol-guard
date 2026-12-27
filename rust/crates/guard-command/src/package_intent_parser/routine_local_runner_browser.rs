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
//! Options that send results to a hosted service (Cypress recording, a
//! WebdriverIO cloud grid) and words the address check cannot read as
//! written (control characters, percent escapes, JSON values) also keep it.
//! `playwright screenshot` and `playwright pdf` of one loopback page count as
//! well, with the short option list in `pretool/local_page_picture.rs`.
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
    if package_name == "playwright"
        && crate::pretool::local_page_picture::local_picture_file(rest, "").is_some()
    {
        return true;
    }
    rest.first().is_some_and(|word| word == subcommand)
        && rest.iter().all(|word| loopback_only(word))
        && option_values_hold(rest)
        && rest.iter().all(|word| !opaque_word(word))
        && !names_remote_option(package_name, rest)
}

/// Options that send a run's results to a hosted service or run the browser
/// on a remote grid, per runner: Cypress's recording to its cloud, and
/// WebdriverIO's cloud-grid credentials. Each runner's own short letters only.
const REMOTE_OPTIONS: [(&str, &[&str], &[char]); 2] = [
    (
        "cypress",
        &[
            "--record",
            "--key",
            "--parallel",
            "--group",
            "--ci-build-id",
            "--tag",
            "--auto-cancel-after-failures",
        ],
        &['k'],
    ),
    ("wdio", &["--user", "--key"], &['u', 'k']),
];

/// Whether a runner's words name an option that talks to a hosted service.
fn names_remote_option(package_name: &str, words: &[String]) -> bool {
    let Some((_, long, short)) = REMOTE_OPTIONS
        .iter()
        .find(|(name, _, _)| *name == package_name)
    else {
        return false;
    };
    words.iter().any(|word| {
        let name = word.split_once('=').map_or(word.as_str(), |(name, _)| name);
        long.contains(&name)
            || word
                .strip_prefix('-')
                .filter(|cluster| !cluster.starts_with('-'))
                .is_some_and(|cluster| cluster.chars().any(|letter| short.contains(&letter)))
    })
}

/// A word whose addresses the address check cannot read as written: a
/// control character (URL parsers drop tabs and newlines inside a URL), a
/// percent escape, a JSON object or array, or a backslash or double quote
/// (Cypress parses `--config` and `--env` values as JSON, so a `\u003a`
/// escape inside a JSON string can spell an address). Such a word keeps the
/// review rather than being decoded here.
fn opaque_word(word: &str) -> bool {
    let value = word.split_once('=').map_or(word, |(_, value)| value);
    word.chars().any(char::is_control)
        || word.contains(['{', '%', '\\', '"'])
        || value.starts_with('[') && !value.starts_with("[::1]")
        || word.starts_with('[') && !word.starts_with("[::1]")
}

/// Whether a runner name is one of the browser runners.
pub(super) fn is_browser_runner(package_name: &str) -> bool {
    RUN_SUBCOMMANDS
        .iter()
        .any(|(name, _)| *name == package_name)
}

/// Checks one option value.
type ValueCheck = fn(&str) -> bool;

/// Options whose value is checked: a browser must be named, not a path, and
/// a host must be loopback. Playwright's `--ui-host` has no short letter.
const VALUE_OPTIONS: [(&str, char, ValueCheck); 3] = [
    ("--browser", 'b', plain_browser_name),
    ("--hostname", 'h', loopback_host),
    ("--ui-host", '\0', loopback_host),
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
/// prefix such as `C:` reads as a path on Windows, so it is refused, and so is
/// an option word, which would leave the option after it unchecked.
fn plain_browser_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    let drive_prefix = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    if name.is_empty() || name.starts_with('-') || name.len() > 32 || drive_prefix {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b':' | b'_'))
}

/// Whether every address in one word is loopback. An address starts after `://`, or after a
/// web scheme and its colon with any slashes left out (`https:example.test`), since the
/// runners' URL parsers read both as the same site. The authority runs to the next `/`, `\\`,
/// `?` or `#`, and any character a loopback authority cannot hold (a quote, a comma, `@` for
/// a user) refuses the word rather than ending the authority early.
fn loopback_only(word: &str) -> bool {
    address_starts(word).all(|start| {
        let after = &word[start..];
        let end = after.find(['/', '\\', '?', '#']).unwrap_or(after.len());
        loopback_authority(&after[..end])
    })
}

/// Byte offsets in `word` where an address authority starts.
fn address_starts(word: &str) -> impl Iterator<Item = usize> + '_ {
    word.match_indices(':').filter_map(move |(colon, _)| {
        let scheme_start = word[..colon]
            .char_indices()
            .rev()
            .find(|(_, c)| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-')))
            .map_or(0, |(at, c)| at + c.len_utf8());
        let scheme = word[scheme_start..colon].to_ascii_lowercase();
        let rest = &word[colon + 1..];
        let slashes = rest.len() - rest.trim_start_matches(['/', '\\']).len();
        let web = matches!(scheme.as_str(), "http" | "https" | "ws" | "wss");
        (web || rest.starts_with("//")).then_some(colon + 1 + slashes)
    })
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

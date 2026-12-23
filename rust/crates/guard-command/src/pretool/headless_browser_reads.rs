//! A headless browser that prints one local page and exits.
//!
//! `chromium --headless=new --user-data-dir=/tmp/run --dump-dom
//! http://127.0.0.1:3000` starts a browser with no window, loads the page a
//! developer is serving on this machine, prints its DOM to standard output and
//! exits. It is how a session checks what a dev server renders. An unknown
//! executable is otherwise held for review, so this screen proves the one
//! launch shape that carries no browser risk.
//!
//! The browser risk is in the profile and the control channel, and the screen
//! closes both:
//!
//! - The profile has to be a named directory under `/tmp`. A browser's own
//!   profile, which holds the user's signed-in sessions, saved passwords and
//!   cookies, never lives there, so the page loads with no session. The
//!   shared temporary directory is writable by everyone, so the name is also
//!   read on disk: every part of it that already exists has to be a real
//!   directory, not a link, owned by this user and writable by no one else.
//!   A missing part is created by the browser itself, and the caller admits
//!   the line only when no other step of it could create one first.
//! - Every word has to be on a short list. A remote debugging port or pipe,
//!   `--profile-directory`, an extension, a proxy, `--no-sandbox` or any
//!   other switch refuses the whole line. Chromium also reads a switch spelled
//!   with one dash, and an unrecognised word is refused for the same reason.
//!
//! The target has to be one loopback `http` or `https` address, with an
//! optional port and a plain path. A word with `@` or `\` in it is refused, so
//! an address cannot smuggle another host in as user information.
//!
//! A page in a file is the other local target: `file:///path/page.html`,
//! which a session uses to check a static page it just edited. The page
//! has to be an `.html` or `.htm` file that already exists and that a shell
//! read of the same path would already be allowed to print, so the dump
//! shows nothing a `cat` of the file would not. Its path is spelled in plain
//! characters, with no `%`, `?` or `#` that the browser would decode or cut,
//! and no `.` or `..` component. A file page needs no named profile: a
//! headless Chromium given no `--user-data-dir` starts on a new scoped
//! temporary directory, never the user's profile, and a file page cannot
//! read another file without `--allow-file-access-from-files`, which is not
//! on the list. A loopback address still needs the named profile.
//!
//! The page itself must be inert, because a script or a refresh can move the
//! top-level page to another `file://` path, such as a protected file, before
//! the DOM is printed. A page up to 1 MiB with no script, no event handler
//! attribute, no `javascript:` URL, no `http-equiv`, no frame, object or
//! embed, and no NUL, escape or byte-order-mark bytes that would make the
//! browser decode it differently from this byte scan is admitted; any other
//! page keeps the review.
//!
//! The browser must print rather than write: `--dump-dom` is required, and
//! `--screenshot` and `--print-to-pdf`, which write a file, are not admitted.
//! A Chromium switch takes its value after `=` only; a value in the next word
//! would be read as another address, so the value-taking switches are read in
//! that one spelling.

/// The Chromium-family executables this screen reads.
pub(super) const BROWSERS: &[&str] = &[
    "chromium",
    "chromium-browser",
    "google-chrome",
    "google-chrome-stable",
    "chrome",
    "microsoft-edge",
    "microsoft-edge-stable",
];

/// Switches that change nothing about the profile, the network or the files
/// the browser writes.
pub(super) const INERT_SWITCHES: &[&str] = &[
    "--disable-gpu",
    "--no-first-run",
    "--no-default-browser-check",
    "--hide-scrollbars",
    "--mute-audio",
];

/// A headless `--dump-dom` of one loopback page on a temporary profile.
#[cfg(test)]
pub(super) fn safe_headless_browser_read(basename: &str, arguments: &[String]) -> bool {
    headless_dump(basename, arguments, |_| false)
}

/// A headless `--dump-dom` of one loopback page on a temporary profile, or
/// of one readable `.html` file, with or without one.
pub(super) fn safe_headless_browser_page_read(
    basename: &str,
    arguments: &[String],
    context: super::PathContext<'_>,
) -> bool {
    headless_dump(basename, arguments, |path| file_page(path, context))
}

/// Whether no other step of the line can create or link a file first.
pub(super) fn no_peer_creates_page(
    model: &crate::CanonicalCommandV1,
    segment: &crate::CommandSegmentV1,
) -> bool {
    model
        .segments
        .iter()
        .filter(|other| other.span != segment.span)
        .all(|other| {
            super::search::grep::creates_nothing(other)
                || profileless_file_dump(other)
                || (names_no_profile(segment)
                    && super::headless_browser_peers::plain_directory_make(other))
        })
}

/// Whether the dump names no profile directory, so a directory another step
/// makes cannot become the profile it runs on.
fn names_no_profile(segment: &crate::CommandSegmentV1) -> bool {
    !segment
        .arguments
        .iter()
        .any(|argument| argument.starts_with("--user-data-dir"))
}

/// Another step of the line that is itself a headless dump of one file page
/// on no named profile. It writes only the scoped temporary profile the
/// browser makes for itself, so it cannot create or link the page a dump
/// beside it reads. `for f in index about; do chromium ... file://$PWD/$f.html;
/// done` unrolls to two such steps.
fn profileless_file_dump(segment: &crate::CommandSegmentV1) -> bool {
    let Some(basename) = segment
        .executable
        .as_deref()
        .and_then(|executable| executable.rsplit('/').next())
    else {
        return false;
    };
    segment.wrapper_chain.is_empty()
        && !segment.path_overridden
        && quiet_redirects_only(&segment.text)
        && names_no_profile(segment)
        && headless_dump(
            basename,
            &without_quiet_redirects(&segment.arguments),
            |_| true,
        )
}

/// The arguments with the `2>&1` the parser keeps as a word dropped, after
/// [`quiet_redirects_only`] has read every redirect of the step.
fn without_quiet_redirects(arguments: &[String]) -> Vec<String> {
    arguments
        .iter()
        .filter(|argument| !QUIET_REDIRECTS.contains(&argument.as_str()))
        .cloned()
        .collect()
}

/// Whether every redirect in a step only discards or merges its output:
/// `2>/dev/null`, `>/dev/null` or `2>&1`, each written as one word. A dump
/// that hides the browser's startup noise creates no file, so it stays a
/// peer that cannot plant the page beside it. Any other `<` or `>` word, a
/// redirect into a file or one split over two words, refuses.
/// The redirects that only discard or merge a step's output.
const QUIET_REDIRECTS: [&str; 3] = ["2>/dev/null", ">/dev/null", "2>&1"];

pub(super) fn quiet_redirects_only(text: &str) -> bool {
    text.split_whitespace()
        .all(|word| !word.contains(['<', '>']) || QUIET_REDIRECTS.contains(&word))
}

fn headless_dump(basename: &str, arguments: &[String], page: impl Fn(&str) -> bool) -> bool {
    if !BROWSERS.contains(&basename) {
        return false;
    }
    let mut headless = false;
    let mut dump_dom = false;
    let mut profiles = 0;
    let mut targets = 0;
    let mut file_pages = 0;
    for argument in arguments {
        let word = argument.as_str();
        let accepted = match word {
            "--headless" | "--headless=new" | "--headless=old" => {
                headless = true;
                true
            }
            "--dump-dom" => {
                dump_dom = true;
                true
            }
            _ if INERT_SWITCHES.contains(&word) => true,
            _ => {
                if let Some(directory) = word.strip_prefix("--user-data-dir=") {
                    profiles += 1;
                    temporary_profile(directory)
                } else if let Some(size) = word.strip_prefix("--window-size=") {
                    window_size(size)
                } else if let Some(value) = word
                    .strip_prefix("--virtual-time-budget=")
                    .or_else(|| word.strip_prefix("--timeout="))
                {
                    plain_number(value)
                } else if let Some(path) = word.strip_prefix("file://") {
                    targets += 1;
                    file_pages += 1;
                    page(path)
                } else {
                    targets += 1;
                    loopback_address(word)
                }
            }
        };
        if !accepted {
            return false;
        }
    }
    headless && dump_dom && targets == 1 && (profiles == 1 || (profiles == 0 && file_pages == 1))
}

std::thread_local! {
    /// The page an earlier heredoc on the same line writes with bytes
    /// already proven inert, and the directory its relative path is under;
    /// see `heredoc_page_dump`.
    static WRITTEN_PAGE: std::cell::RefCell<Option<(String, String)>> =
        const { std::cell::RefCell::new(None) };
}

/// Run `evaluate` with `cwd/target` standing for inert bytes a heredoc writes.
pub(super) fn with_written_page<T>(cwd: &str, target: &str, evaluate: impl FnOnce() -> T) -> T {
    let page = (cwd.trim_end_matches('/').to_owned(), target.to_owned());
    let previous = WRITTEN_PAGE.with(|slot| slot.replace(Some(page)));
    let result = evaluate();
    WRITTEN_PAGE.with(|slot| *slot.borrow_mut() = previous);
    result
}

/// Whether heredoc bytes pass the inert scan a page on disk passes.
pub(super) fn inert_written_markup(bytes: &[u8]) -> bool {
    bytes.len() as u64 <= INERT_PAGE_LIMIT && inert_markup(bytes)
}

/// The written page, read before the write lands. It has to be missing, so
/// a failed write leaves nothing to load; an existing page passes only on
/// its own bytes. Its directory has to be a real one below the session
/// directory, reached through no link.
fn written_page(path: &str) -> bool {
    WRITTEN_PAGE.with(|slot| {
        let slot = slot.borrow();
        let Some((cwd, target)) = slot.as_ref() else {
            return false;
        };
        path == format!("{cwd}/{target}")
            && std::fs::symlink_metadata(path)
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
            && real_page_directory(cwd, target)
    })
}

/// Whether a write to `cwd/target` lands where it names: the page's
/// directory is a real one below `cwd`, reached through no link, and the page
/// is missing or a regular file, not a link.
pub(super) fn unlinked_page_target(cwd: &str, target: &str) -> bool {
    let path = std::path::Path::new(cwd).join(target);
    let leaf = match std::fs::symlink_metadata(&path) {
        Ok(metadata) => metadata.file_type().is_file(),
        Err(error) => error.kind() == std::io::ErrorKind::NotFound,
    };
    leaf && real_page_directory(cwd, target)
}

/// The page's directory is a real directory below `cwd`, reached through no link.
fn real_page_directory(cwd: &str, target: &str) -> bool {
    let parent = std::path::Path::new(target)
        .parent()
        .unwrap_or(std::path::Path::new(""));
    std::fs::canonicalize(cwd).is_ok_and(|real_cwd| {
        std::fs::canonicalize(std::path::Path::new(cwd).join(parent))
            .is_ok_and(|real| real == real_cwd.join(parent) && real.is_dir())
    })
}

/// An existing `.html` page a shell read of the same absolute path may print.
fn file_page(path: &str, context: super::PathContext<'_>) -> bool {
    path.starts_with('/')
        && (path.ends_with(".html") || path.ends_with(".htm"))
        && path[1..]
            .split('/')
            .all(|component| !component.is_empty() && component != "." && component != "..")
        && path
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"/-._~".contains(&byte))
        && (written_page(path)
            || (super::read_paths::existing_regular_read_target(
                path,
                context.home_dir,
                context.cwd,
            ) && inert_page(std::path::Path::new(path))))
}

/// The largest page the inert scan reads.
const INERT_PAGE_LIMIT: u64 = 1 << 20;

/// Markup that runs code, navigates, or loads another document.
const ACTIVE_MARKUP: [&str; 8] = [
    "<script",
    "javascript:",
    "http-equiv",
    "srcdoc",
    "<iframe",
    "<frame",
    "<object",
    "<embed",
];

/// Whether the page holds no markup that could move the browser elsewhere.
fn inert_page(path: &std::path::Path) -> bool {
    use std::io::Read;
    let Ok(file) = std::fs::File::open(path) else {
        return false;
    };
    let mut bytes = Vec::new();
    if file
        .take(INERT_PAGE_LIMIT + 1)
        .read_to_end(&mut bytes)
        .is_err()
        || bytes.len() as u64 > INERT_PAGE_LIMIT
    {
        return false;
    }
    inert_markup(&bytes)
}

fn inert_markup(bytes: &[u8]) -> bool {
    if bytes.starts_with(&[0xfe, 0xff])
        || bytes.starts_with(&[0xff, 0xfe])
        || bytes.iter().any(|byte| matches!(byte, 0 | 0x1b))
    {
        return false;
    }
    let text = bytes.to_ascii_lowercase();
    let holds = |needle: &str| text.windows(needle.len()).any(|w| w == needle.as_bytes());
    !ACTIVE_MARKUP.iter().any(|needle| holds(needle)) && !event_handler(&text)
}

/// An `on...=` attribute: `on` after a space, quote or `/`, then letters and
/// an `=` after optional spaces.
fn event_handler(text: &[u8]) -> bool {
    (1..text.len()).any(|at| {
        if !text[at..].starts_with(b"on")
            || !matches!(
                text[at - 1],
                b' ' | b'\t' | b'\n' | b'\r' | b'\x0c' | b'/' | b'"' | b'\''
            )
        {
            return false;
        }
        let letters = text[at + 2..]
            .iter()
            .take_while(|b| b.is_ascii_alphabetic())
            .count();
        letters > 0
            && text[at + 2 + letters..]
                .iter()
                .find(|b| !b.is_ascii_whitespace())
                .is_some_and(|b| *b == b'=')
    })
}

/// A named directory under the shared temporary directory.
pub(super) fn temporary_profile(directory: &str) -> bool {
    let Some(rest) = directory
        .strip_prefix("/tmp/")
        .or_else(|| directory.strip_prefix("/private/tmp/"))
    else {
        return false;
    };
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let root = if directory.starts_with("/tmp/") {
        "/tmp"
    } else {
        "/private/tmp"
    };
    !rest.is_empty()
        && rest.split('/').all(|component| {
            !component.is_empty()
                && component != "."
                && component != ".."
                && component
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        })
        && private_or_missing(root, rest)
}

/// Whether every existing part of `root/rest` is a directory this user owns
/// that no one else can write, read without following a link. The first
/// missing part ends the walk: the browser creates it and everything below.
fn private_or_missing(root: &str, rest: &str) -> bool {
    let mut path = std::path::PathBuf::from(root);
    for component in rest.split('/') {
        path.push(component);
        match std::fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return true,
            Err(_) => return false,
            Ok(metadata) if !private_directory(&metadata) => return false,
            Ok(_) => {}
        }
    }
    true
}

#[cfg(unix)]
fn private_directory(metadata: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    metadata.is_dir()
        && metadata.uid() == nix::unistd::getuid().as_raw()
        && metadata.mode() & 0o022 == 0
}

/// No platform without Unix ownership can prove who made an existing
/// directory, so only a missing profile is admitted there.
#[cfg(not(unix))]
fn private_directory(_metadata: &std::fs::Metadata) -> bool {
    false
}

/// `WIDTH,HEIGHT` in pixels.
pub(super) fn window_size(value: &str) -> bool {
    matches!(value.split_once(','), Some((width, height)) if plain_number(width) && plain_number(height))
}

/// A plain number of at most six digits.
pub(super) fn plain_number(value: &str) -> bool {
    (1..=6).contains(&value.len()) && value.bytes().all(|byte| byte.is_ascii_digit())
}

/// One `http` or `https` address on this host, with an optional port and a
/// path made of ordinary URL characters.
pub(super) fn loopback_address(word: &str) -> bool {
    let Some(rest) = word
        .strip_prefix("http://")
        .or_else(|| word.strip_prefix("https://"))
    else {
        return false;
    };
    let host_end = if rest.starts_with('[') {
        rest.find(']').map(|index| index + 1)
    } else {
        Some(rest.find([':', '/']).unwrap_or(rest.len()))
    };
    let Some(host_end) = host_end else {
        return false;
    };
    let (host, rest) = rest.split_at(host_end);
    if !matches!(host, "127.0.0.1" | "localhost" | "[::1]") {
        return false;
    }
    let path = match rest.strip_prefix(':') {
        Some(port_and_path) => {
            let port_end = port_and_path.find('/').unwrap_or(port_and_path.len());
            let (port, path) = port_and_path.split_at(port_end);
            if !(1..=5).contains(&port.len()) || !port.bytes().all(|byte| byte.is_ascii_digit()) {
                return false;
            }
            path
        }
        None => rest,
    };
    (path.is_empty() || path.starts_with('/'))
        && path
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"/-._~%?=&#+,".contains(&byte))
}

#[cfg(test)]
#[path = "headless_browser_reads_tests.rs"]
mod tests;

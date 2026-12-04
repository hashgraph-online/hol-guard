//! A static page written from a quoted heredoc and then printed by a headless
//! browser on the next line:
//!
//! ```sh
//! cat > public/contact.html <<'EOF'
//! <title>Contact</title>
//! EOF
//! for f in index contact; do chromium --headless --dump-dom file://$PWD/public/$f.html; done
//! ```
//!
//! A session checks a page it just wrote this way. The write alone is a
//! literal file write, and a headless dump of an inert page is a plain read,
//! but in one line the dump is proven against the disk before the write lands:
//! the page is missing, or it still holds what it held before. The line is
//! split in two at the heredoc's closing delimiter instead, and each half has
//! to earn an allow on its own. The rest has to earn a plain allow. The write
//! may also earn the workspace sandbox's route, which a lone write takes on a
//! host with the sandbox although the same write followed by plain readers
//! runs directly:
//!
//! - the first line is exactly `cat > PAGE <<'DELIM'` with a quoted
//!   delimiter, so the body is the literal bytes the file receives, and PAGE
//!   is a plain relative `.html` or `.htm` path with no `..`;
//! - the body has to pass the same inert-markup scan a page on disk passes;
//! - the rest of the line is evaluated with that page standing for the bytes
//!   the heredoc writes. The page proof still requires a page that exists to
//!   pass its own scan, because a write that fails leaves the old page in
//!   place, and a missing page to sit in a real directory, not a link.
//!
//! Everything else about the second half goes through the full evaluation,
//! including the check that no other step can create or link the page.

/// The two halves of a heredoc page write followed by more commands.
pub(super) struct PageWrite {
    /// The `cat > PAGE <<'DELIM'` line, its body and its delimiter.
    pub(super) write: String,
    /// The commands after the delimiter line.
    pub(super) rest: String,
    /// The session directory the page's relative path is under.
    pub(super) cwd: String,
    /// The page's relative path.
    pub(super) target: String,
}

/// Split `command` when it opens with a quoted heredoc writing an inert page.
pub(super) fn split(command: &str, cwd: Option<&str>) -> Option<PageWrite> {
    let cwd = cwd.filter(|cwd| cwd.starts_with('/'))?;
    let (first, after) = command.split_once('\n')?;
    let (target, delimiter) = write_line(first)?;
    let mut offset = first.len() + 1;
    let mut body = String::new();
    let mut closed = false;
    for line in after.split_inclusive('\n') {
        offset += line.len();
        if line.strip_suffix('\n').unwrap_or(line) == delimiter {
            closed = true;
            break;
        }
        body.push_str(line);
    }
    let rest = command.get(offset..)?;
    if !closed || rest.trim().is_empty() {
        return None;
    }
    if !super::headless_browser_reads::inert_written_markup(body.as_bytes()) {
        return None;
    }
    let write = command[..offset].trim_end_matches('\n').to_owned();
    Some(PageWrite {
        write,
        rest: rest.to_owned(),
        cwd: cwd.to_owned(),
        target: target.to_owned(),
    })
}

/// The target and delimiter of `cat > PAGE <<'DELIM'`.
fn write_line(line: &str) -> Option<(&str, &str)> {
    let words: Vec<&str> = line.split_whitespace().collect();
    let (target, operator) = match words.as_slice() {
        ["cat", ">", target, operator] => (*target, *operator),
        ["cat", redirect, operator] => (redirect.strip_prefix('>')?, *operator),
        _ => return None,
    };
    let quoted = operator.strip_prefix("<<")?;
    let delimiter = quoted
        .strip_prefix('\'')
        .and_then(|rest| rest.strip_suffix('\''))
        .or_else(|| {
            quoted
                .strip_prefix('"')
                .and_then(|rest| rest.strip_suffix('"'))
        })?;
    let plain_delimiter = !delimiter.is_empty()
        && delimiter
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_');
    (plain_delimiter && plain_page(target)).then_some((target, delimiter))
}

/// A relative `.html` or `.htm` path in plain characters with no `.` or `..`.
fn plain_page(target: &str) -> bool {
    (target.ends_with(".html") || target.ends_with(".htm"))
        && !target.starts_with('/')
        && target
            .split('/')
            .all(|component| !component.is_empty() && component != "." && component != "..")
        && target
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"/-._".contains(&byte))
}

#[cfg(test)]
mod tests {
    use super::split;

    #[test]
    fn splits_only_a_quoted_heredoc_page_write() {
        let page = split(
            "cat > public/a.html <<'E'\n<title>A</title>\nE\nls public",
            Some("/w"),
        )
        .unwrap();
        assert_eq!(page.write, "cat > public/a.html <<'E'\n<title>A</title>\nE");
        assert_eq!(page.rest, "ls public");
        assert_eq!(
            (page.cwd.as_str(), page.target.as_str()),
            ("/w", "public/a.html")
        );
        for command in [
            "cat > public/a.html <<E\n<title>A</title>\nE\nls",
            "cat > public/a.html <<'E'\n<script>x</script>\nE\nls",
            "cat > ../a.html <<'E'\nA\nE\nls",
            "cat > /tmp/a.html <<'E'\nA\nE\nls",
            "cat > public/a.txt <<'E'\nA\nE\nls",
            "cat > public/a.html <<'E'\nA\nE",
            "cat > public/a.html <<'E'\nA\nls",
            "tee public/a.html <<'E'\nA\nE\nls",
            "cat >> public/a.html <<'E'\nA\nE\nls",
        ] {
            assert!(split(command, Some("/w")).is_none(), "{command}");
        }
    }
}

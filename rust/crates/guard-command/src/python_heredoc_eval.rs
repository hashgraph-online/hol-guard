//! A single Python program fed on a heredoc, read as the inline run it is.
//!
//! `python3 - <<'PY' ... PY` runs exactly the program `python3 -c '...'`
//! runs: the interpreter reads the same source, from standard input rather
//! than an argument. Reading the heredoc as that argv lets the review and
//! the contained sink treat both spellings the same way.
//!
//! Only the plain shape is read. The interpreter is a bare `python` name
//! behind plain words at most,
//! the words before the redirect are flags (with at most one trailing `-`),
//! the delimiter is a plain word, the body ends at the first line that is
//! exactly the delimiter, and nothing but whitespace follows it. An unquoted
//! delimiter lets the shell expand the body, so such a body must hold no `$`,
//! backtick or backslash. `<<-`, here-strings, carriage returns and anything
//! else keep the command unread.

/// `[prefix..., interpreter, flags..., "-c", body]` for a single Python
/// heredoc, or `None` for any other command. The prefix words are plain
/// words only; whether they are inert is for the reader of the inline
/// command to decide.
pub fn python_heredoc_argv(command_text: &str) -> Option<Vec<String>> {
    if command_text.contains(['\r', '\0']) {
        return None;
    }
    let command_text = command_text.trim_start();
    let (head, rest) = command_text.split_once('\n')?;
    let (before, after) = head.split_once("<<")?;
    if after.starts_with(['-', '<']) {
        return None;
    }
    let (tag, quoted) = delimiter(after.trim())?;
    let words: Vec<&str> = before.split_whitespace().collect();
    let at = words.iter().position(|word| python_name(word))?;
    let (prefix, interpreter) = (&words[..at], words[at]);
    // Words in front, such as `TZ=UTC` or `timeout 30`, are kept for the
    // reader of the inline command to judge; only plain words pass here.
    if !prefix.iter().all(|word| {
        word.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'=' | b'_' | b'-' | b'.' | b'/' | b':')
        })
    }) {
        return None;
    }
    let mut flags: Vec<&str> = words[at + 1..].to_vec();
    if flags.last() == Some(&"-") {
        flags.pop();
    }
    if !flags.iter().all(|flag| {
        flag.len() > 1
            && flag.starts_with('-')
            && flag[1..]
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    }) {
        return None;
    }
    let mut lines = rest.split('\n');
    let mut body = Vec::new();
    loop {
        let line = lines.next()?;
        if line == tag {
            break;
        }
        body.push(line);
    }
    if !lines.all(|line| line.trim().is_empty()) {
        return None;
    }
    let body = body.join("\n");
    if body.trim().is_empty() || (!quoted && body.contains(['$', '`', '\\'])) {
        return None;
    }
    let mut argv: Vec<String> = prefix.iter().map(|word| (*word).to_owned()).collect();
    argv.push(interpreter.to_owned());
    argv.extend(flags.iter().map(|flag| (*flag).to_owned()));
    argv.push("-c".to_owned());
    argv.push(body);
    Some(argv)
}

/// The delimiter word and whether it was quoted.
fn delimiter(word: &str) -> Option<(&str, bool)> {
    let (tag, quoted) = match word.as_bytes().first()? {
        quote @ (b'\'' | b'"') => {
            let inner = word.strip_prefix(*quote as char)?;
            (inner.strip_suffix(*quote as char)?, true)
        }
        _ => (word, false),
    };
    (!tag.is_empty()
        && tag
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_'))
    .then_some((tag, quoted))
}

/// `python`, `python3` or `python3.12`, with `.exe` on Windows.
fn python_name(word: &str) -> bool {
    let lowered = word.to_ascii_lowercase();
    let name = if cfg!(windows) {
        lowered.strip_suffix(".exe").unwrap_or(&lowered)
    } else {
        word
    };
    name.strip_prefix("python").is_some_and(|version| {
        version.is_empty()
            || version
                .split('.')
                .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
    })
}

/// `argv` as one POSIX shell command.
pub fn posix_command(argv: &[String]) -> String {
    argv.iter()
        .map(|word| format!("'{}'", word.replace('\'', r"'\''")))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::python_heredoc_argv;

    fn argv(text: &str) -> Option<Vec<String>> {
        python_heredoc_argv(text)
    }

    #[test]
    fn a_quoted_heredoc_is_the_inline_run() {
        assert_eq!(
            argv("python3 - <<'PY'\nimport json\nprint(json.dumps({'a': 1}))\nPY"),
            Some(vec![
                "python3".into(),
                "-c".into(),
                "import json\nprint(json.dumps({'a': 1}))".into()
            ])
        );
        assert_eq!(
            argv("python3 -I -u - <<\"EOF\"\nprint('$HOME')\nEOF\n"),
            Some(vec![
                "python3".into(),
                "-I".into(),
                "-u".into(),
                "-c".into(),
                "print('$HOME')".into()
            ])
        );
        assert_eq!(
            argv("timeout 30 python3 -u - <<'PY'\nprint(1)\nPY"),
            Some(vec![
                "timeout".into(),
                "30".into(),
                "python3".into(),
                "-u".into(),
                "-c".into(),
                "print(1)".into()
            ])
        );
        assert_eq!(
            argv("python <<PY\nprint(1)\nPY"),
            Some(vec!["python".into(), "-c".into(), "print(1)".into()])
        );
    }

    #[test]
    fn other_shapes_stay_unread() {
        for text in [
            // Commands after the delimiter run in the shell.
            "python3 - <<'PY'\nprint(1)\nPY\nrm -rf x",
            "python3 - <<'PY'\nprint(1)\nPY\nPY\nrm -rf x\nPY",
            // No delimiter: the shell reads to the end.
            "python3 - <<'PY'\nprint(1)",
            // Unquoted delimiter: the shell expands the body.
            "python3 - <<PY\nprint('$(id)')\nPY",
            "python3 - <<PY\nprint(`id`)\nPY",
            "python3 - <<PY\nprint('a\\\nb')\nPY",
            // Tab-stripping and here-strings.
            "python3 - <<-'PY'\n\tprint(1)\nPY",
            "python3 <<<'print(1)'\n",
            // A script operand, a chain or a quoted word before the interpreter.
            "python3 tool.py <<'PY'\nx\nPY",
            "cd src && python3 - <<'PY'\nprint(1)\nPY",
            "FOO='a b' python3 - <<'PY'\nprint(1)\nPY",
            "FOO=$(id) python3 - <<'PY'\nprint(1)\nPY",
            "python3 - <<'PY' | tee out\nprint(1)\nPY",
            "python3 - <<'PY' > out.txt\nprint(1)\nPY",
            "/usr/bin/python3 - <<'PY'\nprint(1)\nPY",
            "perl - <<'PL'\nprint 1\nPL",
            // Carriage returns change where the delimiter line ends.
            "python3 - <<'PY'\r\nprint(1)\r\nPY\r\n",
            // An empty program.
            "python3 - <<'PY'\n\nPY",
        ] {
            assert_eq!(argv(text), None, "{text:?}");
        }
    }
}

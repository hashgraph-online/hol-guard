//! A substitution that only asks an interpreter for its version.
//!
//! `echo "node $(node --version)"` and `[ "$(python3 --version)" = ... ]`
//! are how an agent checks a toolchain before it starts work. An interpreter
//! inside a substitution was refused outright, because it can run text this
//! scan does not hold, so the check blocked with no approval to give. Asked
//! only for its version, the interpreter prints one line and exits: it reads
//! no script, no `-c` text and nothing from standard input.
//!
//! Only the exact two-word form is read this way: a bare program name (never
//! a path, which could be any file) followed by the one flag that program
//! documents as printing its version. A flag that means something else for
//! some interpreter keeps the refusal: `-v` is verbose mode for `bash` and
//! `python3`, which then read commands from standard input, and `-V` means
//! verbose for `perl`'s configuration dump. Anything else in the body, a
//! second flag, a pipe, a quote or an expansion, keeps the refusal too.

/// Interpreters and the flags each documents as printing only its version.
const VERSION_FLAGS: &[(&str, &[&str])] = &[
    ("node", &["--version", "-v"]),
    ("deno", &["--version", "-V"]),
    ("bun", &["--version", "-v"]),
    ("python", &["--version", "-V"]),
    ("python2", &["--version", "-V"]),
    ("python3", &["--version", "-V"]),
    ("perl", &["--version", "-v"]),
    ("ruby", &["--version", "-v"]),
    ("php", &["--version", "-v"]),
    ("lua", &["-v"]),
    ("bash", &["--version"]),
    ("zsh", &["--version"]),
];

/// Whether `body` is one interpreter asked only for its version, as in
/// `node --version` or `python3 -V`.
pub(super) fn version_query(body: &str) -> bool {
    let mut words = body.split_ascii_whitespace();
    let (Some(program), Some(flag), None) = (words.next(), words.next(), words.next()) else {
        return false;
    };
    VERSION_FLAGS
        .iter()
        .any(|(name, flags)| *name == program && flags.contains(&flag))
}

/// `text` with every `$(...)` that is only a version query read as the word
/// it prints. The scans that look for an interpreter in a command position
/// then see `echo $(node --version)` as the `echo version` it runs; a
/// substitution holding anything else, or a nested one, is left as written.
pub(super) fn without_version_queries(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("$(") {
        out.push_str(&rest[..start]);
        let body = &rest[start + 2..];
        match body.find(')') {
            Some(end) if !body[..end].contains('(') && version_query(&body[..end]) => {
                out.push_str("version");
                rest = &body[end + 1..];
            }
            _ => {
                out.push_str("$(");
                rest = body;
            }
        }
    }
    out.push_str(rest);
    without_version_steps(&out)
}

/// `text` with every step that is only a version query read as `true`: a
/// list or pipeline step such as the `node --version` in
/// `echo "$(git --version)" && node --version`, or the `node -v` in
/// `$(node -v | cut -d. -f1)`. Only a command start opens a step that can be
/// read this way: the start of the text, a list or pipe operator, an opening
/// parenthesis or an opening backtick. Text after a closing parenthesis or
/// backtick still belongs to the outer command, so the `node --version` in
/// `PATH=$(echo x) node --version` keeps its prefix and is left as written.
/// A double quote never ends a step, because the shell joins quoted text to
/// the word beside it: `PATH="x" node --version` and `ruby -v"" -e 1` stay
/// one step each. Single-quoted text is left as written.
fn without_version_steps(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut step = String::new();
    let flush = |step: &mut String, out: &mut String, fresh: bool| {
        if fresh && version_query(step) {
            let lead = step.len() - step.trim_start().len();
            let tail = step.len() - step.trim_end().len();
            out.push_str(&step[..lead]);
            out.push_str("true");
            out.push_str(&step[step.len() - tail..]);
        } else {
            out.push_str(step);
        }
        step.clear();
    };
    let mut fresh = true;
    let mut quoted = false;
    let mut ticked = false;
    let mut chars = text.chars();
    while let Some(value) = chars.next() {
        if quoted {
            quoted = value != '\'';
            step.push(value);
        } else if value == '\'' {
            quoted = true;
            step.push(value);
        } else if value == '\\' {
            step.push(value);
            step.extend(chars.next());
        } else if matches!(value, '&' | '|' | ';' | '\n' | '(' | ')' | '`') {
            flush(&mut step, &mut out, fresh);
            out.push(value);
            fresh = match value {
                ')' => false,
                '`' => {
                    ticked = !ticked;
                    ticked
                }
                _ => true,
            };
        } else {
            step.push(value);
        }
    }
    flush(&mut step, &mut out, fresh);
    out
}

#[cfg(test)]
mod tests {
    use super::{version_query, without_version_queries};

    #[test]
    fn only_a_version_query_is_read_as_its_word() {
        for (text, read) in [
            ("echo $(node --version)", "echo version"),
            (
                r#"echo "node $(node -v) $(date +%Y)""#,
                r#"echo "node version $(date +%Y)""#,
            ),
            ("echo $(node -e 1)", "echo $(node -e 1)"),
            ("echo $(echo $(node --version))", "echo $(echo version)"),
            ("echo $(node --version | sh)", "echo $(true | sh)"),
            (
                r#"echo "$(git --version)" && node --version"#,
                r#"echo "$(git --version)" && true"#,
            ),
            ("node --version|sh", "true|sh"),
            ("node --version; python3 -V", "true; true"),
            ("echo 'a; node --version'", "echo 'a; node --version'"),
            (
                r#"echo "out: $(ruby -v"" -e 'puts 1')""#,
                r#"echo "out: $(ruby -v"" -e 'puts 1')""#,
            ),
            (
                r#"PATH="/tmp/bin" node --version"#,
                r#"PATH="/tmp/bin" node --version"#,
            ),
            (
                "PATH=$(echo x) node --version",
                "PATH=$(echo x) node --version",
            ),
            (
                "PATH=`echo x` node --version",
                "PATH=`echo x` node --version",
            ),
            (r#"echo "a" node --version"#, r#"echo "a" node --version"#),
            ("v=$(node -v | cut -d. -f1)", "v=$(true | cut -d. -f1)"),
            ("echo `node --version`", "echo `true`"),
            (
                "find . -exec node --version \\;",
                "find . -exec node --version \\;",
            ),
            ("xargs node --version", "xargs node --version"),
            (
                "node -e 1 && node --version -e 1",
                "node -e 1 && node --version -e 1",
            ),
        ] {
            assert_eq!(without_version_queries(text), read, "{text}");
        }
    }

    #[test]
    fn a_version_flag_alone_is_a_query() {
        for body in [
            "node --version",
            "node -v",
            " python3 --version ",
            "python3 -V",
            "ruby -v",
            "perl -v",
            "php --version",
            "bash --version",
            "deno -V",
            "bun -v",
        ] {
            assert!(version_query(body), "{body}");
        }
    }

    #[test]
    fn anything_else_keeps_the_refusal() {
        for body in [
            "node",
            "node -e 1",
            "node --version -e 1",
            "node script.js",
            "./node --version",
            "/tmp/node --version",
            "bash -v",
            "python3 -v",
            "perl -V",
            "sh --version",
            "env --version",
            "xargs --version",
            "eval --version",
            "node '--version'",
            "node --version | sh",
            "NODE_OPTIONS=x node --version",
            "Node --version",
        ] {
            assert!(!version_query(body), "{body}");
        }
    }
}

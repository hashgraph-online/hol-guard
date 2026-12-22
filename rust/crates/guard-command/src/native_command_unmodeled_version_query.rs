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
/// one step each. Quotes are followed the way the shell reads them: an
/// apostrophe inside double quotes is a literal, and only `$(` or a backtick
/// opens a command inside them, with its own quoting. Text whose quotes or
/// substitutions do not close is left as written.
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
    // One frame per open command: the text itself, a `(` or `$(`, or a
    // backtick. Each records whether it sits inside double quotes.
    let mut frames = vec![Frame::default()];
    let mut fresh = true;
    let mut quoted = false;
    let mut previous = '\0';
    let mut chars = text.chars();
    while let Some(value) = chars.next() {
        let top = frames.last().copied().unwrap_or_default();
        let boundary = if quoted {
            quoted = value != '\'';
            false
        } else {
            match value {
                '\\' => {
                    step.push(value);
                    step.extend(chars.next());
                    previous = '\0';
                    continue;
                }
                '"' => {
                    if let Some(frame) = frames.last_mut() {
                        frame.double = !frame.double;
                    }
                    false
                }
                '\'' if !top.double => {
                    quoted = true;
                    false
                }
                '(' if !top.double || previous == '$' => {
                    frames.push(Frame::default());
                    // The text before an opening parenthesis or backtick
                    // goes on after it closes: its output joins that step
                    // as more words, so the step is never a bare query.
                    fresh = false;
                    fresh_after(&mut step, &mut out, &mut fresh, true, value, &flush);
                    true
                }
                ')' if !top.double => {
                    if frames.len() > 1 && !top.tick {
                        frames.pop();
                    }
                    fresh_after(&mut step, &mut out, &mut fresh, false, value, &flush);
                    true
                }
                // The shell ends a backquoted command at its next unescaped
                // backtick, even with a `(` or `"` still open inside it.
                // When anything is open above that backtick the frames no
                // longer line up with the shell's, so the text is left as
                // written.
                '`' => {
                    if let Some(open) = frames.iter().rposition(|frame| frame.tick) {
                        if open + 1 != frames.len() || top.double {
                            return text.to_owned();
                        }
                        frames.pop();
                        fresh_after(&mut step, &mut out, &mut fresh, false, value, &flush);
                    } else {
                        frames.push(Frame {
                            double: false,
                            tick: true,
                        });
                        fresh = false;
                        fresh_after(&mut step, &mut out, &mut fresh, true, value, &flush);
                    }
                    true
                }
                '&' | '|' | ';' | '\n' if !top.double => {
                    fresh_after(&mut step, &mut out, &mut fresh, true, value, &flush);
                    true
                }
                _ => false,
            }
        };
        if !boundary {
            step.push(value);
        }
        previous = value;
    }
    if quoted || frames.len() != 1 || frames[0].double {
        return text.to_owned();
    }
    flush(&mut step, &mut out, fresh);
    out
}

/// One open command while [`without_version_steps`] walks the text.
#[derive(Clone, Copy, Default)]
struct Frame {
    double: bool,
    tick: bool,
}

/// Ends the current step at the operator `value` and records whether the
/// text after it starts a command.
fn fresh_after(
    step: &mut String,
    out: &mut String,
    fresh: &mut bool,
    starts: bool,
    value: char,
    flush: &impl Fn(&mut String, &mut String, bool),
) {
    flush(step, out, *fresh);
    out.push(value);
    *fresh = starts;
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
                "A=\"'\" PATH=`printf \"%s'\" ./x` node --version",
                "A=\"'\" PATH=`printf \"%s'\" ./x` node --version",
            ),
            (
                "A=\"'\" PATH=$(printf \"%s'\" ./x) node --version",
                "A=\"'\" PATH=$(printf \"%s'\" ./x) node --version",
            ),
            (
                "echo \"it's $(node -v)\"; node --version",
                "echo \"it's version\"; true",
            ),
            ("echo \"a (b\"; node -v", "echo \"a (b\"; true"),
            ("echo \"a; node -v", "echo \"a; node -v"),
            ("echo 'a; node -v", "echo 'a; node -v"),
            ("echo `node -v", "echo `node -v"),
            (
                "node -e 1 && node --version -e 1",
                "node -e 1 && node --version -e 1",
            ),
            ("ruby -v `echo x.rb`", "ruby -v `echo x.rb`"),
            ("lua -v `echo x.lua`", "lua -v `echo x.lua`"),
            ("echo $(ruby -v `echo x.rb`)", "echo $(ruby -v `echo x.rb`)"),
            (
                "node -v && ruby -v `echo x.rb`",
                "true && ruby -v `echo x.rb`",
            ),
            ("echo x && `node -v`", "echo x && `true`"),
            ("(node -v)", "(true)"),
            ("sh`(` node -v `)`", "sh`(` node -v `)`"),
            ("sh`\"` node -v `\"`", "sh`\"` node -v `\"`"),
            ("echo $(echo `node -v`)", "echo $(echo `true`)"),
            ("echo \"`node -v`\"", "echo \"`true`\""),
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

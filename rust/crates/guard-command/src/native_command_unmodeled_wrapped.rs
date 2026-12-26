//! The command a wrapper program runs, such as the one behind `setsid`,
//! `watch -n 5` or `script -q /dev/null`.
//!
//! These programs run what their operands name, but they also do something of
//! their own: they detach it, repeat it, record it or change the user. The
//! parser therefore keeps the wrapper as the program, and `setsid ssh web-1
//! uptime` named no rule, so a disabled permission for the remote login did
//! not block it. The command is read here only to add the rules that own it.
//! Like every nested command, it can tighten a decision and never settles one.

use super::command_basename;
use super::nested::spelled_words;

struct Wrapper {
    name: &'static str,
    /// Short options that take a value, attached or as the next word.
    values: &'static str,
    long_values: &'static [&'static str],
    /// Operands written before the command, such as the file `script` records
    /// to.
    operands: usize,
    /// Whether `-c` takes the whole command as one word.
    command_option: bool,
}

const fn wrapper(name: &'static str, values: &'static str, operands: usize) -> Wrapper {
    Wrapper {
        name,
        values,
        long_values: &[],
        operands,
        command_option: false,
    }
}

const WRAPPERS: &[Wrapper] = &[
    wrapper("setsid", "", 0),
    Wrapper {
        long_values: &["class", "classdata"],
        ..wrapper("ionice", "cn", 0)
    },
    Wrapper {
        long_values: &["sched-runtime", "sched-period", "sched-deadline"],
        ..wrapper("chrt", "TPD", 1)
    },
    wrapper("taskset", "", 1),
    wrapper("unbuffer", "", 0),
    Wrapper {
        long_values: &["interval", "equexit", "shotsdir"],
        ..wrapper("watch", "nqs", 0)
    },
    Wrapper {
        long_values: &[
            "echo",
            "log-in",
            "log-io",
            "log-out",
            "log-timing",
            "logging-format",
            "output-limit",
        ],
        command_option: true,
        ..wrapper("script", "tTIOBEmo", 1)
    },
    Wrapper {
        long_values: &["timeout", "wait", "conflict-exit-code"],
        command_option: true,
        ..wrapper("flock", "wE", 1)
    },
    Wrapper {
        long_values: &["user", "group", "host", "prompt", "chdir"],
        ..wrapper("sudo", "ughpCDRTU", 0)
    },
    wrapper("doas", "uC", 0),
    wrapper("ssh-agent", "aEOPt", 0),
    Wrapper {
        long_values: &["jobs", "arg-file", "delay", "timeout", "joblog"],
        ..wrapper("parallel", "jaIN", 0)
    },
];

/// The command the wrapper that leads `text` runs, or `None` when no wrapper
/// leads it or it names no command.
pub(super) fn wrapped_command(text: &str) -> Option<String> {
    let written = spelled_words(text);
    // The shell drops quotes before it looks a word up, so `s""etsid` and
    // `"setsid"` are `setsid`.
    let plain: Vec<String> = written
        .iter()
        .map(|word| unquoted(word).unwrap_or_else(|| (*word).to_owned()))
        .collect();
    let words: Vec<&str> = plain.iter().map(String::as_str).collect();
    let index = super::xargs::command_index(&words)?;
    let name = command_basename(words[index]);
    let wrapper = WRAPPERS.iter().find(|wrapper| wrapper.name == name)?;
    let mut next = index + 1;
    let mut operands = wrapper.operands;
    while let Some(word) = words.get(next).copied() {
        if word == "--" {
            next += 1;
        } else if let Some(option) = word.strip_prefix("--") {
            let (option, attached) = option
                .split_once('=')
                .map_or((option, None), |(option, value)| (option, Some(value)));
            // These tools accept any unambiguous start of a long option.
            if wrapper.command_option && "command".starts_with(option) {
                return attached
                    .or_else(|| words.get(next + 1).copied())
                    .map(str::to_owned);
            }
            let takes_a_value = attached.is_none()
                && wrapper
                    .long_values
                    .iter()
                    .any(|name| name.starts_with(option));
            next += 1 + usize::from(takes_a_value);
        } else if word.len() > 1 && word.starts_with('-') {
            let flag = word[1..].char_indices().find(|(_, flag)| {
                wrapper.values.contains(*flag) || (wrapper.command_option && *flag == 'c')
            });
            let attached = flag.map(|(at, flag)| &word[1 + at + flag.len_utf8()..]);
            match (flag, attached) {
                (Some((_, 'c')), Some(attached)) if wrapper.command_option => {
                    return if attached.is_empty() {
                        words.get(next + 1).map(|command| (*command).to_owned())
                    } else {
                        Some(attached.to_owned())
                    };
                }
                // Linux gives `script -t` a value only when it is attached,
                // macOS as the next word. Every other value is required, so
                // `script -O -c` records to a file named `-c`.
                (Some((_, 't')), Some(""))
                    if name == "script"
                        && words
                            .get(next + 1)
                            .is_some_and(|value| value.starts_with('-')) =>
                {
                    next += 1;
                }
                (Some(_), Some("")) => next += 2,
                // `taskset -c0-3` has its processor list attached.
                _ if name == "taskset" && word.contains(|letter: char| letter.is_ascii_digit()) => {
                    operands = 0;
                    next += 1;
                }
                _ => next += 1,
            }
        } else if operands > 0 {
            // `flock ./lock -c 'command'` puts the option after the operand.
            operands -= 1;
            next += 1;
        } else if name == "watch" {
            // `watch 'ssh web-1' uptime` joins its words and hands them to a
            // shell, so the quotes around one of them are gone.
            return Some(words[next..].join(" "));
        } else if words.len() == next + 1 {
            return Some(word.to_owned());
        } else {
            let from = written[next].as_ptr() as usize - text.as_ptr() as usize;
            return Some(text[from..].to_owned());
        }
    }
    None
}

/// Whether a command of `text` starts with a wrapper that names a command.
pub(super) fn runs_a_wrapper(text: &str) -> bool {
    let bare: String = text
        .chars()
        .filter(|letter| !matches!(letter, '"' | '\'' | '\\'))
        .collect();
    WRAPPERS.iter().any(|wrapper| bare.contains(wrapper.name))
        && crate::data_flow::split_top_level_commands(text)
            .iter()
            .flat_map(|command| crate::data_flow::split_top_level_pipes(command))
            .any(|stage| wrapped_command(&stage).is_some())
}

/// The text one spelled word stands for.
fn unquoted(word: &str) -> Option<String> {
    let mut words = crate::codex_output_py::shlex_split(word)?.into_iter();
    let first = words.next()?;
    (words.next().is_none() && !first.trim().is_empty()).then_some(first)
}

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
    wrapper("chrt", "TPD", 1),
    wrapper("taskset", "", 1),
    wrapper("unbuffer", "", 0),
    Wrapper {
        long_values: &["interval"],
        ..wrapper("watch", "nq", 0)
    },
    Wrapper {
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
    let words = spelled_words(text);
    let index = super::xargs::command_index(&words)?;
    let name = command_basename(words[index]);
    let wrapper = WRAPPERS.iter().find(|wrapper| wrapper.name == name)?;
    let mut next = index + 1;
    let mut operands = wrapper.operands;
    while let Some(word) = words.get(next).copied() {
        if word == "--" {
            next += 1;
        } else if let Some(option) = word.strip_prefix("--") {
            if wrapper.command_option && option == "command" {
                return unquoted(words.get(next + 1)?);
            }
            if let Some(command) = option
                .strip_prefix("command=")
                .filter(|_| wrapper.command_option)
            {
                return unquoted(command);
            }
            next += 1 + usize::from(wrapper.long_values.contains(&option));
        } else if word.len() > 1 && word.starts_with('-') {
            match word[1..]
                .char_indices()
                .find(|(_, flag)| {
                    wrapper.values.contains(*flag) || (wrapper.command_option && *flag == 'c')
                })
                .map(|(at, flag)| (flag, &word[1 + at + flag.len_utf8()..]))
            {
                Some(('c', attached)) if wrapper.command_option => {
                    return if attached.is_empty() {
                        unquoted(words.get(next + 1)?)
                    } else {
                        unquoted(attached)
                    };
                }
                Some((_, "")) => next += 2,
                _ => next += 1,
            }
        } else if operands > 0 {
            // `flock ./lock -c 'command'` puts the option after the operand.
            operands -= 1;
            next += 1;
        } else {
            let rest = &text[word.as_ptr() as usize - text.as_ptr() as usize..];
            // `watch 'ssh web-1 uptime'` hands one word to a shell.
            return if words.len() == next + 1 {
                unquoted(rest)
            } else {
                Some(rest.to_owned())
            };
        }
    }
    None
}

/// Whether a command of `text` starts with a wrapper that names a command.
pub(super) fn runs_a_wrapper(text: &str) -> bool {
    WRAPPERS.iter().any(|wrapper| text.contains(wrapper.name))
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

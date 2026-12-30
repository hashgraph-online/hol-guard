//! A shell started with `-n` reads its script and reports syntax errors
//! without running a single command of it.
//!
//! `bash -n deploy.sh`, `sh -n ./configure` and `zsh -nv setup.zsh` parse
//! the file and exit. With `-n` set at startup the shell runs nothing: not the
//! script, and not the startup file `BASH_ENV`, `ENV` or `.zshenv` names
//! either. What reaches the terminal is the error text, a line number and the
//! token that broke the parse, and with `-v` the lines as they are read. So
//! the run is a read of one file, and the parser models it as a segment
//! instead of an interpreter it cannot follow, which refused it outright with
//! nothing to approve while `bash deploy.sh`, which runs the file, could be
//! approved.
//!
//! Only the bounded form is read. Every option word is a `-` bundle of
//! letters that change what the shell prints or how it would stop (`n`, `v`,
//! `x`, `e`, `u`), with `n` among them, and exactly one operand follows: the
//! script. `-c`, `-s`, `-i`, `-o`, `+n`, a long option, standard input and a
//! second operand all keep the paths they had, because each either runs text
//! the shell did not read from the file or turns the check back off.

use crate::executable_basename;

/// Shells whose `-n` means read without executing.
const SHELLS: &[&str] = &["sh", "bash", "dash", "zsh", "ksh", "ash", "mksh"];

/// Letters that may share an option word with `n`: verbose echo, trace,
/// exit-on-error and unset-variable errors. None runs anything under `-n`.
const FLAGS: &[char] = &['n', 'v', 'x', 'e', 'u'];

/// The script a shell syntax check reads, or `None` when the segment is not
/// one.
pub(crate) fn syntax_check_script<'a>(
    executable: Option<&str>,
    arguments: &'a [String],
) -> Option<&'a str> {
    if !executable.is_some_and(|value| SHELLS.contains(&executable_basename(value))) {
        return None;
    }
    let mut checks = false;
    let mut index = 0;
    while let Some(word) = arguments.get(index) {
        if word == "--" {
            index += 1;
            break;
        }
        let Some(letters) = word.strip_prefix('-') else {
            break;
        };
        if letters.is_empty() || !letters.chars().all(|letter| FLAGS.contains(&letter)) {
            return None;
        }
        checks |= letters.contains('n');
        index += 1;
    }
    // A trailing `2>&1` joins the parser's messages to the pipe and opens no
    // file. Even as a literal word it would only be a positional parameter of
    // a script that never runs.
    let operands = match &arguments[index..] {
        [script, redirect] if redirect == "2>&1" => std::slice::from_ref(script),
        operands => operands,
    };
    let [script] = operands else {
        return None;
    };
    (checks && !script.starts_with(['-', '+']) && super::names_a_script_file(script))
        .then_some(script.as_str())
}

/// Whether the raw words of one command are a syntax check, for a scan that
/// asks which programs a text runs and not which files it opens.
///
/// Such a shell runs nothing whichever file it is handed, so this also takes
/// what the read proof above cannot name: `bash -n a.sh b.sh`, where the
/// second word is only a parameter of a script that never runs, and
/// `bash -n "$f"` in a loop over scripts. The quotes are required there: a
/// bare `$f` could split into `+n` and a script, which runs it. Quoted, the
/// name can still hold `+n` alone, which turns the check off and leaves the
/// shell reading its input, so `holds_a_script` has to vouch for the name.
pub(crate) fn only_checks_syntax(words: &[&str], holds_a_script: impl Fn(&str) -> bool) -> bool {
    let Some((shell, rest)) = words.split_first() else {
        return false;
    };
    let options = rest
        .iter()
        .take_while(|word| word.starts_with('-') && **word != "--")
        .count();
    let (options, operands) = rest.split_at(options);
    let bundles =
        |word: &&str| word.len() > 1 && word[1..].chars().all(|letter| FLAGS.contains(&letter));
    if !SHELLS.contains(shell)
        || !options.iter().all(bundles)
        || !options.iter().any(|word| word.contains('n'))
    {
        return false;
    }
    let bare = |word: &str| word.trim_matches(['"', '\'']).to_owned();
    match operands {
        [script] if script.starts_with("\"$") => {
            let name = &script[2..];
            name.strip_suffix('"')
                .is_some_and(|name| is_a_name(name) && holds_a_script(name))
        }
        scripts => {
            !scripts.is_empty()
                && scripts.iter().all(|script| {
                    let script = bare(script);
                    !script.starts_with('+') && super::names_a_script_file(&script)
                })
        }
    }
}

fn is_a_name(name: &str) -> bool {
    name.starts_with(|first: char| first.is_ascii_alphabetic() || first == '_')
        && name.chars().all(in_a_name)
}

fn in_a_name(character: char) -> bool {
    character.is_ascii_alphanumeric() || character == '_'
}

/// Whether `name` holds one of the scripts a `for` loop of `text` lists, for a
/// command that starts at byte `at` inside that loop.
///
/// The loop has to be the first place the text spells the name and the only
/// one that could set it, and each listed word has to start the way a path
/// does. A leading `*` is refused with `-` and `+`, since a file can be called
/// `+n`. Some commands set a name they do not spell (`printf -v "$name"`), so
/// only [`STEPS`] may stand between the loop's head and the check. The caller
/// asks [`keeps_every_command`] that nothing gives those another meaning. The
/// shell sets some names itself, such as `_`, so only an ordinary one will do.
pub(crate) fn loops_over_scripts(text: &str, at: usize, name: &str) -> bool {
    if !crate::pretool::generic::chain_literals::shell_variable::ordinary_shell_variable(name) {
        return false;
    }
    let mut spelled = text.match_indices(name).filter(|(start, _)| {
        let before = text[..*start].chars().next_back();
        let after = text[start + name.len()..].chars().next();
        !before.is_some_and(|before| in_a_name(before) || before == '-')
            && !after.is_some_and(in_a_name)
    });
    let Some((start, _)) = spelled.next() else {
        return false;
    };
    let only_read = |(start, _): (usize, &str)| {
        let rest = &text[start + name.len()..];
        text[..start].ends_with('$')
            || (text[..start].ends_with("${") && rest.starts_with(['}', '%', '#', '/']))
    };
    let header = text[..start].trim_end_matches([' ', '\t']);
    let opens_a_loop = header.len() < start
        && header.strip_suffix("for").is_some_and(|before| {
            starts_a_command(before)
                && as_the_shell_reads(before).is_some_and(|read| starts_a_command(&read))
        });
    let Some(body) = text.get(start + name.len()..at) else {
        return false;
    };
    let Some((list, steps)) = body.split_once([';', '\n']) else {
        return false;
    };
    // A quote left open here would turn the steps below inside out.
    if as_the_shell_reads(list).is_none() {
        return false;
    }
    let mut list = list.split_whitespace();
    let listed = list.next() == Some("in");
    let scripts: Vec<&str> = list.map(|word| word.trim_matches(['"', '\''])).collect();
    // Without its `do` the shell reads no loop here, only words that look
    // like one.
    let has_a_body = steps
        .trim_start()
        .strip_prefix("do")
        .is_some_and(|rest| rest.starts_with(char::is_whitespace));
    opens_a_loop
        && listed
        && has_a_body
        && !scripts.is_empty()
        && scripts.iter().all(|script| {
            script.starts_with(|first: char| in_a_name(first) || matches!(first, '.' | '/'))
                && script
                    .chars()
                    .all(|character| in_a_name(character) || "./-+@*?".contains(character))
        })
        && spelled.all(only_read)
        && only_harmless_steps(steps)
}

/// Whether nothing in `text` runs other text or makes a shell's name, or one
/// of the names a loop relies on, run something else.
///
/// After `hash -p ./tool bash`, `bash() { ./tool; }` or `PATH=./tools`, the
/// words `bash -n a.sh` start `./tool` and check nothing. A backslash at the
/// end of a line joins two halves of a word, so the words are read both as
/// spelled and as joined.
pub(crate) fn keeps_every_command(text: &str) -> bool {
    let spelled = [text.to_owned(), text.replace("\\\n", "")];
    let read = as_the_shell_reads(text);
    let rebinds = |text: &String| {
        text.split(|character: char| {
            character.is_whitespace() || ENDS.contains(character) || "<>".contains(character)
        })
        .map(unquoted)
        .any(|word| REBINDS.contains(&word.as_str()) || sets_a_lookup(&word))
            || text
                .split(|character: char| character == '\n' || ENDS.contains(character))
                .any(|command| sources_a_file(command, read.as_deref()))
    };
    // Quoted text defines nothing, but only where its quotes were followed.
    let defines = |text: &String| {
        STEPS
            .iter()
            .chain(SHELLS)
            .any(|name| defines_a_function(text, name))
    };
    !spelled.iter().chain(&read).any(rebinds)
        && !match &read {
            Some(read) => defines(read),
            None => spelled.iter().any(defines),
        }
}

/// Whether the word after `before` is one the shell reads as a command.
///
/// `do` or `{` opens a body only where a command could stand, and is an
/// argument in `echo do`. The `&` of `>&` and the `|` of `>|` name a file.
fn starts_a_command(before: &str) -> bool {
    let before = before.trim_end_matches([' ', '\t']);
    if before.is_empty() || before.ends_with(['\n', ';', '&', '|', '(']) {
        return ![">&", "<&", ">|"].iter().any(|end| before.ends_with(end));
    }
    ["do", "then", "else", "{"].iter().any(|word| {
        before.strip_suffix(word).is_some_and(|rest| {
            (rest.is_empty() || rest.ends_with([' ', '\t', '\n', ';', '&', '|', '(']))
                && starts_a_command(rest)
        })
    })
}

/// `text` with its quotes, comments and joined lines resolved, or `None` where
/// it ends inside a quoted word, a comment or a heredoc.
///
/// A quoted character that would end a word or a command becomes `_`, so what
/// still looks like either is one. Quoting this walk does not follow, such as
/// `$'...'`, backquotes or a substitution between double quotes, and a quote
/// inside a comment also answer `None`.
fn as_the_shell_reads(text: &str) -> Option<String> {
    let mut read = String::with_capacity(text.len());
    let mut quote = None;
    let mut starts_a_word = true;
    let mut last = ' ';
    let mut characters = text.chars().peekable();
    let masked = |character: char| {
        let ends = character.is_whitespace() || ENDS.contains(character);
        if ends {
            '_'
        } else {
            character
        }
    };
    while let Some(character) = characters.next() {
        let next = characters.peek().copied();
        match (quote, character) {
            (Some(open), close) if open == close => quote = None,
            (Some('\''), _) => read.push(masked(character)),
            (_, '\\') => match characters.next()? {
                // The shell drops the pair, so the word goes on as it was.
                '\n' => continue,
                escaped => {
                    read.push(masked(escaped));
                    starts_a_word = false;
                }
            },
            (_, '`') => return None,
            (Some(_), '$') if matches!(next, Some('(' | '{')) => return None,
            (Some(_), _) => read.push(masked(character)),
            (None, '\'' | '"') if last == '$' => return None,
            (None, '\'' | '"') => {
                quote = Some(character);
                starts_a_word = false;
            }
            (None, '<') if next == Some('<') => return None,
            (None, '#') if starts_a_word => loop {
                match characters.next()? {
                    '\'' | '"' => return None,
                    '\n' => {
                        read.push('\n');
                        break;
                    }
                    _ => {}
                }
            },
            (None, _) => {
                read.push(character);
                starts_a_word = character.is_whitespace() || ";&|()".contains(character);
            }
        }
        last = character;
    }
    quote.is_none().then_some(read)
}

/// Characters that end a command or a group of them.
const ENDS: &str = ";&|(){}`";

fn unquoted(word: &str) -> String {
    word.replace(['"', '\'', '\\'], "")
}

/// Commands that print or test and set no variable.
const STEPS: [&str; 5] = ["[", "[[", "echo", "node", "test"];

/// Words that run other text, now or before a later command, or change what a
/// name stands for.
const REBINDS: [&str; 15] = [
    "PATH",
    "alias",
    "autoload",
    "declare",
    "emulate",
    "enable",
    "eval",
    "function",
    "hash",
    "local",
    "mapfile",
    "readarray",
    "source",
    "trap",
    "typeset",
];

/// Variables the shell looks a command's name up in.
const LOOKUPS: [&str; 8] = [
    "BASH_ALIASES",
    "BASH_CMDS",
    "PATH",
    "aliases",
    "commands",
    "functions",
    "galiases",
    "path",
];

/// Words that run the word after them in the same shell.
const RUNS_THE_NEXT: [&str; 13] = [
    "builtin",
    "command",
    "do",
    "elif",
    "else",
    "exec",
    "if",
    "nocorrect",
    "noglob",
    "then",
    "time",
    "until",
    "while",
];

/// Whether `word` sets one of [`LOOKUPS`], as `PATH=./tools` and
/// `BASH_ALIASES[bash]=./tool` do.
fn sets_a_lookup(word: &str) -> bool {
    word.split_once(['=', '[', '+'])
        .is_some_and(|(name, _)| LOOKUPS.contains(&name))
}

/// Whether `command` runs the `.` builtin. The word is only a folder in
/// `find . -name '*.sh'`: a plainly named command takes it as an argument,
/// unless it runs the word after it or the text defines it. `read` is the
/// whole text as the shell reads it, if its quotes could be followed.
fn sources_a_file(command: &str, read: Option<&str>) -> bool {
    let mut words = command.split_whitespace().map(unquoted);
    let first = words.next().unwrap_or_default();
    if first != "." && !words.any(|word| word == ".") {
        return false;
    }
    let plain = first.starts_with(|first: char| first.is_ascii_lowercase())
        && first
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "-_".contains(character));
    !(plain
        && !RUNS_THE_NEXT.contains(&first.as_str())
        && read.is_some_and(|read| !defines_a_function(read, &first)))
}

/// Whether every command of `steps` is one of [`STEPS`]. A separator inside
/// quotes starts no command, where the quotes can be followed.
fn only_harmless_steps(steps: &str) -> bool {
    let read = as_the_shell_reads(steps);
    read.as_deref()
        .unwrap_or(steps)
        .split([';', '&', '|', '\n'])
        .all(harmless_step)
}

fn harmless_step(step: &str) -> bool {
    let mut words = step
        .split_whitespace()
        .skip_while(|word| ["do", "if", "then", "!"].contains(word));
    words.next().is_none_or(|command| STEPS.contains(&command))
}

/// Whether `text` holds `name ()`, which makes the name run something else.
/// zsh defines every name in front of the parentheses.
fn defines_a_function(text: &str, name: &str) -> bool {
    text.match_indices('(').any(|(open, _)| {
        text[open + 1..].trim_start().starts_with(')')
            && text[..open]
                .rsplit(|character: char| character == '\n' || ENDS.contains(character))
                .next()
                .is_some_and(|names| names.split_whitespace().any(|word| unquoted(word) == name))
    })
}

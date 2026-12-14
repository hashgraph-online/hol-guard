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

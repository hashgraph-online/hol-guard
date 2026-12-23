//! A command substitution whose commands are named in the text prints words
//! into the command around it. `printf '%s\n' "$(dirname "$PWD")"` and
//! `kill $(cat server.pid)` run `dirname` and `cat`, and the output becomes
//! arguments of `printf` and `kill`: never a program, an operator or a
//! redirect target. Every program such a command runs is named, so its owners
//! bound it the way they bound the rest of the text.
//!
//! A process substitution reads the same way. `diff <(sort a.txt) b.txt` runs
//! `sort` and hands `diff` the path of a pipe to read, so the word it leaves
//! behind is an operand exactly as a printed word is, and every program it
//! runs is named. Only the input form is read: `>(cmd)` feeds the inner
//! program data this text does not hold, so it stays an evaluation failure.
//!
//! The substitution that stays an evaluation failure is the one that could run
//! a program the text does not name or put its output somewhere the floor
//! cannot read: in command position, in an assignment, as a redirect target,
//! or holding a nested substitution, a backtick, a redirect, a subshell, a
//! background job, an expansion that builds a program name, an interpreter or
//! a lookup the lookup reader did not prove, or fed to a launcher, a
//! `find -exec` or an option that can stand before the program.
//!
//! Two reads come out of the same scan. `bounded_substitutions` answers the
//! strict question: may the text be rewritten with the output stood in for,
//! and whose owners does it add. `reviewable_substitutions` answers the
//! weaker one the uncertain floor asks: can every program this text runs be
//! named well enough to put the command on a review card. Only the second
//! reads a value an assignment keeps, and it never lowers a floor: the
//! uncertain floor starts at `review` and only rises, so the most a command
//! gains by clearing it is an approval card where it had a block with
//! nothing to answer.

use std::collections::BTreeSet;

pub(super) use super::quotes::with_default_substitutions_plain;

#[path = "native_command_unmodeled_clock.rs"]
mod clock;
#[path = "native_command_unmodeled_substitution_login.rs"]
mod login;
pub(super) use login::holds_a_stored_login;
#[path = "native_command_unmodeled_substitution_export.rs"]
mod export;
pub(super) use arithmetic_value::arithmetic_reads_unbounded_text;
pub(super) use clock::{without_arithmetic_brackets, without_clock_arithmetic};

#[path = "native_command_unmodeled_arithmetic_value.rs"]
mod arithmetic_value;
#[path = "native_command_unmodeled_substitution_mask.rs"]
mod mask;

use super::{find_exec_programs, is_assignment, named_words, INTERPRETERS, SHELL_PREFIXES};

/// Stands in for a bounded substitution's output: one ordinary word.
pub(super) const OUTPUT: &str = "guard_substituted_output";

/// Lookups the lookup reader proves on its own. One it left in place names a
/// word it could not prove is an operand.
const LOOKUPS: &[&str] = &["command", "which", "type", "whence", "where", "hash"];

/// Launchers the unmodeled reader does not list as interpreters. Each runs
/// the program named by a later word.
pub(super) const LAUNCHERS: &[&str] = &[
    "pkexec",
    "run0",
    "gsudo",
    "runcon",
    "setpriv",
    "runuser",
    "unshare",
    "nsenter",
    "firejail",
    "systemd-run",
];

/// How far a substitution's output is followed.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ValueFlow {
    /// To an argument of a program this text names. The rewrite read.
    Arguments,
    /// Also to a value a standalone assignment keeps. The reviewability read.
    Assignments,
}

pub(super) struct BoundedSubstitutions {
    /// The text with each bounded substitution replaced by an inert word.
    pub(super) text: String,
    /// The programs the substitutions run and the commands their output
    /// reaches. The floor reads every name in the text instead, so only the
    /// scan's tests and the listing-only check read this set.
    pub(super) programs: BTreeSet<String>,
    /// The commands a substitution's output reaches: the program it is an
    /// argument of, and every command that expands a value one keeps. Their
    /// arguments are words this text does not hold.
    pub(super) receivers: BTreeSet<String>,
    /// Whether an `export` handed a kept value to the environment of every
    /// program the rest of the text starts.
    pub(super) exported: bool,
    /// Whether every name an `export` gave a kept value is one no program
    /// reads for itself, as [`ordinary_variable_setting`] reads it.
    ///
    /// [`ordinary_variable_setting`]: crate::pretool::generic::chain_literals::shell_variable::ordinary_variable_setting
    pub(super) exported_ordinary: bool,
}

/// The text with every `$(...)` read as the words it prints and every `<(...)`
/// as the path it opens, or `None` when one is not bounded. Text with no
/// substitution comes back unchanged.
pub(super) fn bounded_substitutions(text: &str) -> Option<BoundedSubstitutions> {
    scan(text, ValueFlow::Arguments)
}

/// The same read, following a value a standalone assignment keeps as well.
///
/// `latest=$(ls | sort -V | tail -n 1)` runs exactly the programs it names and
/// keeps their output as a word the rest of the text expands, yet no program
/// receives that output here, so the rewrite read stops and the command
/// reached an evaluation failure: a block with no approval row, where the same
/// pipeline written as an argument got a review card. The commands that expand
/// the name are its receivers and join the owners, so a contributed extension
/// that owns one still judges arguments this text does not hold.
pub(super) fn reviewable_substitutions(text: &str) -> Option<BoundedSubstitutions> {
    scan(text, ValueFlow::Assignments)
}

/// The text with each escaped backtick read as the plain character it is.
///
/// `\`` substitutes nothing, quoted or not: `grep -F "| \`$file\` |"` looks
/// for a Markdown code span. Refusing every backtick blocked that search with
/// no approval left to give. Inside single quotes a backslash is literal and
/// so is the backtick after it, so it is read the same way there. An
/// unescaped backtick is left in place for the callers to refuse.
pub(super) fn without_escaped_backticks(text: &str) -> String {
    // The full reader follows quoting through substitutions and reads ANSI-C
    // words. Where it cannot, the shallow reading below stays.
    if let Some(read) = super::quotes::read_quotes(text) {
        return read;
    }
    // A declined arithmetic context can evaluate quoted text as code. The
    // shallow reader cannot distinguish those quotes from inert shell quotes.
    if text.contains('`') && super::quotes::may_evaluate_quotes(text) {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    // Nested substitutions, ANSI-C quotes and shell comments can desynchronize
    // this shallow quote reader. An apostrophe inside a comment is not a quote
    // to the shell; conservatively preserve backticks whenever `#` appears.
    // The downstream classifier then fails closed on any active substitution.
    let ambiguous_quoting = text.contains("$(")
        || text.contains('#')
        || text.as_bytes().windows(2).any(|pair| pair == [0x24, 0x27]);
    let (mut single, mut double) = (false, false);
    let mut chars = text.chars();
    while let Some(character) = chars.next() {
        if single {
            single = character != '\'';
            out.push(if character == '`' && !ambiguous_quoting {
                'x'
            } else {
                character
            });
            continue;
        }
        match character {
            '\\' => {
                out.push('\\');
                match chars.next() {
                    Some('`') => out.push('x'),
                    Some(next) => out.push(next),
                    None => {}
                }
            }
            '\'' if !double => {
                single = true;
                out.push(character);
            }
            '"' => {
                double = !double;
                out.push(character);
            }
            _ => out.push(character),
        }
    }
    out
}

/// The text with escaped backticks read as characters and each plain backtick
/// substitution spelled `$(...)`.
///
/// `` gh pr view `cat id` `` runs `cat id` and hands its output to `gh`
/// exactly as `gh pr view "$(cat id)"` does, yet the older spelling blocked
/// outright with no approval left to give while the newer one reached the
/// owner's review. A backtick body with no backslash, quote or newline means
/// the same thing in both spellings. Any other backtick text is left as it
/// was, so the callers still refuse it. So is text holding a `case`
/// construct, whose labels are patterns: a substitution there keeps the
/// refusal its construct already carries.
pub(super) fn with_plain_backticks(text: &str) -> String {
    let text = without_escaped_backticks(text);
    if !text.contains('`')
        || text.contains(['\\', '#'])
        || text
            .split(|character: char| character.is_whitespace() || ";&|(".contains(character))
            .any(|word| word == "case")
    {
        return text;
    }
    let mut out = String::with_capacity(text.len() + 8);
    let (mut single, mut double) = (false, false);
    let mut chars = text.chars();
    while let Some(character) = chars.next() {
        if single {
            single = character != '\'';
            out.push(character);
            continue;
        }
        match character {
            '\'' if !double => single = true,
            '"' => double = !double,
            '`' => {
                let mut inner = String::new();
                let closed = loop {
                    match chars.next() {
                        Some('`') => break true,
                        Some(next) => inner.push(next),
                        None => break false,
                    }
                };
                // A body that opens a subshell would read as `$((`, an
                // arithmetic expansion that names no program, so it stays
                // refused.
                if !closed
                    || inner.trim().is_empty()
                    || inner.trim_start().starts_with('(')
                    || inner.contains(['\'', '"', '\n'])
                {
                    return text;
                }
                out.push_str("$(");
                out.push_str(&inner);
                out.push(')');
                continue;
            }
            _ => {}
        }
        out.push(character);
    }
    if single || double {
        return text;
    }
    out
}

#[cfg(test)]
#[test]
fn declined_arithmetic_keeps_backticks_in_the_fallback() {
    for text in [
        "printf 1; (( '`printf 1`' ))",
        "printf '%s' \"$(printf 1)\"; (( '`printf 1`' ))",
        "let 'a[`id`]'",
        "x='a[`id`]'; [[ $x -eq 1 ]]",
        "declare -i n='`id`'",
        "echo $[ '`id`' ]",
        "echo ${n:'`id`'}",
    ] {
        assert_eq!(without_escaped_backticks(text), text);
    }
    assert_eq!(
        without_escaped_backticks("(( 1 + 2 )); echo '`'"),
        "(( 1 + 2 )); echo 'x'"
    );
}

fn scan(text: &str, flow: ValueFlow) -> Option<BoundedSubstitutions> {
    let folded = super::heredoc::fold_printed_heredocs(text);
    let text = folded.as_str();
    if text.contains("<<") || text.contains('`') {
        return None;
    }
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut programs = BTreeSet::new();
    let mut receivers = BTreeSet::new();
    let (mut single, mut double, mut escaped) = (false, false, false);
    // The words of the current simple command, and whether the word being read
    // is the target of a redirect.
    let mut words: Vec<String> = Vec::new();
    let mut word = String::new();
    // Whether each finished word, and the one being read, held quoting or
    // an escape: a quoted `"do"` is a program name, not a keyword.
    let mut quoted: Vec<bool> = Vec::new();
    let mut word_quoted = false;
    let mut redirect_target = false;
    // What assignments and exports did with a substitution's output, and
    // which kept names hold a value not read here as a number.
    let mut exports = export::Exports::default();
    let mut index = 0;
    while index < chars.len() {
        let character = chars[index];
        if single {
            single = character != '\'';
            word.push(character);
            out.push(character);
            index += 1;
            continue;
        }
        if escaped {
            escaped = false;
            word.push(character);
            out.push(character);
            index += 1;
            continue;
        }
        if character == '$' && chars.get(index + 1) == Some(&'(') {
            // `$(( … ))` is arithmetic: it expands to a number and runs no
            // program at all. The shell reads the same three characters as a
            // substitution around a subshell only when the arithmetic does
            // not close on a `))` of its own, so `$((count + 1))` is a number
            // and `$((cat id) | sh)` is a pipeline.
            //
            // A substitution inside the arithmetic is read only when it is a
            // clock reading or a count (see `clock`): its output is digits,
            // never a subscript that would run a command of its own.
            let mut read_the_clock = false;
            let arithmetic = match chars.get(index + 2) {
                Some(&'(') => Some(
                    match crate::parser_segments::arithmetic_close(&chars, index) {
                        Some(close) => close,
                        None => {
                            read_the_clock = true;
                            clock::number_arithmetic_close(&chars, index, &mut programs, |count| {
                                inner_programs(count, flow)
                            })?
                        }
                    },
                ),
                _ => None,
            };
            let close = match arithmetic {
                Some(close) => close,
                None => closing_parenthesis(&chars, index + 2)?,
            };
            // `echo "secs=$(( … ))"` hands a number to `echo` inside an
            // argument that only looks like an assignment.
            if arithmetic.is_none()
                && flow == ValueFlow::Assignments
                && login::keeps_the_forge_login(
                    &words,
                    &quoted,
                    &word,
                    &chars[index + 2..close].iter().collect::<String>(),
                )
            {
                // Every program the text starts may read the login, so each
                // counts as receiving it.
                programs.insert("gh".to_owned());
                receivers.extend(named_words(text));
                word.push_str(login::STORED);
                out.push_str(login::STORED);
                index = close + 1;
                continue;
            }
            let argument =
                arithmetic.is_some() && is_assignment(&word) && follows_a_program(&words, &quoted);
            let receiver = receiving_program(
                &words,
                &quoted,
                if argument { "" } else { &word },
                redirect_target,
                flow,
                command_continues(&chars, close + 1, double),
            )?;
            // The number must be the whole value: `n=$(nproc)$m` and
            // `n=x$(nproc)` hold text Bash evaluates as well.
            let number = word.split_once('=').is_some_and(|(_, value)| {
                value.trim_start_matches('"').is_empty()
                    && arithmetic_value::value_ends(&chars, close + 1, double)
                    && (arithmetic.is_some()
                        || arithmetic_value::prints_a_number(
                            &chars[index + 2..close].iter().collect::<String>(),
                        ))
            });
            exports.record(&words, &word, receiver.is_some(), number);
            // Arithmetic prints a number and reaches no program of its own,
            // so it leaves the owner set the rest of the text names.
            //
            // A clock reading's value is not in the text, though: the program
            // that receives it is recorded, so a source that judges that
            // program's arguments still sees one it cannot read here.
            if read_the_clock {
                programs.extend(receiver.clone());
                receivers.extend(receiver.clone());
            }
            let printed = match arithmetic {
                Some(_) => crate::parser_segments::ARITHMETIC_VALUE,
                None => {
                    let inner: String = chars[index + 2..close].iter().collect();
                    programs.extend(inner_programs(&inner, flow)?);
                    programs.extend(receiver.clone());
                    receivers.extend(receiver);
                    OUTPUT
                }
            };
            word.push_str(printed);
            out.push_str(printed);
            index = close + 1;
            continue;
        }
        if character == '<' && !double && chars.get(index + 1) == Some(&'(') {
            // `<(cmd)` runs `cmd` and leaves the path of a pipe the command
            // around it opens for reading. That path is an operand, never a
            // program, an operator or a redirect target, so the shape reads
            // exactly as a printed word does. Inside double quotes the same
            // characters are literal text and never run anything, and `>(cmd)`
            // writes into a program this text does not bound, so neither is
            // read here.
            let close = closing_parenthesis(&chars, index + 2)?;
            let receiver = receiving_program(
                &words,
                &quoted,
                &word,
                redirect_target,
                flow,
                command_continues(&chars, close + 1, double),
            )?;
            exports.record(&words, &word, receiver.is_some(), false);
            let inner: String = chars[index + 2..close].iter().collect();
            programs.extend(inner_programs(&inner, flow)?);
            programs.extend(receiver.clone());
            receivers.extend(receiver);
            word.push_str(OUTPUT);
            out.push_str(OUTPUT);
            index = close + 1;
            continue;
        }
        if character == '$' && chars.get(index + 1) == Some(&'{') {
            // `${NAME}` is one parameter, part of the word it sits in. Bash
            // 5.3 runs `${ cmd; }` and `${| cmd; }`, and a nested
            // substitution runs whatever it names.
            let close = chars[index..].iter().position(|value| *value == '}')? + index;
            let parameter: String = chars[index + 2..close].iter().collect();
            if parameter.is_empty()
                || parameter.starts_with(|value: char| value.is_whitespace() || value == '|')
                || parameter.contains(['$', '`', '(', '{'])
            {
                return None;
            }
            let parameter: String = chars[index..=close].iter().collect();
            word.push_str(&parameter);
            out.push_str(&parameter);
            index = close + 1;
            continue;
        }
        out.push(character);
        index += 1;
        match character {
            '\\' => {
                escaped = true;
                word_quoted = true;
            }
            '\'' if !double => {
                single = true;
                word_quoted = true;
            }
            '"' => {
                double = !double;
                word_quoted = true;
            }
            _ if double => word.push(character),
            '<' | '>' => {
                // `2>` names a descriptor, not an argument.
                if !word.is_empty() && !word.chars().all(|value| value.is_ascii_digit()) {
                    words.push(std::mem::take(&mut word));
                    quoted.push(word_quoted);
                }
                word.clear();
                word_quoted = false;
                redirect_target = true;
                // `>&`, `>>`, `>|` and `<>` are one operator.
                while let Some(&next) = chars.get(index) {
                    if !matches!(next, '&' | '>' | '|' | '<') {
                        break;
                    }
                    out.push(next);
                    index += 1;
                }
            }
            ';' | '&' | '|' | '(' | ')' | '{' | '}' | '\n' => {
                words.clear();
                word.clear();
                quoted.clear();
                word_quoted = false;
                redirect_target = false;
            }
            _ if character.is_whitespace() => {
                if !word.is_empty() {
                    let finished = std::mem::take(&mut word);
                    if redirect_target {
                        redirect_target = false;
                    } else {
                        words.push(finished);
                        quoted.push(word_quoted);
                    }
                    word_quoted = false;
                }
            }
            _ => word.push(character),
        }
    }
    // Quoting that never closes means this reader stopped agreeing with the
    // shell somewhere in the text, and everything after that point was copied
    // without being read: an apostrophe in a trailing comment, as in
    // `id=$(cat id) # don\'t` followed by `echo $(gh pr list)`, swallowed a
    // whole second substitution and left `gh` out of the set the owner check
    // reads. The text is refused rather than read half way, which keeps the
    // evaluation failure it already had.
    if single || double {
        return None;
    }
    // Bash evaluates a name's text inside arithmetic, and a subscript there
    // runs its substitutions, so a kept value read through `$((...))` must
    // be one this read knows prints a number.
    // A name bound to another name (`n=m`) or by `read`/`for` reaches the
    // same evaluation, so with any kept text in play every name arithmetic
    // reads must be bound to a number.
    if !exports.unproven.is_empty()
        && (!arithmetic_value::arithmetic_names(text).is_disjoint(&exports.unproven)
            || arithmetic_value::arithmetic_reads_unbounded_text(text))
    {
        return None;
    }
    // The rewrite read never records an assignment, so this reader is reached
    // only by the reviewability read and the `Arguments` negatives stay exactly
    // where they were.
    if !exports.assigned.is_empty() {
        // A name in an arithmetic expansion reaches the program around it as
        // a number, and the expansion's brackets end no statement.
        let consumers = value_consumers(&without_arithmetic_brackets(text), &exports.assigned)?;
        programs.extend(consumers.iter().cloned());
        receivers.extend(consumers);
    }
    // An exported value reaches every program the rest of the text starts,
    // through its environment rather than its arguments, so each of them is
    // a receiver whether or not it expands the name.
    if exports.exported {
        receivers.extend(named_words(text));
    }
    Some(BoundedSubstitutions {
        text: out,
        programs,
        receivers,
        exported: exports.exported,
        exported_ordinary: exports.ordinary,
    })
}

/// Whether another word of the same simple command follows the position.
///
/// `NAME=$(...)` that stands alone keeps the output as a value the rest of the
/// text expands. `GH_HOST=$(cat host.txt) gh pr list` hands it straight to the
/// command beside it as a setting that program reads, which is neither a value
/// this reader follows nor an argument, so the two shapes are told apart by
/// what comes after the assignment rather than by what came before it.
///
/// The lookahead starts at the word *after* the one the substitution sits in.
/// `latest="$(cat VERSION)"` closes its quote after the `)`, and reading that
/// quote as a following program made an everyday spelling of a standalone
/// assignment look like a prefix, so the value was never followed and the
/// command kept the block this pass exists to remove.
fn command_continues(chars: &[char], start: usize, quoted: bool) -> bool {
    let (mut single, mut double, mut escaped) = (false, quoted, false);
    let mut words = vec![String::new()];
    for character in chars.get(start.min(chars.len())..).unwrap_or_default() {
        let character = *character;
        if single {
            single = character != '\'';
        } else if escaped {
            escaped = false;
        } else {
            match character {
                '\\' => escaped = true,
                '\'' if !double => single = true,
                '"' => double = !double,
                ';' | '&' | '|' | '\n' if !double => break,
                // A `#` that opens a word starts a comment, and the shell runs
                // nothing after it: `id=$(cat id) # keep $id` is a standalone
                // assignment, not a setting prefix for a command named `#`.
                // Inside quoting it is ordinary text, so the word the
                // substitution sits in has to close before a `#` reads that
                // way: `T="$(cat id) #s" gh pr view 12` still runs `gh`.
                '#' if !double && words.len() > 1 && words.last().is_some_and(String::is_empty) => {
                    break
                }
                _ if character.is_whitespace() && !double => {
                    words.push(String::new());
                    continue;
                }
                _ => {}
            }
        }
        if let Some(word) = words.last_mut() {
            word.push(character);
        }
    }
    // The first word is the tail of the word the substitution sits in, never a
    // program the value is handed to.
    words
        .iter()
        .skip(1)
        .filter(|raw| !raw.is_empty())
        .any(|raw| !is_assignment(raw) && !SHELL_PREFIXES.contains(&program_name(raw).as_str()))
}

/// Whether the text expands a parameter one of `names` holds.
///
/// A saved value is read as `$NAME`, as `${NAME}` and through every parameter
/// operator — `${NAME:-fallback}`, `${NAME%%/*}`, `${#NAME}` — so the name is
/// taken out of the reference rather than matched against two spellings.
/// Missing a reference drops the receiver that owns the value, which is the
/// one thing this pass may not do.
fn expands_a_name(piece: &str, names: &BTreeSet<String>) -> bool {
    let chars: Vec<char> = piece.chars().collect();
    let mut index = 0;
    while index < chars.len() {
        if chars[index] != '$' {
            index += 1;
            continue;
        }
        let mut start = index + 1;
        if chars.get(start) == Some(&'{') {
            start += 1;
            // `${#NAME}` is the value's length and `${!NAME}` reads the name
            // the value holds: the parameter still follows the operator.
            while matches!(chars.get(start), Some(&('#' | '!'))) {
                start += 1;
            }
        }
        let mut end = start;
        while chars
            .get(end)
            .is_some_and(|value| value.is_ascii_alphanumeric() || *value == '_')
        {
            end += 1;
        }
        if names.contains(&chars[start..end].iter().collect::<String>()) {
            return true;
        }
        index = end.max(index + 1);
    }
    false
}

/// The programs the text hands a value one of `names` holds.
///
/// A value an assignment keeps reaches the commands that expand the name, so
/// those are its receivers: `TARGET=$(cat id); gh pr view $TARGET` hands the
/// output to `gh` exactly as `gh pr view "$(cat id)"` does, and the owner that
/// judges `gh` arguments still refuses text it cannot read.
///
/// A statement that reads the value without naming the program it reaches is
/// `None`: an owner this reader cannot name is exactly the evaluation failure
/// the pass has to keep. A subshell or a brace group around the statement is
/// read through, because `(gh pr view $TARGET)` runs `gh` and taking the
/// bracket as the receiver would hand the owner check a name no extension can
/// own.
fn value_consumers(text: &str, names: &BTreeSet<String>) -> Option<BTreeSet<String>> {
    let mut consumers = BTreeSet::new();
    let mut names = names.clone();
    for piece in statements(text)? {
        if !expands_a_name(&piece, &names) {
            continue;
        }
        // `for p in "$x"; do echo "$p"; done` hands the value to the loop's
        // own name, and the body is where a program receives it. The loop
        // name is followed from here on like the name the assignment kept,
        // so the body's programs join the receivers.
        if let Some(name) = loop_name(&piece) {
            names.insert(name);
            continue;
        }
        let mut receiver = None;
        for raw in piece.split_whitespace() {
            let raw = raw.trim_start_matches(['{', '}']);
            let name = program_name(raw);
            if raw.is_empty()
                || raw.starts_with('-')
                || is_assignment(raw)
                || SHELL_PREFIXES.contains(&name.as_str())
            {
                continue;
            }
            // A program position built from an expansion names whatever the
            // value holds, and one that is quoting alone names nothing this
            // reader can hand an owner check.
            if raw.contains('$') || name.is_empty() {
                return None;
            }
            // A construct that rebinds the value to a name this reader does
            // not follow hands it to a program the text names nowhere this
            // scan reads: in `for t in $TARGET; do gh pr view $t; done` the
            // receiver is `for`, and taking that for the owner would drop
            // `gh` from the set the owner check reads.
            if matches!(
                name.as_str(),
                "for"
                    | "select"
                    | "set"
                    | "read"
                    | "mapfile"
                    | "readarray"
                    | "getopts"
                    | "done"
                    | "eval"
                    // These copy the value to a second name the tracker never
                    // followed, so `T=$(cat id); export U=$T; gh pr view $U`
                    // read `export` for the receiver and left `gh` out of the
                    // set the owner check reads.
                    | "export"
                    | "declare"
                    | "local"
                    | "readonly"
                    | "typeset"
            ) {
                return None;
            }
            receiver = Some(name);
            break;
        }
        match receiver {
            Some(receiver) => {
                consumers.insert(receiver);
            }
            None if assigns_followed_names(&piece, &names) => {}
            None => return None,
        }
    }
    Some(consumers)
}

/// Whether a statement only puts values in names `names` already follows, as
/// `n=$((n+1))` does: no program receives the value there and it gains no
/// second name. `U=$T` copies it to one this reader does not follow, and
/// after `command`, `builtin` or `nohup` the word names a program.
fn assigns_followed_names(piece: &str, names: &BTreeSet<String>) -> bool {
    let mut words = piece
        .split_whitespace()
        .skip_while(|word| {
            SHELL_PREFIXES.contains(word) && !matches!(*word, "command" | "builtin" | "nohup")
        })
        .peekable();
    words.peek().is_some()
        && words.all(|word| {
            word.split_once('=')
                .is_some_and(|(name, _)| names.contains(name))
        })
}

/// The name a `for NAME in WORDS` header binds, when the statement is exactly
/// that header with a plain name. A `select` loop, a C-style `for ((...))`,
/// a header with no `in`, and a quoted or built name are `None`, and the
/// statement is read as before.
fn loop_name(piece: &str) -> Option<String> {
    let mut words = piece.split_whitespace();
    let keyword = words.next()?;
    let keyword = keyword.trim_start_matches(['{', '}']);
    let keyword = if keyword == "do" || keyword == "then" || keyword == "else" {
        words.next()?
    } else {
        keyword
    };
    if keyword != "for" {
        return None;
    }
    let name = words.next()?;
    let plain = name
        .chars()
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
        && name
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '_');
    (plain && words.next() == Some("in")).then(|| name.to_owned())
}

/// The text's statements, split where the shell reads a separator.
///
/// A `(`, a `)` or a `|` inside a quoted word is ordinary text:
/// `printf "(%s)" "$version"` is one statement whose program is `printf`.
/// Splitting on the parenthesis cut it in half and left a piece whose first
/// word was quoting, so the receiver that owns the value was lost.
///
/// A `#` that opens a word starts a comment the shell runs nothing from, so
/// the rest of the line is dropped rather than read as a statement whose
/// program is `#`. Text whose quoting never closes is `None`: an open quote
/// swallows every separator after it, and the piece holding the value would
/// carry words belonging to statements that are not its own.
fn statements(text: &str) -> Option<Vec<String>> {
    let mut pieces = vec![String::new()];
    let (mut single, mut double, mut escaped, mut comment) = (false, false, false, false);
    let mut word_start = true;
    for character in text.chars() {
        if comment {
            if character == '\n' {
                comment = false;
                pieces.push(String::new());
                word_start = true;
            }
            continue;
        }
        // A backslash puts the character after it inside the word, a space
        // included, so `echo a\ #` is one word and the `#` is ordinary text.
        let escaped_here = escaped && !single;
        if single {
            single = character != '\'';
        } else if escaped {
            escaped = false;
        } else {
            match character {
                '\\' => escaped = true,
                '\'' if !double => single = true,
                '"' => double = !double,
                '#' if !double && word_start => {
                    comment = true;
                    continue;
                }
                '\n' | ';' | '&' | '|' | '(' | ')' if !double => {
                    pieces.push(String::new());
                    word_start = true;
                    continue;
                }
                _ => {}
            }
        }
        word_start = !escaped_here && !single && !double && character.is_whitespace();
        if let Some(piece) = pieces.last_mut() {
            piece.push(character);
        }
    }
    (!single && !double).then_some(pieces)
}

/// The program a substitution's result reaches, or `None` when this text does
/// not name it.
///
/// Output glued to the command's first word is part of the program name, and
/// output read before any word is an assignment or a prefix: neither is an
/// argument. A launcher such as `timeout` or `sudo`, or a `find -exec`, runs
/// a program named by a later word, and an option in command position, such as
/// the `-p` of `command -p`, can be followed by the program itself. `env
/// NAME=$(...)` and `make NAME=$(...)` set a variable the program reads, so a
/// word shaped like a setting is never read as a substitution's result
/// whatever program receives it. The POSIX dot builtin runs what it is given
/// as shell code, exactly as `source` does, so it is refused the same way.
fn receiving_program(
    words: &[String],
    quoted: &[bool],
    word: &str,
    redirect_target: bool,
    flow: ValueFlow,
    followed: bool,
) -> Option<Option<String>> {
    if redirect_target {
        return None;
    }
    if is_assignment(word) {
        // `NAME=$(...)` keeps the output as a value: no program receives it
        // here. The reviewability read follows that value to the commands
        // that expand the name; the rewrite read stops, because a prefix
        // assignment hands the value straight to the program the rest of this
        // command names and `env NAME=` and `make NAME=` are settings whatever
        // program receives them.
        // A bare `do`, `then`, `else` or `elif` opens the body of a loop or a
        // conditional, so `for e in a; do sum=$(...); done` keeps the value
        // exactly as the same assignment on its own does. Quoted or escaped,
        // the same word is a program receiving the assignment as an argument.
        let standalone = words.iter().zip(quoted).all(|(word, quoted)| {
            !quoted && matches!(word.as_str(), "do" | "then" | "else" | "elif")
        }) || declares(words, quoted);
        return (flow == ValueFlow::Assignments && standalone && !followed).then_some(None);
    }
    let start = words
        .iter()
        .take_while(|word| SHELL_PREFIXES.contains(&word.as_str()))
        .count();
    let at = start
        + words[start..]
            .iter()
            .position(|word| !is_assignment(word))?;
    let receiver = &words[at];
    let name = program_name(receiver);
    if receiver.starts_with('-')
        || name == "."
        || (INTERPRETERS.contains(&name.as_str())
            && !hands_to_a_named_program(&name, &words[at + 1..]))
        || LAUNCHERS.contains(&name.as_str())
        || words
            .iter()
            .any(|word| matches!(word.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir"))
    {
        return None;
    }
    Some(Some(name))
}

/// Interpreters whose first word, when it is not an option, is the file they
/// run. Every word after that file is an argument the script receives.
/// `node` is left out because `node inspect` names a subcommand there.
const SCRIPT_RUNNERS: &[&str] = &[
    "sh", "bash", "zsh", "dash", "ksh", "ash", "python", "python2", "python3", "perl", "ruby",
    "php", "lua",
];

/// Python flags that take no value, so the word after them is still the file
/// or the `-m` that names what runs.
const PYTHON_FLAGS: &[&str] = &["-B", "-E", "-I", "-O", "-S", "-b", "-q", "-s", "-u"];

/// Whether an interpreter receives the output as an argument of a script the
/// text names, rather than as code, a script path or an option value.
///
/// `bash scripts/run.sh $(git rev-parse HEAD)` hands the printed SHA to
/// `run.sh` as `$1`, exactly as the same command with the SHA typed out does,
/// and that command reaches review. Refusing every interpreter blocked it with
/// no approval left to give. The script must already stand before the output
/// as a plain word with no option ahead of it: `bash -c`, `python3 -m`,
/// `bash +O name` and `bash $(...)` leave the output where it can be code or
/// the file that runs, so they keep the evaluation failure.
fn runs_a_named_script(name: &str, operands: &[String]) -> bool {
    SCRIPT_RUNNERS.contains(&name)
        && operands.first().is_some_and(|script| {
            // A quote or an escape can hide an option: the shell reads
            // `''-c`, `"-c"` and `\-c` as `-c`, which runs the output as code.
            !script.starts_with(['-', '+'])
                && !script.contains(['$', '`', '(', ')', '<', '>', '=', '{', '\'', '"', '\\'])
                && !script.contains(OUTPUT)
        })
}

/// Whether the output is an argument of a script or a module the launch names.
///
/// Python may carry flags that take no value first, and `python3 -m NAME`
/// names a module the way a path names a file. `node inspect` names a
/// subcommand, so Node's first word has to look like a file.
fn hands_to_a_named_program(name: &str, operands: &[String]) -> bool {
    if name == "node" {
        return operands.first().is_some_and(|script| {
            [".js", ".mjs", ".cjs"]
                .iter()
                .any(|end| script.ends_with(end))
                && runs_a_named_script("sh", operands)
        });
    }
    let mut operands = operands;
    if name.starts_with("python") {
        let flags = operands
            .iter()
            .take_while(|word| PYTHON_FLAGS.contains(&word.as_str()))
            .count();
        operands = &operands[flags..];
        if let [module, rest @ ..] = operands {
            if module == "-m" {
                operands = rest;
            }
        }
    }
    runs_a_named_script(name, operands)
}

/// The text inside each `$(...)`. `None` when one is spelled with backticks
/// or is left open.
pub(super) fn substitution_bodies(text: &str) -> Option<Vec<String>> {
    if text.contains('`') {
        return None;
    }
    let chars: Vec<char> = text.chars().collect();
    let mut bodies = Vec::new();
    let mut index = 0;
    while index < chars.len() {
        if chars[index..].starts_with(&['$', '(']) {
            let end = closing_parenthesis(&chars, index + 2)?;
            bodies.push(chars[index + 2..end].iter().collect());
            index = end;
        }
        index += 1;
    }
    Some(bodies)
}

/// Whether every expansion in `text`, a command whose substitutions already
/// read as the word they print, stands as an argument of a program or of the
/// script an interpreter names, and such a script receives one of them. `trap`
/// runs its argument as code.
pub(super) fn expansions_are_arguments(text: &str) -> bool {
    let expands = |word: &str| word.contains(['$', '`']) || word.contains(OUTPUT);
    let ends = |character| matches!(character, ';' | '&' | '|' | '\n' | '(' | ')');
    let Some(pieces) = super::compound::split_unquoted(text, ends) else {
        return false;
    };
    let mut a_script_receives_one = false;
    let bounded = pieces.into_iter().all(|piece| {
        let Some(words) = super::compound::split_unquoted(piece, char::is_whitespace) else {
            return false;
        };
        let words: Vec<String> = words
            .into_iter()
            .filter(|word| !word.is_empty())
            .skip_while(|word| {
                matches!(
                    *word,
                    "do" | "then" | "else" | "elif" | "if" | "while" | "until" | "!" | "{" | "time"
                )
            })
            .map(str::to_owned)
            .collect();
        if !words.iter().any(|word| expands(word)) {
            return true;
        }
        let name = program_name(&words[0]);
        if expands(&words[0]) || words[0].contains(['\'', '"', '\\', '=']) {
            return false;
        }
        if INTERPRETERS.contains(&name.as_str()) {
            a_script_receives_one = true;
            return hands_to_a_named_program(&name, &words[1..]);
        }
        !matches!(name.as_str(), "trap" | "alias" | ".") && !LAUNCHERS.contains(&name.as_str())
    });
    bounded && a_script_receives_one
}

/// Builtins that keep `NAME=VALUE` in this shell the way a bare assignment
/// does. `export` also hands it to every later program's environment.
const DECLARATIONS: &[&str] = &["export", "local", "readonly"];

/// Whether the words before an assignment are one plain declaration builtin,
/// optionally opening a loop or conditional body.
///
/// `export VERSION=$(git describe --tags)` keeps the output exactly as
/// `VERSION=$(git describe --tags)` does, yet the leading `export` read as a
/// program receiving the assignment as an argument, so the value was never
/// followed and the command blocked with no approval to give. An option such
/// as `export -f` or `local -n` changes what the word means, and a quoted
/// builtin name is an ordinary program, so neither is read here.
fn declares(words: &[String], quoted: &[bool]) -> bool {
    let mut read = words.iter().zip(quoted).skip_while(|(word, quoted)| {
        !**quoted && matches!(word.as_str(), "do" | "then" | "else" | "elif")
    });
    // `declare -x` and `typeset -x` export as `export` does. Any other option,
    // such as `-n`, `-i` or `-a`, changes what the assignment means.
    match (read.next(), read.next(), read.next()) {
        (Some((word, false)), None, None) => DECLARATIONS.contains(&word.as_str()),
        (Some((word, false)), Some((option, false)), None) => {
            matches!(word.as_str(), "declare" | "typeset") && option == "-x"
        }
        _ => false,
    }
}

/// Whether the word being read is an argument of a program the command
/// already names, rather than an assignment in front of it: some earlier word
/// is neither an assignment, a bare `do`, `then`, `else` or `elif`, nor a
/// declaration such as `export`.
fn follows_a_program(words: &[String], quoted: &[bool]) -> bool {
    !declares(words, quoted)
        && words.iter().zip(quoted).any(|(word, quoted)| {
            !is_assignment(word)
                && (*quoted || !matches!(word.as_str(), "do" | "then" | "else" | "elif"))
        })
}

/// The `)` that closes a substitution opened just before `start`. A nested
/// parenthesis, an unterminated quote or a missing close is `None`.
pub(super) fn closing_parenthesis(chars: &[char], start: usize) -> Option<usize> {
    let (mut single, mut double, mut escaped) = (false, false, false);
    for (index, &character) in chars.iter().enumerate().skip(start) {
        if single {
            single = character != '\'';
        } else if escaped {
            escaped = false;
        } else {
            match character {
                '\\' => escaped = true,
                '\'' if !double => single = true,
                '"' => double = !double,
                ')' if !double => return Some(index),
                '(' if !double => return None,
                _ => {}
            }
        }
    }
    None
}

/// The programs a substitution's text runs when each is named and plain.
/// A `#` is refused along with the other shell punctuation: the scan for the
/// closing `)` does not read comments, so a `)` inside one ends the text early
/// and the words after it would never reach this list.
fn inner_programs(inner: &str, flow: ValueFlow) -> Option<Vec<String>> {
    // `$(git -C "$d" branch --show-current 2>/dev/null)` keeps the branch and
    // drops the error a folder that is not a repository prints. A redirect
    // that only discards or merges output writes nowhere and starts nothing,
    // yet its `>` refused the substitution below, so a loop that read every
    // folder's branch blocked with no approval to give. Only whole unquoted
    // words such as `2>/dev/null` and `2>&1` are dropped; any other redirect
    // keeps the refusal.
    let quieted = super::redirections::without_discarded_output(inner);
    // `node --version` asks for one line and runs nothing, so a step that is
    // only a version query reads as `true` (`version_query`).
    let quieted = super::version_query::without_version_queries(&quieted);
    let inner = quieted.as_str();
    // `$(shasum -a 256 a.js | awk '{print $1}')` is the everyday way to keep
    // one field of a program's output. An `awk` whose program only filters and
    // prints starts nothing, and the reader outside a substitution already
    // reads it as `true`; reading the same program here keeps its braces and
    // `$1` from refusing the substitution, which left a block with no approval
    // to give. A program that names `system`, `getline` or a pipe keeps its
    // words and is refused below as before.
    let unawked;
    // The rewrite drops every word of the awk command, so it runs only on a
    // text with no nested substitution: `awk -vX="$(gh pr list)"` would
    // otherwise lose the program its option value starts.
    let nested = inner.contains("$(") || inner.contains(['`', '<', '>']);
    let named = named_words(inner);
    // The filter still runs, so an extension that owns it still judges it.
    let mut filters: Vec<String> = Vec::new();
    let inner = if !nested
        && named
            .iter()
            .any(|name| matches!(name.as_str(), "awk" | "gawk" | "mawk" | "nawk"))
    {
        unawked = super::without_plain_awk(inner);
        if unawked.as_str() != inner {
            filters = ["awk", "gawk", "mawk", "nawk"]
                .into_iter()
                .filter(|name| named.contains(*name))
                .map(str::to_owned)
                .collect();
        }
        unawked.as_str()
    } else {
        inner
    };
    // `find . \( -name '*.js' -o -name '*.ts' \) -print` groups its tests
    // with escaped parentheses, and `\!` negates one. The backslash makes each
    // a literal word that find reads, not a subshell, so the loop that walks
    // such a list was refused here and blocked with no approval to give. Those
    // words are read as the find operators they are; any other parenthesis or
    // escape keeps the refusal below.
    let regrouped;
    let find_walk = runs_a_find_walk(inner);
    let inner = if find_walk {
        regrouped = with_printf_formats_covered(&with_find_operators_as_words(inner));
        regrouped.as_str()
    } else {
        inner
    };
    // Quoting makes `grep -l "a\|b"` and `rg -n 'fn \w+('` pass their
    // punctuation to the program as pattern text. Reading those characters as
    // shell syntax refused the substitution, and a search a release script
    // runs every day blocked with no approval to give. The checks below read
    // the text with that literal quoted text masked; the backslashes that
    // change how quoting ends stay visible and keep the refusal. A `find`
    // walk reads escaped operators of its own, so its text is checked as
    // written.
    let unquoted = if find_walk {
        inner.to_owned()
    } else {
        quoted_literals_masked(inner)
    };
    // A `$` inside single quotes is a character the program reads, so the
    // names are read with single-quoted text masked: `grep -c '^M$'` ends its
    // pattern with an anchor, not with an ANSI-C quote. Every other `$` is
    // read as written, a double-quoted `"${X@P}"` included.
    if unquoted.contains(['`', '<', '>', '(', ')', '\n', '#'])
        || inner.contains("$(")
        || !expansions_are_names(&mask::single_quoted_masked(inner))
    {
        return None;
    }
    let mut programs = Vec::new();
    let mut plain = inner.to_owned();
    // An `-exec` action runs a program only this reader names, whatever
    // spelling ends its body: `-exec basename {} \;` and `-exec basename ';'`
    // are the same walk, so the brace-free one must not skip the reader that
    // refuses an interpreter, a launcher or an expansion standing there.
    //
    // An action only runs something when a walker is there to run it. The
    // action is read out of `named_words`, so a quoted `"-exec"` cannot hide
    // one, and the walker is read out of the command positions, because a
    // name that is only an argument runs nothing: `rg -l -- "-exec" src` and
    // `rg -l -- "-exec" tools/gfind` are ordinary searches.
    //
    // `gfind` and `/opt/homebrew/bin/gnufind` run the same walk, so every
    // command whose name ends in `find` reaches `find_exec_programs`, which
    // refuses the spellings it does not recognise.
    let named = named_words(inner);
    let walks = flow == ValueFlow::Assignments
        && super::EXEC_ACTIONS
            .iter()
            .any(|action| named.contains(*action))
        && runs_a_find_walk(inner);
    if unquoted.contains(['{', '}', '\\']) {
        // `{}` is find's placeholder for the path it found and `\;` ends an
        // `-exec` body: neither opens a brace group nor hides punctuation, and
        // the walk's programs are the ones `find_exec_programs` already reads
        // outside a substitution. Any other brace or escape stays refused.
        if !walks {
            return None;
        }
        plain = inner.replace("{}", " ").replace("\\;", " ");
        if plain.contains(['{', '}', '\\']) {
            return None;
        }
    }
    if walks {
        let walked = find_exec_programs(inner)?;
        if walked.is_empty() {
            return None;
        }
        programs.extend(walked);
    }
    // An interpreter runs text this scan does not hold. The rewrite read looks
    // for its name anywhere in the substitution; the reviewability read looks
    // at the programs it runs, because a word such as `versions/node` inside a
    // path the substitution reads starts nothing.
    if flow != ValueFlow::Assignments
        && named
            .iter()
            .any(|name| INTERPRETERS.contains(&name.as_str()))
    {
        return None;
    }
    let mut scripts = Vec::new();
    for command in split_commands(&plain)? {
        let Some(first) = command.split_whitespace().next() else {
            continue;
        };
        // `~/bin/tool` and `$HOME/bin/tool` name the program `tool` in a
        // fixed folder, as they do outside a substitution.
        let raw = first.trim_matches(['\'', '"']);
        let first = raw
            .strip_prefix("~/")
            .or_else(|| raw.strip_prefix("$HOME/"))
            .unwrap_or(raw);
        let name = program_name(first);
        if first.is_empty()
            || first.starts_with('-')
            || is_assignment(first)
            || !first
                .chars()
                .all(|value| value.is_ascii_alphanumeric() || "._-/+".contains(value))
            || SHELL_PREFIXES.contains(&name.as_str())
            || LOOKUPS.contains(&name.as_str())
        {
            return None;
        }
        // `$(bash check.sh)` runs the named file, as `bash check.sh` does on
        // its own. The caller reads that file, or refuses the text.
        let operands: Vec<String> = command
            .split_whitespace()
            .skip(1)
            .map(str::to_owned)
            .collect();
        if flow == ValueFlow::Assignments && runs_a_named_script(&name, &operands) {
            scripts.push(name);
            continue;
        }
        programs.push(name);
    }
    if flow == ValueFlow::Assignments
        && programs
            .iter()
            .any(|name| INTERPRETERS.contains(&name.as_str()))
    {
        return None;
    }
    programs.extend(filters);
    programs.extend(scripts);
    (!programs.is_empty()).then_some(programs)
}

/// The text with the format of every find `-printf` action replaced by a
/// plain `%p`.
///
/// `find docs -type d -printf '%f\n'` prints each name on a line of its own.
/// The format is text find expands, never shell syntax, yet the find walk is
/// checked as written and the `\` of its `\n` refused the substitution, so
/// keeping the newest folder's name blocked with no approval to give. Only a
/// single-quoted format, or a double-quoted one with no `$` or backtick, is
/// replaced, and only after the exact word `-printf`: `-fprintf` writes a
/// file and keeps its refusal.
fn with_printf_formats_covered(inner: &str) -> String {
    let chars: Vec<char> = inner.chars().collect();
    let mut out = String::with_capacity(inner.len());
    let mut index = 0;
    while index < chars.len() {
        let at_word = index == 0 || chars[index - 1].is_whitespace();
        let action: String = chars[index..].iter().take(8).collect();
        if at_word && action == "-printf " {
            let mut start = index + 7;
            while chars.get(start).is_some_and(|value| *value == ' ') {
                start += 1;
            }
            if let Some(&quote) = chars.get(start).filter(|value| matches!(value, '\'' | '"')) {
                if let Some(length) = chars[start + 1..].iter().position(|value| *value == quote) {
                    let end = start + 1 + length;
                    let format = &chars[start + 1..end];
                    let plain =
                        quote == '\'' || !format.iter().any(|value| matches!(value, '$' | '`'));
                    let closed = chars.get(end + 1).is_none_or(|next| {
                        next.is_whitespace() || matches!(next, ';' | '|' | '&' | ')')
                    });
                    if plain && closed {
                        out.push_str("-printf '%p'");
                        index = end + 1;
                        continue;
                    }
                }
            }
        }
        out.push(chars[index]);
        index += 1;
    }
    out
}

/// Whether a command in the substitution's text is a `find` walk.
fn runs_a_find_walk(inner: &str) -> bool {
    split_find_commands(inner).into_iter().any(|piece| {
        let words: Vec<&str> = piece.split_whitespace().collect();
        super::xargs::command_index(&words).is_some_and(|index| {
            // `"find"` and `fi\nd` run the same walk, so the quoting
            // comes off before the name is read, exactly as
            // `named_words` reads the rest of the text.
            let unquoted: String = words[index]
                .chars()
                .filter(|character| !matches!(character, '\'' | '"' | '\\'))
                .collect();
            super::command_basename(&unquoted).ends_with("find")
        })
    })
}

/// Split shell command positions without treating separators inside quotes or
/// escaped separators as command boundaries. This keeps text such as
/// `printf '%s' 'x; find'` from making `find` look like a walker.
fn split_find_commands(inner: &str) -> Vec<String> {
    let chars: Vec<char> = inner.chars().collect();
    let mut commands = vec![String::new()];
    let (mut single, mut double, mut escaped) = (false, false, false);
    for character in chars {
        if escaped {
            escaped = false;
            commands
                .last_mut()
                .expect("command segment")
                .push(character);
            continue;
        }
        if single {
            single = character != '\'';
            commands
                .last_mut()
                .expect("command segment")
                .push(character);
            continue;
        }
        if double {
            if character == '"' {
                double = false;
            } else if character == '\\' {
                escaped = true;
            }
            commands
                .last_mut()
                .expect("command segment")
                .push(character);
            continue;
        }
        match character {
            '\\' => {
                escaped = true;
                commands
                    .last_mut()
                    .expect("command segment")
                    .push(character);
            }
            '\'' => {
                single = true;
                commands
                    .last_mut()
                    .expect("command segment")
                    .push(character);
            }
            '"' => {
                double = true;
                commands
                    .last_mut()
                    .expect("command segment")
                    .push(character);
            }
            '\n' | ';' | '&' | '|' | '(' | ')' | '`' => {
                commands.push(String::new());
            }
            _ => commands
                .last_mut()
                .expect("command segment")
                .push(character),
        }
    }
    commands
}

/// The text with each whole unquoted `\(`, `\)` and `\!` word read as a
/// plain operator word. One that starts a command keeps its backslash, so a
/// program named by it is still refused.
fn with_find_operators_as_words(inner: &str) -> String {
    const OPERATOR: &str = "guard_find_operator";
    let chars: Vec<char> = inner.chars().collect();
    let mut out = String::with_capacity(inner.len());
    let (mut single, mut double, mut command_start) = (false, false, true);
    let mut index = 0;
    while index < chars.len() {
        let character = chars[index];
        let word_start = index == 0 || chars[index - 1].is_whitespace();
        let word_end = chars
            .get(index + 2)
            .is_none_or(|next| next.is_whitespace() || matches!(next, ';' | '&' | '|'));
        if !single
            && !double
            && !command_start
            && character == '\\'
            && word_start
            && word_end
            && matches!(chars.get(index + 1), Some('(' | ')' | '!'))
        {
            out.push_str(OPERATOR);
            index += 2;
            continue;
        }
        if single {
            single = character != '\'';
        } else if character == '\\' && !single {
            // An escape keeps the next character literal, whatever it is.
            out.push(character);
            if let Some(&next) = chars.get(index + 1) {
                out.push(next);
            }
            command_start = false;
            index += 2;
            continue;
        } else if character == '\'' && !double {
            single = true;
        } else if character == '"' {
            double = !double;
        }
        if !single && !double && matches!(character, '\n' | ';' | '&' | '|') {
            command_start = true;
        } else if !character.is_whitespace() {
            command_start = false;
        }
        out.push(character);
        index += 1;
    }
    out
}

/// The commands of a substitution's text, split on `|`, `||`, `&&` and `;`
/// outside quotes. A lone `&` would start a job the substitution never waits
/// for, so it is `None`.
fn split_commands(inner: &str) -> Option<Vec<String>> {
    let chars: Vec<char> = inner.chars().collect();
    let mut commands = vec![String::new()];
    let (mut single, mut double) = (false, false);
    let mut index = 0;
    while index < chars.len() {
        let character = chars[index];
        index += 1;
        if single {
            single = character != '\'';
        } else if character == '\'' && !double {
            single = true;
        } else if character == '"' {
            double = !double;
        } else if !double && matches!(character, '|' | ';' | '&') {
            let doubled = matches!(character, '|' | '&') && chars.get(index) == Some(&character);
            if character == '&' && !doubled {
                return None;
            }
            if doubled {
                index += 1;
            }
            commands.push(String::new());
            continue;
        }
        commands.last_mut()?.push(character);
    }
    (!single && !double).then_some(commands)
}

/// The substitution's text with every character quoting makes literal
/// replaced by `_`.
///
/// Inside single quotes nothing is special. Inside double quotes `$` and a
/// backtick still expand, so they stay. A backslash there escapes only `$`, a
/// backtick, `"`, `\` and a newline; such a backslash stays visible, because
/// it changes where the quoted text ends and the readers here do not follow
/// escapes. Any other backslash inside double quotes is a literal one. The
/// quote marks and all unquoted text are kept as written.
fn quoted_literals_masked(inner: &str) -> String {
    let chars: Vec<char> = inner.chars().collect();
    let mut out = String::with_capacity(inner.len());
    let (mut single, mut double) = (false, false);
    for (index, &character) in chars.iter().enumerate() {
        if single {
            single = character != '\'';
            out.push(if single { '_' } else { character });
        } else if double {
            match character {
                '"' => {
                    double = false;
                    out.push(character);
                }
                // `"x$"`: a `$` the closing quote follows is a character.
                '$' if chars.get(index + 1) == Some(&'"') => out.push('_'),
                '$' | '`' => out.push(character),
                '\\' if matches!(chars.get(index + 1), Some('$' | '`' | '"' | '\\' | '\n')) => {
                    out.push(character)
                }
                _ => out.push('_'),
            }
        } else {
            match character {
                '\'' => single = true,
                '"' => double = true,
                _ => {}
            }
            out.push(character);
        }
    }
    out
}

/// Every `$` starts a plain parameter name, such as `$PWD`, `$1` or `$?`.
fn expansions_are_names(inner: &str) -> bool {
    let chars: Vec<char> = inner.chars().collect();
    chars.iter().enumerate().all(|(index, &character)| {
        character != '$'
            || chars
                .get(index + 1)
                .is_some_and(|next| next.is_ascii_alphanumeric() || matches!(next, '_' | '?'))
    })
}

/// A program word as the floor names it: lowercase, its basename, without a
/// Windows suffix.
fn program_name(word: &str) -> String {
    let lowered = word.trim_matches(['\'', '"']).to_ascii_lowercase();
    let base = lowered.rsplit(['/', '\\']).next().unwrap_or_default();
    base.strip_suffix(".exe")
        .or_else(|| base.strip_suffix(".cmd"))
        .unwrap_or(base)
        .to_owned()
}

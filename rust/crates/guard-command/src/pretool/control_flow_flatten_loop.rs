//! The `while` and `until` shapes one flattened pass describes.
//!
//! A loop is the same shape as a conditional only when one pass stands for
//! every iteration it could run. Two loops are: a `read` that empties a
//! redirected file, which ends at that file's end, and a wait that asks the same
//! questions until they succeed, whose body only sleeps. Every other loop keeps
//! its review, and the reasons each shape is taken are written beside it.

use super::super::for_loop_unroll::body::{
    body_items, body_items_rewriting_references, redirect_tail,
};
use super::super::for_loop_unroll::{ordinary_loop_name, valid_identifier};
use super::{assemble, collect};

/// The two `while` shapes one flattened pass describes: a read that empties a
/// redirected file, and a wait that asks one question until it succeeds.
pub(super) fn flatten_loop(rest: &str) -> Option<String> {
    flatten_read_loop(rest).or_else(|| flatten_wait(rest))
}

/// `while read NAME...; do LIST; done < FILE`, the one loop shape a single
/// flattened pass describes. The read ends at the file's end, so the loop
/// stops on its own, and a body that opens no output keeps every iteration
/// doing the work that one pass already stands for. A loop whose test is
/// anything else may never end, and a body that writes would repeat its
/// effect for as long as it runs, so neither is flattened here.
///
/// The flat list reads the redirected file and then runs the body. `read`
/// itself only binds a name from that file, so the read of the file is the
/// whole of what the loop's test reaches.
///
/// The body keeps its references to the one name the `read` binds. Reading a
/// line of a file into a name leaves text no proof resolves, and so does the
/// value the surrounding shell holds under that name, so the flat list and
/// the loop are read the same way. `while read -r line; do echo "$line";
/// done < list.txt` is the shape a developer writes to walk a list, and it
/// reaches nothing `cat list.txt; echo "$line"` does not.
fn flatten_read_loop(rest: &str) -> Option<String> {
    let (test, _, after_test) = body_items(rest, "", &["do"])?;
    let name = read_bound_name(&test)?;
    // The body reads the name the `read` binds, and the flat list reads an
    // expansion of that same name. Neither is text a proof resolves -- a line
    // of the file is as unknown as whatever the shell already holds -- so the
    // two are read the same way and the flat list stands for the work the
    // loop did. The body grammar refuses any other expansion, because it
    // would name a value the loop never bound.
    let (body, _, tail) = body_items_rewriting_references(after_test, &name, &["done"])?;
    // A `read` that fills several names, or none, leaves no single name to
    // carry, so a body that expands anything at all keeps its review.
    if name.is_empty() && body.iter().any(|(text, _)| text.contains('$')) {
        return None;
    }
    let source = read_source(&redirect_tail(tail)?)?;
    if body
        .iter()
        .any(|(text, _)| text.contains('>') || text.contains('<'))
    {
        return None;
    }
    let mut parts: Vec<(String, &'static str)> = vec![(format!("cat {source}"), "; ")];
    let reference = if name.is_empty() {
        String::new()
    } else {
        format!("${name}")
    };
    collect(&mut parts, body, &reference)?;
    assemble(&parts, "")
}

/// `until TEST; do sleep N; done`, and the same shape written with `while`.
///
/// A developer holds the next step until a service answers, and writes the
/// wait as the loop that asks again after a pause. One flattened pass holds
/// everything that loop can reach: the test is one command, so every
/// iteration runs the command the flat list already carries, and the body
/// only sleeps, so no iteration leaves anything behind for the next one to
/// build on. The command still faces the ordinary proofs, which is what
/// decides the wait.
///
/// The test is taken as a single item with no redirection of its own. A list
/// would run its later commands only on the outcome of the ones before them,
/// which a flat pass does not say, and a redirection opens a file the second
/// iteration would reach again. Both keep their review.
pub(super) fn flatten_wait(rest: &str) -> Option<String> {
    // The loop reads its test again on every pass, and an expansion could
    // name different text each time once the body or the test writes one.
    // No expansion at all keeps the flat list the work the loop ran, which
    // is the rule the read-driven loop above follows for the same reason.
    if rest.contains(['$', '`']) {
        return None;
    }
    let (test, _, after_test) = body_items(rest, "", &["do"])?;
    let (body, _, tail) = body_items(after_test, "", &["done"])?;
    if !asks_the_same_question_each_pass(&test) {
        return None;
    }
    if !body.iter().all(|(text, _)| only_waits(text)) {
        return None;
    }
    // A redirection after `done` is opened once and used by every pass: a
    // file named there grows for as long as the wait runs, and an input
    // device feeds a probe that need never reach an end. One flat pass says
    // neither, so a wait written with a redirection keeps its review. A
    // command list written after the loop is not that shape: it runs once,
    // after the wait, and the flat list carries it.
    let mut parts: Vec<(String, &'static str)> = Vec::new();
    collect(&mut parts, test, "")?;
    collect(&mut parts, body, "")?;
    // A list after `done` that holds a later wait parses as a list, but its
    // loop items are not plain commands, so the list reading refuses them and
    // the later-wait reading below takes the text instead.
    let with_trailing = trailing_list(tail).and_then(|after| {
        let mut with_after = parts.clone();
        if !after.is_empty() {
            collect(&mut with_after, after, "")?;
        }
        Some(with_after)
    });
    let (parts, following) = match with_trailing {
        Some(with_after) => (with_after, None),
        None => (
            parts,
            Some(following_construct(tail).or_else(|| following_wait(tail))?),
        ),
    };
    let flat = assemble(&parts, "")?;
    let Some(following) = following else {
        return Some(flat);
    };
    let out = format!("{flat}; {following}");
    (out.len() <= super::MAX_FLATTENED_BYTES).then_some(out)
}

/// The flat list of a construct written after `done`, as in
/// `until test -e ready; do sleep 5; done; until ! test -e lock; do sleep 5; done`.
///
/// A developer waits for one condition and then for the next. The second
/// construct starts after the first wait is over and runs exactly what it
/// would run on its own, so its own flat list, written after this one, keeps
/// every command in the order the shell runs it. Anything the second reading
/// does not take keeps the whole command's review.
fn following_construct(tail: &str) -> Option<String> {
    let list = after_done(tail)?.trim_start_matches([' ', '\t', '\n']);
    super::flatten(list)
}

/// The flat list of a command list written after `done` that holds a later
/// wait, as in
/// `until test -e a; do sleep 5; done; echo a; until test -e b; do sleep 5; done`.
///
/// A developer waits, takes a step, and waits again; a `for` loop whose body
/// waits and then reports is written out as exactly that list. The commands
/// before the later wait run once, in order, and the later wait is read the
/// way it is read when a list comes before it, so every command keeps its
/// place in the order the shell runs them. Anything that reading does not
/// take keeps the whole command's review.
fn following_wait(tail: &str) -> Option<String> {
    let list = after_done(tail)?.trim_start_matches([' ', '\t', '\n']);
    super::super::control_flow_chain::spliced_wait(list)
}

/// The text after the `;` or newline that ends the loop.
///
/// A `&&` or `||` reads the loop's own outcome, a single `&` puts the wait
/// in the background and a single `|` feeds it to a pipe, so none of them is
/// taken, and a join followed by another join is not a list.
fn after_done(tail: &str) -> Option<&str> {
    let trimmed = tail.trim_start_matches([' ', '\t']);
    let list = trimmed
        .strip_prefix(';')
        .or_else(|| trimmed.strip_prefix('\n'))?;
    (!list
        .trim_start_matches([' ', '\t', '\n'])
        .starts_with([';', '&', '|']))
    .then_some(list)
}

/// Whether every pass of the loop's test asks the same thing.
///
/// A single probe is the common wait. Two or more joined by `&&` or `||`
/// (`until grep -q ready a.log && grep -q ready b.log`) wait for several
/// conditions at once: each pass runs the same probes on the same outcomes,
/// so the flat list, which keeps the `&&` and `||`, describes every pass. Two
/// things would make a later pass differ from the first. A probe that opens a
/// file reaches it again, which [`opens_no_file`] already refuses for each
/// probe. A probe that changes shell state changes it again before the next
/// probe runs: `until cd build && test -f done.txt` moves one directory
/// deeper each time `test` fails, so a list whose probe changes shell state
/// keeps its review. A `;` between probes is not taken either: the loop then
/// runs commands whose outcome nothing reads, which is not a question.
pub(super) fn asks_the_same_question_each_pass(test: &[(String, &'static str)]) -> bool {
    let Some((_, joined)) = test.split_last() else {
        return false;
    };
    if !joined
        .iter()
        .all(|(_, separator)| matches!(*separator, " && " | " || "))
    {
        return false;
    }
    if !test.iter().all(|(probe, _)| opens_no_file(probe)) {
        return false;
    }
    // Every `|` starts a piece that may be a pipeline stage, so checking the
    // head of each piece covers each stage the shell could run in place.
    joined.is_empty()
        || test.iter().all(|(probe, _)| {
            probe
                .split('|')
                .all(|stage| !super::command_word_changes_shell_state(stage.trim()))
        })
}

/// Whether the loop's test opens nothing of its own.
///
/// A redirection in the test names something every pass reaches again: a
/// file that grows for as long as the wait runs, or an input the probe reads
/// a further piece of each time. One flat pass says neither, so a test that
/// carries one keeps its review.
///
/// An inert redirect to the null device is the exception. `kill -0 1234
/// 2>/dev/null` is how a wait asks whether a process is still running
/// without printing the answer while it is not, and the sink holds nothing:
/// every pass writes the same nothing, so the flat list stands for the loop
/// exactly as the unredirected spelling does. `>/dev/null 2>&1` silences both
/// streams the same way: the duplication opens nothing, it points stderr at
/// the descriptor stdout already holds. Only redirections that end the test
/// are read, each a null-device sink or a duplication between stdout and
/// stderr, and only in front of text that spells no other redirection or
/// escape outside a closed quote, so what is taken off is the whole of what
/// the probe opens.
///
/// A probe that is a pipeline is read one stage at a time. `gh pr checks 12
/// 2>&1 | grep -q pending` silences the first stage's stderr into the pipe it
/// already writes, so each stage opens nothing, and the pipe itself carries
/// the same text on every pass. Each stage must stand on its own: a stage
/// that writes or reads a file keeps the review exactly as a lone probe does.
pub(super) fn opens_no_file(probe: &str) -> bool {
    let probe =
        &crate::shell_conditional::comparisons_as_words(&escaped_comparisons_as_words(probe));
    if !probe.contains(['<', '>']) {
        return true;
    }
    pipeline_stages(probe)
        .is_some_and(|stages| stages.iter().all(|stage| stage_opens_no_file(stage)))
}

/// `[ "$a" \> "$b" ]` and `test a \< b` compare strings. Outside quotes the
/// backslash makes `<` or `>` the character itself, so the operator opens
/// nothing and is read as a plain word when it stands alone between spaces.
/// Any other backslash stays, and the readers below keep its review.
fn escaped_comparisons_as_words(probe: &str) -> String {
    let chars: Vec<char> = probe.chars().collect();
    let mut out = String::with_capacity(probe.len());
    let mut quote: Option<char> = None;
    let mut index = 0;
    while index < chars.len() {
        let value = chars[index];
        match quote {
            Some(open) if value == open => quote = None,
            Some(_) => {}
            None if matches!(value, '\'' | '"') => quote = Some(value),
            None if value == '\\'
                && matches!(chars.get(index + 1), Some('<' | '>'))
                && (index == 0 || matches!(chars[index - 1], ' ' | '\t'))
                && chars
                    .get(index + 2)
                    .is_none_or(|next| matches!(next, ' ' | '\t')) =>
            {
                out.push('_');
                index += 2;
                continue;
            }
            None => {}
        }
        out.push(value);
        index += 1;
    }
    out
}

/// The stages of `probe` split on each `|` outside quotes, or `None` when a
/// backslash or an open quote leaves the split uncertain.
fn pipeline_stages(probe: &str) -> Option<Vec<String>> {
    let mut stages = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    for value in probe.chars() {
        if value == '\\' {
            return None;
        }
        match quote {
            Some(open) if value == open => quote = None,
            Some(_) => {}
            None if matches!(value, '\'' | '"') => quote = Some(value),
            None if value == '|' => {
                stages.push(std::mem::take(&mut current));
                continue;
            }
            None => {}
        }
        current.push(value);
    }
    if quote.is_some() {
        return None;
    }
    stages.push(current);
    Some(stages)
}

/// Whether one pipeline stage opens nothing once its trailing null-device
/// sinks and descriptor copies are taken off.
fn stage_opens_no_file(stage: &str) -> bool {
    let mut chars: Vec<char> = stage.trim_end().chars().collect();
    while let Some(start) = trailing_inert_redirect(&chars) {
        chars.truncate(start);
        while chars
            .last()
            .is_some_and(|value| matches!(value, ' ' | '\t'))
        {
            chars.pop();
        }
    }
    let command: String = chars.iter().collect();
    !command.trim().is_empty() && plain_words(&command)
}

/// Whether `command` spells no redirection, background or escape of its own.
///
/// Quoted text is read as the shell reads it. The loop already refused every
/// `$` and backtick, so a single- or double-quoted string is literal through
/// to its closing quote, and a `>` inside `'=> ready'` is a character the
/// probe searches for, not a file it opens. Outside quotes `<`, `>` and `&`
/// keep their meaning and keep the review. A backslash anywhere, or a quote
/// left open, also keeps it: the redirections taken off the end could then
/// sit inside a string rather than after the command.
fn plain_words(command: &str) -> bool {
    let mut quote: Option<char> = None;
    for value in command.chars() {
        if value == '\\' {
            return false;
        }
        match quote {
            Some(open) if value == open => quote = None,
            Some(_) => {}
            None if matches!(value, '\'' | '"') => quote = Some(value),
            None if matches!(value, '<' | '>' | '&') => return false,
            None => {}
        }
    }
    quote.is_none()
}

/// Where the inert redirection that ends `chars` starts: a sink to the null
/// device, or `2>&1`, `1>&2` or `>&2`, which only copy a descriptor the probe
/// already holds.
fn trailing_inert_redirect(chars: &[char]) -> Option<usize> {
    for dup in ["2>&1", "1>&2", ">&2"] {
        let dup: Vec<char> = dup.chars().collect();
        let Some(start) = chars.len().checked_sub(dup.len()) else {
            continue;
        };
        if start > 0 && chars[start..] == dup[..] && matches!(chars[start - 1], ' ' | '\t') {
            return Some(start);
        }
    }
    (0..chars.len()).find(|start| {
        crate::parser_segments::null_sink_redirect_end(chars, *start, false) == Some(chars.len())
    })
}

/// The command list written after `done`, empty when nothing follows it.
///
/// A developer holds the next step until a service answers and then takes
/// that step: `until ...; done; echo ready` is one command, and the list
/// after the loop runs once when the wait is over. Writing it into the flat
/// list keeps every command the shell runs in front of the ordinary proofs,
/// in the order it runs them.
///
/// Only a plain `;` or newline join is read, as [`after_done`] describes. A
/// redirection belongs to the loop itself, so it keeps its review. The parse ends on a
/// terminator of this reading's own, which a list that spells `done` itself
/// would reach early, leaving text behind and keeping its review too.
pub(super) fn trailing_list(tail: &str) -> Option<Vec<(String, &'static str)>> {
    let trimmed = tail.trim_start_matches([' ', '\t']);
    if trimmed.trim().is_empty() {
        return Some(Vec::new());
    }
    let list = after_done(trimmed)?;
    let text = format!("{list}\ndone");
    let (items, _, after) = body_items(&text, "", &["done"])?;
    (after.is_empty() && !items.is_empty()).then_some(items)
}

/// Whether this body item is a plain `sleep` that waits and does nothing else.
///
/// A second argument is another duration on GNU `sleep` and an error
/// elsewhere, and neither is the pause this shape stands for, so only the
/// single-argument spelling is taken.
pub(super) fn only_waits(text: &str) -> bool {
    let mut words = text.split_whitespace();
    if words.next() != Some("sleep") {
        return false;
    }
    let Some(duration) = words.next() else {
        return false;
    };
    words.next().is_none() && plain_duration(duration)
}

/// A literal pause: a number, whole or fractional, under an optional unit.
///
/// `sleep 1`, `sleep 0.5`, `sleep 30s` and `sleep 5m` are the spellings a
/// developer writes for the same wait. An option, an expansion and any other
/// word are left out, because each names something this reading cannot call a
/// pause, and a pause is the whole of what the body may do.
fn plain_duration(value: &str) -> bool {
    let digits = match value.as_bytes() {
        [rest @ .., b's' | b'm' | b'h' | b'd'] => rest,
        rest => rest,
    };
    !digits.is_empty()
        && digits.iter().any(u8::is_ascii_digit)
        && digits
            .iter()
            .all(|byte| byte.is_ascii_digit() || *byte == b'.')
        && digits.iter().filter(|byte| **byte == b'.').count() <= 1
}

/// The one name a loop's test binds, when that test is the single `read`
/// that empties the redirected input -- which is what makes the iteration
/// count finite. A test that opens a file of its own is some other loop, and
/// `None` keeps it on the unmodeled path.
///
/// The names the `read` binds matter as much as the word itself. `read` fills
/// them for every line of the input, so `while read PATH` rebinds `PATH` for
/// the body and changes which program each of its command words resolves to.
/// The flat list would then stand for commands the loop never ran. Only the
/// ordinary lowercase names `for` already admits as loop variables are taken,
/// and `-r`, which only stops backslash processing, is the one option allowed
/// before them.
///
/// An empty name is still a read-driven test. `read` with no name of its own
/// fills `REPLY`, and `read -r a b` splits each line across several names;
/// neither leaves one name for the body to carry, so the caller refuses a
/// body that expands anything.
fn read_bound_name(test: &[(String, &'static str)]) -> Option<String> {
    let [(text, _)] = test else {
        return None;
    };
    if text.contains(['<', '>']) {
        return None;
    }
    let mut words = text.split_whitespace();
    let mut word = words.next();
    // `IFS=` empties the field separator for the `read` alone, which keeps
    // the whole line in the name instead of splitting it. It starts no
    // program and leaves the flat list the same, so the loop is still the
    // one a single pass describes. Any other assignment is some other loop.
    if word == Some("IFS=") {
        word = words.next();
    }
    if word != Some("read") {
        return None;
    }
    let mut names = words.peekable();
    if names.peek() == Some(&"-r") {
        names.next();
    }
    let names: Vec<&str> = names.collect();
    if !names
        .iter()
        .all(|name| valid_identifier(name) && ordinary_loop_name(name))
    {
        return None;
    }
    Some(match names.as_slice() {
        [name] => (*name).to_owned(),
        _ => String::new(),
    })
}

/// The file a loop's input redirection names, for the plain `< FILE` tail and
/// nothing else. A second redirection, a descriptor, or `<>` leaves a shape
/// this recognizer does not model.
///
/// Only a plain relative spelling counts. The loop stops because its `read`
/// reaches the input's end, and a character device such as `/dev/urandom` or
/// `/dev/stdin` has no end, so a loop reading one runs without bound and a
/// single flattened pass stands for nothing. An absolute path, a `~` home
/// path, a `-` and a `..` segment all leave the workspace the flat list is
/// read against, so they keep their review too.
fn read_source(tail: &str) -> Option<String> {
    let target = tail.strip_prefix('<')?.trim();
    let plain = !target.is_empty()
        && !target.starts_with(['/', '-', '~'])
        && !target.split('/').any(|segment| segment == "..")
        && !target.contains(['<', '>', '&', ' ', '\t']);
    plain.then(|| target.to_owned())
}

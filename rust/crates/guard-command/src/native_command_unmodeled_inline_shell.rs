//! `timeout 60 bash -c 'npm test'`: a shell launch that spells its whole
//! script, standing behind a launcher or among other commands.

use guard_contracts::NativeCommandObservationBatchV1;

use super::compound::inline_sources::{
    changes_directory, commands, run_word, sets_a_variable, shell_word,
};
use super::compound::{listed_script, split_unquoted};
use super::{pieces, prefix, CompiledNativeCommandControls};
use crate::command_effect_reach::programs::known_by_name;
use crate::pretool::PathContext;
use crate::shell_secret_read_support::{OTHER_READERS, SEARCH_READERS};
use crate::CanonicalCommandV1;

#[path = "native_command_unmodeled_alarm.rs"]
mod alarm;

/// Runs nothing and prints nothing, so it can stand where a launch stood.
const STAND_IN: &str = "true";
const MAX_LAUNCHES: usize = 8;

/// Commands that leave every file and setting as they were.
const INERT: &[&str] = &[
    "", "cd", "echo", "printf", "test", "[", "true", "false", "sleep", "exit", "pwd",
];

/// Builtins that change what a later shell runs in ways an assignment does
/// not show: a function, an option, a trap or a file read into this shell.
const CHANGES_THE_SHELL: &[&str] = &[
    "alias", "declare", "enable", "eval", "hash", "local", "readonly", "set", "shopt", "source",
    ".", "trap", "typeset", "unset", "function",
];

/// The text around the launches, and the script each launch runs.
#[derive(Debug, PartialEq, Eq)]
struct SplitLaunches {
    outer: String,
    scripts: Vec<String>,
}

impl CompiledNativeCommandControls {
    /// Whether Guard reads a call of `name` as the program it knows: one with
    /// a known reach, one that runs what it is given, or one a rule names.
    fn judged_by_name(&self, name: &str) -> bool {
        let known = [
            INERT,
            CHANGES_THE_SHELL,
            OTHER_READERS,
            SEARCH_READERS,
            super::INTERPRETERS,
            super::substitution::LAUNCHERS,
            crate::package_intent_common::MCP_PACKAGE_LAUNCHERS,
        ];
        known.iter().any(|names| names.contains(&name))
            || known_by_name(name)
            || self.owned_program(&std::iter::once(name.to_owned()).collect())
    }

    /// What the command observes when what a launch spells is judged as the
    /// command it is.
    pub(super) fn launch_observations(
        &self,
        command: &CanonicalCommandV1,
        deadline: Option<std::time::Instant>,
        context: PathContext<'_>,
        environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
    ) -> Option<(NativeCommandObservationBatchV1, Option<&'static str>)> {
        self.inline_shell_observations(command, deadline, context, environment)
            .or_else(|| self.alarm_launch_observations(command, deadline, context, environment))
    }

    /// What the command observes when each literal `bash -c` script is judged
    /// as the command it is, and the text around it with `true` in its place.
    ///
    /// `bash -c 'ls app'` is read from its script when it stands alone, but
    /// behind `timeout 60` or after `echo one;` it was a nested executor
    /// nobody read, which blocked with no approval to give. Everything the
    /// whole text runs is still judged here: the strictest floor and every
    /// matched rule hold for all of it. The floor is never less than review,
    /// and a part that fails evaluation fails the command, so this can only
    /// make the failure answerable.
    fn inline_shell_observations(
        &self,
        command: &CanonicalCommandV1,
        deadline: Option<std::time::Instant>,
        context: PathContext<'_>,
        environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
    ) -> Option<(NativeCommandObservationBatchV1, Option<&'static str>)> {
        if self.binding_settles_failures() || command.path_overridden || command.dialect != "posix"
        {
            return None;
        }
        // A script can put a program's name together from pieces, so while the
        // user has any extension turned off its block stands.
        if (0..self.program.extensions.len()).any(|index| self.disabled_by_the_user(index)) {
            return None;
        }
        let split = split_launches(&command.normalized_text)?;
        // Text that gives a command Guard knows a body of its own, or keeps a
        // protected path in a variable, does not say plainly what it runs.
        if std::iter::once(&split.outer)
            .chain(&split.scripts)
            .any(|text| redefines(text, |name| self.judged_by_name(name)))
            || opens_a_protected_path_by_variable(&split)
        {
            return None;
        }
        let listed = commands(&split.outer)?;
        // The scripts run where the list moved to, the text around them is
        // read from where the list starts.
        let entered = listed_script::entered_first(&split.outer, &listed, context)?;
        let inside = PathContext {
            cwd: entered.as_deref().or(context.cwd),
            ..context
        };
        // A `cd` that fails leaves the scripts running where the list starts,
        // so there they must pass the same checks.
        let mut places = vec![inside];
        if entered.is_some() && runs_after_a_failed_cd(&split.outer, &listed)? {
            places.push(context);
        }
        let request = |text: &str| crate::CommandModelRequestV1 {
            command: text.to_owned(),
            dialect: command.dialect.clone(),
            transport: command.transport.clone(),
            extraction_provenance: command.extraction_provenance.clone(),
        };
        // A script Guard stops outright when it stands alone keeps its block,
        // and so does one that force-deletes a tree: a launcher in front of
        // `sh -c 'rm -rf data'` hides the delete from the floors that name it.
        let stopped = |script: &String, place: PathContext<'_>| {
            let cwd = place.cwd.map(std::path::Path::new);
            crate::critical_floor_context::meets_a_destructive_floor(script, cwd)
                || crate::pretool::is_stopped_outright(
                    &request(script),
                    place,
                    deadline,
                    environment,
                )
        };
        if places
            .iter()
            .any(|place| split.scripts.iter().any(|script| stopped(script, *place)))
        {
            return None;
        }
        let observe = |text: &str, context| {
            let model = crate::parse_command(&request(text)).ok()?;
            self.observe_command(&model, deadline, context, environment)
                .ok()
        };
        let (mut batch, floor) = observe(&split.outer, context)?;
        let mut floor = pieces::stronger(Some("review"), floor);
        for place in places {
            for script in &split.scripts {
                let (observed, script_floor) = observe(script, place)?;
                pieces::merge(&mut batch, observed);
                floor = pieces::stronger(floor, script_floor);
            }
        }
        Some((batch, floor))
    }
}

/// Whether a launch in the list can still run when its `cd` failed. A list
/// joined by `&&` stops there, and so does `cd app || exit 1`. `None` when a
/// second `cd` leaves more places than the two that are read.
fn runs_after_a_failed_cd(outer: &str, listed: &[&str]) -> Option<bool> {
    let mut entries = listed
        .iter()
        .filter(|command| command.split_whitespace().next() == Some("cd"));
    let first = entries.next()?;
    let end = first.as_ptr() as usize - outer.as_ptr() as usize + first.len();
    let continues = goes_on_after_a_failure(outer.get(end..)?);
    (!continues || entries.next().is_none()).then_some(continues)
}

/// Whether a step in `rest`, what follows a step that failed, can still run.
pub(crate) fn goes_on_after_a_failure(rest: &str) -> bool {
    let rest = rest.trim_start_matches([' ', '\t']);
    let leaves = rest
        .strip_prefix("||")
        .map(str::trim_start)
        .and_then(|rest| rest.strip_prefix("exit"))
        // `exit42` is a program of that name.
        .filter(|rest| rest.is_empty() || rest.starts_with([' ', '\t', '\n', ';', '&']))
        .map(|rest| rest.trim_start_matches(|c: char| c == ' ' || c.is_ascii_digit()))
        .is_some_and(|rest| rest.starts_with([';', '\n']) || rest.starts_with("&&"));
    !leaves && rest.replace("&&", "").contains([';', '\n', '|', '&'])
}

/// The launches in `text` that name a plain shell and spell their script as
/// one literal word. `None` when there is none, or when something around them
/// could change what a script runs.
fn split_launches(text: &str) -> Option<SplitLaunches> {
    // A comment or a heredoc body holds quotes the shell never reads.
    if text.contains("<<") || text.contains('#') {
        return None;
    }
    let mut outer = String::new();
    let mut scripts = Vec::new();
    let mut kept = 0;
    for piece in commands(text)? {
        let Some((launch, script)) = literal_launch(piece) else {
            continue;
        };
        let start = launch.as_ptr() as usize - text.as_ptr() as usize;
        // Input piped in, to the launch or to a loop around it, reaches
        // whatever the script starts.
        if text[..start].replace("||", "").contains('|') {
            return None;
        }
        outer.push_str(&text[kept..start]);
        outer.push_str(STAND_IN);
        kept = start + launch.len();
        scripts.push(script);
    }
    outer.push_str(&text[kept..]);
    if scripts.is_empty() || scripts.len() > MAX_LAUNCHES {
        return None;
    }
    let listed = commands(&outer)?;
    if outer.contains('<') || listed.iter().any(|command| changes_a_later_shell(command)) {
        return None;
    }
    // A script file one part starts may be a file another part just wrote,
    // which the scan of either one alone reads as it was before.
    let starts_a_file = |text: &str| prefix::interpreter_launch_reads_a_file(text, false);
    let files = scripts
        .iter()
        .filter(|script| starts_a_file(script))
        .count();
    let outside = listed.iter().any(|command| starts_a_file(command));
    let inert = !outer.contains('>')
        && listed.iter().all(|command| {
            let command = prefix::behind_launcher_prefix(command).unwrap_or(command);
            run_word(command).is_some_and(|word| INERT.contains(&word))
        });
    if outside || files > 1 || files == 1 && !(scripts.len() == 1 && inert) {
        return None;
    }
    Some(SplitLaunches { outer, scripts })
}

/// The launch from its shell to its script word, and that script.
fn literal_launch(piece: &str) -> Option<(&str, String)> {
    let mut rest = piece;
    loop {
        let word = rest.split_whitespace().next()?;
        if !sets_a_variable(word) || word.contains(['\'', '"', '\\', '$', '`']) {
            break;
        }
        rest = rest[word.len()..].trim_start();
    }
    let launch = prefix::behind_launcher_prefix(rest).unwrap_or(rest);
    let mut words = Vec::new();
    for raw in split_unquoted(launch, char::is_whitespace)? {
        if raw.is_empty() {
            continue;
        }
        let (word, expands) = shell_word(raw)?;
        if expands {
            return None;
        }
        words.push(word);
        let end = raw.as_ptr() as usize - launch.as_ptr() as usize + raw.len();
        let Some(script) = crate::parser_wrappers::literal_shell_script(&words) else {
            continue;
        };
        // An operand after the script is its `$0` or an argument; a redirect
        // stays in the text around the launch. One that reads feeds it input.
        let after = launch[end..].trim();
        let redirect = after.trim_start_matches(|character: char| character.is_ascii_digit());
        if !after.is_empty() && !redirect.starts_with('>') {
            return None;
        }
        return Some((&launch[..end], script));
    }
    None
}

/// Whether the command could change which programs a shell started later
/// finds, or what that shell loads before its script.
fn changes_a_later_shell(command: &str) -> bool {
    let Some(words) = split_unquoted(command, char::is_whitespace) else {
        return true;
    };
    let words: Vec<&str> = words.into_iter().filter(|word| !word.is_empty()).collect();
    let Some(program) = run_word(command) else {
        return true;
    };
    let unsettled = words.iter().any(|word| {
        word.split_once('=').is_some_and(|(name, _)| {
            sets_a_variable(word)
                && !crate::command_compatibility::environment::ordinary_setting_name(name)
        }) || word.contains("+=")
    });
    unsettled
        || CHANGES_THE_SHELL.contains(&program.trim_matches(['\'', '"']))
        || listed_script::chooses_a_program(command)
        || program == "export" && !words[1..].iter().all(|word| sets_a_variable(word))
        || changes_directory(command) && program != "cd"
}

/// Whether the text defines `name() { ... }` or `function name { ... }` for a
/// name `trusted` holds for, or in a spelling that does not show the name.
fn redefines(text: &str, trusted: impl Fn(&str) -> bool) -> bool {
    let Some(words) = split_unquoted(text, |c| c.is_whitespace() || ";&|(){}".contains(c)) else {
        return true;
    };
    let mut starts = true;
    let mut names = false;
    for word in words.into_iter().filter(|word| !word.is_empty()) {
        if names && (!shown(word) || trusted(word)) {
            return true;
        }
        let before =
            text[..word.as_ptr() as usize - text.as_ptr() as usize].trim_end_matches([' ', '\t']);
        starts = before.is_empty()
            || before.ends_with([';', '&', '|', '(', ')', '{', '}', '\n'])
            || starts && super::SHELL_PREFIXES.contains(&last_word(before));
        names = starts && word == "function";
    }
    let Some(pieces) = split_unquoted(text, |character| character == '(') else {
        return true;
    };
    pieces.windows(2).any(|pair| {
        if !pair[1].trim_start().starts_with(')') {
            return false;
        }
        let before = pair[0].trim_end();
        let name = last_word(before);
        // `files=()` empties a list.
        !name.ends_with('=') && (!shown(name) || trusted(name))
    })
}

fn last_word(text: &str) -> &str {
    text.rsplit(|c: char| c.is_whitespace() || ";&|{}".contains(c))
        .next()
        .unwrap_or_default()
}

/// Whether a function's name is spelled out.
fn shown(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_-.:".contains(c))
}

/// How many spellings of one word are read. A word with more is not read.
const MAX_SPELLINGS: usize = 256;

/// Whether `text` starts a shell on literal text and keeps a protected path in
/// a variable, so that the reader here declines it.
pub(crate) fn launch_text_hides_a_protected_path(text: &str) -> bool {
    text.contains('$')
        && split_launches(text).is_some_and(|split| opens_a_protected_path_by_variable(&split))
}

/// Whether a word names a credential, a Git hook or Guard's own settings once
/// the variables the text assigns stand in it. `F=~/.netrc; cat $F` hides from
/// the reader of each part what the other part holds.
fn opens_a_protected_path_by_variable(split: &SplitLaunches) -> bool {
    let ends = |c: char| c.is_whitespace() || ";&|()<>".contains(c);
    let mut words = Vec::new();
    let mut unread = false;
    for text in std::iter::once(&split.outer).chain(&split.scripts) {
        let Some(pieces) = split_unquoted(text, ends) else {
            return true;
        };
        for piece in pieces {
            match shell_word(piece) {
                Some(word) => words.push(word),
                None => unread = true,
            }
        }
    }
    let assigned: Vec<(&str, &str)> = words
        .iter()
        .filter(|(word, _)| sets_a_variable(word))
        .filter_map(|(word, _)| word.split_once('='))
        .collect();
    if unread && !assigned.is_empty() {
        return true;
    }
    words
        .iter()
        .filter(|(word, expands)| *expands && word.contains('$'))
        .any(|(word, _)| {
            // Each spelling keeps the assignments it already used, so a value
            // built from its own name ends.
            let mut spellings = vec![(word.clone(), Vec::new())];
            let mut next = 0;
            while let Some((word, used)) = spellings.get(next).cloned() {
                next += 1;
                for (index, (name, value)) in assigned.iter().enumerate() {
                    if used.contains(&index) {
                        continue;
                    }
                    let Some(spelled) = with_variable(&word, name, value) else {
                        continue;
                    };
                    if protected(&spelled) || spellings.len() >= MAX_SPELLINGS {
                        return true;
                    }
                    let mut used = used.clone();
                    used.push(index);
                    spellings.push((spelled, used));
                }
            }
            false
        })
}

/// `word` with the first `$name` or `${name...}` in it replaced.
fn with_variable(word: &str, name: &str, value: &str) -> Option<String> {
    word.match_indices('$').find_map(|(at, _)| {
        let rest = &word[at + 1..];
        let (body, braced) = match rest.strip_prefix('{') {
            Some(body) => (body, true),
            None => (rest, false),
        };
        let after = body.strip_prefix(name)?;
        if after.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
            return None;
        }
        let after = if braced {
            after.split_once('}')?.1
        } else {
            after
        };
        Some(format!("{}{value}{after}", &word[..at]))
    })
}

/// Whether `written` names a protected path more often than `text` does:
/// `D=~/.hol-guard; cat > $D/x <<'E'` with `$D` written out. The same path in
/// a comment or another argument of `text` accounts for itself only.
pub(crate) fn writes_out_a_protected_path(text: &str, written: &str) -> bool {
    let words = |text: &str| -> Vec<String> {
        text.split(|c: char| c.is_whitespace() || ";&|()<>{}`'\"".contains(c))
            .map(str::to_owned)
            .collect()
    };
    let mut before = std::collections::HashMap::<String, usize>::new();
    for word in words(text) {
        *before.entry(word).or_default() += 1;
    }
    words(written)
        .iter()
        .any(|word| match before.get_mut(word) {
            Some(left) if *left > 0 => {
                *left -= 1;
                false
            }
            _ => protected(word),
        })
}

fn protected(word: &str) -> bool {
    word.split_whitespace().any(|part| {
        let part = part.split_once('=').map_or(part, |(_, value)| value);
        part.split('/').any(|name| name == ".hol-guard")
            || part.contains(".git/hooks")
            || crate::pretool::names_sensitive_path(part)
    })
}

#[cfg(test)]
#[path = "native_command_unmodeled_inline_shell_tests.rs"]
mod tests;

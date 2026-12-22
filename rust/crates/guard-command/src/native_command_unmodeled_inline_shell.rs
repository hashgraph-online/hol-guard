//! `timeout 60 bash -c 'npm test'`: a shell launch that spells its whole
//! script, standing behind a launcher or among other commands.

use guard_contracts::NativeCommandObservationBatchV1;

use super::compound::inline_sources::{
    changes_directory, commands, run_word, sets_a_variable, shell_word,
};
use super::compound::{listed_script, split_unquoted};
use super::{pieces, prefix, CompiledNativeCommandControls};
use crate::pretool::PathContext;
use crate::CanonicalCommandV1;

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
    pub(super) fn inline_shell_observations(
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
    let rest = outer.get(end..)?.trim_start_matches([' ', '\t']);
    let leaves = rest
        .strip_prefix("||")
        .map(str::trim_start)
        .and_then(|rest| rest.strip_prefix("exit"))
        .map(|rest| rest.trim_start_matches(|c: char| c == ' ' || c.is_ascii_digit()))
        .is_some_and(|rest| rest.starts_with([';', '\n']) || rest.starts_with("&&"));
    let continues = !leaves && rest.replace("&&", "").contains([';', '\n', '|', '&']);
    (!continues || entries.next().is_none()).then_some(continues)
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

#[cfg(test)]
#[path = "native_command_unmodeled_inline_shell_tests.rs"]
mod tests;

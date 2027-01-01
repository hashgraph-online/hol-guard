//! Agents often name a file once and reuse it through the rest of a chain:
//! `export OUT=build/report.json && rm -f $OUT && ./run.py > $OUT`. Every
//! `$OUT` hid the real operand, so the whole chain fell to review. When a
//! variable gets a plain literal from an assignment that always runs before
//! the use, the use expands to exactly that literal. Writing the literal in
//! place lets each step be judged on its real operands. The assignments stay
//! in the text, so their own treatment is unchanged, and anything this
//! recognizer does not fully understand returns `None`.

use crate::pretool::PathContext;
use guard_contracts::PreToolResultV1;
use serde_json::Value;
use std::collections::{HashMap, HashSet};

#[path = "chain_literals_lex.rs"]
mod lex;
#[path = "chain_literals_loop.rs"]
mod loops;
use lex::{identifier, items, names_variable, opaque, spelled, tokenize, Token};
#[path = "chain_literals_inert.rs"]
pub(crate) mod inert;
#[path = "chain_literals_launch.rs"]
pub(super) mod launch;
use launch::{launches_as_judged, reviewed};
#[path = "chain_literals_assigning.rs"]
mod assigning;
#[path = "chain_literals_command_words.rs"]
mod command_words;
#[path = "chain_literals_exit_status.rs"]
mod exit_status;
use exit_status::{bind, bindable, Receives};
#[path = "chain_literals_expand.rs"]
pub(crate) mod expand;
use expand::ReplacementBudget;
#[path = "chain_literals_fixed.rs"]
pub(super) mod fixed;
#[path = "chain_literals_home.rs"]
mod home;
#[path = "chain_literals_pwd.rs"]
mod pwd;
#[path = "chain_literals_refreshed.rs"]
mod refreshed;
#[path = "chain_literals_shell_variable.rs"]
pub(crate) mod shell_variable;
#[path = "chain_literals_start.rs"]
mod start;
use shell_variable::{modifies_in_place, ordinary_shell_variable};
#[path = "chain_literals_timeout.rs"]
mod timeout;
#[path = "chain_literals_unrolled.rs"]
mod unrolled;
#[path = "chain_literals_unused.rs"]
pub(crate) mod unused;
#[path = "chain_literals_worktree.rs"]
mod worktree;

const MAX_COMMAND_CHARS: usize = 8192;
const MAX_VALUE_CHARS: usize = 256;
const MAX_BINDINGS: usize = 32;

// Word lists below are whitespace-separated and matched whole.

/// Builtins and zsh commands that can set a variable or run text as shell
/// code, as `zstyle -e` and zregexparse's actions do. A chain that calls one
/// has bindings this recognizer cannot track.
const STATE_COMMANDS: &str = ". alias autoload builtin declare emulate enable eval exec export \
    float function getopts integer let local mapfile private read readarray readonly select set \
    setopt shopt source trap typeset unalias unset unsetopt vared wait zmodload zparseopts \
    zregexparse zstyle";

/// Reserved words. A literal in their place would be parsed as syntax,
/// while the expansion it replaces is an ordinary word.
const KEYWORDS: &str = "! [[ ]] case coproc do done elif else esac fi for foreach function if \
    in repeat select then time until while";

/// Precommand modifiers whose operand is the command that actually runs.
const PRECOMMANDS: &str = "- command nocorrect noglob";

/// Names that steer the shell, program lookup, loading, configuration,
/// credentials or `tar`, or whose value the shell itself rewrites, compared in
/// upper case so zsh's tied lowercase arrays (`path`, `fpath`, ...) match too.
/// They are never substituted.
const SPECIAL_NAMES: &str = "ALIASES ARGC ARGV AUTO_RESUME BAUD BROWSER BUFFER BUILTINS CDPATH \
    COLUMNS COMMANDS COPROC CPUTYPE CURSOR DIRSTACK EDITOR EGID ENV ERRNO ERRNOS EUID FIGNORE \
    FPATH FUNCTIONS GALIASES GID GLOBIGNORE GROUPS HOME HOSTNAME HOSTTYPE IFS INPUTRC \
    JOBDIRS JOBSTATES JOBTEXTS KEYMAP KEYMAPS KEYTIMEOUT KILLRING LANG LANGINFO LBUFFER \
    LESSCLOSE LESSOPEN LINENO LINES LISTMAX LOGNAME MACHTYPE MAIL MAILCHECK MAILPATH MANPATH \
    MAPFILE MATCH MBEGIN MEND MODULE_PATH MODULES NAMEDDIRS NULLCMD NUMERIC OLDPWD OPTARG OPTERR \
    OPTIND OPTIONS OSTYPE PAGER PARAMETERS PATCHARS PATH PERIOD PIPESTATUS POSIXLY_CORRECT PPID \
    PWD RANDOM RBUFFER READNULLCMD REGION_HIGHLIGHT REPLY RESWORDS SALIASES SAVEHIST SECONDS \
    SHELL SHELLOPTS SHLVL SIGNALS SRANDOM STATUS SYSPARAMS TIMEFMT TIMEFORMAT TMOUT TMPDIR \
    TMPPREFIX TTY TTYIDLE UID USER USERDIRS USERGROUPS USERNAME VENDOR VISUAL WATCH WIDGET \
    WIDGETS WORDCHARS ZDOTDIR TAPE GZIP BZIP BZIP2 XZ_OPT XZ_DEFAULTS";

const SPECIAL_PREFIXES: &str = "ANTHROPIC_ AWS_ AZURE_ BASH CARGO CLAUDE CLOUDSDK_ CODEX_ COMP \
    DIS_ DOCKER_ DYLD_ EPOCH FUNC GCLOUD_ GH_ GIT GO GOOGLE_ GUARD_ HIST HOL_ JAVA_ KUBE LC_ LD_ \
    NODE_ NPM_ OPENAI_ PERL PIP_ PROMPT PS PYTHON REPORT RPROMPT RPS RUBY RUST SPROMPT SSH_ SUDO_ \
    TERM XDG_ ZCURSES_ ZLE ZSH";

/// Names scripts give the parts of a remote login. OpenSSH reads none of them:
/// what it takes from the environment is `SSH_ASKPASS`, `SSH_ASKPASS_REQUIRE`,
/// `SSH_AUTH_SOCK` and its helper programs, which stay refused by the prefix.
/// So `SSH_OPTS="-o BatchMode=yes"; ssh $SSH_OPTS web-1` is read with the
/// options written out, and a rule that owns one of them still applies. A bare
/// `OPTS` is no program's setting either.
const REMOTE_LOGIN_NAMES: &str = "OPTS SSH_ARGS SSH_CMD SSH_DEST SSH_FLAGS SSH_HOST SSH_KEY \
    SSH_OPTIONS SSH_OPTS SSH_PORT SSH_SERVER SSH_TARGET SSH_USER";

const CREDENTIAL_MARKERS: &str = "API_KEY AUTH CREDENTIAL PASSWD PASSWORD PRIVATE_KEY PROXY \
    SECRET TOKEN";

fn listed(list: &str, word: &str) -> bool {
    list.split_ascii_whitespace().any(|entry| entry == word)
}

#[derive(Clone)]
struct Binding {
    value: String,
    /// Bound from `$?`; see [`exit_status`].
    exit_status: bool,
    /// Set by the first command of its `&&` list, so it also holds after a
    /// later `;`; an assignment behind `&&` holds only within its own list.
    unconditional: bool,
}

/// The extension controls cannot see through an expansion they do not model.
const EVALUATION_FAILED: &str = "native_command_extension_evaluation_failed";
/// A command the workspace sandbox runs because no rule proves it.
const CONTAINED: &str = "native_workspace_containment_required";

/// Replace a raw review with the verdict for the substituted command, which
/// runs the same words, or the same words with each value-producing command
/// substitution written as a stand-in no broader than its value. Another
/// sandbox verdict is kept only when its launcher, which re-derives the shape
/// from the raw text, would run it. A
/// raw block that only says the expansions could not be evaluated also takes
/// the substituted command's review, which every control did evaluate.
pub(super) fn rejudge(
    raw: PreToolResultV1,
    payload: &Value,
    context: PathContext<'_>,
    evaluate: impl Fn(&Value) -> PreToolResultV1,
) -> PreToolResultV1 {
    let producers = timeout::Producers::default();
    let judged = project(raw, payload, context, &evaluate, &producers);
    timeout::settle(judged, payload, context, &producers, evaluate)
}

fn project(
    raw: PreToolResultV1,
    payload: &Value,
    context: PathContext<'_>,
    evaluate: impl Fn(&Value) -> PreToolResultV1,
    producers: &timeout::Producers,
) -> PreToolResultV1 {
    let unevaluated = raw.reason_code == EVALUATION_FAILED;
    let Some(command) = super::extract_generic_signals(payload)
        .ok()
        .and_then(|signals| signals.command)
    else {
        return raw;
    };
    // The Git execution-context floor runs before `$worktree` is replaced
    // with the literal directory it was assigned. Only a `git worktree add`
    // whose assignments are plain literals is judged again; an unquoted
    // `$HOME` before `git status` keeps the floor.
    let git_floor = raw.minimum_action == "require-reapproval"
        && raw.reason_code == "native_git_execution_context_review"
        && worktree::literal_worktree_floor(&command);
    // A contained pipeline is still unproven. A listing inside it can name
    // one file the ordinary read rules allow, which is a narrower answer
    // than running the pipeline in the sandbox.
    let contained = raw.minimum_action == "sandbox-required" && raw.reason_code == CONTAINED;
    if raw.minimum_action != "review" && !unevaluated && !git_floor && !contained {
        return raw;
    };
    // A value producer counts only when it would be allowed as a command of
    // its own, so lockdown, managed policy and extension controls on it hold.
    // A bare `cat` or `printf`, the program of a literal commit message, is
    // the exception (`inert::cat_unrefused`).
    let allowed = |body: &str| {
        let verdict = evaluate(&super::payload_with_command(payload, &command, body));
        let allowed = verdict.minimum_action == "allow"
            || (matches!(body, "cat" | "printf") && inert::cat_unrefused(&verdict));
        producers.note(body, &verdict, allowed)
    };
    // `dirname` reads no file but no read rule names it, so on its own it
    // runs in the workspace sandbox. The contained run prints the same path,
    // so that verdict lets it name the parent too.
    let produces = |body: &str| {
        let verdict = evaluate(&super::payload_with_command(payload, &command, body));
        verdict.minimum_action == "allow"
            || (body.starts_with("dirname ")
                && verdict.minimum_action == "sandbox-required"
                && verdict.reason_code == CONTAINED)
    };
    // A list judged on its own names its folder through the name it kept.
    let stays = |list: &str| {
        let named = substitute_in(list, Some(context), &ReplacementBudget::new());
        let list = named.as_deref().unwrap_or(list);
        evaluate(&super::payload_with_command(payload, &command, list)).minimum_action == "allow"
    };
    let shell_home = context.home_dir.filter(|_| context.shell_home_matches);
    // Git's floor keeps the text as written; see `homed` below.
    let worded = (!git_floor)
        .then(|| command_words::project(&command))
        .flatten();
    let spelled_out = worded.as_deref().unwrap_or(&command);
    let kept_directory = context
        .cwd
        .and_then(|cwd| pwd::kept::written_in(spelled_out, cwd, shell_home, produces, stays));
    let placed = kept_directory.as_deref().unwrap_or(spelled_out);
    let opened = inert::listed_files::project_in(placed, context, allowed)
        .or_else(|| unrolled::project(placed, context, allowed));
    // A fresh `mktemp -d` directory expanded later in its `&&` chain is
    // judged as `$TMPDIR`, which holds it; only a sandbox launch counts, and
    // only once `opened` found each substitution allowed on its own.
    if let Some(expanded) = opened
        .is_some()
        .then(|| inert::temp_cd::expanded(&command))
        .flatten()
    {
        let projected = evaluate(&super::payload_with_command(payload, &command, &expanded));
        if projected.minimum_action == "sandbox-required"
            && launches_as_judged(&projected, &command, context)
        {
            return projected;
        }
    }
    let unopened = opened.as_deref().unwrap_or(placed);
    let directory = context
        .cwd
        .and_then(|cwd| pwd::project(unopened, cwd, produces))
        .or_else(|| kept_directory.clone().filter(|_| opened.is_none()));
    let base = directory.as_deref().unwrap_or(unopened);
    // Whether a `for` loop's settings may be written in is decided on the text as written,
    // before `$PWD` or `$HOME` is projected into it.
    let loop_settings_hold = loops::settings_hold(unopened);
    // `$HOME` names the declared home only while the shell's HOME does.
    // Git's floor holds a shell assignment whose value expands, such as
    // `h=$HOME/x; git status`: projecting `$HOME` would turn it into an
    // unused literal and drop it, so that floor keeps the text as written.
    let homed = context
        .home_dir
        .filter(|_| context.shell_home_matches && !git_floor)
        .and_then(|home| home::project(base, home, context.cwd));
    let base = homed.as_deref().unwrap_or(base);
    // `$$` and `$PPID` after the `-p` of `ps` each select one process.
    let pid = inert::shell_pid::project(base);
    let base = pid.as_deref().unwrap_or(base);
    // A substitution that reads `$PWD` or `$HOME` (`t=$(head -1 "$PWD/a")`)
    // opens once those name the literal directory they expand to.
    let reopened = (opened.is_none() && base != command)
        .then(|| inert::listed_files::project_in(base, context, allowed))
        .flatten();
    let base = reopened.as_deref().unwrap_or(base);
    let budget = ReplacementBudget::new();
    let substituted = loop_settings_hold
        .then(|| substitute_in(base, Some(context), &budget))
        .flatten();
    if budget.exhausted() {
        return raw;
    }
    let Some(substituted) = substituted
        .or(reopened)
        .or(pid)
        .or(homed)
        .or(directory)
        .or(opened)
        .or(worded)
    else {
        return raw;
    };
    let projected_payload = super::payload_with_command(payload, &command, &substituted);
    if projected_payload == *payload {
        return raw;
    }
    let projected = evaluate(&projected_payload);
    let projected = launch::as_a_list(projected, &substituted, |list| {
        evaluate(&super::payload_with_command(payload, &command, list))
    });
    if let Some(held) = refreshed::held(&command, &substituted, &projected, |list| {
        evaluate(&super::payload_with_command(payload, &command, list))
    }) {
        // Only a review may answer for the chain in place of the raw verdict.
        return if held.minimum_action == "review" {
            held
        } else {
            raw
        };
    }
    match projected.minimum_action.as_str() {
        "allow" | "warn" | "block" => projected,
        "sandbox-required" if launches_as_judged(&projected, &command, context) => projected,
        // A command the raw text could not evaluate keeps the review its
        // literal form earns, Git's reapproval floor included.
        "review" | "require-reapproval"
            if unevaluated && projected.reason_code != EVALUATION_FAILED =>
        {
            // The launch reader declined the text for a protected path in a
            // variable. Written out, only a rule that names it may answer.
            if projected.reason_code == "native_command_review_required"
                && crate::native_command_controls::launch_text_hides_a_protected_path(&command)
            {
                return raw;
            }
            projected
        }
        // Required containment cannot launch this raw shape. Preserve the
        // original refusal rather than offering uncontained approval.
        "sandbox-required" if unevaluated => raw,
        _ => timeout::name_budget_hold(raw, &projected),
    }
}

/// The command with each `$NAME` / `${NAME}` bound to a literal by an
/// earlier, unconditionally run assignment written as that literal; `None`
/// when nothing is substituted or the command has any shape outside a plain
/// `&&` / `;` list of simple commands and pipelines.
pub(crate) fn substitute(command: &str) -> Option<String> {
    substitute_in(command, None, &ReplacementBudget::new())
}

/// [`substitute`], told where the command starts: `f=~/x` then binds the
/// home path (see [`start::declared_home`]), an assignment after a leading
/// `cd` that cannot fail (see [`start::enters`]) always runs, and an
/// assignment every use of which was written out is dropped (see
/// [`unused::removals`]).
fn substitute_in(
    command: &str,
    context: Option<PathContext<'_>>,
    budget: &ReplacementBudget,
) -> Option<String> {
    // zsh reads a non-ASCII letter after `$NAME` as part of the name.
    if !command.is_ascii()
        || command.len() > MAX_COMMAND_CHARS
        || command.bytes().any(|b| b.is_ascii_control() && !matches!(b, b'\t' | b'\n'))
        // A changed `IFS` splits an unquoted use the literal would not.
        || names_variable(command, |name| name == "IFS")
    {
        return None;
    }
    let chars: Vec<char> = command.chars().collect();
    let tokens = tokenize(&chars)?;
    let list = items(&tokens)?;
    let mut assigned = assigning::leading_names(&chars, &list);
    let home = start::declared_home(command, context);
    let layout = unused::Layout::of(&list)?;
    let mut candidates: Vec<(usize, Vec<String>)> = Vec::new();
    let mut bindings: HashMap<String, Binding> = HashMap::new();
    let mut edits: Vec<(usize, usize, String)> = Vec::new();
    // Where each word starts that its command only prints.
    let mut printed: HashSet<usize> = HashSet::new();
    let mut first_in_list = true;
    let mut constructs = loops::Constructs::over(&chars, &list);
    let mut sealed_rest = false;
    // The bindings of each pass while a loop over plain words is open.
    let mut passes: Vec<HashMap<String, Binding>> = Vec::new();
    for (position, (stages, separator)) in list.into_iter().enumerate() {
        if budget.exhausted() {
            return None;
        }
        if stages
            .iter()
            .flatten()
            .any(|&(start, end)| modifies_in_place(&chars[start..end]))
        {
            return None;
        }
        let piped = stages.len() > 1;
        let mut assigns_only = false;
        let texts = spelled(&chars, &stages[0]);
        let assigns = stages
            .iter()
            .any(|stage| assigning::may_assign(&chars, stage, &bindings, budget))
            && !loops::only_prints(&texts, piped);
        let keyed = constructs.item(&texts, piped, assigns)?;
        for name in constructs.forgotten() {
            for seen in passes.iter_mut().chain([&mut bindings]) {
                seen.remove(&name);
            }
        }
        if constructs.closed() {
            passes.clear();
        }
        if sealed_rest {
            // Nothing after the seal is substituted; only the constructs it
            // still closes are read, though an open loop body is still checked.
            if !constructs.closed() {
                loops::rebinding_free_after_seal(&chars, &keyed, &stages, budget)?;
            }
            continue;
        }
        let (skip, closes) = match keyed {
            loops::Keyed::Command { skip } => (skip, false),
            loops::Keyed::Close => (0, true),
            loops::Keyed::Header { name } => {
                bindings.remove(&name);
                let mut listed = texts[3..].to_vec();
                for (word, &(start, end)) in listed.iter_mut().zip(&stages[0][3..]) {
                    if let Some(text) =
                        substitute_word(&chars[start..end], &bindings, Receives::Anything, budget)
                    {
                        word.clone_from(&text);
                        edits.push((start, end, text));
                    }
                }
                passes = loops::passes(&name, &listed, &bindings)?;
                (0, true)
            }
        };
        let words = &stages[0][skip..];
        let leading = words
            .iter()
            .take_while(|&&(start, end)| assignment(&chars[start..end]).is_some())
            .count();
        if closes {
            // A lone `done` or `fi` runs nothing and binds nothing; a `for`
            // header binds only its name, which no longer holds a literal.
        } else if !piped && leading == words.len() {
            // `A=1 B=2` sets shell variables in order.
            let mut names = Vec::new();
            for &(start, end) in words {
                let (name, value) = assignment_in(&chars[start..end], home.as_deref())?;
                // `id=${t%%:*}` keeps a literal computed from a bound one.
                let value = value.or_else(|| {
                    let value = expand::resolved_value(&chars[start..end], &bindings, budget)?;
                    edits.push((start, end, format!("{name}={value}")));
                    Some(value)
                });
                let known = value.as_deref().is_some_and(|value| bindable(&name, value));
                for seen in passes.iter_mut().chain([&mut bindings]) {
                    bind(seen, name.clone(), value.clone(), first_in_list)?;
                }
                names.extend(known.then_some(name));
            }
            constructs.saved(&names);
            // A literal value cannot fail to assign. An item that also opens
            // or continues a construct stays, for its keyword does.
            if names.len() == words.len() && skip == 0 {
                candidates.push((position, names));
                assigns_only = true;
            }
        } else if !piped
            && leading == 0
            && word_text(&chars, words[0], &bindings, budget).as_deref() == Some("export")
        {
            for &(start, end) in &words[1..] {
                let word = &chars[start..end];
                match assignment(word) {
                    Some((name, value)) => {
                        assigned.insert(name.clone());
                        bind(&mut bindings, name, value, first_in_list)?;
                    }
                    None if identifier(&word.iter().collect::<String>()) => {}
                    None => return None,
                }
            }
        } else {
            let mut sealed = false;
            for (index, stage) in stages.iter().enumerate() {
                let stage = if index == 0 {
                    &stage[skip..]
                } else {
                    &stage[..]
                };
                let leading = stage
                    .iter()
                    .take_while(|&&(start, end)| assignment(&chars[start..end]).is_some())
                    .count();
                // Inside a loop over plain words every check reads each pass.
                let seen = match passes.as_slice() {
                    [] => std::slice::from_ref(&bindings),
                    passes => passes,
                };
                if let Some(&word) = stage.get(leading) {
                    for seen in seen {
                        rebinding_free(&chars, word, &stage[leading + 1..], seen, budget)?;
                    }
                }
                // `git` and `gh` are programs, never shell builtins, so none of their
                // words can name a shell variable for it to set: the
                // `worktree` in `git worktree add` leaves a `worktree=` literal
                // bound, and `--json` in `gh pr view $n --json state` no `n=`.
                let program = stage.get(leading).is_some_and(|&(start, end)| {
                    let name: String = chars[start..end].iter().collect();
                    matches!(name.as_str(), "git" | "gh")
                });
                // Words expand before the prefix settings apply, so they see
                // the bindings that came before this command.
                for (offset, &(start, end)) in stage[leading..].iter().enumerate() {
                    let raw = &chars[start..end];
                    let receives = exit_status::receives(
                        &chars,
                        &stage[leading..],
                        offset,
                        !piped,
                        &bindings,
                        budget,
                    );
                    let text = substitute_word(raw, &bindings, receives, budget);
                    for seen in seen {
                        let word = substitute_word(raw, seen, receives, budget)
                            .unwrap_or_else(|| raw.iter().collect());
                        // Any builtin may take a variable to set by name; zsh's
                        // `zformat -f`, `zstyle -s` and module builtins do. A
                        // substituted word can spell `IFS` the raw text did not.
                        // Text `echo` only prints may name a saved status.
                        if names_variable(&word, |name| {
                            name == "IFS"
                                || (!program
                                    && assigned.contains(name)
                                    && !exit_status::text_status(receives, seen, name))
                        }) {
                            return None;
                        }
                        // `[` naming the command is the builtin, as `test` is.
                        sealed |= opaque(&word) && !(offset == 0 && word == "[");
                    }
                    printed.extend((receives == Receives::Text).then_some(start));
                    if let Some(text) = text {
                        edits.push((start, end, text));
                    }
                }
            }
            if sealed {
                // Text this pass cannot see could name a variable to set, so
                // no later use is substituted.
                bindings.clear();
                sealed_rest = true;
                continue;
            }
            // A prefix setting may outlive its command (POSIX special
            // builtins, zsh's last pipeline stage); stop trusting the name.
            for (index, stage) in stages.iter().enumerate() {
                let stage = &stage[if index == 0 { skip } else { 0 }..];
                for &(start, end) in stage {
                    let text = exit_status::printed(&chars, stage, start);
                    if let Some((name, _)) = assignment(&chars[start..end]).filter(|_| !text) {
                        bindings.remove(&name);
                    }
                }
            }
        }
        if bindings.len() > MAX_BINDINGS {
            return None;
        }
        // A literal assignment always succeeds, so what follows its `&&`
        // runs whenever the assignment did.
        first_in_list = separator != Token::And
            || (first_in_list && assigns_only)
            || (position == 0
                && !piped
                && start::enters_with_budget(&chars, words, &bindings, context, budget));
        if separator == Token::Sequence {
            bindings.retain(|_, binding| binding.unconditional);
        }
    }
    if budget.exhausted() || edits.is_empty() || !constructs.closed() {
        return None;
    }
    // Only the rejudge projection drops what it no longer needs; other
    // callers read the substituted text as the command itself.
    if context.is_some() {
        layout.drop_unused(&chars, &candidates, &printed, &mut edits);
    }
    let mut out = String::with_capacity(command.len());
    let mut cursor = 0usize;
    for (start, end, text) in edits {
        out.extend(&chars[cursor..start]);
        out.push_str(&text);
        if out.len() > MAX_COMMAND_CHARS {
            return None;
        }
        cursor = end;
    }
    out.extend(&chars[cursor..]);
    (out.len() <= MAX_COMMAND_CHARS).then_some(out)
}

/// `NAME=VALUE` with an unquoted name: the name, and the value when it is a
/// plain literal (bare, or wholly single- or double-quoted). Appends,
/// subscripts and other near-assignments refuse the command.
fn assignment(word: &[char]) -> Option<(String, Option<String>)> {
    assignment_in(word, None)
}

/// [`assignment`], reading a bare leading `~` as `home`, as the shell does.
fn assignment_in(word: &[char], home: Option<&str>) -> Option<(String, Option<String>)> {
    let equals = word.iter().position(|&c| c == '=')?;
    let name: String = word[..equals].iter().collect();
    if !identifier(&name) {
        return None;
    }
    let raw = &word[equals + 1..];
    if raw.first() == Some(&'~') {
        return Some((name, start::home_value(&raw[1..], home)));
    }
    // `status=$?` keeps the previous step's exit status (see [`exit_status`]).
    if exit_status::saved(raw) {
        return Some((name, Some(exit_status::EXIT_STATUS.to_owned())));
    }
    let inner = match (raw.first(), raw.last()) {
        (Some(&open @ ('\'' | '"')), Some(&close)) if raw.len() >= 2 && open == close => {
            &raw[1..raw.len() - 1]
        }
        _ => raw,
    };
    let value: String = inner.iter().collect();
    let known = !value.is_empty()
        && value.chars().count() <= MAX_VALUE_CHARS
        && start::literal(&value)
        && !listed(KEYWORDS, &value);
    Some((name, known.then_some(value)))
}

pub(crate) fn ordinary_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    name != "_"
        && name.len() <= 64
        && !listed(SPECIAL_NAMES, &upper)
        && (listed(REMOTE_LOGIN_NAMES, &upper)
            || !SPECIAL_PREFIXES
                .split_ascii_whitespace()
                .any(|prefix| upper.starts_with(prefix)))
        && !CREDENTIAL_MARKERS
            .split_ascii_whitespace()
            .any(|marker| shell_variable::author_names::carries_marker(&upper, marker))
}

/// `Some` when the stage's command can neither set a variable nor run text
/// as shell code. A command word with a redirect, or with an expansion other
/// than a bound variable, could name such a builtin, so it refuses too.
fn rebinding_free(
    chars: &[char],
    word: (usize, usize),
    arguments: &[(usize, usize)],
    bindings: &HashMap<String, Binding>,
    budget: &ReplacementBudget,
) -> Option<()> {
    if chars[word.0..word.1]
        .iter()
        .any(|&c| matches!(c, '<' | '>'))
    {
        return None;
    }
    let name = word_text(chars, word, bindings, budget)?;
    let stateful = |name: &str| listed(STATE_COMMANDS, name) || listed(KEYWORDS, name);
    if name == "set" {
        let words: Option<Vec<String>> = arguments
            .iter()
            .map(|&word| word_text(chars, word, bindings, budget))
            .collect();
        return strict_mode(&words?).then_some(());
    }
    if stateful(&name) {
        return None;
    }
    let words = arguments;
    let arguments = || {
        words
            .iter()
            .map(|&word| word_text(chars, word, bindings, budget))
    };
    if listed(PRECOMMANDS, &name) {
        for argument in arguments() {
            if stateful(&argument?) {
                return None;
            }
        }
    }
    // Options lead, so words after the first operand may stay unresolved; a
    // word that starts with plain text cannot expand to an option.
    if matches!(name.as_str(), "print" | "printf") {
        for (argument, &(start, end)) in arguments().zip(words) {
            let mut text = chars[start..end].iter().filter(|&&c| c != '"' && c != '\'');
            let plain = text
                .next()
                .is_some_and(|c| !matches!(c, '-' | '$' | '`' | '\\'));
            match argument {
                Some(option) if option.starts_with('-') && option.contains('v') => return None,
                Some(operand) if !operand.starts_with('-') => break,
                Some(_) => {}
                None if plain => break,
                None => return None,
            }
        }
    }
    Some(())
}

/// `set` spelled as one of the strict-mode openers agents write
/// (`set -e`, `set -eu`, `set -euo pipefail`, ...). They stop the script on
/// a failure, an unset name or a failing pipe; none binds, exports or changes
/// how a later word expands. Any other `set` keeps the chain opaque.
pub(crate) fn strict_mode(words: &[String]) -> bool {
    let mut words = words.iter().map(String::as_str);
    let mut any = false;
    while let Some(word) = words.next() {
        let Some(flags) = word.strip_prefix('-').filter(|flags| !flags.is_empty()) else {
            return false;
        };
        for (index, flag) in flags.char_indices() {
            match flag {
                'e' | 'u' => {}
                'o' if index + 1 == flags.len() => {
                    if !matches!(words.next(), Some("errexit" | "nounset" | "pipefail")) {
                        return false;
                    }
                }
                _ => return false,
            }
        }
        any = true;
    }
    any
}

/// The word after substitution with quotes and escapes removed; `None` while
/// an unresolved expansion remains.
fn word_text(
    chars: &[char],
    (start, end): (usize, usize),
    bindings: &HashMap<String, Binding>,
    budget: &ReplacementBudget,
) -> Option<String> {
    let text = match substitute_word(&chars[start..end], bindings, Receives::Anything, budget) {
        Some(text) => text,
        None => chars[start..end].iter().collect(),
    };
    (!text.contains('$')).then(|| {
        text.chars()
            .filter(|&c| !matches!(c, '\'' | '"' | '\\'))
            .collect()
    })
}

/// The word with its bound `$NAME` / `${NAME}` uses replaced, outside single
/// quotes and escapes; `None` when nothing is replaced. An unbraced name
/// followed by `[` or `:` is a zsh subscript or modifier and stays as is. A
/// word with `~` or a leading `=` is left alone: bash expands those before the
/// variable, so the literal would expand where the variable did not.
/// A saved `$?` is replaced only where [`exit_status::written`] says so.
fn substitute_word(
    word: &[char],
    bindings: &HashMap<String, Binding>,
    receives: Receives,
    budget: &ReplacementBudget,
) -> Option<String> {
    if word.contains(&'~') || word.first() == Some(&'=') {
        return None;
    }
    let mut out = String::with_capacity(word.len());
    let mut replaced = false;
    let mut single = false;
    let mut double = false;
    let mut index = 0usize;
    while index < word.len() {
        let c = word[index];
        if single {
            single = c != '\'';
            out.push(c);
            index += 1;
            continue;
        }
        match c {
            '\'' if !double => single = true,
            '"' => double = !double,
            '\\' => {
                out.extend(word.get(index..index + 2).unwrap_or(&word[index..]));
                index += 2;
                continue;
            }
            '$' => {
                if let Some((text, next)) = exit_status::stage_written(receives, word, index)
                    .or_else(|| expand::expansion(word, index, bindings, budget))
                {
                    out.push_str(&text);
                    index = next;
                    replaced = true;
                    continue;
                }
                let braced = word.get(index + 1) == Some(&'{');
                let from = index + 1 + usize::from(braced);
                let length = word[from..]
                    .iter()
                    .take_while(|&&c| c == '_' || c.is_ascii_alphanumeric())
                    .count();
                // `$$`, `$!` and the other special parameters expand on their
                // own; the next character must never start a new expansion.
                let special = word.get(index + 1).copied().filter(|next| {
                    length == 0
                        && !braced
                        && matches!(next, '$' | '!' | '?' | '#' | '-' | '@' | '*')
                });
                if let Some(next) = special {
                    out.push('$');
                    out.push(next);
                    index += 2;
                    continue;
                }
                let name: String = word[from..from + length].iter().collect();
                let after = word.get(from + length).copied();
                let usable = if braced {
                    after == Some('}')
                } else {
                    !matches!(after, Some('[' | ':'))
                };
                if let Some(binding) = bindings.get(&name).filter(|binding| {
                    usable && (!binding.exit_status || exit_status::written(receives, word, &name))
                }) {
                    out.push_str(&binding.value);
                    index = from + length + usize::from(braced);
                    replaced = true;
                    continue;
                }
            }
            _ => {}
        }
        out.push(c);
        index += 1;
    }
    replaced.then_some(out)
}

#[cfg(test)]
#[path = "chain_literals_tests.rs"]
mod tests;

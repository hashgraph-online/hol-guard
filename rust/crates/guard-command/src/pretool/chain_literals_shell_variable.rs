//! A lowercase shell variable that only shares its first letters with a
//! tool's environment family.
//!
//! [`super::ordinary_name`] refuses every name that starts like a family a
//! tool reads from its environment (`NODE_`, `PYTHON`, `GIT`, `GO`, ...), and
//! compares in upper case so zsh's tied lowercase arrays (`path`, `fpath`)
//! match too. That also refused `node_major`, `python_version`, `git_sha`
//! and `bash_out`, so `node_major=1` on its own line failed the evaluation
//! with no approval to give, while `x=1` was allowed.
//!
//! A standalone assignment is not exported, and the programs in those
//! families read upper-case names. A lowercase name is therefore ordinary
//! unless it is a name the shell keeps for itself (`path`, `prompt`,
//! `histchars`, `psvar`, `zsh_eval_context`, compared in upper case against
//! the same lists), a family a program does read in lower case (npm reads
//! `npm_config_*`), or a name that marks a credential or a proxy.

#[path = "author_names.rs"]
pub(crate) mod author_names;

use super::{listed, ordinary_name, CREDENTIAL_MARKERS, REMOTE_LOGIN_NAMES, SPECIAL_NAMES};
use crate::command_compatibility::environment;

/// Families that stay refused in lower case: the shell's own parameters,
/// which zsh also spells in lower case (`dis_functions`, `termcap`,
/// `zcurses_windows` among them), and npm's, which it reads in either.
const LOWERCASE_PREFIXES: &str =
    "COMP DIS_ EPOCH FUNC HIST NPM_ PROMPT PS RPROMPT RPS SPROMPT TERMCAP TERMINFO ZCURSES_ ZLE ZSH";

/// Names the shells keep only in upper case, for the terminal size and the
/// login. zsh ties a lowercase array to `PATH`, `FPATH`, `CDPATH` and the
/// like, and keeps `argv`, `status`, `reply` or `match` in lower case, so
/// those stay refused. No shell gives `lines`, `columns` or `user` a meaning,
/// so `lines=$(wc -l a.md)` sets an ordinary variable. A name that picks a
/// program, a home or a host (`editor`, `pager`, `shell`, `home`, `host`)
/// keeps its refusal through the family checks below.
const UPPERCASE_ONLY_NAMES: &str = "BAUD COLUMNS LINES LOGNAME TTY USER USERNAME";

/// [`ordinary_name`], or a lowercase name that only shares its first letters
/// with a family a program reads in upper case.
pub(crate) fn ordinary_shell_variable(name: &str) -> bool {
    ordinary_name(name) || lowercase_ordinary_name(name)
}

/// The name of a standalone assignment, such as `node_major=1`, that steers
/// nothing: [`environment::ordinary_setting_name`], a lowercase name
/// [`ordinary_shell_variable`] accepts, or one of the names scripts give the
/// parts of a remote login, which no program reads.
pub(crate) fn ordinary_variable_setting(name: &str) -> bool {
    environment::ordinary_setting_name(name)
        || lowercase_ordinary_name(name)
        || listed(REMOTE_LOGIN_NAMES, name)
}

/// `status=$?`, `rc="$?"` or `rc=${PIPESTATUS[0]}`: one assignment that keeps the previous step's
/// exit status, a number from 0 to 255, as agents write in `pytest > out.log
/// 2>&1; status=$?; tail out.log; exit $status`. A number steers nothing, so
/// the name only has to be an ordinary one, or `status`, which zsh keeps the
/// exit status in and refuses to assign (the step then fails and sets
/// nothing).
pub(crate) fn saves_exit_status(text: &str) -> bool {
    text.split_once('=').is_some_and(|(name, value)| {
        let value = value
            .strip_prefix('"')
            .and_then(|inner| inner.strip_suffix('"'))
            .unwrap_or(value);
        let first_stage = value.strip_prefix('$').is_some_and(|rest| {
            let rest: Vec<char> = rest.chars().collect();
            crate::pretool::workspace_contained::first_stage_status(&rest) == Some(rest.len())
        });
        (value == "$?" || first_stage) && (name == "status" || ordinary_variable_setting(name))
    })
}

/// A lowercase name outside the shell's own names and the lowercase families.
/// Every family that can redirect what runs (lookup, loading, configuration,
/// home, credentials, the trust anchor and the endpoint) keeps its signal in
/// either case, so `node_path`, `pythonpath` and `node_options` stay refused.
fn lowercase_ordinary_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    name.len() <= 64
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
        && name
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_lowercase())
        && (!listed(SPECIAL_NAMES, &upper) || listed(UPPERCASE_ONLY_NAMES, &upper))
        && !LOWERCASE_PREFIXES
            .split_ascii_whitespace()
            .any(|prefix| upper.starts_with(prefix))
        && !CREDENTIAL_MARKERS
            .split_ascii_whitespace()
            .any(|marker| author_names::carries_marker(&upper, marker))
        && !environment::trust_anchor_environment_name(name)
        && !environment::endpoint_steering_environment_name(name)
        && !environment::credential_routing_environment_name(name)
        && !environment::code_or_redirect_environment_name(name)
}

/// `NAME+=...` or `NAME[...]=...`, which change a variable in place.
pub(super) fn modifies_in_place(word: &[char]) -> bool {
    let Some(equals) = word.iter().position(|&c| c == '=') else {
        return false;
    };
    let target: String = word[..equals].iter().collect();
    let target = target.strip_suffix('+').unwrap_or(&target);
    let name = target.split_once('[').map_or(target, |(name, _)| name);
    name.len() < equals && super::identifier(name)
}

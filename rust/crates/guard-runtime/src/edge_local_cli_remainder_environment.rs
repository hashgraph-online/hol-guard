//! Which variables a line may set before a script the user allowed.
//!
//! The grant names a file, so a variable that picks another program, loads
//! code into it, or sends its traffic elsewhere is not the launch the user
//! allowed. Any other name is an input to the script, as an argument is.

const REFUSED: [&str; 33] = [
    "PATH",
    "IFS",
    "HOME",
    "CDPATH",
    "ENV",
    "BASH_ENV",
    "BASHOPTS",
    "SHELLOPTS",
    "SHELL",
    "GLOBIGNORE",
    "PS4",
    "PROMPT_COMMAND",
    "ZDOTDIR",
    "FPATH",
    "MODULE_PATH",
    "EDITOR",
    "VISUAL",
    "PAGER",
    "GH_PAGER",
    "GH_EDITOR",
    "GH_BROWSER",
    "GH_HOST",
    "BROWSER",
    "LESSOPEN",
    "LESSCLOSE",
    "CLASSPATH",
    "CURL_CA_BUNDLE",
    "CURL_HOME",
    "REQUESTS_CA_BUNDLE",
    "SSH_ASKPASS",
    "SSH_AUTH_SOCK",
    "TAR_OPTIONS",
    "KUBECONFIG",
];
/// Families a loader, interpreter, package manager, Git or Guard reads.
const REFUSED_PREFIXES: [&str; 22] = [
    "LD_",
    "DYLD_",
    "BASH_FUNC_",
    "GIT_",
    "PYTHON",
    "PERL",
    "RUBY",
    "GEM_",
    "BUNDLE_",
    "LUA_",
    "PHP",
    "JAVA_",
    "JDK_",
    "_JAVA",
    "DENO_",
    "BUN_",
    "NPM_CONFIG_",
    "CARGO_",
    "RUST",
    "XDG_",
    "SSL_",
    "HOL_GUARD",
];

/// Whether setting `name` leaves the program a later step runs as it was.
pub(super) fn ordinary(name: &str) -> bool {
    let valid = name
        .chars()
        .enumerate()
        .all(|(at, c)| c == '_' || c.is_ascii_alphabetic() || (at > 0 && c.is_ascii_digit()));
    let upper = name.to_ascii_uppercase();
    !name.is_empty()
        && valid
        && !REFUSED.contains(&upper.as_str())
        && !REFUSED_PREFIXES
            .iter()
            .any(|prefix| upper.starts_with(prefix))
        && !upper.ends_with("_PROXY")
        && !upper.ends_with("_PRELOAD")
        && (!upper.starts_with("NODE_") || upper == "NODE_ENV")
}

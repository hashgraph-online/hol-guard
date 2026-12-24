//! Which variables a line may set before a script the user allowed.
//!
//! The grant names a file, so a variable that picks another program, loads
//! code into it, sends its traffic elsewhere or lends it another identity is
//! not the launch the user allowed. Any other name is an input to the script,
//! as an argument is.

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
    "PGPASSWORD",
    "PGPASSFILE",
    "PGSERVICEFILE",
    "MYSQL_PWD",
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

/// Families that pick the account, role, endpoint or database a cloud,
/// registry, code host, cluster or database client uses.
const IDENTITY_PREFIXES: [&str; 20] = [
    "AWS_",
    "CLOUDSDK_",
    "GOOGLE_",
    "GCLOUD_",
    "AZURE_",
    "ARM_",
    "DOCKER_",
    "HELM_",
    "VAULT_",
    "GH_",
    "GITHUB_",
    "PG",
    "MYSQL_",
    "MARIADB_",
    "MONGO",
    "REDIS",
    "DATABASE_",
    "DB_",
    "KUBE",
    "TF_",
];
/// Names of those families that only turn off prompts or notices.
const SWITCHES: [&str; 2] = ["GH_PROMPT_DISABLED", "GH_NO_UPDATE_NOTIFIER"];
/// Parts of a name that holds or points at a credential in any family.
const CREDENTIAL_PARTS: [&str; 7] = [
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "PASSPHRASE",
    "CREDENTIAL",
    "CREDENTIALS",
];

/// Parts of a name that holds the address a client connects to.
const ENDPOINT_PARTS: [&str; 6] = ["HOST", "HOSTNAME", "URL", "URI", "ENDPOINT", "DSN"];

/// Whether `name` gives the script another identity or address than its
/// usual one.
fn picks_identity(name: &str) -> bool {
    !SWITCHES.contains(&name)
        && (IDENTITY_PREFIXES
            .iter()
            .any(|prefix| name.starts_with(prefix))
            || name.ends_with("_KEY")
            || name
                .split('_')
                .any(|part| CREDENTIAL_PARTS.contains(&part) || ENDPOINT_PARTS.contains(&part)))
}

/// Names a shell gives a value of its own, whatever the line sets them to.
const KEPT_BY_SHELL: [&str; 27] = [
    "_",
    "PWD",
    "OLDPWD",
    "DIRSTACK",
    "RANDOM",
    "SRANDOM",
    "SECONDS",
    "LINENO",
    "REPLY",
    "OPTARG",
    "OPTIND",
    "OPTERR",
    "PIPESTATUS",
    "STATUS",
    "ARGV",
    "ARGC",
    "FUNCNAME",
    "GROUPS",
    "UID",
    "EUID",
    "GID",
    "EGID",
    "PPID",
    "HISTCMD",
    "LINES",
    "COLUMNS",
    "USERNAME",
];

/// Whether the shell can give `name` a value the line does not show.
pub(super) fn kept_by_shell(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    KEPT_BY_SHELL.contains(&upper.as_str())
        || ["BASH", "ZSH", "EPOCH", "COMP_", "TTY"]
            .iter()
            .any(|prefix| upper.starts_with(prefix))
}

/// Whether setting `name` leaves the program a later step runs, and the
/// identity it runs under, as they were.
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
        && !picks_identity(&upper)
        && !upper.ends_with("_PROXY")
        && !upper.ends_with("_PRELOAD")
        && (!upper.starts_with("NODE_") || upper == "NODE_ENV")
}

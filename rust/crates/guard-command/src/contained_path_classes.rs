//! The path classes a contained run is built from, as data.
//!
//! A contained run reads and writes by path class, not by what the command
//! text names: the box withholds the secret class whatever spelling reaches
//! it, and reads the toolchain class whatever the command runs. Each backend
//! compiles these tables into its own form (Seatbelt regexes on macOS, masks
//! on Linux), so a class changes here and nowhere else.
//!
//! The name screen over command text (`workspace_contained_credential_names`)
//! is not part of a class. Both the classifier route and the contained entry
//! route consult it, so a file named like a credential store, which the box
//! would open, keeps the read review it gets outside the box.

/// Credential-bearing paths every contained run withholds. Letters match
/// either case, and each entry matches a `/`-separated path, absolute or
/// relative to the workspace root.
pub struct SecretClass {
    /// An environment file, and any name it starts followed by `.` (`.env.local`).
    pub environment_file: &'static str,
    /// Any file whose name ends with this suffix.
    pub key_suffix: &'static str,
    /// Any file whose name starts with this prefix (Kerberos ticket caches).
    pub ticket_prefix: &'static str,
    /// Exact file names.
    pub names: &'static [&'static str],
    /// Words that mark a key container when no source extension follows them.
    pub key_markers: &'static [&'static str],
    /// Extensions that keep a key-marker name readable as source code
    /// (`guard_secure_fs::is_source_code_extension`, plus compiled Python).
    pub source_extensions: &'static [&'static str],
    /// Directories withheld whole.
    pub directories: &'static [&'static str],
}

pub const SECRET: SecretClass = SecretClass {
    environment_file: ".env",
    key_suffix: ".key",
    ticket_prefix: "krb5cc_",
    names: &[
        ".envrc",
        ".authrc",
        ".npmrc",
        ".pypirc",
        ".netrc",
        ".git-credentials",
        "terraform.tfvars",
        "private.key",
        "wallet.key",
    ],
    key_markers: &["private-key", "private_key", "wallet-key", "wallet_key"],
    source_extensions: &[
        "c", "cc", "cpp", "css", "go", "h", "hpp", "html", "java", "js", "jsx", "mjs", "py", "pyc",
        "pyo", "rs", "sh", "ts", "tsx",
    ],
    directories: &[".ssh", ".aws", ".docker", ".kube", ".gnupg", ".hol-guard"],
};

/// Where a contained run finds the toolchains it may read and execute.
pub struct ToolchainRead {
    /// Where `xcode-select -s` records the developer directory: the current
    /// location first, then the one older macOS releases used.
    pub developer_links: &'static [&'static str],
    /// What `/usr/bin` shims use when no developer directory was selected.
    pub default_developer_dirs: &'static [&'static str],
    /// Prefixes a selected developer directory must sit below.
    pub developer_prefixes: &'static [&'static str],
    /// Frameworks that a trusted prefix links its binaries into, such as
    /// python.org's `/usr/local/bin/python3`.
    pub linked_frameworks: &'static [(&'static str, &'static str)],
    /// Version-manager prefixes under HOME. `true` grants the version
    /// directory that owns a `bin` entry; `false` grants only the `bin`
    /// directory, because its parent can hold credentials.
    pub managed_home_prefixes: &'static [(&'static str, bool)],
    /// Package-manager prefixes whose binaries are symlinks into these siblings.
    pub package_siblings: &'static [&'static str],
}

pub const TOOLCHAIN_READ: ToolchainRead = ToolchainRead {
    developer_links: &[
        "/private/var/select/developer_dir",
        "/private/var/db/xcode_select_link",
    ],
    default_developer_dirs: &[
        "/Applications/Xcode.app/Contents/Developer",
        "/Library/Developer/CommandLineTools",
    ],
    developer_prefixes: &["/Library/Developer", "/Applications"],
    linked_frameworks: &[("/usr/local", "/Library/Frameworks/Python.framework")],
    managed_home_prefixes: &[
        (".nvm/versions", true),
        (".pyenv/versions", true),
        (".asdf/installs", true),
        (".bun/bin", false),
        (".cargo/bin", false),
        // Codex's standalone install puts its bundled `rg` in each release's
        // `codex-path` and puts that directory at the front of the PATH its
        // shell commands get. Only that directory is granted.
        (".codex/packages/standalone/releases", false),
        // The Codex app's background server keeps its own releases, laid out
        // and put on PATH the same way.
        (".codex/packages/app-server-daemon/releases", false),
    ],
    package_siblings: &["Cellar", "opt"],
};

#[cfg(test)]
#[path = "contained_path_classes_tests.rs"]
mod tests;

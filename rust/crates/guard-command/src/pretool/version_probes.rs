//! Lone version queries for common developer tools.
//!
//! A single version flag makes these programs print a banner and exit before
//! any subcommand, script, hook, or project file runs. The probe still
//! executes the named binary, so it follows the same identity rule as the
//! other bare-name probes (`node --version`, `rg`): only a bare basename with
//! no path separator, no environment prefix and no wrapper reaches this proof.
//! The caller enforces those preconditions.
//!
//! `node`, `python` and `wrangler` have their own argument proofs in
//! `safe_scalar` and `wrangler_reads`.
//!
//! Deliberately absent:
//! - `pytest`: it loads `conftest.py` files and ini-configured plugins before
//!   it prints its version, so the probe can run workspace code.
//! - `yarn` and `pnpm`: Yarn's `yarnPath` and Corepack's `packageManager`
//!   field select a workspace-supplied binary that the probe would execute.
//! - bare `kubectl version`: it contacts a server, and `kubectl_reads` admits
//!   that form after its kubeconfig checks. `docker_reads` admits
//!   `docker version`, whose daemon connection `docker ps` already uses.
//! - `cargo` and `rustc`: a workspace `rust-toolchain.toml` with a `path`
//!   makes the rustup proxy run that directory's binary. `rust_toolchain`
//!   admits their version queries only after checking the toolchain file.
//! - `go version` and `go env`: a `go.mod` or `go.work` `toolchain` line
//!   makes `go` fetch and run a different release. `go_toolchain` admits
//!   both queries after checking the settings that decide which release
//!   that is and whether it is verified.
//! - `-v` for tools where it means "verbose" rather than "version".
//! - `terraform version`: it asks HashiCorp's release endpoint whether a newer
//!   version exists, so the probe reaches the network.
//! - `bazel`, `gradle` and `mvn`: each reads workspace launcher configuration
//!   and starts a long-lived server or JVM before it answers.
//! - `aws --version`: the CLI builds its driver before it parses argv, and
//!   that step imports the Python modules named in the `[plugins]` section of
//!   `~/.aws/config`, so a startup file can run code first.
//! - `openssl version`: libcrypto initialises from a configuration file that
//!   can activate providers, and activating one loads a shared library.
//! - `mysql` and `mysqldump`: their banner is printed by the same startup
//!   that reads the option files, and the long form prints what those files
//!   set, so the text can carry a configured credential. `help_probes`
//!   leaves them out for the same reason.
//!
//! `perl` and `ruby` read their switches before anything else: `-v` and
//! `--version` print the banner and exit inside that loop, before Perl reads
//! `PERL5OPT` or `sitecustomize.pl` and before Ruby requires a `RUBYOPT`
//! library or opens a script. Ruby's `-v` also turns on verbose mode, but
//! with no script it exits once the banner is out. Perl's `-V` is absent: it
//! loads `Config.pm` to print the build summary, so it runs library code.
//!
//! The transfer and client tools below print their banner and exit before
//! they open a connection, read a transfer source or touch a destination, so
//! a lone version flag on one of them names no host and no path. `-V` is
//! admitted only where that spelling means version everywhere; `rsync -V`
//! and `psql -V` are newer spellings on some builds and older operands on
//! others, so only their long form is read as the question.

pub(crate) fn safe_version_probe(basename: &str, arguments: &[String]) -> bool {
    match (basename, arguments) {
        // Server-contacting by default; `--client` keeps it local.
        ("kubectl", [subcommand, flag]) => {
            subcommand == "version" && matches!(flag.as_str(), "--client" | "--client=true")
        }
        (_, [flag]) => single_flag_probe(basename, flag),
        _ => false,
    }
}

/// A segment that is only a lone version query. The probe runs no project
/// file, so a verified `cd` before it changes nothing it does. `node` and
/// `python` use the interpreter proof in `safe_scalar`.
/// `npx -v` or `npx --version` alone. `npx` is npm's own launcher; a lone
/// version flag prints npm's banner from the same option pass as `npm -v`,
/// before any package is resolved. A second word can name a package, so it
/// never matches. Node itself starts first, so a caller must also show that
/// no `NODE_OPTIONS` or npm setting in the environment can load code
/// (`PathContext::npm_config_inert`).
pub(super) fn npx_version_probe(arguments: &[String]) -> bool {
    matches!(arguments, [flag] if flag == "-v" || flag == "--version")
}

pub(super) fn lone_probe_segment(segment: &crate::CommandSegmentV1) -> bool {
    segment.executable.as_deref().is_some_and(|executable| {
        safe_version_probe(executable, &segment.arguments)
            || super::safe_scalar::version_probe_arguments(executable, &segment.arguments)
    })
}

fn single_flag_probe(basename: &str, flag: &str) -> bool {
    let long = flag == "--version";
    match basename {
        "pip" | "pip3" | "ruff" => long || flag == "-V",
        // A lone `-v` is uv's verbose flag with no command named, so uv
        // prints its usage and exits before it reads a project or settings
        // file. It is the same inspection agents mean by `-V`.
        "uv" => long || flag == "-V" || flag == "-v",
        "npm" | "bun" | "deno" | "docker" => long || flag == "-v",
        "gh" | "jq" | "rg" | "fd" | "tsc" | "black" | "mypy" | "pipx" => long,
        "curl" | "wget" | "ssh" => long || flag == "-V",
        "scp" | "sftp" | "rsync" | "psql" | "redis-cli" | "cp" | "chown" => long,
        "git" => long || flag == "version",
        // Build drivers and archivers: the banner is printed from the option
        // loop, before a makefile, build description or archive is opened.
        "make" | "cmake" | "ninja" | "meson" | "tar" | "gzip" | "bzip2" | "xz" | "zstd"
        | "shellcheck" | "shfmt" | "yq" | "pandoc" | "awk" | "sed" | "grep" => long,
        // The shell answers the version question in its first pass over argv,
        // before it opens a database or runs a startup file.
        "sqlite3" => long || flag == "-version",
        // The FFmpeg tools spell the question with a single dash; `--version`
        // is an unknown option to them.
        "ffmpeg" | "ffprobe" => flag == "-version",
        // `-v` alone prints the banner; behind an archive operand it is the
        // verbose flag, and a second argument never reaches this arm.
        "unzip" | "zip" => flag == "-v",
        "perl" | "ruby" => long || flag == "-v",
        "helm" => flag == "version",
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::{npx_version_probe, safe_version_probe};

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    #[test]
    fn npx_version_probe_is_a_lone_version_flag() {
        assert!(npx_version_probe(&args(&["-v"])));
        assert!(npx_version_probe(&args(&["--version"])));
        for words in [
            vec![],
            vec!["-v", "left-pad"],
            vec!["--no-install", "-v"],
            vec!["-V"],
        ] {
            assert!(!npx_version_probe(&args(&words)), "{words:?}");
        }
        // The context-free table never admits npx: the caller must also
        // show that the environment cannot load code into Node.
        assert!(!safe_version_probe("npx", &args(&["-v"])));
    }

    #[test]
    fn lone_version_flags_are_admitted() {
        for (tool, flag) in [
            ("uv", "--version"),
            ("uv", "-V"),
            ("npm", "-v"),
            ("uv", "-v"),
            ("bun", "--version"),
            ("deno", "--version"),
            ("helm", "version"),
            ("pip", "--version"),
            ("pipx", "--version"),
            ("ruff", "--version"),
            ("gh", "--version"),
            ("docker", "--version"),
            ("git", "--version"),
            ("git", "version"),
            ("jq", "--version"),
            ("rg", "--version"),
            ("fd", "--version"),
            ("curl", "--version"),
            ("curl", "-V"),
            ("wget", "--version"),
            ("ssh", "-V"),
            ("ssh", "--version"),
            ("scp", "--version"),
            ("sftp", "--version"),
            ("rsync", "--version"),
            ("psql", "--version"),
            ("redis-cli", "--version"),
            ("cp", "--version"),
            ("chown", "--version"),
            ("perl", "-v"),
            ("perl", "--version"),
            ("ruby", "-v"),
            ("ruby", "--version"),
            ("make", "--version"),
            ("cmake", "--version"),
            ("ninja", "--version"),
            ("meson", "--version"),
            ("tar", "--version"),
            ("gzip", "--version"),
            ("bzip2", "--version"),
            ("xz", "--version"),
            ("zstd", "--version"),
            ("shellcheck", "--version"),
            ("shfmt", "--version"),
            ("yq", "--version"),
            ("pandoc", "--version"),
            ("awk", "--version"),
            ("sed", "--version"),
            ("grep", "--version"),
            ("sqlite3", "--version"),
            ("sqlite3", "-version"),
            ("ffmpeg", "-version"),
            ("ffprobe", "-version"),
            ("unzip", "-v"),
            ("zip", "-v"),
        ] {
            assert!(safe_version_probe(tool, &args(&[flag])), "{tool} {flag}");
        }
        assert!(safe_version_probe(
            "kubectl",
            &args(&["version", "--client"])
        ));
    }

    #[test]
    fn ambiguous_server_or_workspace_selected_probes_are_refused() {
        for (tool, arguments) in [
            ("yarn", vec!["--version"]),
            ("pnpm", vec!["--version"]),
            ("kubectl", vec!["version"]),
            ("kubectl", vec!["--version"]),
            ("kubectl", vec!["version", "--output=yaml"]),
            ("pytest", vec!["--version"]),
            ("pytest", vec!["-v"]),
            ("pytest", vec!["-V", "extra"]),
            ("cargo", vec!["-v"]),
            ("cargo", vec!["--version"]),
            ("rustc", vec!["-V"]),
            ("rustc", vec!["--version"]),
            ("go", vec!["version"]),
            ("uv", vec!["--version", "run"]),
            ("uv", vec!["run", "--version"]),
            ("gh", vec!["version"]),
            ("go", vec!["--version"]),
            ("rg", vec!["-V"]),
            ("npm", vec![]),
            ("uv", vec!["add", "-v"]),
            ("uv", vec!["-vv"]),
            // The banner is printed by the startup that reads the option
            // files, so it can carry what those files set.
            ("mysql", vec!["--version"]),
            ("mysqldump", vec!["--version"]),
            // `-V` is a version banner on some builds and an operand on
            // others, so only the long form is read as the question.
            ("rsync", vec!["-V"]),
            // Perl's `-V` loads `Config.pm`; a script after `-v` runs.
            ("perl", vec!["-V"]),
            ("perl", vec!["-v", "script.pl"]),
            ("ruby", vec!["-v", "script.rb"]),
            ("ruby", vec!["-V"]),
            ("psql", vec!["-V"]),
            ("cp", vec!["-v"]),
            // A version flag with an operand behind it is a transfer.
            ("curl", vec!["--version", "https://example.test"]),
            ("scp", vec!["source", "--version"]),
            // The version command reaches the network or starts a server.
            ("terraform", vec!["version"]),
            ("terraform", vec!["--version"]),
            ("bazel", vec!["--version"]),
            ("gradle", vec!["--version"]),
            ("mvn", vec!["--version"]),
            ("openssl", vec!["version"]),
            ("aws", vec!["--version"]),
            // `-v` is the verbose flag on the archivers, and the FFmpeg tools
            // do not know the long spelling.
            ("tar", vec!["-v"]),
            ("ffmpeg", vec!["--version"]),
            ("zip", vec!["-v", "notes.zip"]),
            ("unzip", vec!["-v", "notes.zip"]),
            // A program operand behind the banner still runs.
            ("awk", vec!["--version", "report.awk"]),
            ("make", vec!["--version", "release"]),
            ("sqlite3", vec!["--version", "catalog.db"]),
        ] {
            assert!(
                !safe_version_probe(tool, &args(&arguments)),
                "{tool} {arguments:?}"
            );
        }
    }
}

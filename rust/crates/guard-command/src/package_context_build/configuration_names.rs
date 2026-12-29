//! Per-manager configuration file names, user-level configuration locations
//! and the text patterns that mark dynamic configuration.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::OnceLock;

use regex::Regex;

use crate::codex_output_py::PyPath;

use super::fs::Fs;
use super::Built;

pub(super) const JS_MANAGERS: &[&str] = &["bun", "bunx", "npm", "npx", "pnpm", "yarn"];
pub(super) const PYTHON_MANAGERS: &[&str] =
    &["pip", "pip3", "pipenv", "pipx", "poetry", "uv", "uvx"];
pub(super) const RUBY_MANAGERS: &[&str] = &["bundle", "bundler", "gem"];

pub(super) struct Names {
    pub(super) registry: &'static [&'static str],
    pub(super) workspace: &'static [&'static str],
    pub(super) hooks: &'static [&'static str],
}

/// Python `\s` also matches the ASCII separators U+001C..U+001F.
pub(super) fn dynamic_code_regex() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(r"(?:require|import)[\s\x1c-\x1f]*\(").expect("dynamic code pattern")
    })
}

pub(super) fn env_reference_regex() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}").expect("environment reference pattern")
    })
}

pub(super) fn npm_dynamic_regex() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(r"(?im)^[\s\x1c-\x1f]*(?:globalconfig|userconfig)[\s\x1c-\x1f]*=")
            .expect("npm dynamic configuration pattern")
    })
}

pub(super) fn manager_names(manager: &str) -> Names {
    if JS_MANAGERS.contains(&manager) {
        return Names {
            registry: &[".npmrc"],
            workspace: &[
                ".yarnrc",
                ".yarnrc.yml",
                "pnpm-workspace.yaml",
                "pnpm-workspace.yml",
            ],
            hooks: &[".pnpmfile.cjs", "pnpmfile.cjs", ".pnp.cjs"],
        };
    }
    if PYTHON_MANAGERS.contains(&manager) {
        return Names {
            registry: &["pip.conf", "pip.ini"],
            workspace: &["Pipfile", "pyproject.toml", "uv.toml"],
            hooks: &[],
        };
    }
    if RUBY_MANAGERS.contains(&manager) {
        return Names {
            registry: &[".gemrc", ".bundle/config"],
            workspace: &["Gemfile"],
            hooks: &[],
        };
    }
    match manager {
        "cargo" => Names {
            registry: &[".cargo/config", ".cargo/config.toml"],
            workspace: &["Cargo.toml"],
            hooks: &["build.rs"],
        },
        "go" => Names {
            registry: &[],
            workspace: &["go.work", "go.mod"],
            hooks: &[],
        },
        "mvn" | "mvnw" => Names {
            registry: &["settings.xml"],
            workspace: &["pom.xml", ".mvn/maven.config"],
            hooks: &[],
        },
        "gradle" | "gradlew" => Names {
            registry: &["gradle.properties"],
            workspace: &["settings.gradle", "settings.gradle.kts"],
            hooks: &["init.gradle"],
        },
        "composer" => Names {
            registry: &["auth.json"],
            workspace: &["composer.json"],
            hooks: &["composer.patches.json"],
        },
        _ => Names {
            registry: &[],
            workspace: &[],
            hooks: &[],
        },
    }
}

/// `_user_configuration_paths`: path and whether the file is an npmrc, in a fixed
/// order.
pub(super) fn user_configuration_paths(
    fs: &Fs,
    manager: &str,
    environment: &BTreeMap<String, String>,
    workspace: &str,
) -> Built<Vec<(String, bool)>> {
    // On Windows the profile directory is `USERPROFILE`; npm still prefers
    // `HOME` when a shell sets it, so both are read below.
    let home_name = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    let home = match environment.get(home_name).filter(|value| !value.is_empty()) {
        Some(value) => fs.expanduser(value)?,
        None => fs.home_directory(),
    };
    let under_home = |parts: &[&str]| {
        parts
            .iter()
            .fold(PyPath::new(&home), |path, part| path.join(part))
            .to_string()
    };
    let mut paths: Vec<(String, bool)> = Vec::new();
    if JS_MANAGERS.contains(&manager) {
        let configured = environment
            .get("NPM_CONFIG_USERCONFIG")
            .filter(|value| !value.is_empty());
        paths.push((
            match configured {
                Some(value) => fs.expanduser(value)?,
                None => under_home(&[".npmrc"]),
            },
            true,
        ));
    } else if PYTHON_MANAGERS.contains(&manager) {
        match environment
            .get("PIP_CONFIG_FILE")
            .filter(|value| !value.is_empty())
        {
            Some(value) => paths.push((fs.expanduser(value)?, false)),
            None => {
                paths.push((under_home(&[".config", "pip", "pip.conf"]), false));
                paths.push((under_home(&[".config", "uv", "uv.toml"]), false));
            }
        }
    } else if manager == "cargo" {
        let base = match environment.get("CARGO_HOME") {
            Some(value) => fs.expanduser(value)?,
            None => under_home(&[".cargo"]),
        };
        paths.push((PyPath::new(&base).join("config").to_string(), false));
        paths.push((PyPath::new(&base).join("config.toml").to_string(), false));
    } else if manager == "composer" {
        let base = match environment.get("COMPOSER_HOME") {
            Some(value) => fs.expanduser(value)?,
            None => under_home(&[".composer"]),
        };
        paths.push((PyPath::new(&base).join("config.json").to_string(), false));
        paths.push((PyPath::new(&base).join("auth.json").to_string(), false));
    } else if RUBY_MANAGERS.contains(&manager) {
        paths.push((under_home(&[".gemrc"]), false));
        paths.push((under_home(&[".bundle", "config"]), false));
    }
    paths.extend(named_configuration_paths(fs, manager, environment)?);
    if cfg!(windows) {
        paths.extend(windows_configuration_paths(
            fs,
            manager,
            environment,
            &home,
        )?);
    } else {
        paths.extend(unix_configuration_paths(
            fs,
            manager,
            environment,
            &home,
            workspace,
        )?);
    }
    if manager == "yarn" {
        paths.extend(renamed_yarn_files(fs, environment, &home, workspace));
    }
    let mut unique: Vec<(String, bool)> = Vec::new();
    for (path, npmrc) in paths {
        // A manager takes a relative name from the folder it starts in, which
        // is the project or the folder the request came from. Both are bound;
        // joining an absolute path leaves it as it is.
        for base in [fs.cwd(), workspace] {
            let item = (PyPath::new(base).join(&path).to_string(), npmrc);
            if !unique.contains(&item) {
                unique.push(item);
            }
        }
    }
    Ok(unique)
}

/// Files a setting names in place of a default one. The name itself is no
/// secret, but what the file holds picks the package source.
fn named_configuration_paths(
    fs: &Fs,
    manager: &str,
    environment: &BTreeMap<String, String>,
) -> Built<Vec<(String, bool)>> {
    let mut paths = Vec::new();
    for (name, value) in environment.iter().filter(|(_, value)| !value.is_empty()) {
        // npm takes its settings in any case; uv and pip only on Windows.
        let npmrc = JS_MANAGERS.contains(&manager)
            && ["NPM_CONFIG_USERCONFIG", "NPM_CONFIG_GLOBALCONFIG"]
                .iter()
                .any(|setting| name.eq_ignore_ascii_case(setting));
        let uv = PYTHON_MANAGERS.contains(&manager)
            && (name == "UV_CONFIG_FILE"
                || (cfg!(windows) && name.eq_ignore_ascii_case("UV_CONFIG_FILE")));
        if npmrc || uv {
            paths.push((fs.expanduser(value)?, npmrc));
        }
    }
    Ok(paths)
}

/// The files Yarn reads in place of `.yarnrc.yml` when the environment gives
/// that file another name: one in the home folder, and one in each folder from
/// the one it starts in upwards.
fn renamed_yarn_files(
    fs: &Fs,
    environment: &BTreeMap<String, String>,
    home: &str,
    workspace: &str,
) -> Vec<(String, bool)> {
    let mut paths = Vec::new();
    for (name, value) in environment.iter().filter(|(_, value)| !value.is_empty()) {
        // Yarn takes this name in any case, on every system.
        if !name.eq_ignore_ascii_case("YARN_RC_FILENAME") {
            continue;
        }
        // Only the folders it starts in are searched upwards, not the home one.
        let searched = [fs.cwd(), workspace];
        let upwards = searched.iter().flat_map(|base| Path::new(base).ancestors());
        for folder in std::iter::once(Path::new(home)).chain(upwards) {
            let folder = folder.to_string_lossy();
            paths.push((PyPath::new(&folder).join(value).to_string(), false));
        }
    }
    paths
}

/// File names, each with whether the file is an npmrc.
type FileNames = &'static [(&'static str, bool)];

const PNPM_FILES: FileNames = &[
    ("pnpm/rc", true),
    ("pnpm/auth.ini", true),
    ("pnpm/config.yaml", false),
];

/// Per-user locations the managers read on macOS and Linux, besides the ones
/// above. Files only an administrator can write are not among them.
fn unix_configuration_paths(
    fs: &Fs,
    manager: &str,
    environment: &BTreeMap<String, String>,
    home: &str,
    workspace: &str,
) -> Built<Vec<(String, bool)>> {
    let (in_home, in_config): (FileNames, FileNames) = match manager {
        "pnpm" => (
            &[
                ("Library/Preferences/pnpm/rc", true),
                ("Library/Preferences/pnpm/auth.ini", true),
                ("Library/Preferences/pnpm/config.yaml", false),
            ],
            PNPM_FILES,
        ),
        "yarn" => (&[(".yarnrc", false), (".yarnrc.yml", false)], &[]),
        "bun" | "bunx" => (&[(".bunfig.toml", false)], &[(".bunfig.toml", false)]),
        // pip leaves its per-user files out when the environment names one.
        _ if PYTHON_MANAGERS.contains(&manager)
            && names_a_pip_file(fs, environment, workspace)? =>
        {
            (&[], &[("uv/uv.toml", false)])
        }
        _ if PYTHON_MANAGERS.contains(&manager) => (
            &[
                (".pip/pip.conf", false),
                ("Library/Application Support/pip/pip.conf", false),
            ],
            &[("pip/pip.conf", false), ("uv/uv.toml", false)],
        ),
        _ => (&[], &[]),
    };
    let config = match environment
        .get("XDG_CONFIG_HOME")
        .filter(|value| !value.is_empty())
    {
        Some(value) => fs.expanduser(value)?,
        None => PyPath::new(home).join(".config").to_string(),
    };
    let under = |base: &str, files: &[(&str, bool)]| -> Vec<(String, bool)> {
        files
            .iter()
            .map(|(relative, npmrc)| (PyPath::new(base).join(relative).to_string(), *npmrc))
            .collect()
    };
    let mut paths = under(home, in_home);
    paths.extend(under(&config, in_config));
    Ok(paths)
}

/// Whether the environment names a pip file that is there from both folders
/// pip may start in. With a file in only one of them, pip may still read its
/// per-user files.
fn names_a_pip_file(
    fs: &Fs,
    environment: &BTreeMap<String, String>,
    workspace: &str,
) -> Built<bool> {
    match environment
        .get("PIP_CONFIG_FILE")
        .filter(|value| !value.is_empty())
    {
        Some(value) => {
            let file = fs.expanduser(value)?;
            let from = |base: &str| fs.exists(&PyPath::new(base).join(&file).to_string());
            Ok(from(fs.cwd())? && from(workspace)?)
        }
        None => Ok(false),
    }
}

/// Locations only Windows builds of the managers read, besides the ones above.
fn windows_configuration_paths(
    fs: &Fs,
    manager: &str,
    environment: &BTreeMap<String, String>,
    home: &str,
) -> Built<Vec<(String, bool)>> {
    let candidates: &[(&str, &str, bool)] = if JS_MANAGERS.contains(&manager) {
        &[("HOME", ".npmrc", true), ("APPDATA", "npm/etc/npmrc", true)]
    } else if PYTHON_MANAGERS.contains(&manager) {
        &[
            ("APPDATA", "pip/pip.ini", false),
            ("USERPROFILE", "pip/pip.ini", false),
            ("PROGRAMDATA", "pip/pip.ini", false),
            ("APPDATA", "uv/uv.toml", false),
            ("PROGRAMDATA", "uv/uv.toml", false),
        ]
    } else {
        &[]
    };
    // pnpm falls back to `.config` in the home folder without `LOCALAPPDATA`.
    let own: &[(&str, FileNames)] = match manager {
        "pnpm" => &[
            ("XDG_CONFIG_HOME", PNPM_FILES),
            (
                "LOCALAPPDATA",
                &[
                    ("pnpm/config/rc", true),
                    ("pnpm/config/auth.ini", true),
                    ("pnpm/config/config.yaml", false),
                ],
            ),
            (
                "",
                &[
                    (".config/pnpm/rc", true),
                    (".config/pnpm/auth.ini", true),
                    (".config/pnpm/config.yaml", false),
                ],
            ),
        ],
        "yarn" => &[
            ("HOME", &[(".yarnrc", false), (".yarnrc.yml", false)]),
            ("", &[(".yarnrc", false), (".yarnrc.yml", false)]),
        ],
        "bun" | "bunx" => &[
            ("XDG_CONFIG_HOME", &[(".bunfig.toml", false)]),
            ("HOME", &[(".bunfig.toml", false)]),
            ("", &[(".bunfig.toml", false)]),
        ],
        _ => &[],
    };
    let mut paths = Vec::new();
    for (variable, files) in own {
        let base = match environment.get(*variable).filter(|value| !value.is_empty()) {
            Some(value) => fs.expanduser(value)?,
            None if variable.is_empty() => home.to_owned(),
            None => continue,
        };
        for (relative, npmrc) in *files {
            paths.push((PyPath::new(&base).join(relative).to_string(), *npmrc));
        }
    }
    for (variable, relative, npmrc) in candidates {
        if let Some(base) = environment.get(*variable).filter(|value| !value.is_empty()) {
            let base = fs.expanduser(base)?;
            paths.push((PyPath::new(&base).join(relative).to_string(), *npmrc));
        }
    }
    Ok(paths)
}

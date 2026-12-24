use super::*;
use crate::forwarded_settings::{version_selector, SAFE_ENV_KEYS};
use std::collections::BTreeMap;

const DENIED_ENV_KEYS: &[&str] = &[
    "AWS_CONFIG_FILE",
    "AWS_SHARED_CREDENTIALS_FILE",
    "BASH_ENV",
    "DATABASE_URL",
    "DOCKER_CONFIG",
    "DOCKER_HOST",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "ENV",
    "GIT_ASKPASS",
    "GNUPGHOME",
    "KRB5CCNAME",
    "KUBECONFIG",
    "LD_LIBRARY_PATH",
    "LD_PRELOAD",
    "MONGODB_URI",
    "MYSQL_PWD",
    "NODE_AUTH_TOKEN",
    "NPM_CONFIG_USERCONFIG",
    "PGPASSWORD",
    "PIP_CONFIG_FILE",
    "PYTHONBREAKPOINT",
    "PYTHONHOME",
    "PYTHONINSPECT",
    "PYTHONSTARTUP",
    "PYTHONUSERBASE",
    "PYTHONWARNINGS",
    "REDIS_URL",
    "SSH_ASKPASS",
    "SSH_AUTH_SOCK",
    "ZDOTDIR",
];
const PROXY_ENV_KEYS: &[&str] = &[
    "ALL_PROXY",
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "NO_PROXY",
    "all_proxy",
    "http_proxy",
    "https_proxy",
    "no_proxy",
];

static SECRET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:^|_)(?:API_?KEY|AUTH(?:ORIZATION)?|BEARER|COOKIE|CREDENTIALS?|DSN|KEY(?:_?ID)?|PASSWORD|PRIVATE_?KEY|SECRET|SESSION|TOKEN)(?:_|$)").unwrap()
});

/// Whether `value` is a version a manager can name, and nothing else: one or
/// more plain names, never a path, a flag or anything a shell would act on.
/// The cloud CLI's region variables. A region names where the CLI sends its
/// requests, never a credential, so a plain one the run chose is kept and
/// the host's region fills in only when the run named none (GSB-T220).
const CLOUD_REGION_KEYS: &[&str] = &["AWS_REGION", "AWS_DEFAULT_REGION"];

fn plain_region(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 32
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

fn version_names(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.split([' ', ':']).all(|name| {
            !name.is_empty()
                && !name.starts_with('-')
                && name
                    .chars()
                    .all(|letter| letter.is_ascii_alphanumeric() || "._-+".contains(letter))
        })
}

#[allow(clippy::too_many_arguments)]
pub(super) fn filter(
    source: &BTreeMap<String, String>,
    workspace: &Path,
    cwd: &Path,
    private_home: &Path,
    private_tmp: &Path,
    allowed: &[PathBuf],
    user_site: bool,
    inherited_pythonpath: Option<&str>,
) -> Result<BTreeMap<String, String>, RestrictedPytestError> {
    let mut result = BTreeMap::new();
    if let Some(value) = inherited_pythonpath {
        if let Some(kept) = super::paths::inherited_pythonpath(value, workspace, cwd) {
            result.insert("PYTHONPATH".to_owned(), kept);
        }
    }
    for (key, value) in source {
        if DENIED_ENV_KEYS.contains(&key.as_str())
            || PROXY_ENV_KEYS.contains(&key.as_str())
            || SECRET.is_match(key)
            || key.contains('\0')
            || value.contains('\0')
            || ["HOME", "PATH", "TEMP", "TMP", "TMPDIR"].contains(&key.as_str())
        {
            continue;
        }
        if key == "PYTHONPATH" {
            result.insert(key.clone(), restricted_pythonpath(value, workspace, cwd)?);
        } else if key == "VIRTUAL_ENV" {
            if let Ok(resolved) = expand_user(Path::new(value)).canonicalize() {
                if path_is_within(&resolved, workspace) {
                    result.insert(key.clone(), resolved.to_string_lossy().into_owned());
                }
            }
        } else if CLOUD_REGION_KEYS.contains(&key.as_str()) {
            if plain_region(value) {
                result.insert(key.clone(), value.clone());
            }
        } else if version_selector(key) {
            if version_names(value) {
                result.insert(key.clone(), value.clone());
            }
        } else if SAFE_ENV_KEYS.contains(&key.as_str()) || key.starts_with("LC_") {
            result.insert(key.clone(), value.clone());
        }
    }
    let mut dirs = Vec::new();
    for executable in allowed {
        let directory = executable.parent().unwrap_or(Path::new("/"));
        let value = directory.to_string_lossy().into_owned();
        if !dirs.contains(&value) {
            dirs.push(value);
        }
    }
    for (key, value) in [
        ("HOME", private_home.to_string_lossy().into_owned()),
        ("PATH", dirs.join(":")),
        ("PWD", cwd.to_string_lossy().into_owned()),
        ("TEMP", private_tmp.to_string_lossy().into_owned()),
        ("TMP", private_tmp.to_string_lossy().into_owned()),
        ("TMPDIR", private_tmp.to_string_lossy().into_owned()),
    ] {
        result.insert(key.to_owned(), value);
    }
    if super::inline_git::runs_git(allowed) {
        for (key, value) in super::inline_git::GIT_SETTINGS {
            result.insert(key.to_owned(), value.to_owned());
        }
    }
    // A workspace run (no allowed executables) reaches `pnpm` and `yarn`
    // through Corepack, which reads the package manager it runs from a cache
    // below the real HOME. The plan grants that cache read-only; Corepack must
    // neither fetch (there is no network) nor pin a version in the workspace.
    if allowed.is_empty() {
        if let Some(cache) = super::toolchains::host_corepack_home() {
            let cache = cache.to_string_lossy().into_owned();
            for (key, value) in [
                ("COREPACK_HOME", cache.as_str()),
                ("COREPACK_ENABLE_AUTO_PIN", "0"),
                ("COREPACK_ENABLE_DOWNLOAD_PROMPT", "0"),
                ("COREPACK_ENABLE_NETWORK", "0"),
                ("COREPACK_DEFAULT_TO_LATEST", "0"),
            ] {
                result.insert(key.to_owned(), value.to_owned());
            }
        }
    }
    // A Go build reads its dependencies from the module cache below the real
    // HOME, which the plan grants read-only, and writes its build cache into
    // the private directory. There is no network, so a toolchain switch or a
    // module download would only fail late; refusing both reports it at once.
    if allowed.is_empty() {
        if let Some(cache) = super::toolchains::host_go_module_cache() {
            result.insert(
                "GOMODCACHE".to_owned(),
                cache.to_string_lossy().into_owned(),
            );
        }
        for (key, value) in [
            ("GOCACHE", private_tmp.join("go-build")),
            ("GOPATH", private_tmp.join("go")),
        ] {
            result.insert(key.to_owned(), value.to_string_lossy().into_owned());
        }
        for (key, value) in [("GOPROXY", "off"), ("GOTOOLCHAIN", "local")] {
            result.insert(key.to_owned(), value.to_owned());
        }
    }
    // A Cargo build compiles the crate sources in the host registry, which the
    // plan grants read-only and links into a private `CARGO_HOME` cargo can
    // take its locks in. The toolchain resolves through the real rustup
    // installation, and the offline flag turns a missing crate into an
    // immediate error rather than a blocked fetch. A host that has fetched no
    // crate yet still gets all three: the private directory is empty rather
    // than absent, and a run whose toolchain lives in rustup needs
    // `RUSTUP_HOME` to find it at all.
    if allowed.is_empty() {
        result.insert(
            "CARGO_HOME".to_owned(),
            cargo_home(private_tmp).to_string_lossy().into_owned(),
        );
        result.insert("CARGO_NET_OFFLINE".to_owned(), "true".to_owned());
        if let Some(rustup) = super::toolchains::host_rustup_home() {
            result.insert(
                "RUSTUP_HOME".to_owned(),
                rustup.to_string_lossy().into_owned(),
            );
        }
    }
    // A Maven build resolves its dependencies from the host's local
    // repository, which the plan grants read-only and links into a private
    // local repository Maven can take its resolver locks in and write the
    // artifacts it builds to. Offline turns an artifact the host has not
    // fetched into an immediate error rather than a blocked download. The
    // repository is passed twice because the option spelling reaches every
    // Maven version while `MAVEN_ARGS` carries the offline flag for the ones
    // that read it.
    if allowed.is_empty() {
        let repository = maven_repository(private_tmp).to_string_lossy().into_owned();
        result.insert(
            "MAVEN_ARGS".to_owned(),
            format!("-o -Dmaven.repo.local={repository}"),
        );
        result.insert(
            "MAVEN_OPTS".to_owned(),
            format!("-Dmaven.repo.local={repository}"),
        );
        // A project's `mvnw` runs the Maven the project pins, which the
        // wrapper looks for below its Maven user home. The real one is out of
        // reach, so the run gets its own, holding a link to each distribution
        // the host has already unpacked. Without it the wrapper would try to
        // download the distribution and fail, because there is no network.
        result.insert(
            "MAVEN_USER_HOME".to_owned(),
            maven_user_home(private_tmp).to_string_lossy().into_owned(),
        );
    }
    // Every other common tool cache is named explicitly in the run's private
    // directory, so a run never writes a cache a host tool later executes
    // from (an `npx` or `uvx` tool cache, a pip wheel cache, a Gradle home),
    // whatever the inherited configuration would otherwise select. Compiled
    // Python bytecode goes there too, so a run leaves no `__pycache__` in the
    // workspace for a host interpreter to load.
    if allowed.is_empty() {
        for (key, value) in box_caches(private_tmp) {
            result.insert(key.to_owned(), value.to_string_lossy().into_owned());
        }
    }
    // A linked user site is read through the private HOME; otherwise it stays off.
    if !user_site {
        result.insert("PYTHONNOUSERSITE".to_owned(), "1".to_owned());
    }
    Ok(result)
}

/// What [`filter`] sets for a workspace run besides [`box_caches`].
const BOX_SETTINGS: &[&str] = &[
    "CARGO_HOME",
    "CARGO_NET_OFFLINE",
    "COREPACK_DEFAULT_TO_LATEST",
    "COREPACK_ENABLE_AUTO_PIN",
    "COREPACK_ENABLE_DOWNLOAD_PROMPT",
    "COREPACK_ENABLE_NETWORK",
    "COREPACK_HOME",
    "GOCACHE",
    "GOMODCACHE",
    "GOPATH",
    "GOPROXY",
    "GOTOOLCHAIN",
    "HOME",
    "MAVEN_ARGS",
    "MAVEN_OPTS",
    "MAVEN_USER_HOME",
    "PATH",
    "PWD",
    "PYTHONNOUSERSITE",
    "RUSTUP_HOME",
    "TEMP",
    "TMP",
    "TMPDIR",
];

/// Whether a workspace run exports `name` with a value the sandbox chose. The
/// shell passes a new value of an exported name to every later command, so a
/// step that sets one of these replaces that choice for the rest of the run.
pub(crate) fn set_by_the_box(name: &str) -> bool {
    BOX_SETTINGS.contains(&name)
        || box_caches(Path::new(""))
            .iter()
            .any(|(key, _)| *key == name)
}

/// The cache each common package manager and build tool selects through its
/// own environment variable, all in the run's private directory.
pub(crate) fn box_caches(private_tmp: &Path) -> [(&'static str, PathBuf); 11] {
    let cache = private_tmp.join("cache");
    [
        ("XDG_CACHE_HOME", cache.clone()),
        ("npm_config_cache", cache.join("npm")),
        ("YARN_CACHE_FOLDER", cache.join("yarn")),
        ("npm_config_store_dir", cache.join("pnpm-store")),
        ("BUN_INSTALL_CACHE_DIR", cache.join("bun")),
        ("PIP_CACHE_DIR", cache.join("pip")),
        ("UV_CACHE_DIR", cache.join("uv")),
        ("PYTHONPYCACHEPREFIX", cache.join("pycache")),
        ("GRADLE_USER_HOME", cache.join("gradle")),
        ("DENO_DIR", cache.join("deno")),
        ("RUFF_CACHE_DIR", cache.join("ruff")),
    ]
}

/// The private Maven local repository a contained run uses. Maven writes its
/// resolver locks and the artifacts it builds at the top of this directory;
/// the host's fetched groups are linked in below it.
pub(super) fn maven_repository(private_tmp: &Path) -> PathBuf {
    private_tmp.join("maven-repository")
}

/// The private Maven user home a contained run uses. A wrapper run resolves
/// its distribution below this directory; the host's unpacked distributions
/// are linked in below it.
pub(super) fn maven_user_home(private_tmp: &Path) -> PathBuf {
    private_tmp.join("maven-home")
}

/// The private `CARGO_HOME` a contained run uses. Cargo writes its locks and
/// its global cache at the top of this directory; the host's fetched crates
/// are linked in below it.
pub(super) fn cargo_home(private_tmp: &Path) -> PathBuf {
    private_tmp.join("cargo")
}

#[cfg(test)]
#[path = "environment_tests.rs"]
mod tests;

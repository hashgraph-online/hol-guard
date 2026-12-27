//! Read-only Git queries behind the workspace removal checks: whether a path
//! is ignored, and what a `find` walk could reach in the workspace or in a
//! repository nested inside it.
use super::super::super::git_session_probe::Probe;
use super::super::PathContext;
use guard_contracts::GuardExecutionEnvironmentV1;
use std::path::Path;

#[path = "workspace_contained_go_cache.rs"]
mod go_cache;

/// Git's answer to whether a path is ignored. The repository is asked only
/// when a path exists, and only after its configuration proves inert.
pub(super) struct IgnoreProbe<'a> {
    context: PathContext<'a>,
    execution_environment: Option<&'a GuardExecutionEnvironmentV1>,
    probe: Option<Option<Probe>>,
    /// One probe for each repository a `find` walk reaches inside the
    /// workspace, routed there with `-C`.
    nested: Vec<(std::path::PathBuf, Option<Probe>)>,
    /// Go build caches already walked for this command, when the command is a
    /// removal. A copy keeps the review: an earlier copy in the same command
    /// can plant a link inside the cache that a later one follows.
    go_caches: Option<go_cache::GoCaches>,
}

impl<'a> IgnoreProbe<'a> {
    pub(super) fn new(
        context: PathContext<'a>,
        execution_environment: Option<&'a GuardExecutionEnvironmentV1>,
    ) -> Self {
        Self {
            context,
            execution_environment,
            probe: None,
            nested: Vec::new(),
            go_caches: None,
        }
    }

    /// A probe for removals, which also count a Go build cache as holding
    /// no work.
    pub(super) fn for_removal(
        context: PathContext<'a>,
        execution_environment: Option<&'a GuardExecutionEnvironmentV1>,
    ) -> Self {
        Self {
            go_caches: Some(go_cache::GoCaches::default()),
            ..Self::new(context, execution_environment)
        }
    }

    fn probe(&mut self) -> Option<&Probe> {
        let (context, environment) = (self.context, self.execution_environment);
        self.probe
            .get_or_insert_with(|| inert_probe(&[], context, environment))
            .as_ref()
    }

    /// Everything a successful read-only Git query prints when run in
    /// `repository`, a repository nested inside the workspace. Its own
    /// configuration must prove inert, as the workspace's does.
    pub(super) fn nested_output(&mut self, repository: &Path, query: &[String]) -> Option<Vec<u8>> {
        let at = match self.nested.iter().position(|(path, _)| path == repository) {
            Some(at) => at,
            None => {
                let route = ["-C".to_owned(), repository.to_str()?.to_owned()];
                let probe = inert_probe(&route, self.context, self.execution_environment);
                self.nested.push((repository.to_path_buf(), probe));
                self.nested.len() - 1
            }
        };
        let query: Vec<&str> = query.iter().map(String::as_str).collect();
        self.nested[at].1.as_ref()?.output(&query)
    }

    /// Whether Git ignores `operand` and tracks nothing beneath it: a file
    /// added with `--force` inside an ignored directory is still work.
    ///
    /// A directory that ignores its own contents (pytest, mypy and ruff write
    /// a `.gitignore` holding `*` into their caches) is not reported by
    /// `check-ignore`, since the rule sits inside it. Such a directory still
    /// holds nothing Git would keep, so it counts when Git lists no untracked
    /// file beneath it that its ignore rules leave visible.
    ///
    /// For a removal, Go's build cache, which agents place in the project
    /// when `$HOME` is read-only, is recognized by the layout Go writes (see
    /// `go_cache`).
    ///
    /// Git also lists nothing for paths it never looks into: `.git`, and
    /// anything inside a nested repository or submodule. So the listing is
    /// trusted only beneath such a self-ignoring directory, with no
    /// repository boundary between the workspace and the operand.
    pub(super) fn ignores(&mut self, operand: &str) -> bool {
        let cwd = self.context.cwd.map(Path::new);
        let (context, environment) = (self.context, self.execution_environment);
        let Some(probe) = self
            .probe
            .get_or_insert_with(|| inert_probe(&[], context, environment))
            .as_ref()
        else {
            return false;
        };
        let go_caches = &mut self.go_caches;
        let literal = format!(":(literal){operand}");
        let ignored = probe.text(&["check-ignore", "--", operand]).is_some()
            || cwd
                .zip(go_caches.as_mut())
                .is_some_and(|(cwd, caches)| caches.contain(cwd, operand))
            || (cwd.is_some_and(|cwd| inside_a_self_ignoring_directory(cwd, operand))
                && probe
                    .output(&[
                        "ls-files",
                        "-z",
                        "--others",
                        "--exclude-standard",
                        "--",
                        &literal,
                    ])
                    .is_some_and(|visible| visible.is_empty()));
        // A tracked file whose name changed only in its letters' case is still
        // listed under the old one, and both names open the same file on a
        // disk that ignores case.
        let either_case = format!(":(literal,icase){operand}");
        let tracked = if cfg!(target_os = "linux") {
            &literal
        } else {
            &either_case
        };
        ignored
            && probe
                .output(&["ls-files", "-z", "--", tracked])
                .is_some_and(|tracked| tracked.is_empty())
    }

    /// Everything a successful read-only Git query prints.
    pub(super) fn output(&mut self, query: &[String]) -> Option<Vec<u8>> {
        let query: Vec<&str> = query.iter().map(String::as_str).collect();
        self.probe()?.output(&query)
    }
}

/// Whether `operand`, relative to `cwd`, is or sits beneath a directory whose
/// own `.gitignore` starts by ignoring everything (`*`), with no `.git` entry
/// on the way: neither a `.git` component nor a nested repository or
/// submodule, whose files the workspace's Git does not list.
fn inside_a_self_ignoring_directory(cwd: &Path, operand: &str) -> bool {
    let relative = Path::new(operand);
    if relative.is_absolute() {
        return false;
    }
    let mut directory = cwd.to_path_buf();
    let mut self_ignoring = false;
    for component in relative.components() {
        let std::path::Component::Normal(name) = component else {
            return false;
        };
        if name == ".git" {
            return false;
        }
        directory.push(name);
        let Ok(metadata) = std::fs::symlink_metadata(&directory) else {
            return false;
        };
        if !metadata.is_dir() {
            break;
        }
        if std::fs::symlink_metadata(directory.join(".git")).is_ok() {
            return false;
        }
        self_ignoring |= ignores_everything(&directory.join(".gitignore"));
    }
    self_ignoring
}

/// Whether the ignore file's first rule is `*`, as the caches pytest, mypy
/// and ruff create write it. Later `!` rules are left to Git's listing.
fn ignores_everything(file: &Path) -> bool {
    let Ok(metadata) = std::fs::symlink_metadata(file) else {
        return false;
    };
    if !metadata.is_file() || metadata.len() > 4096 {
        return false;
    }
    std::fs::read_to_string(file).is_ok_and(|text| {
        text.lines()
            .map(str::trim)
            .find(|line| !line.is_empty() && !line.starts_with('#'))
            == Some("*")
    })
}

/// A Git probe whose effective configuration starts no program, or `None`.
fn inert_probe(
    route: &[String],
    context: PathContext<'_>,
    environment: Option<&GuardExecutionEnvironmentV1>,
) -> Option<Probe> {
    let probe = Probe::for_workspace_state("git", route, context, None, environment)?;
    let (effective, repository) = probe.config()?;
    super::super::super::git_local_writes::inert(&effective, &repository).then_some(probe)
}

#[cfg(test)]
#[path = "workspace_contained_ignore_probe_tests.rs"]
mod tests;

//! Read-only Git queries behind the workspace removal checks: whether a path
//! is ignored, and what a `find` walk could reach in the workspace or in a
//! repository nested inside it.
use super::super::super::git_session_probe::Probe;
use super::super::PathContext;
use guard_contracts::GuardExecutionEnvironmentV1;
use std::path::Path;

/// Git's answer to whether a path is ignored. The repository is asked only
/// when a path exists, and only after its configuration proves inert.
pub(super) struct IgnoreProbe<'a> {
    context: PathContext<'a>,
    execution_environment: Option<&'a GuardExecutionEnvironmentV1>,
    probe: Option<Option<Probe>>,
    /// One probe for each repository a `find` walk reaches inside the
    /// workspace, routed there with `-C`.
    nested: Vec<(std::path::PathBuf, Option<Probe>)>,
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
    pub(super) fn ignores(&mut self, operand: &str) -> bool {
        let Some(probe) = self.probe() else {
            return false;
        };
        let literal = format!(":(literal){operand}");
        let ignored = probe.text(&["check-ignore", "--", operand]).is_some()
            || probe
                .output(&[
                    "ls-files",
                    "-z",
                    "--others",
                    "--exclude-standard",
                    "--",
                    &literal,
                ])
                .is_some_and(|visible| visible.is_empty());
        ignored
            && probe
                .output(&["ls-files", "-z", "--", &literal])
                .is_some_and(|tracked| tracked.is_empty())
    }

    /// Everything a successful read-only Git query prints.
    pub(super) fn output(&mut self, query: &[String]) -> Option<Vec<u8>> {
        let query: Vec<&str> = query.iter().map(String::as_str).collect();
        self.probe()?.output(&query)
    }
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

#[cfg(all(test, unix))]
#[path = "workspace_contained_ignore_probe_tests.rs"]
mod tests;

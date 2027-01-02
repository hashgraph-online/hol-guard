//! Keep dependency resolution at the workspace and apply both the child
//! and parent policies to a run started in a directory below it.

use super::*;

/// The routes a run below the workspace may take. A build passes the same
/// checks in both folders as a read-only tool, and its output folder is
/// proven again just before launch. A test run reads the project and writes
/// nothing in it, wherever below the workspace it starts.
pub(in super::super) fn carries(route: Route) -> bool {
    matches!(
        route.1,
        NODE_TOOL_PROFILE
            | NODE_BUILD_PROFILE
            | VITEST_PROFILE
            | NODE_TEST_PROFILE
            | PYTEST_PROFILE
            | PACKAGE_PROFILE
    )
}

pub(in super::super) fn eligible(core: &str, root: &Path, directory: &Path) -> bool {
    directory != root
        && directory.starts_with(root)
        && directory.canonicalize().is_ok_and(|path| path == directory)
        && directory.is_dir()
        && program(core).is_some_and(|(_, (_, _, kind))| {
            matches!(
                kind,
                Kind::NodeTool | Kind::Vitest | Kind::NodeTest | Kind::Pytest | Kind::Package
            )
        })
}

pub(in super::super) struct Nested<'a> {
    pub(in super::super) original: &'a Map<String, Value>,
    pub(in super::super) directory: &'a Path,
    /// The route the whole command drew in the workspace.
    pub(in super::super) route: Route,
}

impl Nested<'_> {
    /// Ask both folders again about the planned run. `settings` says a prefix
    /// was taken off `payload`, which leaves the whole command no say over an
    /// answer still pending in the run's own folder.
    pub(super) fn verify(
        &self,
        authority: &Authority<'_>,
        payload: &Map<String, Value>,
        plan: &ReadonlyPlan,
        argv: &[String],
        route: Route,
        settings: bool,
    ) -> Outcome<()> {
        let refused = || Failure::unauthorized_at("nested_tool_receipt");
        if !carries(route)
            || plan.profile_version != route.1
            || Path::new(&plan.cwd) != self.directory
        {
            return Err(refused());
        }
        let (kind, profile) = match route.1 {
            NODE_TOOL_PROFILE | NODE_BUILD_PROFILE => ("node_tool", Some(route.1)),
            VITEST_PROFILE => ("vitest", None),
            NODE_TEST_PROFILE => ("node_test", None),
            PYTEST_PROFILE => ("pytest", None),
            _ => return Err(refused()),
        };
        let check = |asked: &Map<String, Value>, mode: &str| -> Outcome<Value> {
            let receipt = authority
                .authorize_as(Stage::SinkReceipt, asked)
                .ok_or_else(refused)?;
            native(
                "contained_expectation",
                json!({
                    "kind": kind,
                    "plan_profile": profile,
                    "command": argv,
                    "check": {"role": "planned", "receipt": receipt},
                    "step": {"mode": mode, "issued": settings}
                }),
            )
        };
        if !matches!(
            check(payload, "initial")?["action"].as_str(),
            Some("finish" | "original")
        ) {
            return Err(refused());
        }
        authorize_route(authority, self.original, self.route, Stage::SinkReceipt)?;
        match route.1 {
            // The planned runner names its own program, so the run's folder
            // answers for it too. A Vitest run asks both folders just before
            // launch, and a pytest plan proves its own executable.
            NODE_TEST_PROFILE => {
                let words = guard_command::restricted_pytest::planned_route_argv(&plan.command);
                let runner = with_command(payload, &words, None);
                authorize_route(authority, &runner, route, Stage::SinkReceipt)?;
                return Ok(());
            }
            VITEST_PROFILE | PYTEST_PROFILE => return Ok(()),
            _ => {}
        }
        let runner = with_command(payload, &plan.command, None);
        if check(&runner, "anchor_required")?["action"] != "anchor" {
            return Err(refused());
        }
        let anchored = crate::contained_run_directory::anchor_request(
            &json!({"directory": plan.cwd, "command": plan.command}),
        );
        let words: Vec<String> =
            serde_json::from_value(anchored["value"].clone()).map_err(|_| refused())?;
        if words.len() != plan.command.len() {
            return Err(refused());
        }
        let parent = with_command(self.original, &words, None);
        authorize_route(authority, &parent, route, Stage::SinkReceipt)?;
        Ok(())
    }
}

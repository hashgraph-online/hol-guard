//! Keep dependency resolution at the workspace and apply both the child
//! and parent policies to a tool run from a directory below it.

use super::*;

pub(in super::super) fn eligible(core: &str, root: &Path, directory: &Path) -> bool {
    directory != root
        && directory.starts_with(root)
        && directory.canonicalize().is_ok_and(|path| path == directory)
        && directory.is_dir()
        && matches!(program(core), Some((None, (_, _, Kind::NodeTool))))
}

pub(in super::super) struct Nested<'a> {
    pub(in super::super) original: &'a Map<String, Value>,
    pub(in super::super) directory: &'a Path,
}

impl Nested<'_> {
    pub(super) fn verify(
        &self,
        authority: &Authority<'_>,
        payload: &Map<String, Value>,
        plan: &ReadonlyPlan,
        argv: &[String],
        route: Route,
    ) -> Outcome<()> {
        let refused = || Failure::unauthorized_at("nested_tool_receipt");
        if route.1 != NODE_TOOL_PROFILE || Path::new(&plan.cwd) != self.directory {
            return Err(refused());
        }
        let check = |asked: &Map<String, Value>, mode: &str| -> Outcome<Value> {
            let receipt = authority
                .authorize_as(Stage::SinkReceipt, asked)
                .ok_or_else(refused)?;
            native(
                "contained_expectation",
                json!({
                    "kind": "node_tool",
                    "plan_profile": plan.profile_version,
                    "command": argv,
                    "check": {"role": "planned", "receipt": receipt},
                    "step": {"mode": mode, "issued": false}
                }),
            )
        };
        match check(payload, "initial")?["action"].as_str() {
            Some("finish") => (),
            Some("original") => {
                authorize_route(authority, self.original, route, Stage::SinkReceipt)?;
            }
            _ => return Err(refused()),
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

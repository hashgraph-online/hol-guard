//! Risky settings in a GitHub Actions workflow file.
//!
//! These rules read a workflow's text only: they never run a job, resolve an
//! action or fetch a reusable workflow. They match line by line, the way
//! GitHub's own keys are written, and skip whole-line comments, so a trigger
//! or permission someone commented out is not reported.
//!
//! A workflow that runs on `pull_request_target` or `workflow_run` holds
//! repository secrets and a write token. Checking out the pull request's head
//! there lets a contributor's code run with them. A `write-all` token lets
//! any compromised step push, publish or approve. An action referenced by tag
//! or branch can change under the workflow when its owner moves that ref.

use std::sync::LazyLock;

use regex::Regex;

#[cfg(test)]
#[path = "ci_workflow_risk_tests.rs"]
mod tests;

/// One rule's fixed wording. Nothing in it quotes the workflow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CiWorkflowRule {
    pub id: &'static str,
    pub category: &'static str,
    pub severity: &'static str,
    pub confidence: &'static str,
    pub title: &'static str,
    pub reason: &'static str,
    pub false_positive_hint: Option<&'static str>,
}

pub const UNTRUSTED_CHECKOUT: CiWorkflowRule = CiWorkflowRule {
    id: "ci.workflow.untrusted-checkout",
    category: "execution",
    severity: "high",
    confidence: "likely",
    title: "Privileged workflow checks out pull request code",
    reason: "A workflow that runs on pull_request_target or workflow_run, with repository secrets and a write token, checks out the pull request's own code, so a contributor's change can run with those privileges.",
    false_positive_hint: Some(
        "Safe only when the checked-out code is read as data and never built, installed or run.",
    ),
};

pub const WRITE_ALL_PERMISSIONS: CiWorkflowRule = CiWorkflowRule {
    id: "ci.workflow.write-all-permissions",
    category: "privilege",
    severity: "medium",
    confidence: "strong",
    title: "Workflow token has write access to everything",
    reason: "The workflow grants its GitHub token write-all permissions, so any compromised step can push code, publish releases or change repository settings.",
    false_positive_hint: None,
};

pub const UNPINNED_ACTION: CiWorkflowRule = CiWorkflowRule {
    id: "ci.workflow.unpinned-action",
    category: "supply_chain",
    severity: "medium",
    confidence: "strong",
    title: "Workflow uses an action that is not pinned to a commit",
    reason: "The workflow references an action or reusable workflow by tag or branch instead of a full commit SHA, so its owner can change the code the workflow runs.",
    false_positive_hint: None,
};

static USES: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^\s*(?:-\s*)?uses:\s*["']?([^\s#"']+)"#).expect("valid uses pattern")
});
static WRITE_ALL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^\s*["']?permissions["']?\s*:\s*["']?write-all\b"#)
        .expect("valid permissions pattern")
});
/// An action step's `with:` key. Keys indented under it are the action's
/// inputs, not the workflow's or job's own settings.
static WITH_BLOCK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^(\s*(?:-\s*)?)["']?with["']?\s*:\s*(?:#.*)?$"#).expect("valid with pattern")
});
/// The trigger in any of its forms (`workflow_run:`, `on: workflow_run`,
/// `on: [workflow_run]`), but not the `github.event.workflow_run` context.
static PRIVILEGED_TRIGGER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|[^.\w])(?:pull_request_target|workflow_run)\b")
        .expect("valid trigger pattern")
});
static CHECKOUT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bactions/checkout\b|\bgit\s+checkout\b|\bgh\s+pr\s+checkout\b")
        .expect("valid checkout pattern")
});
/// `gh pr checkout` always fetches the pull request's own code.
static GH_PR_CHECKOUT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bgh\s+pr\s+checkout\b").expect("valid gh checkout pattern"));
/// Expressions that name the pull request's own code rather than the base
/// branch the privileged workflow was started from.
static UNTRUSTED_REF: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"github\.event\.pull_request\.(?:head\.(?:sha|ref)|merge_commit_sha)\b|github\.event\.workflow_run\.head_(?:sha|branch)\b|github\.head_ref\b|\bGITHUB_HEAD_REF\b|refs/pull/",
    )
    .expect("valid untrusted ref pattern")
});
/// Lines that choose the code a checkout fetches: a checkout step's `ref` or
/// `repository` input, or a `git checkout` or `git fetch` command. An
/// untrusted ref anywhere else, such as a concurrency group or a log line,
/// does not put pull request code in the workspace.
static CHECKOUT_TARGET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^\s*(?:-\s*)?(?:ref|repository):)|(?:\bgit\s+(?:checkout|fetch)\b)")
        .expect("valid checkout target pattern")
});
static COMMIT_SHA: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[0-9a-fA-F]{40}$").expect("valid sha pattern"));

static OUTSIDE_TEXT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\$\{\{\s*github\.event\.(?:issue|comment|pull_request|review)\.(?:title|body|head\.ref)\b").expect("external text")
});

#[derive(Default)]
struct Publishing {
    shared: bool,
    environment: bool,
    public: bool,
    write: bool,
}

// Read scalars as strings (including "on"). Bound nesting and charge copies of
// anchored values against the same budget as the original document.
fn workflow(text: &str) -> Option<serde_json::Value> {
    use saphyr_parser::{Event, Parser};
    use serde_json::Value;
    let mut stack: Vec<(Value, Option<String>, usize, usize)> = Vec::new();
    let mut anchors = std::collections::BTreeMap::<usize, (Value, usize)>::new();
    let mut budget = 4 * 1024 * 1024usize;
    let mut root = None;
    for next in Parser::new_from_str(text).take(65536) {
        let (event, _) = next.ok()?;
        let before = budget;
        budget = budget.checked_sub(64)?;
        let (node, id, start) = match event {
            Event::StreamEnd => return root,
            Event::MappingStart(id, _) | Event::SequenceStart(id, _) => {
                if stack.len() >= 48 {
                    return None;
                }
                let node = if matches!(event, Event::MappingStart(..)) {
                    Value::Object(Default::default())
                } else {
                    Value::Array(Vec::new())
                };
                stack.push((node, None, id, before));
                continue;
            }
            Event::MappingEnd | Event::SequenceEnd => {
                let (node, _, id, start) = stack.pop()?;
                (node, id, start)
            }
            Event::Scalar(value, _, id, _) => {
                budget = budget.checked_sub(value.len())?;
                (Value::String(value.into_owned()), id, before)
            }
            Event::Alias(id) => {
                let (node, cost) = anchors.get(&id)?;
                budget = budget.checked_sub(*cost)?;
                (node.clone(), 0, before)
            }
            _ => continue,
        };
        if id != 0 {
            let cost = start - budget;
            budget = budget.checked_sub(cost)?;
            anchors.insert(id, (node.clone(), cost));
        }
        let Some((parent, key, _, _)) = stack.last_mut() else {
            if root.replace(node).is_some() {
                return None;
            }
            continue;
        };
        match parent {
            Value::Array(items) => items.push(node),
            Value::Object(map) => {
                if let Some(k) = key.take() {
                    if map.insert(k, node).is_some() {
                        return None;
                    }
                } else {
                    *key = Some(node.as_str()?.to_owned());
                }
            }
            _ => return None,
        }
    }
    None
}

fn grants_write(scope: &serde_json::Value) -> bool {
    let permissions = &scope["permissions"];
    permissions == "write-all"
        || ["contents", "packages", "id-token"]
            .iter()
            .any(|key| permissions[*key] == "write")
}

fn publishing(doc: &serde_json::Value) -> Publishing {
    static RUN_PUBLISH: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^(?:npm\s+publish|cargo\s+publish|gh\s+release\s+(?:create|upload))\b")
            .expect("release command")
    });
    static ENV: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#">>\s*["']?\$(?:GITHUB_ENV|\{GITHUB_ENV\})["']?(?:\s|$)"#)
            .expect("environment destination")
    });
    let events = &doc["on"];
    let mut result = Publishing {
        public: [
            "pull_request_target",
            "issue_comment",
            "issues",
            "pull_request_review_comment",
        ]
        .into_iter()
        .any(|event| {
            events == event
                || events.get(event).is_some()
                || events
                    .as_array()
                    .is_some_and(|list| list.iter().any(|v| v == event))
        }),
        write: grants_write(doc),
        ..Default::default()
    };
    let Some(jobs) = doc["jobs"].as_object() else {
        return result;
    };
    for job in jobs.values() {
        result.write |= grants_write(job);
        let Some(steps) = job["steps"].as_array() else {
            continue;
        };
        let (mut cache, mut release) = (false, false);
        for step in steps {
            let action = step["uses"].as_str().unwrap_or_default();
            cache |= action.starts_with("actions/cache@")
                || action.starts_with("actions/cache/restore@");
            release |= action.starts_with("pypa/gh-action-pypi-publish@")
                || action.starts_with("softprops/action-gh-release@");
            let Some(script) = step["run"].as_str() else {
                continue;
            };
            for cmd in crate::shell_comment_lines::mask_comments(script)
                .lines()
                .map(str::trim)
            {
                if !release && (cmd.contains("publish") || cmd.contains("release")) {
                    let mut chars: Vec<_> = cmd.chars().collect();
                    for redirect in crate::command_structure::extract_command_redirects(cmd, &[]) {
                        chars[redirect.start..redirect.end].fill(' ');
                    }
                    let masked = chars.iter().collect::<String>();
                    release = crate::parser_segments::split_pipelines_including_background(
                        &masked, false,
                    )
                    .map(|parts| {
                        parts.iter().any(|p| {
                            let command: String = chars[p.start..p.end].iter().collect();
                            RUN_PUBLISH.is_match(command.trim_start())
                        })
                    })
                    .unwrap_or_else(|_| RUN_PUBLISH.is_match(masked.trim_start()));
                }
                result.environment |=
                    OUTSIDE_TEXT.is_match(cmd) && ENV.is_match(cmd) && !cmd.starts_with('#');
            }
        }
        result.shared |= cache && release;
    }
    result
}

/// The rules a workflow's `text` matches, in rule order and each at most once.
pub fn detect_ci_workflow_risk(text: &str) -> Vec<CiWorkflowRule> {
    scan_ci_workflow(text).0
}

/// Keep line-based findings even when YAML could not be fully inspected.
pub fn scan_ci_workflow(text: &str) -> (Vec<CiWorkflowRule>, bool) {
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .collect();
    let any = |pattern: &Regex| lines.iter().any(|line| pattern.is_match(line));
    let checks_out_head = lines.iter().any(|line| {
        GH_PR_CHECKOUT.is_match(line)
            || (CHECKOUT_TARGET.is_match(line) && UNTRUSTED_REF.is_match(line))
    });
    let doc = workflow(text);
    let publishing = doc.as_ref().map(publishing).unwrap_or_default();
    let write_all = outside_action_inputs(&lines).any(|line| WRITE_ALL.is_match(line));
    let untrusted_checkout = any(&PRIVILEGED_TRIGGER) && any(&CHECKOUT) && checks_out_head;
    let unpinned = lines
        .iter()
        .filter_map(|line| USES.captures(line))
        .any(|captures| is_unpinned(&captures[1]));
    let rules = [
        (untrusted_checkout, UNTRUSTED_CHECKOUT),
        (write_all, WRITE_ALL_PERMISSIONS),
        (unpinned, UNPINNED_ACTION),
        (
            publishing.shared,
            CiWorkflowRule {
                id: "ci.workflow.release-cache",
                category: "supply_chain",
                title: "A release job uses a shared cache",
                reason: "Check who can populate the cache before publishing its contents.",
                false_positive_hint: Some(
                    "A cache restricted to trusted builds may be intentional.",
                ),
                ..UNPINNED_ACTION
            },
        ),
        (
            publishing.environment,
            CiWorkflowRule {
                id: "ci.workflow.external-environment",
                title: "Outside text can change the environment of later steps",
                reason: "A step writes event text directly into the workflow environment file.",
                false_positive_hint: Some(
                    "Check whether the value is constrained to a single safe line.",
                ),
                ..UNTRUSTED_CHECKOUT
            },
        ),
        (
            publishing.public && publishing.write,
            CiWorkflowRule {
                id: "ci.workflow.public-publish",
                title: "An outside event can start a workflow with write permissions",
                reason: "Check the event source and job conditions before granting publish access.",
                false_positive_hint: Some(
                    "A job may require approval or be limited to another event.",
                ),
                ..WRITE_ALL_PERMISSIONS
            },
        ),
    ]
    .into_iter()
    .filter_map(|(found, rule)| found.then_some(rule))
    .collect();
    (rules, doc.is_some())
}

/// The lines that are not an action's `with:` inputs.
fn outside_action_inputs<'a>(lines: &'a [&'a str]) -> impl Iterator<Item = &'a str> + 'a {
    let mut inputs_indent: Option<usize> = None;
    lines.iter().copied().filter(move |line| {
        let indent = line.len() - line.trim_start().len();
        if inputs_indent.is_some_and(|key| indent > key) || line.trim().is_empty() {
            return inputs_indent.is_none();
        }
        inputs_indent = WITH_BLOCK.captures(line).map(|captures| captures[1].len());
        true
    })
}

/// A remote action or reusable workflow not pinned to a full commit SHA. A
/// local path runs code from the same checkout, and a container image is out
/// of this rule's scope.
fn is_unpinned(reference: &str) -> bool {
    if reference.starts_with("./") || reference.starts_with("docker://") {
        return false;
    }
    match reference.rsplit_once('@') {
        Some((_, git_ref)) => !COMMIT_SHA.is_match(git_ref),
        None => true,
    }
}

//! A review-conversation write on the repository the agent works in: one
//! comment on an issue or pull request (`gh issue|pr comment`), one comment
//! or review-comment reply through `gh api`, or a new title or body for one
//! issue or pull request (`gh issue|pr edit`, `gh api -X PATCH`).
//!
//! The write can only reach the work tree's own repository: a `--repo`
//! selector and a `gh api` path must name its `origin`. A command without a
//! selector posts to the base repository gh resolves from the checkout, so it
//! passes only when that can be nothing but `origin`: no `GH_REPO`, no other
//! remote, and no `gh repo set-default` choice other than origin itself. With
//! no remote at all gh resolves no base repository and posts nothing. Git
//! itself lists the remotes, in the environment the command inherits, so
//! every configuration scope, include and URL rewrite counts.
//! The posted text is literal and must carry no credential shape, so the
//! write cannot carry a secret out. A `--body-file` or `-F body=@path` must be a plain,
//! bounded file in the work tree or a private temporary directory, and its
//! content passes the same scan. Anything else keeps the normal review.

use crate::CommandSegmentV1;
use std::time::Instant;

/// Variables that move gh to another host than the `github.com` origin names.
pub(super) const HOST_VARIABLES: [&str; 4] = [
    "GH_HOST",
    "GH_ENTERPRISE_TOKEN",
    "GITHUB_ENTERPRISE_TOKEN",
    "GH_CONFIG_DIR",
];

#[path = "github_conversation_files.rs"]
mod files;
#[path = "github_conversation_remotes.rs"]
mod remotes;

/// Where the proof runs the segment, its deadline, and the execution
/// environment the command inherits.
pub(crate) type ProbeContext<'a> = (
    super::PathContext<'a>,
    Option<Instant>,
    Option<&'a guard_contracts::GuardExecutionEnvironmentV1>,
);

/// GitHub rejects a comment body longer than this many characters.
const MAX_BODY_BYTES: usize = 65_536;

enum Body<'a> {
    Text(&'a str),
    File(&'a str),
}

/// Whether the `gh` segment (arguments without the executable) posts one
/// secret-free comment or reply, or edits the title or body of one issue or
/// pull request, on the work tree's own repository.
pub(crate) fn current_repository_write(
    segment: &CommandSegmentV1,
    probe: ProbeContext<'_>,
) -> bool {
    let arguments = &segment.arguments;
    if arguments.first().is_some_and(|word| word == "api") {
        return match api_write(&arguments[1..]) {
            Some((owner, repository, bodies)) => {
                proven(segment, Some((owner, repository)), bodies, probe)
            }
            None => false,
        };
    }
    match subcommand_write(arguments) {
        Some((selector, bodies)) => match selector.map(repository_selector) {
            Some(None) => false,
            Some(Some(pair)) => proven(segment, Some(pair), bodies, probe),
            None => proven(segment, None, bodies, probe),
        },
        None => false,
    }
}

/// Whether a `gh pr create` whose body comes from `file` proposes to the work
/// tree's own repository with a body and `titles` that pass the same file and
/// secret checks as a comment. The caller has proven every other option inline
/// and read every title with the same option walk.
pub(crate) fn current_repository_proposal(
    segment: &CommandSegmentV1,
    selector: Option<&str>,
    file: &str,
    titles: &[&str],
    probe: ProbeContext<'_>,
) -> bool {
    let bodies = std::iter::once(Body::File(file))
        .chain(titles.iter().map(|title| Body::Text(title)))
        .collect();
    match selector.map(repository_selector) {
        Some(None) => false,
        Some(Some(pair)) => proven(segment, Some(pair), bodies, probe),
        None => proven(segment, None, bodies, probe),
    }
}

fn proven(
    segment: &CommandSegmentV1,
    selector: Option<(&str, &str)>,
    bodies: Vec<Body<'_>>,
    (context, deadline, environment): ProbeContext<'_>,
) -> bool {
    if bodies.is_empty() {
        return false;
    }
    let Some(cwd) = context.cwd.and_then(|cwd| std::fs::canonicalize(cwd).ok()) else {
        return false;
    };
    let home = context
        .home_dir
        .and_then(|home| std::fs::canonicalize(home).ok());
    let Some(root) = super::workspace_git_config::work_tree(&cwd, home.as_deref()) else {
        return false;
    };
    // gh takes the base repository from `GH_REPO` before any remote when no
    // `--repo` is given, and the host for `--repo owner/name` and `gh api`
    // from `GH_HOST`, an enterprise token or the hosts in `GH_CONFIG_DIR`,
    // whether the segment sets them or inherits them.
    let names = |test: &dyn Fn(&String) -> bool| {
        segment.environment_names.iter().any(test)
            || environment.is_some_and(|stamped| stamped.environment_names.iter().any(test))
    };
    let host = |name: &String| {
        HOST_VARIABLES
            .iter()
            .any(|variable| name.eq_ignore_ascii_case(variable))
    };
    if names(&host)
        || (selector.is_none() && names(&|name: &String| name.eq_ignore_ascii_case("GH_REPO")))
    {
        return false;
    }
    let Some(remotes) = remotes::resolve(context, deadline, environment) else {
        return false;
    };
    match (selector, remotes.origin) {
        (Some((owner, repository)), Some((origin_owner, origin_repository))) => {
            if !owner.eq_ignore_ascii_case(&origin_owner)
                || !repository.eq_ignore_ascii_case(&origin_repository)
            {
                return false;
            }
        }
        (Some(_), None) => return false,
        (None, _) if !remotes.origin_only => return false,
        (None, _) => {}
    }
    let mut written = false;
    for body in bodies {
        let text = match body {
            Body::Text(text) => text.to_owned(),
            Body::File(value) => {
                if files::tmp_root_unknown(value, environment, &segment.environment_names) {
                    return false;
                }
                match files::body_file_text(value, context, &root) {
                    Some(text) => text,
                    None => return false,
                }
            }
        };
        if text.len() > MAX_BODY_BYTES || super::curl_reads::url_secrets::text_carries_secret(&text)
        {
            return false;
        }
        written |= !text.trim().is_empty();
    }
    written
}

/// `[--repo <selector>] issue|pr comment [<number>] (--body <text> |
/// --body-file <path>)` or `issue|pr edit [<number>]` with a title, a body or
/// both, each at most once, with no other option.
fn subcommand_write(arguments: &[String]) -> Option<(Option<&str>, Vec<Body<'_>>)> {
    let mut selector = None;
    let mut bodies = Vec::new();
    let (mut title, mut body) = (false, false);
    let mut edit = false;
    let mut words = 0;
    let mut number = false;
    let mut index = 0;
    while let Some(argument) = arguments.get(index) {
        // `-b'text'` attaches the value to its one-letter option, as `gh`
        // reads it.
        let short_attached = !argument.starts_with("--")
            && argument.len() > 2
            && matches!(argument.get(..2), Some("-R" | "-b" | "-F" | "-t"));
        let (name, attached) = match argument.split_once('=') {
            // pflag drops one `=` after a one-letter option: `-F=body.md`
            // opens `body.md`.
            _ if short_attached => {
                let value = &argument[2..];
                (
                    &argument[..2],
                    Some(value.strip_prefix('=').unwrap_or(value)),
                )
            }
            Some((name, value)) if name.starts_with("--") => (name, Some(value)),
            _ => (argument.as_str(), None),
        };
        if matches!(
            name,
            "-R" | "--repo" | "-b" | "--body" | "-F" | "--body-file" | "-t" | "--title"
        ) {
            let value = match attached {
                Some(value) => value,
                None => {
                    index += 1;
                    arguments.get(index)?.as_str()
                }
            };
            match name {
                "-R" | "--repo" => {
                    if selector.replace(value).is_some() {
                        return None;
                    }
                }
                // A body belongs to the subcommand, never before it.
                _ if words < 2 => return None,
                "-t" | "--title" => {
                    if !edit || std::mem::replace(&mut title, true) {
                        return None;
                    }
                    bodies.push(Body::Text(value));
                }
                _ if std::mem::replace(&mut body, true) => return None,
                "-b" | "--body" => bodies.push(Body::Text(value)),
                _ => bodies.push(Body::File(value)),
            }
        } else if argument.starts_with('-') {
            return None;
        } else if words == 0 && matches!(argument.as_str(), "issue" | "pr") {
            words = 1;
        } else if words == 1 && matches!(argument.as_str(), "comment" | "edit") {
            edit = argument == "edit";
            words = 2;
        } else if words == 2 && !number && positive_number(argument) {
            number = true;
        } else {
            return None;
        }
        index += 1;
    }
    (words == 2 && !bodies.is_empty()).then_some((selector, bodies))
}

/// `gh api [-X POST] <endpoint> (-f|-F) body=<text> [--jq <filter>]
/// [--silent]` against one issue or pull-request comment list or one
/// review-comment reply list, or `gh api -X PATCH` with a `title`, a `body`
/// or both against one issue or pull request. A typed `-F <key>=@<path>`
/// reads the text from a file. Returns the endpoint's owner and repository.
fn api_write(arguments: &[String]) -> Option<(&str, &str, Vec<Body<'_>>)> {
    let mut endpoint = None;
    let mut method = None;
    let mut fields: Vec<(&str, Body<'_>)> = Vec::new();
    let mut index = 0;
    while let Some(argument) = arguments.get(index) {
        let (name, attached) = match argument.split_once('=') {
            Some((name, value)) if name.starts_with("--") => (name, Some(value)),
            _ if argument.len() > 2
                && argument
                    .get(..2)
                    .is_some_and(|head| matches!(head, "-X" | "-f" | "-F" | "-q")) =>
            {
                (&argument[..2], Some(&argument[2..]))
            }
            _ => (argument.as_str(), None),
        };
        match name {
            "--silent" if attached.is_none() => {}
            "-X" | "--method" | "-f" | "--raw-field" | "-F" | "--field" | "--jq" | "-q" => {
                let value = match attached {
                    Some(value) => value,
                    None => {
                        index += 1;
                        arguments.get(index)?.as_str()
                    }
                };
                match name {
                    "-X" | "--method" => {
                        if method.replace(value).is_some() {
                            return None;
                        }
                    }
                    "-f" | "--raw-field" | "-F" | "--field" => {
                        let (key, text) = value.split_once('=')?;
                        let body = match text.strip_prefix('@') {
                            Some(path) if matches!(name, "-F" | "--field") => Body::File(path),
                            _ => Body::Text(text),
                        };
                        if fields.iter().any(|(seen, _)| *seen == key) {
                            return None;
                        }
                        fields.push((key, body));
                    }
                    _ => {}
                }
            }
            _ if argument.starts_with('-') || endpoint.is_some() => return None,
            _ => endpoint = Some(argument.as_str()),
        }
        index += 1;
    }
    // With fields and no method gh posts; without fields it only reads.
    if fields.is_empty() {
        return None;
    }
    let method = method.unwrap_or("POST");
    let ((owner, repository), keys): (_, &[&str]) = if method.eq_ignore_ascii_case("POST") {
        (conversation_endpoint(endpoint?)?, &["body"])
    } else if method.eq_ignore_ascii_case("PATCH") {
        (metadata_endpoint(endpoint?)?, &["title", "body"])
    } else {
        return None;
    };
    if fields.iter().any(|(key, _)| !keys.contains(key)) {
        return None;
    }
    let bodies = fields.into_iter().map(|(_, body)| body).collect();
    Some((owner, repository, bodies))
}

/// `repos/<owner>/<repo>/issues/<n>` or `repos/<owner>/<repo>/pulls/<n>`.
fn metadata_endpoint(endpoint: &str) -> Option<(&str, &str)> {
    let path = endpoint.strip_prefix('/').unwrap_or(endpoint);
    let parts: Vec<&str> = path.split('/').collect();
    let shape = matches!(
        parts.as_slice(),
        ["repos", _, _, "issues" | "pulls", number] if positive_number(number)
    );
    (shape && repository_name(parts[1]) && repository_name(parts[2])).then(|| (parts[1], parts[2]))
}

/// `repos/<owner>/<repo>/issues/<n>/comments` or
/// `repos/<owner>/<repo>/pulls/<n>/comments/<id>/replies`.
fn conversation_endpoint(endpoint: &str) -> Option<(&str, &str)> {
    let path = endpoint.strip_prefix('/').unwrap_or(endpoint);
    let parts: Vec<&str> = path.split('/').collect();
    let shape = match parts.as_slice() {
        ["repos", _, _, "issues", number, "comments"] => positive_number(number),
        ["repos", _, _, "pulls", number, "comments", comment, "replies"] => {
            positive_number(number) && positive_number(comment)
        }
        _ => false,
    };
    (shape && repository_name(parts[1]) && repository_name(parts[2])).then(|| (parts[1], parts[2]))
}

/// `<owner>/<repo>` or `github.com/<owner>/<repo>`.
fn repository_selector(value: &str) -> Option<(&str, &str)> {
    let parts: Vec<&str> = value.split('/').collect();
    let pair = match parts.as_slice() {
        [host, owner, repository] if host.eq_ignore_ascii_case("github.com") => {
            (*owner, *repository)
        }
        [owner, repository] => (*owner, *repository),
        _ => return None,
    };
    (repository_name(pair.0) && repository_name(pair.1)).then_some(pair)
}

/// The lowercase owner and repository of a plain GitHub HTTPS or SSH URL.
fn github_repository(url: &str) -> Option<(String, String)> {
    let rest = [
        "https://github.com/",
        "ssh://git@github.com/",
        "git@github.com:",
    ]
    .iter()
    .find_map(|prefix| {
        url.get(..prefix.len())
            .filter(|head| head.eq_ignore_ascii_case(prefix))
            .map(|_| &url[prefix.len()..])
    })?;
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let rest = rest.strip_suffix(".git").unwrap_or(rest);
    let (owner, repository) = rest.split_once('/')?;
    (repository_name(owner) && repository_name(repository))
        .then(|| (owner.to_ascii_lowercase(), repository.to_ascii_lowercase()))
}

fn repository_name(value: &str) -> bool {
    !matches!(value, "" | "." | "..")
        && value.len() <= 100
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
}

fn positive_number(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 20
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && value.bytes().any(|byte| byte != b'0')
}

#[cfg(all(test, unix))]
#[path = "github_conversation_probe_tests.rs"]
mod probe_tests;
#[cfg(test)]
#[path = "github_conversation_tests.rs"]
mod tests;

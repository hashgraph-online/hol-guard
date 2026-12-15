//! The GraphQL selection allowlist of the code-host adapter (GSB-T088).
//!
//! The same table as the full-task gateway's `full_task_graphql_schema.py`:
//! each type maps a real field name (never an alias) to its child type, or
//! to `None` for a scalar. A field a type does not list is refused at every
//! depth. Person and repository types expose scalars only, so no connection
//! reaches another repository, user or node.

const REPO_SCALARS: &[&str] = &[
    "id",
    "databaseId",
    "name",
    "nameWithOwner",
    "url",
    "sshUrl",
    "isPrivate",
    "visibility",
    "description",
    "isFork",
    "isArchived",
    "isEmpty",
    "createdAt",
    "pushedAt",
    "updatedAt",
    "homepageUrl",
    "viewerPermission",
    "hasIssuesEnabled",
    "hasWikiEnabled",
    "mergeCommitAllowed",
    "squashMergeAllowed",
    "rebaseMergeAllowed",
    "stargazerCount",
    "forkCount",
    "__typename",
];

const PR_SCALARS: &[&str] = &[
    "id",
    "number",
    "url",
    "title",
    "state",
    "body",
    "isDraft",
    "maintainerCanModify",
    "mergeable",
    "reviewDecision",
    "additions",
    "deletions",
    "changedFiles",
    "headRefName",
    "baseRefName",
    "headRefOid",
    "baseRefOid",
    "isCrossRepository",
    "createdAt",
    "__typename",
];

type Children = &'static [(&'static str, &'static str)];

/// A type's allowed fields: scalars by name, then object fields with their
/// child type.
struct Entry {
    name: &'static str,
    scalars: &'static [&'static str],
    objects: Children,
}

const fn entry(name: &'static str, scalars: &'static [&'static str], objects: Children) -> Entry {
    Entry {
        name,
        scalars,
        objects,
    }
}

const NONE: &[&str] = &[];
const NO_OBJECTS: Children = &[];
const REACTIONS: (&str, &str) = ("reactionGroups", "ReactionGroup");

const SCHEMA: &[Entry] = &[
    entry(
        "Repository",
        REPO_SCALARS,
        &[
            ("defaultBranchRef", "Ref"),
            ("owner", "Actor"),
            ("parent", "RepositoryRef"),
            ("templateRepository", "RepositoryRef"),
            ("pullRequest", "PullRequest"),
            ("pullRequests", "PullRequestConnection"),
            ("licenseInfo", "License"),
            ("primaryLanguage", "Language"),
            ("languages", "LanguageConnection"),
            ("repositoryTopics", "TopicConnection"),
        ],
    ),
    entry(
        "RepositoryRef",
        REPO_SCALARS,
        &[("defaultBranchRef", "Ref"), ("owner", "Actor")],
    ),
    entry(
        "Actor",
        &["login", "id", "url", "name", "databaseId", "__typename"],
        NO_OBJECTS,
    ),
    entry(
        "Reviewer",
        &["__typename", "login", "name", "slug"],
        &[("organization", "Actor")],
    ),
    entry("Ref", &["name", "__typename"], &[("target", "GitObject")]),
    entry("GitObject", &["oid", "__typename"], NO_OBJECTS),
    entry(
        "PageInfo",
        &["hasNextPage", "endCursor", "__typename"],
        NO_OBJECTS,
    ),
    entry("License", &["name", "spdxId", "__typename"], NO_OBJECTS),
    entry("Language", &["name", "color", "__typename"], NO_OBJECTS),
    entry(
        "LanguageConnection",
        &["totalCount", "__typename"],
        &[("nodes", "Language")],
    ),
    entry(
        "TopicConnection",
        &["totalCount", "__typename"],
        &[("nodes", "RepositoryTopic")],
    ),
    entry("RepositoryTopic", &["__typename"], &[("topic", "Topic")]),
    entry("Topic", &["name", "__typename"], NO_OBJECTS),
    entry(
        "PullRequest",
        PR_SCALARS,
        &[
            ("author", "Actor"),
            ("headRepositoryOwner", "Actor"),
            ("headRepository", "RepositoryRef"),
            ("baseRepository", "RepositoryRef"),
            ("autoMergeRequest", "AutoMerge"),
            ("commits", "CommitConnection"),
            ("reviewRequests", "ReviewRequestConnection"),
            ("reviews", "ReviewConnection"),
            ("comments", "CommentConnection"),
            ("assignees", "AssigneeConnection"),
            ("labels", "LabelConnection"),
            ("milestone", "Milestone"),
            ("projectItems", "ProjectItemConnection"),
            REACTIONS,
        ],
    ),
    entry(
        "PullRequestConnection",
        &["totalCount", "__typename"],
        &[("nodes", "PullRequest"), ("pageInfo", "PageInfo")],
    ),
    entry(
        "AutoMerge",
        &[
            "authorEmail",
            "commitBody",
            "commitHeadline",
            "mergeMethod",
            "enabledAt",
        ],
        &[("enabledBy", "Actor")],
    ),
    entry(
        "CommitConnection",
        &["totalCount", "__typename"],
        &[("nodes", "PullRequestCommit")],
    ),
    entry(
        "PullRequestCommit",
        &["__typename"],
        &[("commit", "Commit")],
    ),
    entry(
        "Commit",
        &["oid", "__typename"],
        &[("statusCheckRollup", "StatusCheckRollup")],
    ),
    entry(
        "StatusCheckRollup",
        &["__typename"],
        &[("contexts", "CheckContextConnection")],
    ),
    entry(
        "CheckContextConnection",
        &["totalCount"],
        &[("nodes", "CheckContext"), ("pageInfo", "PageInfo")],
    ),
    entry(
        "CheckContext",
        &[
            "__typename",
            "context",
            "state",
            "targetUrl",
            "createdAt",
            "description",
            "name",
            "status",
            "conclusion",
            "startedAt",
            "completedAt",
            "detailsUrl",
        ],
        &[("checkSuite", "CheckSuite")],
    ),
    entry("CheckSuite", NONE, &[("workflowRun", "WorkflowRun")]),
    entry("WorkflowRun", NONE, &[("workflow", "Workflow")]),
    entry("Workflow", &["name"], NO_OBJECTS),
    entry(
        "ReviewRequestConnection",
        &["totalCount"],
        &[("nodes", "ReviewRequest")],
    ),
    entry("ReviewRequest", NONE, &[("requestedReviewer", "Reviewer")]),
    entry(
        "ReviewConnection",
        &["totalCount"],
        &[("nodes", "Review"), ("pageInfo", "PageInfo")],
    ),
    entry(
        "Review",
        &[
            "id",
            "authorAssociation",
            "submittedAt",
            "body",
            "state",
            "createdAt",
            "url",
        ],
        &[("author", "Actor"), ("commit", "GitObject"), REACTIONS],
    ),
    entry(
        "CommentConnection",
        &["totalCount"],
        &[("nodes", "Comment"), ("pageInfo", "PageInfo")],
    ),
    entry(
        "Comment",
        &[
            "id",
            "authorAssociation",
            "body",
            "createdAt",
            "includesCreatedEdit",
            "isMinimized",
            "minimizedReason",
            "url",
            "viewerDidAuthor",
        ],
        &[("author", "Actor"), REACTIONS],
    ),
    entry(
        "ReactionGroup",
        &["content"],
        &[("users", "ReactorConnection")],
    ),
    entry("ReactorConnection", &["totalCount"], NO_OBJECTS),
    entry("AssigneeConnection", &["totalCount"], &[("nodes", "Actor")]),
    entry("LabelConnection", &["totalCount"], &[("nodes", "Label")]),
    entry("Label", &["id", "name", "description", "color"], NO_OBJECTS),
    entry(
        "Milestone",
        &["number", "title", "description", "dueOn"],
        NO_OBJECTS,
    ),
    entry(
        "ProjectItemConnection",
        &["totalCount"],
        &[("nodes", "ProjectItem"), ("pageInfo", "PageInfo")],
    ),
    entry(
        "ProjectItem",
        &["id"],
        &[
            ("project", "Project"),
            ("fieldValueByName", "ProjectFieldValue"),
        ],
    ),
    entry("Project", &["id", "title"], NO_OBJECTS),
    entry("ProjectFieldValue", &["optionId", "name"], NO_OBJECTS),
    entry(
        "CreateRepositoryPayload",
        &["__typename"],
        &[("repository", "Repository")],
    ),
    entry(
        "CreatePullRequestPayload",
        &["__typename"],
        &[("pullRequest", "PullRequest")],
    ),
];

/// What `field` of `parent` is: `None` when the type does not list it,
/// `Some(None)` for a scalar, `Some(Some(child))` for an object.
pub(crate) fn field(parent: &str, field: &str) -> Option<Option<&'static str>> {
    let entry = SCHEMA.iter().find(|entry| entry.name == parent)?;
    if entry.scalars.contains(&field) {
        return Some(None);
    }
    entry
        .objects
        .iter()
        .find(|(name, _)| *name == field)
        .map(|(_, child)| Some(*child))
}

/// Whether a fragment's type condition fits where it is spread: the parent
/// type itself or one of the concrete types listed for it.
pub(crate) fn type_fits(condition: &str, parent: &str) -> bool {
    let concrete: &[&str] = match parent {
        "Actor" => &["User", "Bot", "Organization", "Mannequin", "Enterprise"],
        "Reviewer" => &["User", "Bot", "Team", "Mannequin"],
        "RepositoryRef" => &["Repository"],
        "CheckContext" => &["StatusContext", "CheckRun"],
        "ProjectFieldValue" => &["ProjectV2ItemFieldSingleSelectValue"],
        _ => &[],
    };
    condition == parent || concrete.contains(&condition)
}

/// The payload type of a mutation root field.
pub(crate) fn mutation_payload(root: &str) -> Option<&'static str> {
    match root {
        "createRepository" => Some("CreateRepositoryPayload"),
        "createPullRequest" => Some("CreatePullRequestPayload"),
        _ => None,
    }
}

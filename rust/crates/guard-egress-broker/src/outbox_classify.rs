//! The push classifier (GSB-T091, T095, T097).
//!
//! A push is `git.push.routine` only when every condition in the PRD's
//! worked example holds: a pinned remote; branch refs only, none protected;
//! each update a fast-forward or a new branch; no ref deleted and no tag
//! touched; no workflow definition changed; and no managed credential, no
//! credential file and no secret literal in what the push adds. The first
//! condition that fails names the class instead. A condition the outbox
//! cannot verify, because an object it needs is not in staging, makes the
//! push `unknown`, which is held like any other non-routine class.
//!
//! The command text plays no part. Every client that pushes reaches the
//! outbox with the same ref updates and objects, and gets the same class.

use crate::known_secret::KnownSecrets;
use crate::outbox_staging::{Staging, EMPTY_TREE};
use crate::outbox_wire::{Push, Update};

/// The most bytes of added objects the content scan reads for one push.
pub(crate) const SCAN_BUDGET: u64 = 64 * 1024 * 1024;

/// Paths whose definitions run in the remote's CI.
pub(crate) const WORKFLOW_PATHS: &[&str] = &[
    ".github/workflows",
    ".github/actions",
    ".gitlab-ci.yml",
    ".gitlab/ci",
    ".circleci",
    ".buildkite",
    ".travis.yml",
    "azure-pipelines.yml",
    "bitbucket-pipelines.yml",
    "Jenkinsfile",
];

/// File names that hold a credential by what they are, whatever they
/// contain. A project `.npmrc` is left to the content screen: it usually
/// names a registry and nothing else.
const CREDENTIAL_FILES: &[&str] = &[
    ".git-credentials",
    ".netrc",
    "_netrc",
    ".pgpass",
    ".pypirc",
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
];

/// The class of a push, in rising order of how strongly it is held: the
/// class of a push is the highest class any of its updates or its content
/// reaches.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PushClass {
    Routine,
    Unknown,
    SecretLiteral,
    CredentialFile,
    WorkflowChange,
    Force,
    Protected,
    Tag,
    DeleteRef,
    ForeignRemote,
    KnownSecret,
}

impl PushClass {
    pub fn id(self) -> &'static str {
        match self {
            PushClass::Routine => "git.push.routine",
            PushClass::Unknown => "unknown",
            PushClass::SecretLiteral => "git.push.secret-literal",
            PushClass::CredentialFile => "git.push.credential-file",
            PushClass::WorkflowChange => "git.push.workflow-change",
            PushClass::Force => "git.push.force",
            PushClass::Protected => "git.push.protected",
            PushClass::Tag => "git.push.tag",
            PushClass::DeleteRef => "git.push.delete-ref",
            PushClass::ForeignRemote => "git.push.foreign-remote",
            PushClass::KnownSecret => "git.push.known-secret",
        }
    }

    /// A blocked class is never queued: no authorization releases it.
    pub fn blocked(self) -> bool {
        self == PushClass::KnownSecret
    }

    /// The conditions a routine push verified, for its effect key.
    pub fn conditions(self) -> &'static [&'static str] {
        if self == PushClass::Routine {
            &[
                "pinned-remote",
                "branch-not-protected",
                "fast-forward",
                "no-ref-deleted",
                "no-tag",
                "no-workflow-change",
                "no-known-secret",
                "no-credential-file",
                "no-secret-literal",
            ]
        } else {
            &[]
        }
    }
}

/// Whether a ref is protected: `Some(true)` or `Some(false)` when the
/// policy or the remote says, `None` when the remote could not be read.
pub(crate) type Protection<'a> = dyn Fn(&str) -> Option<bool> + 'a;
/// The write-time secret-literal rule, applied to added text.
pub(crate) type Screen = dyn Fn(&str) -> bool + Send + Sync;

/// What the classifier reads besides the push.
pub(crate) struct Facts<'a> {
    pub pinned: bool,
    pub staging: &'a Staging,
    /// The remote's default branch tip, the base a new branch compares to.
    pub head: Option<&'a str>,
    pub protection: &'a Protection<'a>,
    pub known: &'a KnownSecrets,
    pub screen: Option<&'a Screen>,
}

pub(crate) fn classify(push: &Push<'_>, facts: &Facts<'_>) -> PushClass {
    if !facts.pinned {
        return PushClass::ForeignRemote;
    }
    let mut class = content(push, facts);
    if class.blocked() {
        return class;
    }
    for update in &push.updates {
        class = class.max(update_class(update, facts));
    }
    class
}

fn update_class(update: &Update, facts: &Facts<'_>) -> PushClass {
    if update.deletes() {
        return PushClass::DeleteRef;
    }
    if update.name.starts_with("refs/tags/") {
        return PushClass::Tag;
    }
    let Some(branch) = update.name.strip_prefix("refs/heads/") else {
        // Notes, review refs and the like are not branches; the remote may
        // treat them as anything.
        return PushClass::Protected;
    };
    match (facts.protection)(branch) {
        Some(true) => return PushClass::Protected,
        Some(false) => {}
        None => return PushClass::Unknown,
    }
    if !update.creates() {
        match facts.staging.is_ancestor(&update.old, &update.new) {
            Some(true) => {}
            Some(false) => return PushClass::Force,
            None => return PushClass::Unknown,
        }
    }
    let base = if update.creates() {
        facts.head.unwrap_or(EMPTY_TREE)
    } else {
        update.old.as_str()
    };
    match facts.staging.changed(base, &update.new, WORKFLOW_PATHS) {
        Some(paths) if paths.is_empty() => PushClass::Routine,
        Some(_) => PushClass::WorkflowChange,
        None => PushClass::Unknown,
    }
}

/// The class of what the push adds: every object reachable from a new tip
/// and from nothing the remote already has.
fn content(push: &Push<'_>, facts: &Facts<'_>) -> PushClass {
    let news: Vec<&str> = push
        .updates
        .iter()
        .filter(|u| !u.deletes())
        .map(|u| u.new.as_str())
        .collect();
    if news.is_empty() {
        return PushClass::Routine;
    }
    let mut bases: Vec<&str> = push
        .updates
        .iter()
        .filter(|u| !u.creates())
        .map(|u| u.old.as_str())
        .chain(facts.head)
        .filter(|id| facts.staging.has(id))
        .collect();
    let kept = facts.staging.kept();
    bases.extend(kept.iter().map(String::as_str));
    let Some(objects) = facts.staging.new_objects(&news, &bases) else {
        return PushClass::Unknown;
    };
    let mut class = PushClass::Routine;
    for (_, path) in &objects {
        let name = path.rsplit('/').next().unwrap_or_default();
        if CREDENTIAL_FILES
            .iter()
            .any(|file| name.eq_ignore_ascii_case(file))
        {
            class = class.max(PushClass::CredentialFile);
        }
    }
    let ids: Vec<&str> = objects.iter().map(|(id, _)| id.as_str()).collect();
    let mut known = false;
    let mut literal = false;
    let read = facts.staging.read_objects(&ids, SCAN_BUDGET, |object| {
        if object.kind == "tree" {
            return;
        }
        known |= facts.known.found_in(object.body);
        if object.kind == "blob" && !literal {
            if let (Some(screen), Ok(text)) = (facts.screen, std::str::from_utf8(object.body)) {
                literal = screen(text);
            }
        }
    });
    if known {
        return PushClass::KnownSecret;
    }
    if read.is_none() {
        return class.max(PushClass::Unknown);
    }
    if literal {
        class = class.max(PushClass::SecretLiteral);
    }
    class
}

/// Whether `name` matches a protected-ref pattern. `*` stands for any run
/// of characters within one path segment and `**` for any run at all.
pub(crate) fn pattern_matches(pattern: &str, name: &str) -> bool {
    fn matches(pattern: &[u8], name: &[u8]) -> bool {
        match pattern.split_first() {
            None => name.is_empty(),
            Some((b'*', rest)) => {
                let (any, rest) = match rest.split_first() {
                    Some((b'*', after)) => (true, after),
                    _ => (false, rest),
                };
                (0..=name.len())
                    .take_while(|&i| any || !name[..i].contains(&b'/'))
                    .any(|i| matches(rest, &name[i..]))
            }
            Some((head, rest)) => name.first() == Some(head) && matches(rest, &name[1..]),
        }
    }
    pattern.len() <= 255 && matches(pattern.as_bytes(), name.as_bytes())
}

#[cfg(test)]
#[path = "outbox_classify_tests.rs"]
mod tests;

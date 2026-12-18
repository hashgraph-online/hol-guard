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
use crate::outbox_staging::{Object, Staging, EMPTY_TREE};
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
    pub const ALL: [PushClass; 11] = [
        PushClass::Routine,
        PushClass::Unknown,
        PushClass::SecretLiteral,
        PushClass::CredentialFile,
        PushClass::WorkflowChange,
        PushClass::Force,
        PushClass::Protected,
        PushClass::Tag,
        PushClass::DeleteRef,
        PushClass::ForeignRemote,
        PushClass::KnownSecret,
    ];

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

/// Every class a push reached, not only the highest one it is named by, so
/// a policy rule on any of them still reads the push (GSB-T160).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Reached(u16);

impl Reached {
    pub(crate) fn add(&mut self, class: PushClass) {
        self.0 |= 1 << class as u16;
    }

    pub(crate) fn has(self, class: PushClass) -> bool {
        self.0 & (1 << class as u16) != 0
    }

    pub(crate) fn of(class: PushClass) -> Self {
        let mut reached = Self::default();
        reached.add(class);
        reached
    }

    /// The tier `policy` gives a push named `class` that reached these
    /// classes: every one is read, and the strictest answer stands, so a
    /// rule on a class a stronger one outranks still applies.
    pub(crate) fn governed(
        self,
        policy: &guard_contracts::EffectPolicySet,
        class: PushClass,
        target: &str,
    ) -> guard_contracts::EffectTier {
        let registry = guard_contracts::EffectRegistry::built_in();
        let read = |class: PushClass| {
            policy.tier(
                registry,
                class.id(),
                registry.tier(class.id()),
                Some(target),
            )
        };
        PushClass::ALL
            .into_iter()
            .filter(|other| self.has(*other))
            .map(read)
            .fold(read(class), guard_contracts::EffectTier::max)
    }
}

/// Whether a ref is protected: `Some(true)` or `Some(false)` when the
/// policy or the remote says, `None` when the remote could not be read.
pub(crate) type Protection<'a> = dyn Fn(&str) -> Option<bool> + 'a;
/// The write-time secret-literal rule, applied to added text.
pub(crate) type Screen = dyn Fn(&str) -> bool + Send + Sync;

/// The lent-value screen could not read every object the push carries.
/// Such a push is refused outright: nothing may authorize what the hard
/// block has not seen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Unscreened;

/// What the classifier reads besides the push.
pub(crate) struct Facts<'a> {
    pub pinned: bool,
    pub staging: &'a Staging,
    /// The remote's default branch tip, the base a new branch compares to.
    pub head: Option<&'a str>,
    /// The tips the remote advertised for this push, all in staging: the
    /// only objects the content walk takes as already on the remote.
    pub bases: &'a [String],
    /// Every object the pushed pack carries, whether a pushed tip reaches
    /// it or not.
    pub shipped: &'a [String],
    pub protection: &'a Protection<'a>,
    pub known: &'a KnownSecrets,
    pub screen: Option<&'a Screen>,
}

/// The class of a push, with every class it reached on the way.
pub(crate) fn classify_all(
    push: &Push<'_>,
    facts: &Facts<'_>,
) -> Result<(PushClass, Reached), Unscreened> {
    let (mut class, mut reached) = content(push, facts)?;
    if class.blocked() {
        return Ok((class, reached));
    }
    if !facts.pinned {
        reached.add(PushClass::ForeignRemote);
        class = PushClass::ForeignRemote;
    }
    // Every update is read even on a remote nobody pinned, so a rule on a
    // tag, a deletion or a workflow change still applies there.
    for update in &push.updates {
        class = class.max(update_classes(update, facts, &mut reached));
    }
    // Routine is a class only where nothing else held.
    if class == PushClass::Routine {
        reached.add(PushClass::Routine);
    }
    Ok((class, reached))
}

/// Add every class `update` reaches to `reached`, not only the highest, and
/// return the highest: a protected update that also changes a workflow
/// file reaches both, so a rule on either applies.
fn update_classes(update: &Update, facts: &Facts<'_>, reached: &mut Reached) -> PushClass {
    let mut class = PushClass::Routine;
    let mut add = |found: PushClass| {
        reached.add(found);
        class = class.max(found);
    };
    if update.deletes() {
        add(PushClass::DeleteRef);
    }
    if update.name.starts_with("refs/tags/") {
        add(PushClass::Tag);
    }
    let branch = update.name.strip_prefix("refs/heads/");
    match branch.map(|branch| (facts.protection)(branch)) {
        // Notes, review refs and the like are not branches; the remote may
        // treat them as anything.
        None if !update.name.starts_with("refs/tags/") => add(PushClass::Protected),
        None | Some(Some(false)) => {}
        Some(Some(true)) => add(PushClass::Protected),
        Some(None) => add(PushClass::Unknown),
    }
    if update.deletes() {
        return class;
    }
    if !update.creates() {
        match facts.staging.is_ancestor(&update.old, &update.new) {
            Some(true) => {}
            Some(false) => add(PushClass::Force),
            None => add(PushClass::Unknown),
        }
    }
    let base = if update.creates() {
        facts.head.unwrap_or(EMPTY_TREE)
    } else {
        update.old.as_str()
    };
    match facts.staging.changed(base, &update.new, WORKFLOW_PATHS) {
        Some(paths) if paths.is_empty() => {}
        Some(_) => add(PushClass::WorkflowChange),
        None => add(PushClass::Unknown),
    }
    class
}

/// What a read of objects found.
struct Scan<'f, 'a> {
    facts: &'f Facts<'a>,
    hash_len: usize,
    known: bool,
    named_credential: bool,
    literal: bool,
}

impl Scan<'_, '_> {
    fn visit(&mut self, object: Object<'_>) {
        // The hard block reads every object, whatever its type.
        self.known |= self.facts.known.found_in(object.body);
        match object.kind {
            // A tree names its entries: a credential file name in any new
            // tree is caught even when its blob is one the remote holds.
            "tree" => {
                self.named_credential |=
                    tree_names(object.body, self.hash_len).any(credential_file);
                // Entry names reach the remote too, so they get the same
                // literal screen as file contents.
                if !self.literal {
                    let mut names = Vec::new();
                    for name in tree_names(object.body, self.hash_len) {
                        names.extend_from_slice(name);
                        names.push(b'\n');
                    }
                    self.screen_literal(&names);
                }
            }
            // A commit or tag message reaches the remote like a file does.
            "blob" | "commit" | "tag" => self.screen_literal(object.body),
            _ => {}
        }
    }

    fn screen_literal(&mut self, text: &[u8]) {
        if self.literal {
            return;
        }
        // Read lossily: one invalid byte must not take an object past the
        // screen.
        if let Some(screen) = self.facts.screen {
            self.literal = screen(&String::from_utf8_lossy(text));
        }
    }
}

/// The class of what the push adds. Every object the pack carries is read
/// first, for the remote stores them all: a lent value in any of them
/// blocks the push, and a pack the read cannot finish is [`Unscreened`].
/// Then every object reachable from a new tip and from no base the remote
/// advertised for this push. An `old` id the client names, or a tip kept
/// from an earlier push, is never trusted to exclude anything.
fn content(push: &Push<'_>, facts: &Facts<'_>) -> Result<(PushClass, Reached), Unscreened> {
    let news: Vec<&str> = push
        .updates
        .iter()
        .filter(|u| !u.deletes())
        .map(|u| u.new.as_str())
        .collect();
    // The content of a push adds no class of its own when it is clean: the
    // caller records Routine only when nothing else held.
    if news.is_empty() && facts.shipped.is_empty() {
        return Ok((PushClass::Routine, Reached::default()));
    }
    let mut scan = Scan {
        facts,
        hash_len: push.updates.first().map_or(20, |u| u.new.len() / 2),
        known: false,
        named_credential: false,
        literal: false,
    };
    let mut shipped: Vec<&str> = facts.shipped.iter().map(String::as_str).collect();
    shipped.sort_unstable();
    shipped.dedup();
    facts
        .staging
        .read_objects(&shipped, SCAN_BUDGET, |object| scan.visit(object))
        .ok_or(Unscreened)?;
    if scan.known {
        return Ok((PushClass::KnownSecret, Reached::of(PushClass::KnownSecret)));
    }
    let bases: Vec<&str> = facts.bases.iter().map(String::as_str).collect();
    let objects = if news.is_empty() {
        Some(Vec::new())
    } else {
        facts.staging.new_objects(&news, &bases)
    };
    let mut class = PushClass::Routine;
    let mut reached = Reached::default();
    let read = match &objects {
        Some(objects) => {
            for (_, path) in objects {
                if credential_file(path.rsplit('/').next().unwrap_or_default().as_bytes()) {
                    class = class.max(PushClass::CredentialFile);
                    reached.add(PushClass::CredentialFile);
                }
            }
            let mut rest: Vec<&str> = objects
                .iter()
                .map(|(id, _)| id.as_str())
                .filter(|id| shipped.binary_search(id).is_err())
                .collect();
            rest.sort_unstable();
            rest.dedup();
            facts
                .staging
                .read_objects(&rest, SCAN_BUDGET, |object| scan.visit(object))
        }
        None => None,
    };
    if scan.known {
        return Ok((PushClass::KnownSecret, Reached::of(PushClass::KnownSecret)));
    }
    if scan.named_credential {
        class = class.max(PushClass::CredentialFile);
        reached.add(PushClass::CredentialFile);
    }
    if scan.literal {
        class = class.max(PushClass::SecretLiteral);
        reached.add(PushClass::SecretLiteral);
    }
    if read.is_none() {
        class = class.max(PushClass::Unknown);
        reached.add(PushClass::Unknown);
    }
    Ok((class, reached))
}

fn credential_file(name: &[u8]) -> bool {
    CREDENTIAL_FILES
        .iter()
        .any(|file| name.eq_ignore_ascii_case(file.as_bytes()))
}

/// The entry names of a tree object: each entry is `<mode> <name>\0`
/// followed by a binary hash of `hash_len` bytes. A malformed tail ends the
/// walk.
fn tree_names(body: &[u8], hash_len: usize) -> impl Iterator<Item = &[u8]> {
    let mut rest = body;
    std::iter::from_fn(move || {
        let space = rest.iter().position(|&b| b == b' ')?;
        let after = &rest[space + 1..];
        let nul = after.iter().position(|&b| b == 0)?;
        let name = &after[..nul];
        let next = nul + 1 + hash_len;
        rest = after.get(next..)?;
        Some(name)
    })
}

/// The longest branch name the matcher reads. A longer one is treated as
/// matching every pattern, so it is held rather than matched partly.
const MAX_MATCHED_NAME: usize = 4096;

/// Whether `name` matches a protected-ref pattern. `*` stands for any run
/// of characters within one path segment and `**` for any run at all. A
/// pattern or a name may be spelled as a full `refs/heads/` ref or as the
/// bare branch name; both mean the branch.
///
/// The match fills one table over pattern and name offsets, so its work is
/// bounded by their product however many wildcards the pattern has.
pub(crate) fn pattern_matches(pattern: &str, name: &str) -> bool {
    let pattern = pattern.strip_prefix("refs/heads/").unwrap_or(pattern);
    let name = name.strip_prefix("refs/heads/").unwrap_or(name);
    if pattern.len() > 255 {
        return false;
    }
    if name.len() > MAX_MATCHED_NAME {
        return true;
    }
    let (pattern, name) = (pattern.as_bytes(), name.as_bytes());
    let width = name.len() + 1;
    // `done[i * width + j]`: the pattern from `i` matches the name from `j`.
    let mut done = vec![false; (pattern.len() + 1) * width];
    done[pattern.len() * width + name.len()] = true;
    for i in (0..pattern.len()).rev() {
        for j in (0..=name.len()).rev() {
            let next = name.get(j).copied();
            done[i * width + j] = match pattern[i] {
                b'*' if pattern.get(i + 1) == Some(&b'*') => {
                    done[(i + 2) * width + j] || (next.is_some() && done[i * width + j + 1])
                }
                b'*' => {
                    done[(i + 1) * width + j]
                        || (next.is_some_and(|b| b != b'/') && done[i * width + j + 1])
                }
                head => next == Some(head) && done[(i + 1) * width + j + 1],
            };
        }
    }
    done[0]
}

#[cfg(test)]
#[path = "outbox_classify_tests.rs"]
mod tests;

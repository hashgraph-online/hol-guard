use super::*;

pub(crate) const UNIDENTIFIED: &str = "blood_package_unidentified";

// Global options can precede pkg. Consume their arguments before identifying
// the verb so a trace filename or a program argument cannot become a command.
pub(crate) fn parse(
    tokens: &[String],
    cwd: Option<&Path>,
    workspace: Option<&Path>,
) -> Option<PackageIntent> {
    let mut args = tokens[1..].iter();
    let mut words = Vec::new();
    let mut name = None;
    let mut revision = None;
    let mut path = None;
    let mut checksum = None;
    let mut grants = String::new();
    let mut literal = false;
    while let Some(word) = args.next() {
        if literal || !word.starts_with('-') {
            words.push(word.as_str());
            continue;
        }
        if word == "--" {
            literal = true;
            continue;
        }
        let (flag, inline) = word
            .split_once('=')
            .map_or((word.as_str(), None), |(k, v)| (k, Some(v)));
        let mut value = || inline.or_else(|| args.next().map(String::as_str));
        match flag {
            "--frozen" | "--help" | "-h" | "--version" | "-V" => return None,
            "--hash" => checksum = Some(value()?),
            "--name" => name = Some(value()?),
            "--path" => path = Some(value()?),
            "--tag" | "--branch" | "--rev" => {
                revision = Some((flag.trim_start_matches('-'), value()?))
            }
            "--allow-ffi" => grants.push_str(" --allow-ffi"),
            "--caps" | "--allow-callback" => {
                let grant = value()?;
                if !grant.is_empty()
                    && grant
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_.,".contains(&b))
                {
                    grants.push_str(&format!(" {flag} {grant}"));
                } else {
                    grants.push_str(" --unresolved-grant");
                }
            }
            "--color" | "--format" | "--self-profile-trace" | "--db" | "--store-branch" => {
                value()?;
            }
            _ => {}
        }
    }
    let ["pkg", verb, specs @ ..] = words.as_slice() else {
        return None;
    };
    let kind = match (*verb, specs.len()) {
        ("add", 1) => "install",
        ("remove", 1) | ("update", 0..=1) => "sync",
        _ => return None,
    };
    let mut files = Project::find(cwd, workspace, *verb == "update");
    let mut targets = match (*verb, specs.first()) {
        ("add", Some(spec)) => vec![add_target(
            spec,
            name,
            path,
            revision,
            files.package_dir.as_deref(),
            workspace,
        )],
        (_, Some(spec)) => {
            let mut target = version_target("blood", spec, None);
            if !valid_name(spec) {
                mark_unidentified(&mut target);
            }
            vec![target]
        }
        // An update resolves the manifests again. The old lock is only an input.
        _ => Vec::new(),
    };
    if *verb == "add" {
        targets[0].raw_spec.push_str(&grants);
        if let Some(hash) = checksum.filter(|h| valid_hash(h)) {
            targets[0].raw_spec.push_str(&format!(" --hash {hash}"));
        }
    } else if *verb == "update" {
        let pins = files.manifest_pins();
        let matches: Vec<_> = pins
            .into_iter()
            .filter(|p| specs.is_empty() || p.package_name.as_deref() == Some(specs[0]))
            .collect();
        if !matches.is_empty() {
            targets = matches;
        }
        if files.incomplete {
            targets.insert(0, version_target("blood", "<unresolved>", None));
            targets[0].raw_spec = "--incomplete-workspace".to_owned();
        }
    }
    // Only use the previous lock for access comparisons, never as provenance.
    if *verb != "remove" {
        let installed = files.installed_hashes();
        for target in &mut targets {
            let baseline = match &installed {
                None => Some("unknown"),
                Some(entries) => target
                    .package_name
                    .as_ref()
                    .and_then(|name| entries.get(name))
                    .map(|hash| hash.as_deref().unwrap_or("unknown")),
            };
            if let Some(hash) = baseline {
                target.raw_spec.push_str(&format!(" --installed {hash}"));
            }
            if *verb == "update" {
                target.raw_spec.push_str(" --update");
            }
        }
    }
    // Blood's lock format is a project input, not an npm or Cargo lock.
    // Keep it in the manifest fingerprint and evaluate its entries directly.
    if *verb == "add" {
        // Bind the source spelling and every pin without retaining URL credentials.
        let mut digest = Sha256::new();
        for word in tokens {
            digest.update((word.len() as u64).to_be_bytes());
            digest.update(word.as_bytes());
        }
        targets[0].source_identity = Some(format!("blood:{:x}", digest.finalize()));
    }
    Some(build_intent(
        "blood",
        kind,
        tokens,
        targets,
        workspace,
        &[],
        &[],
        &files.paths,
        &[format!("blood pkg {verb}")],
    ))
}

fn quote_value(value: &str) -> String {
    if !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._/-+".contains(&b))
    {
        value.to_owned()
    } else {
        format!("'{}'", value.replace('\'', "'\\''"))
    }
}

fn valid_hash(value: &str) -> bool {
    value
        .strip_prefix("blake3:")
        .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

fn valid_name(name: &str) -> bool {
    !matches!(name, "" | "." | "..")
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

fn mark_unidentified(target: &mut PackageIntentTarget) {
    target.package_name = Some("<unresolved>".to_owned());
    target.source_invalid_reason = Some(UNIDENTIFIED.to_owned());
}

fn add_target(
    spec: &str,
    name: Option<&str>,
    path: Option<&str>,
    revision: Option<(&str, &str)>,
    dir: Option<&Path>,
    workspace: Option<&Path>,
) -> PackageIntentTarget {
    let (source, pinned) = if spec.starts_with("github:") {
        spec.split_once('@').map_or((spec, None), |(repo, tag)| {
            let kind = if tag.len() == 40 && tag.bytes().all(|b| b.is_ascii_hexdigit()) {
                "rev"
            } else {
                "tag"
            };
            (repo, Some((kind, tag)))
        })
    } else {
        (spec, None)
    };
    let remote =
        source.contains("://") || source.starts_with("github:") || source.starts_with("git@");
    let local = !remote && (source.contains(['/', '\\']) || matches!(source, "." | ".."));
    let url = if local {
        Some(format!("file:{source}"))
    } else if remote {
        Some(sanitize_url(
            source.split(['?', '#']).next().unwrap_or_default(),
        ))
    } else {
        None
    };
    let clean = url.as_deref().unwrap_or(source);
    let mut target = version_target("blood", clean, url.as_deref());
    target.requested_specifier = None;
    let leaf = path
        .unwrap_or(clean)
        .trim_end_matches(['/', '\\'])
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or_default();
    let inferred = if local {
        local_name(source, dir, workspace)
    } else {
        None
    };
    let fallback = if remote {
        leaf.strip_suffix(".git").unwrap_or(leaf)
    } else {
        leaf
    };
    target.package_name = Some(name.or(inferred.as_deref()).unwrap_or(fallback))
        .filter(|s| valid_name(s))
        .map(str::to_owned);
    if let Some((selector, value)) = revision.or(pinned) {
        target.requested_specifier = Some(value.to_owned());
        target.source_revision_kind = Some(selector.to_owned());
        target.raw_spec = format!("{clean} --{selector} {}", quote_value(value));
    }
    if let Some(folder) = path {
        target
            .raw_spec
            .push_str(&format!(" --path {}", quote_value(folder)));
    }
    if target.package_name.is_none()
        || (remote
            && [Some(spec), target.requested_specifier.as_deref()]
                .into_iter()
                .flatten()
                .any(|s| s.contains(char::is_whitespace)))
        || [
            Some(spec),
            path,
            name,
            target.requested_specifier.as_deref(),
        ]
        .into_iter()
        .flatten()
        .any(|s| s.contains(['$', '`', '*', '?', '[', '{']))
    {
        mark_unidentified(&mut target);
    }
    target
}

fn local_name(source: &str, dir: Option<&Path>, workspace: Option<&Path>) -> Option<String> {
    static NAME: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?m)^\s*(?:Package\s*\{\s*)?name\s*:\s*"([A-Za-z0-9_.-]+)""#).unwrap()
    });
    let root = workspace?.canonicalize().ok()?;
    let file = dir?
        .join(source)
        .join("package.blood")
        .canonicalize()
        .ok()?;
    file.strip_prefix(root).ok()?;
    let text = read_bounded(&file, 262144)?;
    Some(NAME.captures(&text)?[1].to_owned())
}

#[derive(Default)]
struct Project {
    incomplete: bool,
    paths: Vec<String>,
    package_dir: Option<PathBuf>,
    manifests: Vec<PathBuf>,
    lock: Option<PathBuf>,
}

fn without_comments(text: &str) -> std::borrow::Cow<'_, str> {
    static COMMENTS: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"(?s)"(?:\\.|[^"\\])*"|//[^\n]*|/\*.*?(?:\*/|\z)"#).unwrap());
    COMMENTS.replace_all(text, |caps: &regex::Captures<'_>| {
        if caps[0].starts_with('/') {
            " ".to_owned()
        } else {
            caps[0].to_owned()
        }
    })
}

impl Project {
    fn find(cwd: Option<&Path>, workspace: Option<&Path>, update: bool) -> Self {
        let mut result = Self::default();
        let (Some(dir), Some(root)) = (
            cwd.and_then(|p| p.canonicalize().ok()),
            workspace.and_then(|p| p.canonicalize().ok()),
        ) else {
            return result;
        };
        for parent in dir.ancestors().take_while(|p| p.starts_with(&root)) {
            let mut found_workspace = false;
            for filename in ["package.blood", "workspace.blood", "package.lock"] {
                if filename == "package.blood" && result.package_dir.is_some() {
                    continue;
                }
                let path = parent.join(filename);
                let Ok(relative) = path.strip_prefix(&root) else {
                    continue;
                };
                let Some(relative) = relative.to_str() else {
                    continue;
                };
                let Some(file) =
                    resolve_path_within_workspace(&root, relative).filter(|p| p.is_file())
                else {
                    continue;
                };
                match filename {
                    "package.blood" => {
                        result.package_dir = Some(parent.to_owned());
                        result.manifests.push(file);
                    }
                    "workspace.blood" => {
                        found_workspace = true;
                        if update {
                            result.add_members(&root, parent, &file);
                        }
                    }
                    _ => result.lock = Some(file),
                }
                result.paths.push(relative.to_owned());
            }
            if found_workspace {
                break;
            }
        }
        result
    }

    // Bind sibling manifests to the approval even from the workspace root.
    fn add_members(&mut self, root: &Path, parent: &Path, file: &Path) {
        static MEMBERS: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"\bmembers\s*:\s*\[([^\]]*)\]").unwrap());
        static MEMBER: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r#""([A-Za-z0-9_./-]+)""#).unwrap());
        let Some(text) = read_bounded(file, 262144) else {
            self.incomplete = true;
            return;
        };
        let text = without_comments(&text);
        let Some(list) = MEMBERS.captures(&text) else {
            self.incomplete = true;
            return;
        };
        for (i, entry) in MEMBER.captures_iter(&list[1]).enumerate() {
            if i == 128 {
                self.incomplete = true;
                break;
            }
            let path = parent.join(&entry[1]).join("package.blood");
            let Some(relative) = path.strip_prefix(root).ok().and_then(Path::to_str) else {
                self.incomplete = true;
                continue;
            };
            let Some(member) =
                resolve_path_within_workspace(root, relative).filter(|p| p.is_file())
            else {
                self.incomplete = true;
                continue;
            };
            if !self.manifests.contains(&member) {
                self.manifests.push(member);
                self.paths.push(relative.to_owned());
            }
        }
    }

    // Blood's generated Git entries pin a tag or commit even during pkg update.
    // Only recognize the literal spelling written by pkg add. Never evaluate the file.
    fn manifest_pins(&mut self) -> Vec<PackageIntentTarget> {
        static PIN: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(
            r#"\bDep\s*\{\s*name:\s*"([A-Za-z0-9_.-]+)",\s*source:\s*\.Git\s*\{\s*url:\s*"(https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)",\s*(tag|rev):\s*"([A-Za-z0-9_./+-]+)"(?:,\s*hash:\s*"(blake3:[0-9a-f]{64})")?(?:,\s*path:\s*"([A-Za-z0-9_./ -]+)")?\s*\}"#
        ).unwrap()
        });
        static GIT_SOURCE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\.Git\s*\{").unwrap());
        let mut pins = Vec::new();
        for file in &self.manifests {
            let Some(text) = read_bounded(file, 262144) else {
                self.incomplete = true;
                continue;
            };
            let literal = without_comments(&text);
            let before = pins.len();
            for caps in PIN.captures_iter(&literal) {
                let mut pin = add_target(
                    &caps[2],
                    Some(&caps[1]),
                    caps.get(6).map(|v| v.as_str()),
                    Some((&caps[3], &caps[4])),
                    None,
                    None,
                );
                if let Some(hash) = caps.get(5) {
                    pin.raw_spec.push_str(&format!(" --hash {}", hash.as_str()));
                }
                pins.push(pin);
            }
            if pins.len() - before != GIT_SOURCE.find_iter(&literal).count() {
                self.incomplete = true;
            }
        }
        pins
    }

    fn installed_hashes(&self) -> Option<BTreeMap<String, Option<String>>> {
        let mut installed = BTreeMap::new();
        let Some(path) = self.lock.as_deref() else {
            return Some(installed);
        };
        for entry in lock_entries(&read_bounded(path, MAX_LOCK_BYTES)?)? {
            let hash = entry.hash;
            installed
                .entry(entry.name)
                .and_modify(|h| *h = None)
                .or_insert(hash);
        }
        Some(installed)
    }
}

/// A regular file of at most `limit` bytes.
pub(crate) fn read_text(path: &Path, limit: u64) -> Option<String> {
    read_bounded(path, limit)
}

pub(crate) const MAX_LOCK_BYTES: u64 = 4 * 1024 * 1024;

/// One entry of a Blood lock file. Folders of the project have no `url`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LockEntry {
    pub name: String,
    pub url: Option<String>,
    /// The value of `ref`, such as `refs/tags/v1.0.0`.
    pub reference: Option<String>,
    pub commit: Option<String>,
    pub hash: Option<String>,
    pub path: Option<String>,
}

/// Other tools also name a file `package.lock`. Blood's starts with `Lock {`.
pub(crate) fn is_lock(text: &str) -> bool {
    text.trim_start_matches('\u{feff}')
        .trim_start()
        .strip_prefix("Lock")
        .is_some_and(|rest| rest.trim_start().starts_with('{'))
}

/// Every entry, or `None` when the file is not a lock Guard can read in full.
pub(crate) fn lock_entries(text: &str) -> Option<Vec<LockEntry>> {
    static LOCK: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?s)^\s*Lock\s*\{\s*deps\s*:\s*\[(.*)\]\s*\}\s*$").unwrap());
    static NAME: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"^\s*LockedDep\s*\{\s*name\s*:\s*"([A-Za-z0-9_.-]+)""#).unwrap()
    });
    static HASH: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"(?m)^[ \t]*hash\s*:\s*"(blake3:[a-f0-9]{64})""#).unwrap());
    static FIELD: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?m)^[ \t]*(url|ref|commit|rev|path)\s*:\s*"([^"\\\n]*)""#).unwrap()
    });
    let lock = LOCK.captures(text)?;
    let mut entries = lock[1].trim();
    let mut found = Vec::new();
    while !entries.is_empty() {
        let (block, rest) = entries.split_once('}')?;
        let name = NAME.captures(block)?;
        if block.matches('{').count() != 1 {
            return None;
        }
        entries = rest.trim_start().trim_start_matches(',').trim_start();
        let mut hashes = HASH.captures_iter(block);
        let hash = hashes
            .next()
            .filter(|_| hashes.next().is_none())
            .map(|h| h[1].to_owned());
        let field = |key: &str| {
            FIELD
                .captures_iter(block)
                .find(|c| &c[1] == key)
                .map(|c| c[2].to_owned())
                .filter(|value| !value.is_empty())
        };
        found.push(LockEntry {
            name: name[1].to_owned(),
            url: field("url"),
            reference: field("ref"),
            // Older locks name the commit `rev`.
            commit: field("commit").or_else(|| field("rev")),
            hash,
            path: field("path"),
        });
    }
    Some(found)
}

/// The Git packages one `package.blood` pins itself. The flag is false when
/// it names a source Guard could not read.
pub(crate) fn manifest_targets(file: &Path) -> (Vec<PackageIntentTarget>, bool) {
    let mut project = Project {
        manifests: vec![file.to_owned()],
        ..Project::default()
    };
    let pins = project.manifest_pins();
    (pins, !project.incomplete)
}

/// The target an install of a locked package would have.
pub(crate) fn locked_target(entry: &LockEntry, url: &str) -> PackageIntentTarget {
    let tag = entry
        .reference
        .as_deref()
        .and_then(|value| value.strip_prefix("refs/tags/"));
    let revision = tag
        .map(|tag| ("tag", tag))
        .or(entry.commit.as_deref().map(|commit| ("rev", commit)));
    let mut target = add_target(
        url,
        Some(&entry.name),
        entry.path.as_deref(),
        revision,
        None,
        None,
    );
    if let Some(hash) = &entry.hash {
        target.raw_spec.push_str(&format!(" --hash {hash}"));
    }
    target
}

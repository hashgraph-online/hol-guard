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
            "--name" => name = Some(value()?),
            "--path" => path = Some(value()?),
            "--tag" | "--branch" | "--rev" => {
                revision = Some((flag.trim_start_matches('-'), value()?))
            }
            "--color"
            | "--format"
            | "--self-profile-trace"
            | "--hash"
            | "--caps"
            | "--allow-callback"
            | "--db"
            | "--store-branch" => {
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
    let files = Project::find(cwd, workspace);
    let targets = match (*verb, specs.first()) {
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
        _ => files.dependencies(),
    };
    // Blood's lock format is a project input, not an npm or Cargo lock.
    // Keep it in the manifest fingerprint and evaluate its entries directly.
    let mut targets = targets;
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
        target.raw_spec = format!("{clean} --{selector} {value}");
    }
    if let Some(folder) = path {
        target.raw_spec.push_str(" --path ");
        target.raw_spec.push_str(folder);
    }
    if target.package_name.is_none()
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
    paths: Vec<String>,
    package_dir: Option<PathBuf>,
    lock: Option<PathBuf>,
}

impl Project {
    fn find(cwd: Option<&Path>, workspace: Option<&Path>) -> Self {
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
                    "package.blood" => result.package_dir = Some(parent.to_owned()),
                    "workspace.blood" => found_workspace = true,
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

    fn dependencies(&self) -> Vec<PackageIntentTarget> {
        static NAME: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r#"\bLockedDep\s*\{\s*name\s*:\s*"([A-Za-z0-9_.-]+)""#).unwrap()
        });
        let Some(text) = self
            .lock
            .as_deref()
            .and_then(|p| read_bounded(p, 4 * 1024 * 1024))
        else {
            return Vec::new();
        };
        NAME.captures_iter(&text)
            .map(|caps| version_target("blood", &caps[1], None))
            .collect()
    }
}

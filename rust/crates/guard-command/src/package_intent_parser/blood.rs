use super::*;

// Global options can precede pkg. Consume their arguments before identifying
// the verb so a trace filename or a program argument cannot become a command.
pub(super) fn parse(tokens: &[String], workspace: Option<&Path>) -> Option<PackageIntent> {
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
            "--help" | "-h" | "--version" | "-V" => return None,
            "--name" => name = Some(value()?),
            "--path" => path = Some(value()?),
            "--tag" | "--branch" | "--rev" => revision = Some(value()?),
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
    let kind = match *verb {
        "add" => "install",
        "remove" | "update" => "sync",
        _ => return None,
    };
    let targets = specs
        .iter()
        .map(|&spec| {
            let (source, pinned) = if spec.starts_with("github:") {
                spec.split_once('@')
                    .map_or((spec, None), |(repo, tag)| (repo, Some(tag)))
            } else {
                (spec, None)
            };
            let external =
                source.contains('/') || source.contains('\\') || source.starts_with("github:");
            let mut target = version_target("blood", spec, external.then_some(source));
            let leaf = path
                .unwrap_or(source)
                .trim_end_matches(['/', '\\'])
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or_default()
                .trim_end_matches(".git");
            target.package_name = Some(name.unwrap_or(leaf))
                .filter(|s| {
                    !s.is_empty()
                        && s.chars()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
                })
                .map(str::to_owned);
            target.requested_specifier = revision.or(pinned).map(str::to_owned);
            target
        })
        .collect();
    Some(build_intent(
        "blood",
        kind,
        tokens,
        targets,
        workspace,
        &["package.blood".into(), "workspace.blood".into()],
        &["package.lock".into()],
        &[],
        &[format!("blood pkg {verb}")],
    ))
}

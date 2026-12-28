//! Observe Thorn arguments only. Recipe files and registry scripts are never evaluated.
#[derive(Debug, PartialEq)]
pub(crate) enum Recipe<'a> {
    Registry(&'a str, Option<&'a str>),
    Local(&'a str),
    Github(&'a str, Option<&'a str>),
}

pub(crate) struct Invocation<'a> {
    pub verb: &'a str,
    pub sources: Vec<Recipe<'a>>,
    pub child: &'a [String],
}

pub(crate) fn parse(args: &[String]) -> Option<Invocation<'_>> {
    let mut words = args.iter().map(String::as_str);
    let verb = words.find(|w| !matches!(*w, "--json" | "--quiet" | "-q"))?;
    match verb {
        "registry" if words.next()? == "update" => (),
        "run" | "install" | "build" | "shell" | "lock" | "update" | "sync" | "restore" => (),
        _ => return None,
    }
    let mut sources = Vec::new();
    let mut child = &args[args.len()..];
    let separator = args.iter().position(|s| s == "--");
    while let Some(word) = words.next() {
        match word {
            "--" => {
                if verb == "run" {
                    child = &args[separator? + 1..];
                }
                break;
            }
            "--help" | "-h" if sources.is_empty() => return None,
            "--platform" | "--only" | "--jobs" | "-j" => {
                words.next()?;
                continue;
            }
            _ if word.starts_with('-') => continue,
            _ if verb == "restore" => break,
            _ => (),
        }
        let (name, version) = word
            .split_once('@')
            .map_or((word, None), |(n, v)| (n, Some(v)));
        sources.push(if name.starts_with("github.com/") {
            Recipe::Github(name, version)
        } else if word.contains('/') || word.ends_with(".js") {
            Recipe::Local(word)
        } else {
            Recipe::Registry(name, version)
        });
        if verb == "run" && separator.is_none() {
            break;
        }
    }
    Some(Invocation {
        verb,
        sources,
        child,
    })
}

impl Invocation<'_> {
    pub(crate) fn review(&self, overridden: bool) -> Option<&'static str> {
        if self.verb == "restore" {
            return Some("Thorn will restore a cache. Its contents can replace builds, including the compiler. Check who supplied the cache.");
        }
        if overridden {
            return Some("Thorn selects a custom recipe registry through THORN_REGISTRY or THORN_REGISTRY_URL. Check its source.");
        }
        if self.sources.iter().any(|source| {
            matches!(source, Recipe::Github(_, rev)
            if !rev.is_some_and(|s| s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())))
        }) {
            return Some(
                "Thorn uses a GitHub recipe without a pinned commit. A branch or tag can change.",
            );
        }
        if self
            .sources
            .iter()
            .any(|source| matches!(source, Recipe::Local(_)))
        {
            return Some("Thorn uses a local recipe. Review the file and its imports.");
        }
        None
    }
}

pub(super) fn compound(
    raw: &str,
    cwd: Option<&std::path::Path>,
    home: Option<&std::path::Path>,
) -> Option<(String, Vec<String>)> {
    if !raw.contains("thorn") || !raw.contains([';', '&', '|', '\n']) {
        return None;
    }
    let commands = crate::data_flow::extract_command_segments(raw);
    if !(2..=64).contains(&commands.len()) {
        return None;
    }
    let mut rest = raw;
    let mut result = String::new();
    let mut wrappers = Vec::new();
    for cmd in commands {
        let (before, after) = rest.split_once(&cmd)?;
        if !before
            .chars()
            .all(|c| c.is_whitespace() || matches!(c, ';' | '&' | '|'))
        {
            return None;
        }
        result.push_str(before);
        let (text, chain) = super::normalize_command_text(&cmd, 0, cwd, home, true);
        if chain.iter().any(|w| w == "thorn") {
            result.push_str(&text?);
            wrappers.extend(chain);
        } else {
            result.push_str(&cmd);
        }
        rest = after;
    }
    result.push_str(rest);
    (!wrappers.is_empty()).then_some((result, wrappers))
}

pub(crate) fn review_command(
    raw: &str,
    cwd: Option<&std::path::Path>,
    home: Option<&std::path::Path>,
) -> Option<&'static str> {
    review_inner(raw, cwd, home, [false; 2], 0)
}

pub(crate) fn review_child(args: &[String], cwd: Option<&std::path::Path>) -> Option<&'static str> {
    review_command(&super::join_shell_tokens(args), cwd, None)
}

fn review_inner(
    raw: &str,
    cwd: Option<&std::path::Path>,
    home: Option<&std::path::Path>,
    mut registry: [bool; 2],
    depth: usize,
) -> Option<&'static str> {
    if !raw.contains("thorn") {
        return None;
    }
    if depth >= 4 {
        return Some("Thorn recipe nesting could not be resolved. Review the full command.");
    }
    let outer = crate::command_model::parse_shell_command(
        raw,
        cwd,
        home,
        "posix",
        "shell_string",
        "direct",
        false,
    );

    let mut segments = outer.segments;
    for (index, embedded) in outer
        .embedded_commands
        .iter()
        .filter(|cmd| cmd.text.contains("thorn"))
        .enumerate()
    {
        if index >= 32 {
            return Some("Thorn appears in too many embedded commands to check each recipe. Review the full command.");
        }
        segments.extend(
            crate::command_model::parse_shell_command(
                &embedded.text,
                cwd,
                home,
                "posix",
                "shell_string",
                "direct",
                false,
            )
            .segments,
        );
    }
    for segment in segments {
        let mut active = registry;
        let persist = matches!(
            segment.tokens.first().map(String::as_str),
            Some("export" | "unset")
        ) || segment.executable.is_none()
            || (matches!(
                segment.tokens.first().map(String::as_str),
                Some("declare" | "typeset" | "local")
            ) && segment
                .tokens
                .iter()
                .skip(1)
                .take_while(|t| t.starts_with('-'))
                .any(|t| t.contains('x')));
        for (i, word) in segment.tokens.iter().enumerate() {
            if i > 0
                && matches!(
                    segment.tokens[i - 1].as_str(),
                    "-C" | "--chdir" | "-S" | "--split-string" | "-a" | "--argv0"
                )
            {
                continue;
            }
            if !word.contains('=')
                && !word.starts_with('-')
                && word.rsplit('/').next() == Some("thorn")
            {
                break;
            }
            if word == "-i" || word == "--ignore-environment" {
                active = [false; 2];
            }
            for (j, key) in ["THORN_REGISTRY", "THORN_REGISTRY_URL"].iter().enumerate() {
                if let Some((name, value)) = word.split_once('=') {
                    if name == *key {
                        active[j] = !value.is_empty();
                    }
                    if name == "--unset" && value == *key {
                        active[j] = false;
                    }
                } else if word == key
                    && (segment.tokens.first().is_some_and(|s| s == "unset")
                        || i > 0 && segment.tokens[i - 1] == "-u")
                {
                    active[j] = false;
                }
            }
        }
        if persist {
            registry = active;
        }
        if !segment.text.contains("thorn") {
            continue;
        }
        let (text, _) = super::normalize_command_text(&segment.text, 0, cwd, home, false);
        if let Some(payload) = text.as_deref().filter(|s| *s != segment.text) {
            if let Some(reason) = review_inner(payload, cwd, home, active, depth + 1) {
                return Some(reason);
            }
            continue;
        }
        let inner = crate::command_model::parse_shell_command(
            text.as_deref().unwrap_or(&segment.text),
            cwd,
            home,
            "posix",
            "shell_string",
            "direct",
            false,
        );
        for cmd in inner.segments {
            if cmd.executable.as_deref().and_then(|s| s.rsplit('/').next()) != Some("thorn") {
                continue;
            }
            let Some(call) = parse(&cmd.arguments) else {
                continue;
            };
            if let Some(reason) = call.review(active.contains(&true)) {
                return Some(reason);
            }
            if call.child.iter().any(|arg| arg.contains("thorn")) {
                let child = super::join_shell_tokens(call.child);
                if let Some(reason) = review_inner(&child, cwd, home, active, depth + 1) {
                    return Some(reason);
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thorn_sources_and_cache_review() {
        for verb in ["run", "install", "build", "shell", "sync", "lock", "update"] {
            let args = [verb.to_owned(), "node@22".to_owned()];
            let cmd = parse(&args).unwrap();
            assert_eq!(cmd.sources, [Recipe::Registry("node", Some("22"))]);
            assert!(cmd.review(false).is_none());
            assert!(cmd.review(true).unwrap().contains("custom"));
        }
        for (line, expected) in [
            ("registry update", "custom"),
            ("restore ./cache digest", "compiler"),
            ("install github.com/example/widget@main", "branch"),
            ("lock ./recipe.js", "local"),
        ] {
            let args: Vec<_> = line.split_whitespace().map(str::to_owned).collect();
            let cmd = parse(&args).unwrap();
            assert!(cmd
                .review(line.starts_with("registry"))
                .unwrap()
                .contains(expected));
        }
    }
}

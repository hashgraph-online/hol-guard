//! Read already exported command descriptions. Never execute a command.
use crate::extension_discovery::exact::{at, bool_value, digest, object, strings, Record};
use crate::extension_discovery::{grammar, option, Evidence, Operation};
use guard_runtime_pyjson::{escaped_code_points, PyVal as Value};
use std::collections::BTreeSet;

#[path = "cli_diagnostics.rs"]
mod diagnostics;
pub use diagnostics::AdapterError;

type R<T> = Result<T, AdapterError>;
type Grammar = (Vec<String>, Vec<String>);
pub type Export = (Vec<Operation>, Vec<String>);
static EMPTY: Value = Value::List(Vec::new());

fn record(value: &Value) -> R<Record<'_>> {
    Record::from_value(value).map_err(|_| AdapterError::ExpectedObject)
}

fn array(value: &Value, maximum: usize) -> R<&[Value]> {
    value
        .as_list()
        .filter(|a| a.len() <= maximum)
        .ok_or(AdapterError::ExpectedArray)
}

fn bounded_text(value: &Value, maximum: usize) -> R<&str> {
    let s = value.as_str().ok_or(AdapterError::InvalidText)?;
    if s.is_empty()
        || escaped_code_points(s).count() > maximum
        || escaped_code_points(s).any(|code| (0xd800..=0xdfff).contains(&code))
        || s != s.trim()
        || s.chars().any(|c| {
            c < ' '
                || ('\u{007f}'..='\u{009f}').contains(&c)
                || matches!(
                    c,
                    '\u{2028}' | '\u{2029}' | '\u{202d}' | '\u{202e}' | '\u{2066}'..='\u{2069}'
                )
        })
    {
        return Err(AdapterError::InvalidText);
    }
    Ok(s)
}

fn token<'a>(value: &'a Value, maximum: usize, punctuation: &[u8]) -> R<&'a str> {
    let s = bounded_text(value, maximum)?;
    grammar(s, maximum, punctuation)
        .then_some(s)
        .ok_or(AdapterError::InvalidIdentifier)
}

fn option_token(value: &Value) -> R<&str> {
    let s = bounded_text(value, 64)?;
    option(s)
        .then_some(s)
        .ok_or(AdapterError::InvalidIdentifier)
}

pub(crate) fn name_hints(path: &[String]) -> Vec<String> {
    let words: BTreeSet<_> = path
        .iter()
        .flat_map(|s| s.split(['_', '.', ':', '+', '-']))
        .map(str::to_ascii_lowercase)
        .collect();
    let mut hints = Vec::new();
    if [
        "read", "get", "show", "status", "list", "inspect", "describe",
    ]
    .iter()
    .any(|name| words.contains(*name))
    {
        hints.push("read-name".into());
    }
    if [
        "delete", "remove", "rm", "destroy", "drop", "prune", "reset", "truncate", "purge",
    ]
    .iter()
    .any(|name| words.contains(*name))
    {
        hints.push("destructive-name".into());
    }
    hints
}

fn option_names(value: &Value) -> R<Vec<String>> {
    let names = array(value, 128)?
        .iter()
        .map(|v| option_token(v).map(str::to_owned))
        .collect::<R<Vec<_>>>()?;
    if names.iter().collect::<BTreeSet<_>>().len() != names.len() {
        return Err(AdapterError::DuplicateToken);
    }
    Ok(names)
}

fn merge(inherited: &Grammar, local: Grammar) -> R<Grammar> {
    let flags: BTreeSet<_> = inherited.0.iter().cloned().chain(local.0).collect();
    let options: BTreeSet<_> = inherited.1.iter().cloned().chain(local.1).collect();
    if flags.len() + options.len() > 128 || !flags.is_disjoint(&options) {
        return Err(AdapterError::AmbiguousOptionGrammar);
    }
    Ok((flags.into_iter().collect(), options.into_iter().collect()))
}

fn explicit_grammar(row: &Record<'_>, parent: &Grammar) -> R<Grammar> {
    merge(
        parent,
        (
            option_names(row.get("flags").unwrap_or(&EMPTY))?,
            option_names(row.get("optionsWithValues").unwrap_or(&EMPTY))?,
        ),
    )
}

fn row(path: Vec<String>, (flags, options): Grammar, evidence: Value) -> R<Operation> {
    if path.len() > 8 || flags.len() + options.len() > 128 {
        return Err(AdapterError::OperationSize);
    }
    for name in flags.iter().chain(&options) {
        option_token(&Value::Str(name.clone()))?;
    }
    Ok(Operation {
        hints: name_hints(&path),
        path,
        name: String::new(),
        flags,
        options,
        evidence: Evidence::ExactSha256(
            digest(&evidence).map_err(|_| AdapterError::EvidenceEncoding)?,
        ),
    })
}

pub fn cli(value: &Value) -> R<Export> {
    let document = record(value)?;
    if document.get("schemaVersion").and_then(Value::as_str) != Some("guard.cli-surface.v1")
        || document.keys().any(|k| {
            !matches!(
                k.as_str(),
                "schemaVersion" | "commands" | "flags" | "optionsWithValues"
            )
        })
    {
        return Err(AdapterError::CliDocument);
    }
    let inherited = explicit_grammar(&document, &Grammar::default())?;
    let mut operations = Vec::new();
    for item in array(at(value, "commands"), 256)? {
        let command = record(item)?;
        if command.keys().any(|k| {
            !matches!(
                k.as_str(),
                "path" | "flags" | "optionsWithValues" | "description"
            )
        }) {
            return Err(AdapterError::CliUnsupportedField);
        }
        if command
            .get("description")
            .is_some_and(|d| d.as_str().is_none())
        {
            return Err(AdapterError::CliDescriptionType);
        }
        let path = array(at(item, "path"), 8)?
            .iter()
            .map(|p| token(p, 64, b"_.:+-").map(str::to_owned))
            .collect::<R<Vec<_>>>()?;
        let current = explicit_grammar(&command, &inherited)?;
        operations.push(row(
            path,
            current,
            object([
                ("row", item.clone()),
                (
                    "globalGrammar",
                    Value::List(vec![strings(&inherited.0), strings(&inherited.1)]),
                ),
            ]),
        )?);
    }
    Ok((operations, vec![]))
}

fn click_options(value: &Value) -> R<Grammar> {
    let mut local = Grammar::default();
    for entry in array(value, 128)? {
        let data = record(entry)?;
        match at(entry, "param_type_name").as_str() {
            Some("argument") => continue,
            Some("option") => (),
            _ => return Err(AdapterError::ClickParameterShape),
        }
        let mut names = option_names(data.get("opts").unwrap_or(&EMPTY))?;
        names.extend(option_names(data.get("secondary_opts").unwrap_or(&EMPTY))?);
        let boolean = |k| {
            data.get(k).map_or(Ok(false), |v| {
                bool_value(v).ok_or(AdapterError::ClickFlagType)
            })
        };
        if boolean("is_flag")? | boolean("count")? {
            local.0.extend(names);
        } else {
            if data
                .get("nargs")
                .is_some_and(|n| !matches!(n, Value::Int(v) if v == "1"))
            {
                return Err(AdapterError::ClickArity);
            }
            local.1.extend(names);
        }
    }
    merge(&Grammar::default(), local)
}

fn click_visit(
    value: &Value,
    data: Record<'_>,
    path: Vec<String>,
    parent: &Grammar,
    out: &mut Vec<Operation>,
) -> R<()> {
    if path.len() > 8 || out.len() >= 256 {
        return Err(AdapterError::ClickDepthOrOperations);
    }
    let local = click_options(data.get("params").ok_or(AdapterError::ClickMissingParams)?)?;
    let grammar = merge(parent, local)?;
    out.push(row(
        path.clone(),
        grammar.clone(),
        object([
            ("command", value.clone()),
            ("inheritedFlags", strings(&parent.0)),
            ("inheritedOptions", strings(&parent.1)),
        ]),
    )?);
    if let Some(children) = data.get("commands") {
        let children = record(children)?;
        if children.len() > 256 {
            return Err(AdapterError::ClickChildrenLimit);
        }
        let mut keys: Vec<_> = children.keys().collect();
        keys.sort();
        for name in keys {
            let child_data = record(&children[name])?;
            let mut child = path.clone();
            child.push(token(&Value::Str(name.clone()), 64, b"_.+-")?.to_owned());
            click_visit(&children[name], child_data, child, &grammar, out)?;
        }
    }
    Ok(())
}

pub fn click(value: &Value) -> R<Export> {
    let data = record(value)?;
    let command = data.get("command").unwrap_or(value);
    let root = record(command)?;
    let mut operations = Vec::new();
    click_visit(
        command,
        root,
        Vec::new(),
        &Grammar::default(),
        &mut operations,
    )?;
    Ok((
        operations,
        vec!["click-runtime-plugins-not-inspected".into()],
    ))
}

fn oclif_path(value: &Value, space: bool) -> R<Vec<String>> {
    let id = value.as_str().ok_or(AdapterError::OclifCommandType)?;
    if matches!(id, "" | ".") {
        return Ok(vec![]);
    }
    let id = token(value, 128, b"_.:+-")?;
    let pieces: Vec<_> = id.split(':').collect();
    if pieces.iter().any(|x| x.is_empty()) {
        return Err(AdapterError::OclifEmptyTopic);
    }
    if space {
        pieces
            .into_iter()
            .map(|p| token(&Value::Str(p.into()), 64, b"_.+-").map(str::to_owned))
            .collect()
    } else {
        Ok(vec![token(value, 64, b"_.:+-")?.into()])
    }
}

fn flag_names(name: &str, row: &Record<'_>) -> R<Vec<String>> {
    let value = Value::Str(name.into());
    let name = token(&value, 64, b"_.+-")?;
    let mut names = vec![format!("--{name}")];
    if let Some(c) = row.get("char").filter(|x| !matches!(x, Value::Null)) {
        names.push(format!("-{}", token(c, 1, b"_.+-")?));
    }
    for x in array(row.get("aliases").unwrap_or(&EMPTY), 128)? {
        let alias = token(x, 64, b"_.+-")?;
        let prefix = if alias.len() == 1 { "-" } else { "--" };
        names.push(format!("{prefix}{alias}"));
    }
    for x in array(row.get("charAliases").unwrap_or(&EMPTY), 128)? {
        names.push(format!("-{}", token(x, 1, b"_.+-")?));
    }
    let allow_no = row.get("allowNo").map_or(Ok(false), |v| {
        bool_value(v).ok_or(AdapterError::OclifFlagReversibleType)
    })?;
    if allow_no {
        if row.get("type").and_then(Value::as_str) != Some("boolean") {
            return Err(AdapterError::OclifNoPrefixRequiresBoolean);
        }
        names.push(format!("--no-{name}"));
    }
    for x in &names {
        option_token(&Value::Str(x.clone()))?;
    }
    Ok(names)
}

fn oclif_flags(value: Option<&Value>) -> R<Grammar> {
    let mut local = Grammar::default();
    if let Some(value) = value {
        let flags = record(value)?;
        if flags.len() > 128 {
            return Err(AdapterError::OclifFlagsLimit);
        }
        let mut keys: Vec<_> = flags.keys().collect();
        keys.sort();
        for key in keys {
            let attributes = record(&flags[key])?;
            let names = flag_names(key, &attributes)?;
            match at(&flags[key], "type").as_str() {
                Some("boolean") => local.0.extend(names),
                Some("option") => {
                    if bool_value(at(&flags[key], "multiple")) == Some(true)
                        && bool_value(at(&flags[key], "multipleNonGreedy")) != Some(true)
                    {
                        return Err(AdapterError::OclifArity);
                    }
                    local.1.extend(names);
                }
                _ => return Err(AdapterError::OclifFlagArityType),
            }
        }
    }
    merge(&Grammar::default(), local)
}

pub fn oclif(value: &Value, separator: &str) -> R<Export> {
    let space = match separator {
        "colon" => false,
        "space" => true,
        _ => return Err(AdapterError::OclifSeparator),
    };
    let commands = record(record(value)?.get("commands").unwrap_or(&Value::Null))?;
    if commands.len() > 256 {
        return Err(AdapterError::OclifManifestLimit);
    }
    let mut keys: Vec<_> = commands.keys().collect();
    keys.sort();
    let mut result = Vec::new();
    for key in keys {
        let command = record(&commands[key])?;
        let flags = oclif_flags(command.get("flags"))?;
        let mut paths = vec![oclif_path(&Value::Str(key.clone()), space)?];
        for alias in array(command.get("aliases").unwrap_or(&EMPTY), 256)? {
            paths.push(oclif_path(alias, space)?);
        }
        for path in paths {
            if result.len() >= 256 {
                return Err(AdapterError::OclifAliasLimit);
            }
            let evidence = object([
                ("command", commands[key].clone()),
                ("path", strings(&path)),
                ("topicSeparator", Value::Str(separator.into())),
            ]);
            result.push(row(path, flags.clone(), evidence)?);
        }
    }
    Ok((
        result,
        vec!["manifest-runtime-plugins-not-inspected".into()],
    ))
}

pub fn help(raw: &str) -> R<Export> {
    use regex::Regex;
    use std::sync::LazyLock;

    static SGR: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\x1b\[[0-9;]*m").unwrap());
    static ROW: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^\s{2,}([A-Za-z0-9][A-Za-z0-9_.+-]{0,63})(?:\s{2,}|\s*$)").unwrap()
    });
    static GAP: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\s{2,}").unwrap());
    static OPTION: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"--?[A-Za-z0-9][A-Za-z0-9_-]*").unwrap());

    let cleaned = SGR.replace_all(raw, "");
    if cleaned.chars().any(|c| {
        (c < ' ' && !matches!(c, '\n' | '\r' | '\t')) || ('\u{007f}'..='\u{009f}').contains(&c)
    }) {
        return Err(AdapterError::HelpControl);
    }
    let normalized = cleaned
        .replace("\r\n", "\n")
        .replace(['\r', '\u{2028}', '\u{2029}'], "\n");
    let lines: Vec<_> = normalized.split_terminator('\n').take(10_001).collect();
    if lines.len() > 10_000 {
        return Err(AdapterError::HelpLineLimit);
    }

    // Collect recognized headings before scanning option columns, preserving
    // the Python adapter's limit/error order. The content is never executed.
    let mut paths = vec![vec![]];
    let mut active = false;
    for line in &lines {
        if matches!(
            line.trim().to_lowercase().as_str(),
            "commands:" | "available commands:" | "subcommands:"
        ) {
            active = true;
            continue;
        }
        if line.chars().next().is_some_and(|c| !c.is_whitespace()) {
            active = false;
        }
        if active {
            if let Some(group) = ROW.captures(line).and_then(|r| r.get(1)) {
                if paths.len() >= 256 {
                    return Err(AdapterError::HelpInventoryLimit);
                }
                paths.push(vec![group.as_str().to_owned()]);
            }
        }
    }

    let mut flags = Vec::new();
    let mut args = Vec::new();
    for line in &lines {
        let line = line.trim();
        if !line.starts_with('-') {
            continue;
        }
        let col = GAP.splitn(line, 2).next().unwrap_or("");
        let mut names = OPTION
            .find_iter(col)
            .filter(|m| {
                m.start() == 0 || {
                    let b = col.as_bytes()[m.start() - 1];
                    !b.is_ascii_alphanumeric() && !matches!(b, b'-' | b'_')
                }
            })
            .peekable();
        if names.peek().is_none() {
            continue;
        }
        let matches: Vec<_> = names.collect();
        let last = matches.last().expect("nonempty matches");
        let suffix = col[last.end()..].trim_matches([' ', ',']);
        let into = if !suffix.is_empty() && !suffix.starts_with("[no-") {
            &mut args
        } else {
            &mut flags
        };
        into.extend(matches.into_iter().map(|m| m.as_str().to_owned()));
    }
    let contract = merge(&Grammar::default(), (flags, args))?;
    let mut limitations = vec!["help-inventory-partial".into()];
    if paths.len() == 1 {
        limitations.push("unrecognized-help-grammar".into());
    }
    let operations = paths
        .into_iter()
        .map(|path| {
            let evidence = object([
                ("path", strings(&path)),
                ("flags", strings(&contract.0)),
                ("optionsWithValues", strings(&contract.1)),
            ]);
            row(path, contract.clone(), evidence)
        })
        .collect::<R<_>>()?;
    Ok((operations, limitations))
}

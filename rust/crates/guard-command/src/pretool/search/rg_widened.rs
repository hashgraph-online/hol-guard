//! A names-only `rg --files` listing whose walk is widened to hidden or
//! ignored entries, by `--hidden`, `--no-ignore`, `-u` or an inclusion glob
//! such as `-g '*'` that outranks rg's hidden filter.
//!
//! `--files` prints names and opens no file, so a widened listing shows what
//! `find ROOT` or `fd --hidden ROOT` shows: every name below its roots. Those
//! listings are proven when each root clears the `find` listing screen, and a
//! widened `rg --files` gets the same screen. Everything else about the
//! command (its other options, the config file, each root's own proof) still
//! has to pass the ordinary `rg` proof, read with the widening words left out.
//! Only a glob that selects every name is left out; any other glob is still
//! proven by what it selects, so `-g 'README*'` that reaches a credential
//! directory keeps its review. Roots stay below the working directory.
use super::{fd, options, ReadContext};

/// Long options that only widen which names a walk visits.
const WIDENING_LONG: &[&str] = &[
    "--hidden",
    "--unrestricted",
    "--no-ignore",
    "--no-ignore-vcs",
    "--no-ignore-global",
    "--no-ignore-parent",
    "--no-ignore-dot",
    "--no-ignore-exclude",
    "--no-ignore-files",
];

/// Short spellings of the same: `-u` stacks up to `-uuu` (the third adds
/// `--binary`, which a names-only listing never reads), `-.` is `--hidden`.
const WIDENING_SHORT: &[&str] = &["-u", "-uu", "-uuu", "-."];

/// Inclusion globs that select every name, so they add to a listing only
/// the hidden and ignored names they re-include. Any other glob keeps the
/// proof of what it selects.
const SELECT_ALL: &[&str] = &["*", "**", "**/*"];

/// The arguments with every widening word and select-all glob removed, the roots the
/// listing walks, and whether anything was removed and `--files` was given.
struct Narrowed<'a> {
    kept: Vec<String>,
    roots: Vec<&'a str>,
    widened: bool,
    files: bool,
}

fn narrowed(arguments: &[String]) -> Option<Narrowed<'_>> {
    let mut kept = Vec::new();
    let mut roots = Vec::new();
    let mut widened = false;
    let mut files = false;
    let mut options_enabled = true;
    let mut iter = arguments.iter();
    while let Some(argument) = iter.next() {
        if !options_enabled || argument == "-" || !argument.starts_with('-') {
            roots.push(argument.as_str());
            kept.push(argument.clone());
            continue;
        }
        if argument == "--" {
            options_enabled = false;
            kept.push(argument.clone());
            continue;
        }
        if let Some(long) = argument.strip_prefix("--") {
            let (name, attached) = match long.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (long, None),
            };
            if name == "glob" {
                let value = match attached {
                    Some(value) => value,
                    None => iter.next()?.as_str(),
                };
                if SELECT_ALL.contains(&value) {
                    widened = true;
                } else {
                    kept.push(argument.clone());
                    if attached.is_none() {
                        kept.push(value.to_owned());
                    }
                }
                continue;
            }
            if attached.is_none() && WIDENING_LONG.contains(&argument.as_str()) {
                widened = true;
                continue;
            }
            files |= argument == "--files";
            kept.push(argument.clone());
            if attached.is_none() && options::rg_value_role(argument).is_some() {
                kept.push(iter.next()?.clone());
            }
            continue;
        }
        if WIDENING_SHORT.contains(&argument.as_str()) {
            widened = true;
            continue;
        }
        if argument == "-g" {
            let value = iter.next()?;
            if SELECT_ALL.contains(&value.as_str()) {
                widened = true;
            } else {
                kept.push(argument.clone());
                kept.push(value.clone());
            }
            continue;
        }
        if argument
            .strip_prefix("-g")
            .is_some_and(|value| SELECT_ALL.contains(&value))
        {
            widened = true;
            continue;
        }
        kept.push(argument.clone());
        // A cluster whose last option takes a value consumes the next word.
        let cluster = &argument[1..];
        if let Some((offset, option)) = cluster
            .char_indices()
            .find(|(_, option)| super::rg::RG_SHORT_VALUE_OPTIONS.contains(option))
        {
            if cluster[offset + option.len_utf8()..].is_empty() {
                kept.push(iter.next()?.clone());
            }
        }
    }
    Some(Narrowed {
        kept,
        roots,
        widened,
        files,
    })
}

/// Whether `arguments` are a widened names-only listing every root of which
/// the `find` listing screen admits, and which the ordinary `rg` proof admits
/// once the widening words are left out. `proven` runs that ordinary proof.
pub(super) fn widened_names_listing(
    arguments: &[String],
    context: ReadContext<'_>,
    proven: impl Fn(&[String]) -> bool,
) -> bool {
    let Some(narrowed) = narrowed(arguments) else {
        return false;
    };
    if !narrowed.widened || !narrowed.files {
        return false;
    }
    let walked: &[&str] = if narrowed.roots.is_empty() {
        &["."]
    } else {
        &narrowed.roots
    };
    walked
        .iter()
        .all(|root| inside_cwd(root) && fd::widened_root(root, context))
        && proven(&narrowed.kept)
}

/// A root spelled below the working directory: relative, never climbing,
/// never a `~` or variable spelling the shell would rewrite first. A listing
/// that climbs owes what the directory spelled whole owes, which this proof
/// does not answer.
fn inside_cwd(root: &str) -> bool {
    !root.starts_with(['/', '~', '-'])
        && !root.contains(['$', '`', '\\', '*', '?', '[', '{'])
        && root.split('/').all(|part| part != "..")
}

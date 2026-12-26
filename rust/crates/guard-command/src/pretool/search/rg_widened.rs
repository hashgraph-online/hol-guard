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
use super::{fd, ReadContext};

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

/// Long options a widened listing may carry besides the widening words.
/// ripgrep runs the last mode option it reads, so `--files` followed by
/// `--json`, `--count` or `-l` searches contents; only options that leave a
/// names-only listing are accepted here. Each name maps to whether it takes
/// a value.
const LISTING_LONG: &[(&str, bool)] = &[
    ("files", false),
    ("glob", true),
    ("max-depth", true),
    ("type", true),
    ("type-not", true),
    ("sort", true),
    ("sortr", true),
    ("null", false),
];

/// Short options a widened listing may carry: `-g GLOB`, `-t TYPE`,
/// `-T TYPE`, `-d DEPTH` (value attached or next) and `-0`.
const LISTING_SHORT_VALUE: &[char] = &['g', 't', 'T', 'd'];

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
            if attached.is_none() && WIDENING_LONG.contains(&argument.as_str()) {
                widened = true;
                continue;
            }
            let takes_value = LISTING_LONG
                .iter()
                .find(|(listing, _)| *listing == name)
                .map(|(_, takes_value)| *takes_value)?;
            if !takes_value && attached.is_some() {
                return None;
            }
            let value = match (takes_value, attached) {
                (false, _) => None,
                (true, Some(value)) => Some(value),
                (true, None) => Some(iter.next()?.as_str()),
            };
            if name == "glob" && value.is_some_and(|value| SELECT_ALL.contains(&value)) {
                widened = true;
                continue;
            }
            files |= name == "files";
            kept.push(argument.clone());
            if attached.is_none() {
                if let Some(value) = value {
                    kept.push(value.to_owned());
                }
            }
            continue;
        }
        if WIDENING_SHORT.contains(&argument.as_str()) {
            widened = true;
            continue;
        }
        if argument == "-0" {
            kept.push(argument.clone());
            continue;
        }
        let mut short = argument[1..].chars();
        let option = short.next()?;
        if !LISTING_SHORT_VALUE.contains(&option) {
            return None;
        }
        let attached = short.as_str();
        let value = if attached.is_empty() {
            iter.next()?.as_str()
        } else {
            attached
        };
        if option == 'g' && SELECT_ALL.contains(&value) {
            widened = true;
            continue;
        }
        kept.push(argument.clone());
        if attached.is_empty() {
            kept.push(value.to_owned());
        }
    }
    Some(Narrowed {
        kept,
        roots,
        widened,
        files,
    })
}

/// Whether `arguments` give `--files` and only options that keep ripgrep
/// printing names. ripgrep runs the last mode option it reads, so a
/// `--json`, `--count` or `-l` anywhere in the list keeps the content walk.
pub(super) fn names_only_listing(arguments: &[String]) -> bool {
    narrowed(arguments).is_some_and(|narrowed| narrowed.files)
}

/// Whether a walk over `screened` may pass over what a names-only listing
/// never opens. The listing must stay names-only to the end of its options,
/// and `screened` must hold every inclusion: a link the walk would pass over
/// because none of `screened` selects it may still be selected by an
/// inclusion left out of them.
pub(super) fn screens_every_glob(arguments: &[String], screened: &[&str]) -> bool {
    names_only_listing(arguments)
        && super::rg::inclusion_globs(arguments)
            .iter()
            .all(|glob| screened.contains(glob))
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

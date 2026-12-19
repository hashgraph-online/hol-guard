//! Listing a tar archive, `tar -t`, or printing named members, `tar -xO`.
//!
//! `-t` prints member names and extracts nothing, and `-x` with `-O`
//! (`--to-stdout`) writes each member it extracts to standard output instead
//! of a file. Both GNU tar and bsdtar refuse a command that names a second
//! mode beside either. An extraction names its members, each a plain name
//! that names no credential file, so that it prints only what the command
//! shows. What is left
//! to prove is that no other option starts a program or names a further file,
//! so the options are a fixed list. `-I`, `--use-compress-program`,
//! `--to-command`, `--checkpoint-action`, `-F`, `-T`, `-X`, `-C` and
//! `--rsh-command` are deliberately absent.
//!
//! The session can add options the command does not show. GNU tar reads
//! `TAR_OPTIONS`, both read `TAPE` for an archive the command leaves out, and
//! the decompressors tar starts read variables of their own. A listing is
//! proven only when neither the session nor the command sets one of them.
//!
//! The archive goes through the same bounded, sensitive-path-aware read proof
//! `cat` uses. GNU tar reads `name:rest` as an archive on another machine, so
//! a name with a colon before its first slash is refused. With no archive
//! named, or with `-`, tar reads standard input, which is proven only behind
//! a pipe.

use super::super::{safe_reads, PathContext};

/// Variables that add options to tar or to the decompressor it starts, or
/// that name the archive a command leaves out.
pub(crate) const STEERING_VARIABLES: [&str; 8] = [
    "TAR_OPTIONS",
    "TAR_READER_OPTIONS",
    "TAPE",
    "GZIP",
    "BZIP",
    "BZIP2",
    "XZ_OPT",
    "XZ_DEFAULTS",
];

/// Names `tar` is installed under.
pub(crate) const NAMES: &[&str] = &["tar", "gtar", "bsdtar"];

/// Short options that choose the listing or the extraction to standard
/// output, its detail or the compression.
const LISTING_FLAGS: &str = "tvzjJZxO";

const LISTING_LONG: &[&str] = &[
    "list",
    "extract",
    "get",
    "to-stdout",
    "verbose",
    "gzip",
    "gunzip",
    "ungzip",
    "bzip2",
    "xz",
    "lzma",
    "zstd",
    "uncompress",
    "force-local",
    "numeric-owner",
    "full-time",
    "utc",
    "wildcards",
    "no-wildcards",
];

/// Characters with which the shell turns one word into several.
const WILDCARDS: [char; 3] = ['*', '?', '['];
const BRACES: [char; 2] = ['{', '}'];

const MAX_MEMBERS: usize = 16;

#[derive(Default)]
struct Listing<'a> {
    lists: bool,
    extracts: bool,
    to_stdout: bool,
    force_local: bool,
    /// The archive, and whether it is a word of its own, which is the only
    /// place a wildcard in it expands to plain file names.
    archive: Option<(&'a str, bool)>,
    members: Vec<&'a str>,
}

/// Whether every `tar` in `model` is spelled as a listing, which creates
/// neither a file nor a link. What it reads is proven apart from this.
pub(crate) fn only_lists(model: &crate::CanonicalCommandV1) -> bool {
    model.segments.iter().all(|segment| {
        !segment
            .executable
            .as_deref()
            .is_some_and(|name| NAMES.contains(&name))
            || parse(&segment.arguments).is_some_and(|listing| listing.prints())
    })
}

impl Listing<'_> {
    /// Whether tar only prints: it lists, or it extracts to standard output
    /// the members it names, none of them a pattern or a credential file.
    fn prints(&self) -> bool {
        (self.lists && !self.extracts)
            || (self.extracts
                && !self.lists
                && self.to_stdout
                && !self.members.is_empty()
                && self.members.iter().all(|member| {
                    !member.contains(WILDCARDS)
                        && !crate::pretool::sensitive_read_path_argument(member)
                }))
    }
}

pub(super) fn safe_tar_arguments(
    segment: &crate::CommandSegmentV1,
    context: PathContext<'_>,
) -> bool {
    if !context.psql_environment.tar_options_unset
        || segment
            .environment_names
            .iter()
            .any(|name| STEERING_VARIABLES.contains(&name.to_ascii_uppercase().as_str()))
        // A quoted `~` stays a folder of that name under the working directory.
        || !crate::pretool::directory_targets::home_targets_unquoted(segment)
    {
        return false;
    }
    let Some(listing) = parse(&segment.arguments) else {
        return false;
    };
    listing.prints()
        && listing.members.len() <= MAX_MEMBERS
        && listing.members.iter().all(|member| plain_member(member))
        && match listing.archive {
            None | Some(("-", _)) => segment.pipeline_index > 0,
            Some((archive, own_word)) => {
                archive_readable(archive, own_word, listing.force_local, context)
            }
        }
        && (!listing.extracts || members_are_files(&listing, context))
}

/// Whether the archive an extraction reads stores each named member only as
/// regular files of that name. tar also prints everything stored below a
/// member, which a name cannot rule out, so the archive's own headers are
/// read. An archive from standard input or a pattern cannot be read here.
fn members_are_files(listing: &Listing<'_>, context: PathContext<'_>) -> bool {
    let Some((archive, own_word)) = listing.archive else {
        return false;
    };
    if archive == "-" || archive.contains(WILDCARDS) {
        return false;
    }
    let path = match archive.strip_prefix('~') {
        Some(rest) if own_word && (rest.is_empty() || rest.starts_with('/')) => {
            match context.home_dir {
                Some(home) => std::path::Path::new(home).join(rest.trim_start_matches('/')),
                None => return false,
            }
        }
        Some(_) if own_word => return false,
        _ if std::path::Path::new(archive).is_absolute() => std::path::PathBuf::from(archive),
        _ => match context.cwd {
            Some(cwd) => std::path::Path::new(cwd).join(archive),
            None => return false,
        },
    };
    !listing.members.iter().any(|member| member.contains('\\'))
        && members::only_files(&path, &listing.members)
}

#[path = "tar_members.rs"]
mod members;

fn parse(arguments: &[String]) -> Option<Listing<'_>> {
    let mut listing = Listing::default();
    let mut words = arguments.iter().map(String::as_str).enumerate();
    let mut after_options = false;
    while let Some((index, word)) = words.next() {
        if !after_options && word == "--" {
            after_options = true;
            continue;
        }
        if let Some(long) = word.strip_prefix("--").filter(|_| !after_options) {
            let archive = match long.split_once('=') {
                Some(("file", archive)) => Some((archive, false)),
                None if long == "file" => Some((words.next()?.1, true)),
                Some(("exclude", pattern)) if !pattern.contains(BRACES) => None,
                Some(("strip-components", count))
                    if !count.is_empty() && count.bytes().all(|byte| byte.is_ascii_digit()) =>
                {
                    None
                }
                None if LISTING_LONG.contains(&long) => None,
                _ => return None,
            };
            listing.lists |= long == "list";
            listing.extracts |= matches!(long, "extract" | "get");
            listing.to_stdout |= long == "to-stdout";
            listing.force_local |= long == "force-local";
            set_archive(&mut listing, archive)?;
            continue;
        }
        let dashed = word.strip_prefix('-').filter(|_| !after_options);
        // Without a dash, the first word is a bundle whose `f` always takes
        // the next word: `tar tfz app.tgz`.
        let bundle = dashed.is_none() && index == 0;
        if dashed.is_none() && !bundle {
            listing.members.push(word);
            continue;
        }
        let cluster = dashed.unwrap_or(word);
        if cluster.is_empty() {
            return None;
        }
        let mut takes_next = false;
        for (at, flag) in cluster.char_indices() {
            if flag == 'f' {
                let attached = &cluster[at + 1..];
                if !bundle && !attached.is_empty() {
                    set_archive(&mut listing, Some((attached, false)))?;
                    break;
                }
                if takes_next {
                    return None;
                }
                takes_next = true;
            } else if LISTING_FLAGS.contains(flag) {
                listing.lists |= flag == 't';
                listing.extracts |= flag == 'x';
                listing.to_stdout |= flag == 'O';
            } else {
                return None;
            }
        }
        if takes_next {
            let (_, archive) = words.next()?;
            set_archive(&mut listing, Some((archive, true)))?;
        }
    }
    Some(listing)
}

/// Records the archive. A second one is a further volume or overrides the
/// first, so it ends the proof.
fn set_archive<'a>(listing: &mut Listing<'a>, archive: Option<(&'a str, bool)>) -> Option<()> {
    match archive {
        Some(_) if listing.archive.is_some() => None,
        Some(_) => {
            listing.archive = archive;
            Some(())
        }
        None => Some(()),
    }
}

/// A member is matched inside the archive and opens nothing. A wildcard in
/// one is kept only below a directory, so that no name the shell puts in its
/// place can read as an option.
fn plain_member(member: &str) -> bool {
    !member.is_empty() && !member.contains(BRACES) && wildcard_below_directory(member)
}

fn wildcard_below_directory(word: &str) -> bool {
    word.find(WILDCARDS)
        .is_none_or(|at| word[..at].contains('/'))
}

fn archive_readable(
    archive: &str,
    own_word: bool,
    force_local: bool,
    context: PathContext<'_>,
) -> bool {
    // The path checks trim a name and read a leading `~` as home. Tar does
    // neither, and the shell expands a `~` only where a word starts.
    if archive.is_empty()
        || archive.trim() != archive
        || archive.starts_with('-')
        || (archive.starts_with('~') && !own_word)
        || archive.contains(BRACES)
    {
        return false;
    }
    let readable = |name: &str| {
        (force_local || !names_another_machine(name))
            && safe_reads::command_read_target(name, context, false)
    };
    if !archive.contains(WILDCARDS) {
        return readable(archive);
    }
    // The first match is the archive and the others are members. A bare
    // pattern could match a name an earlier step made to read as an option.
    own_word
        && (wildcard_below_directory(archive) || context.creates_nothing)
        && safe_reads::glob_file_matches(archive, context)
            .is_some_and(|names| names.iter().all(|name| readable(name)))
}

/// GNU tar opens `host:file` through a remote shell. A slash before the colon
/// makes the name local, and so does a Windows drive.
fn names_another_machine(name: &str) -> bool {
    let Some(colon) = name.find(':') else {
        return false;
    };
    let drive = cfg!(windows)
        && colon == 1
        && name.as_bytes()[0].is_ascii_alphabetic()
        && matches!(name.as_bytes().get(2), Some(b'/' | b'\\'));
    !name[..colon].contains('/') && !drive
}

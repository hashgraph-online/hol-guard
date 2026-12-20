//! What a `find` fan-out may show about entries it does not read.
//!
//! `ls`, `stat` and `basename` print what a directory entry says about each
//! name -- its size, owner, mode and times -- and never open a file's bytes,
//! so they may walk a root outside the working directory that a content
//! reader may not (`metadata_roots`).
//!
//! Without `-type f` the walk also hands the child directories and symbolic
//! links. Under find's default `-P` a link is never followed by the walk, but
//! the child can follow one named on its command line: plain `ls LINK` lists
//! the directory a link points to, which could be a credential store outside
//! the root. `ls -l` and `ls -d` print the link itself, and `stat` without
//! `-L` describes the link, so those children may take every entry the walk
//! lists (`lists_entries_in_place`). A directory the walk lists sits below a
//! root the proof already accepted, so `ls -l DIR` shows only metadata of
//! entries that are below that root too. `find ROOT ... -ls` is find's own
//! `ls -dils` of each entry and never follows a link, so it takes the same
//! roots (`safe_find_ls`).

use super::fanout_reads::contained_roots;
use super::safe_reads::{bounded_read_target, verified_path_context};
use super::PathContext;
use crate::read_only_fanout as fanout;
use crate::CommandSegmentV1;

/// Whether the child describes each operand where it is, without following a
/// symbolic link named on its command line.
///
/// `ls` follows a command-line link unless `-d` is given or the listing ends
/// in the long format, and `-H` or `-L` make it follow one anyway. The last
/// format option decides, so `-l` counts only when no column, across, comma
/// or one-per-line format (`-C`, `-x`, `-m`, `-1`) sits beside it, and no
/// `-f`, which GNU `ls` reads as turning the long format off. An option that
/// takes a value (`-I`, `-w`, `-T`, BSD `-D`) could swallow the next word, so
/// `ls -I -d` is plain `ls` and keeps the bound. `stat` follows one with `-L`
/// (or GNU `--dereference`), and GNU `stat -f` reports the file system a link
/// points into, so either keeps the bound. Long options and anything else
/// this does not read keep the `-type f` bound too.
pub(super) fn lists_entries_in_place(child: &[String]) -> bool {
    let Some((name, options)) = child.split_first() else {
        return false;
    };
    let clusters = || {
        options.iter().map(|option| {
            option
                .strip_prefix('-')
                .filter(|letters| !letters.is_empty() && !letters.starts_with('-'))
        })
    };
    match crate::parser_executables::executable_basename(name) {
        "ls" => {
            let Some(letters) = clusters()
                .map(|letters| {
                    letters
                        .filter(|letters| letters.bytes().all(|byte| byte.is_ascii_alphanumeric()))
                })
                .collect::<Option<String>>()
            else {
                return false;
            };
            !letters.contains(['H', 'L', 'I', 'w', 'T', 'D'])
                && (letters.contains('d')
                    || (letters.contains('l') && !letters.contains(['C', 'x', 'm', '1', 'f'])))
        }
        "stat" => !options.iter().any(|option| {
            option.starts_with("--") || (option.starts_with('-') && option.contains(['L', 'f']))
        }),
        _ => false,
    }
}

/// `find ROOT TESTS -ls`: find prints `ls -dils` for each entry it lists.
///
/// The walk is find's own, so the action follows no link, and the roots are
/// the ones a metadata child may walk.
pub(super) fn safe_find_ls(segment: &CommandSegmentV1, context: PathContext<'_>) -> bool {
    let mut arguments = segment.arguments.as_slice();
    while let [rest @ .., last] = arguments {
        if last != "2>&1" {
            break;
        }
        arguments = rest;
    }
    let Some(("-ls", tests)) = arguments
        .split_last()
        .map(|(last, tests)| (last.as_str(), tests))
    else {
        return false;
    };
    super::fanout_reads::plain(segment)
        && super::fanout_reads::words_as_written(segment)
        && fanout::find_shape(tests).is_some_and(|shape| {
            !shape.print
                && !shape.print0
                && (contained_roots(&shape, context)
                    || metadata_roots(shape.roots, segment, context))
        })
}

/// A child that prints only what the directory entry says about each file:
/// its name, size, owner and times. `basename` opens nothing and prints the
/// last component of each name the walk already lists. `wc` reads the bytes
/// to count them, so it stays bound to the workspace with the readers.
pub(super) fn metadata_child(child: &[String]) -> bool {
    child.first().is_some_and(|name| {
        matches!(
            crate::parser_executables::executable_basename(name),
            "ls" | "stat" | "basename"
        )
    })
}

/// A root outside the workspace for a metadata child.
///
/// `find ROOT -type f` already lists every name below a root that passes
/// the bounded read-target proof, and a metadata child adds only what `ls -l`
/// shows about each of those names. The root still has to resolve to a
/// directory strictly below the home directory with no hidden component on
/// the way, so a home dot-directory, the home directory itself and paths
/// outside home keep review whatever the child. A `~/` root needs the shell's
/// own home to be the declared one as well: where they differ the shell walks
/// a tree this proof never resolved.
pub(super) fn metadata_roots<R: AsRef<str>>(
    roots: &[R],
    producer: &CommandSegmentV1,
    context: PathContext<'_>,
) -> bool {
    let (Some(home), Some(cwd)) = (context.home_dir, context.cwd) else {
        return false;
    };
    if !verified_path_context(Some(home), Some(cwd))
        || !std::path::Path::new(home).is_absolute()
        || !std::path::Path::new(cwd).is_absolute()
    {
        return false;
    }
    let Ok(home_root) = std::fs::canonicalize(home) else {
        return false;
    };
    // A quoted or escaped `~` never reaches the shell as the home directory.
    // The word stays the literal relative name `~/...`, which `find` looks for
    // under the working directory -- the one place the agent writes without
    // review -- so resolving it against home here would prove a path the
    // command never walks.
    if !super::directory_targets::home_targets_unquoted(producer) {
        return false;
    }
    roots.iter().all(|root| {
        // `$HOME` and `${HOME}` name the directory `~` names, and
        // `home_targets_unquoted` has already turned back a segment that
        // keeps either spelling literal. Unlike `~`, the variable is split on
        // the shell's IFS: it has to stand inside double quotes as a path
        // segment, and a home holding whitespace or a glob character keeps
        // its review all the same.
        let tilde = super::directory_targets::home_variable::tilde_spelling(root.as_ref());
        if tilde.is_some()
            && (!crate::native_command_controls::parameters_only_root_paths(&producer.text)
                || !super::directory_targets::home_variable::home_expands_to_one_word(Some(home)))
        {
            return false;
        }
        let root = tilde.as_deref().unwrap_or(root.as_ref());
        let spelled = match root.strip_prefix("~/") {
            Some(rest) => std::path::Path::new(home).join(rest),
            None => std::path::Path::new(cwd).join(root),
        };
        !root.starts_with(['\\', '-'])
            && (!root.starts_with('~') || (context.shell_home_matches && root.starts_with("~/")))
            && bounded_read_target(root, Some(home), Some(cwd), true)
            && std::fs::canonicalize(spelled).is_ok_and(|resolved| {
                resolved.is_dir()
                    && resolved.strip_prefix(&home_root).is_ok_and(|below| {
                        below.components().next().is_some()
                            && below.components().all(|part| {
                                matches!(part, std::path::Component::Normal(name)
                                    if !name.to_string_lossy().starts_with('.'))
                            })
                    })
            })
    })
}

#[cfg(all(test, unix))]
mod shell_home_tests {
    use super::*;
    use crate::CanonicalCommandV1;

    fn parsed(command: &str) -> CanonicalCommandV1 {
        crate::parse_command(
            &serde_json::from_value(serde_json::json!({
                "command": command,
                "dialect": "posix",
                "transport": "shell_string",
                "provenance": "pre-tool-generic",
            }))
            .unwrap(),
        )
        .unwrap()
    }

    /// A `~/` root is resolved against the home the hook declares. When the
    /// shell runs with another `HOME` the command walks a different tree, so
    /// the proof would stand for a path that is never read.
    #[test]
    fn a_tilde_root_needs_the_shell_to_use_the_declared_home() {
        let home = std::env::temp_dir().join(format!(
            "guard-fanout-home-{}-{}",
            std::process::id(),
            line!()
        ));
        let sibling = home.join("Code/org/service-api/src");
        std::fs::create_dir_all(&sibling).unwrap();
        let cwd = home.join("Code/org/app-portal");
        std::fs::create_dir_all(&cwd).unwrap();
        let home_text = home.to_str().unwrap().to_owned();
        let cwd_text = cwd.to_str().unwrap().to_owned();
        let model = parsed(r"find ~/Code/org/service-api/src -type f -exec stat {} \;");
        let producer = model.segments.first().unwrap();
        let roots = ["~/Code/org/service-api/src"];
        let context = |shell_home_matches| PathContext {
            home_dir: Some(&home_text),
            cwd: Some(&cwd_text),
            shell_home_matches,
            ..Default::default()
        };

        assert!(metadata_roots(&roots, producer, context(true)));
        assert!(!metadata_roots(&roots, producer, context(false)));

        std::fs::remove_dir_all(&home).ok();
    }
}

#[cfg(test)]
mod in_place_tests {
    use super::lists_entries_in_place;

    /// The child words find runs, without the `{}` placeholder.
    fn child(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| (*word).to_owned()).collect()
    }

    /// A value-taking `ls` option or GNU `stat -f` keeps the `-type f` bound,
    /// in a cluster as well as on its own.
    #[test]
    fn value_options_and_file_system_status_keep_the_bound() {
        for words in [
            &["ls", "-I", "-d"][..],
            &["ls", "-dIx"],
            &["ls", "-w", "-l"],
            &["ls", "-T", "-d"],
            &["ls", "-D", "-l"],
            &["stat", "-f"],
            &["stat", "-fc", "%n"],
            &["stat", "-Lc", "%n"],
        ] {
            assert!(!lists_entries_in_place(&child(words)), "{words:?}");
        }
        for words in [
            &["ls", "-d"][..],
            &["ls", "-la"],
            &["stat"],
            &["stat", "-c", "%n"],
        ] {
            assert!(lists_entries_in_place(&child(words)), "{words:?}");
        }
    }
}

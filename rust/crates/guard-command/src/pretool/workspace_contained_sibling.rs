//! A `cd <sibling repository dir> && …` list. Agents step from one checkout
//! into a linked worktree or clone beside it this way. The execution sink
//! peels the same prefix and re-authorizes the remainder with that root as its
//! workspace (`contained_wrapper.py`), so the classifier holds the remainder
//! to the checks it would face from a session started in that root. The sink
//! resolves the root itself and runs nothing when it is gone, so `cd <root>;`
//! cannot fall back to the session directory and is peeled like `&&`. A
//! plain command whose script or tool lies in a sibling repository
//! (`python3 ../other/scripts/report.py`, spelled absolute) runs from that
//! root the same way.
use super::PathContext;
use crate::{CanonicalCommandV1, CommandSegmentV1};
use std::path::{Path, PathBuf};

#[path = "workspace_contained_sibling_list.rs"]
mod list;

/// The sibling repository root that confines the run, and the commands to
/// check there: the rest after a `cd <root>` list, or `None` when the whole
/// text runs from the root as issued, `cd` included.
pub(crate) fn sibling_run(
    model: &CanonicalCommandV1,
    context: PathContext<'_>,
) -> Option<(PathBuf, Option<CanonicalCommandV1>)> {
    match sibling_list(model, context) {
        Some((root, rest)) => Some((root, Some(rest))),
        None => sibling_cd_root(model, context)
            .or_else(|| sibling_anchor(model, context))
            .map(|root| (root, None)),
    }
}

/// The sibling root and the commands after its `cd`, when the `cd` is
/// followed by `&&` or `;`, every later separator is `&&`, and the verified
/// target is a repository root outside the session's own workspace.
fn sibling_list(
    model: &CanonicalCommandV1,
    context: PathContext<'_>,
) -> Option<(PathBuf, CanonicalCommandV1)> {
    let target = super::super::segment_proof::verified_cwd_list_context(model, context, true)?;
    let workspace = std::fs::canonicalize(context.cwd?).ok()?;
    let target = PathBuf::from(target);
    // The sink rejoins an `&&` list after a sibling root and runs it there.
    // A shape it would not rejoin must not be admitted here, or the `cd`
    // would run under the session workspace's profile instead.
    if (target.starts_with(&workspace)
        && !super::super::contained_wrapper::enters_nested(model, &workspace, context.home_dir?))
        || !joined_filters(model, context)
        || super::super::contained_wrapper::sibling_project_root(&target, context.home_dir?)
            .as_deref()
            != Some(target.as_path())
    {
        return None;
    }
    let mut rest = model.clone();
    rest.segments.remove(0);
    Some((target, rest))
}

/// Whether the sink rejoins this list whole rather than peeling a filter out
/// of it.
///
/// Two or more commands after the `cd` may each end in up to `MAX_FILTERS`
/// stages of plain words -- `| head -N`, `| grep -E <pattern>`,
/// `| sort | tail -2` -- optionally after `2>&1`. The sink screens each stage
/// and writes it back into the text the root runs exactly as it was issued,
/// so the root's shell applies the chain to the command before it and to
/// nothing else, which is what the issued text said.
///
/// One command after the `cd` may pipe through any number of such stages,
/// because the whole text is then one pipeline the root's shell runs as it
/// stands. That shape is admitted only where the sink's own peel refuses the
/// pipeline, because `sibling_cd_root` reads the shapes the peel does and
/// keeps their narrower sink.
fn joined_filters(model: &CanonicalCommandV1, context: PathContext<'_>) -> bool {
    let commands = model
        .segments
        .iter()
        .filter(|segment| segment.pipeline_index == 0)
        .count();
    if commands < 3 {
        if !model
            .segments
            .iter()
            .any(|segment| segment.pipeline_index > 0)
        {
            return true;
        }
        return model
            .segments
            .iter()
            .all(|segment| segment.pipeline_index == 0 || plain_stage(model, segment))
            && super::super::contained_wrapper::contained_core(model, context).is_none();
    }
    model
        .segments
        .iter()
        .enumerate()
        .all(|(index, segment)| match segment.pipeline_index {
            0 => {
                segment.arguments.last().map(String::as_str) != Some("2>&1")
                    || model
                        .segments
                        .get(index + 1)
                        .is_some_and(|next| next.pipeline_index == 1)
            }
            stage if stage <= super::super::contained_wrapper::output_filters::MAX_FILTERS => {
                plain_stage(model, segment)
            }
            _ => false,
        })
}

/// One pipeline stage the sink rejoins as the words the text spelled: a plain
/// program, with no wrapper, environment prefix or `PATH` override, and no
/// character the root's shell would read as anything but a word.
fn plain_stage(model: &CanonicalCommandV1, segment: &CommandSegmentV1) -> bool {
    segment.executable.as_deref().is_some_and(|program| {
        super::super::contained_wrapper::output_filters::rejoined_stage(program, &segment.arguments)
            && super::super::contained_wrapper::output_filters::rejoined_words(
                program,
                &segment.arguments,
            )
    }) && segment.environment_names.is_empty()
        && segment.wrapper_chain.is_empty()
        && !segment.path_overridden
        && super::super::contained_wrapper::segment_source(model, segment).is_some_and(|source| {
            super::super::contained_wrapper::output_filters::plain_source(&source)
        })
}

/// The repository root for `cd <absolute dir in a sibling repository> &&
/// <one command>`, optionally ending in `2>&1` and `| tail -N`, or for a list
/// of such commands joined by `&&` (`joined_core`): a directory
/// below the root, such as a worktree package, or the root itself with an
/// output filter. The sink peels the same shape and, holding a workspace
/// receipt, runs the text as issued from that root, so the `cd` stays below
/// the workspace the sandbox confines. Every path the command names that
/// exists must resolve into the root or, for a linked worktree, its main
/// checkout: the trees the sandbox can read. A `node_modules` link into
/// another directory keeps its review instead of failing in the sandbox.
/// `cd <dir> 2>/dev/null; <one command>` runs the command from the root when
/// the `cd` fails, so its paths must be readable from there too.
fn sibling_cd_root(model: &CanonicalCommandV1, context: PathContext<'_>) -> Option<PathBuf> {
    let [spelled] = model.segments.first()?.arguments.as_slice() else {
        return None;
    };
    if !Path::new(spelled).is_absolute() {
        return None;
    }
    let sequenced =
        super::super::segment_proof::verified_cwd_compound_context(model, context).is_none();
    let target = super::super::segment_proof::verified_cwd_list_context(model, context, true)
        .or_else(|| super::super::segment_proof::sequenced_list_cwd_context(model, context))?;
    let target = PathBuf::from(target);
    let workspace = std::fs::canonicalize(context.cwd?).ok()?;
    if target.starts_with(&workspace)
        && !super::super::contained_wrapper::enters_nested(model, &workspace, context.home_dir?)
    {
        return None;
    }
    let root = super::super::contained_wrapper::sibling_project_root(&target, context.home_dir?)?;
    let core = if sequenced {
        match sequenced_core(model) {
            Some(core) => core,
            None => sequenced_list_core(model, context)?,
        }
    } else {
        match super::super::contained_wrapper::contained_core(model, context) {
            Some(core) => core,
            None => list::joined_core(model, context)?,
        }
    };
    let trees = readable_trees(&root);
    core.segments
        .iter()
        .all(|segment| {
            names_readable(segment, &target, &trees)
                && (!sequenced || names_readable(segment, &root, &trees))
        })
        .then_some(root)
}

/// The list of runs after a `cd <dir>` whose steps are separated by `;` as
/// well as `&&`.
///
/// `sequenced_core` reads the single command a `cd <dir>;` runs. An agent
/// that steps into a checkout beside its own and then reads two things from
/// it writes the second step after a `;`, so it runs whatever the first one
/// reported -- `grep -rln <name> tests | head; grep -rn <name> tests/x.ts`.
/// That list had no core and went to review, while the same two steps joined
/// by `&&` ran contained.
///
/// The sandbox runs the issued text with the root as its directory, so the
/// step after the `;` runs there whether or not the `cd` arrived, which is
/// the fallback `sibling_cd_root` already reads every named path against.
/// The grammar is the one `joined_core` reads for an `&&` list, so the shape
/// is one the sink already knows how to put back together.
fn sequenced_list_core(
    model: &CanonicalCommandV1,
    context: PathContext<'_>,
) -> Option<CanonicalCommandV1> {
    if !sequenced_separators(model) {
        return None;
    }
    list::joined_core(model, context)
}

/// Whether every separator between the steps after the `cd` is one the
/// sandbox runs as issued: `;`, `&&` or a pipe. A `||` keeps its review,
/// because the step it guards runs exactly when the one before it failed,
/// which is not the list the root was proved for.
fn sequenced_separators(model: &CanonicalCommandV1) -> bool {
    model.segments.windows(2).enumerate().all(|(index, pair)| {
        let Some(length) = pair[1].span.start.checked_sub(pair[0].span.end) else {
            return false;
        };
        let separator: String = model
            .normalized_text
            .chars()
            .skip(pair[0].span.end)
            .take(length)
            .collect();
        let separator = super::super::safe_reads::joiner(&separator);
        if index == 0 {
            matches!(separator, "&&" | ";")
        } else {
            matches!(separator, "&&" | ";" | "|")
        }
    })
}

/// The one plain command after `cd <dir>;` or a `cd` on a line of its own, with
/// no other list, pipe or redirect.
fn sequenced_core(model: &CanonicalCommandV1) -> Option<CanonicalCommandV1> {
    let [cd, core] = model.segments.as_slice() else {
        return None;
    };
    let rest: String = model.normalized_text.chars().skip(cd.span.end).collect();
    if model.confidence != "exact"
        || core.pipeline_index != 0
        || core.executable.as_deref() == Some("cd")
        || !sequenced_separators(model)
        || rest.matches(';').count() > 1
        || rest.contains(['<', '>', '|', '&'])
    {
        return None;
    }
    let mut peeled = model.clone();
    peeled.segments = vec![core.clone()];
    Some(peeled)
}

/// The repository root for one plain command whose first absolute word
/// names an existing path in a sibling repository: a script (`python3
/// <root>/scripts/report.py`), a module (`python3 -m py_compile <path>`) or an
/// installed tool (`bun <root>/node_modules/vite/bin/vite.js build`). The sink
/// runs the text as issued from that root (`anchored_sibling_root`), as for
/// `cd <root> && …`, under the same root rules: a directory with no
/// repository, such as a private temporary or plain home directory, has
/// none. A relative word that names a path from the session directory would
/// name another one there, so that command keeps its review. The session's
/// own repository is no sibling: a root that holds it, or a path inside it,
/// keeps the review, as in `anchored_sibling_root`. Below a temporary
/// directory, where any session can `git init`, the root must be a linked
/// worktree of a checkout in home or outside the temporary directories.
fn sibling_anchor(model: &CanonicalCommandV1, context: PathContext<'_>) -> Option<PathBuf> {
    let [segment] = model.segments.as_slice() else {
        return None;
    };
    let executable = segment.executable.as_deref()?;
    if model.confidence != "exact"
        || !model.wrapper_chain.is_empty()
        || !segment.wrapper_chain.is_empty()
        || !segment.environment_names.is_empty()
        || segment.pipeline_index != 0
        || executable == "cd"
        || unquoted_operator(&model.normalized_text)
        || super::reach::expands_variable(
            &model.normalized_text,
            super::super::executable_basename(executable),
        )
    {
        return None;
    }
    let (cwd, home) = (std::fs::canonicalize(context.cwd?).ok()?, context.home_dir?);
    let workspace = super::super::contained_wrapper::sibling_project_root(&cwd, home)
        .unwrap_or_else(|| cwd.clone());
    let words = || std::iter::once(executable).chain(segment.arguments.iter().map(String::as_str));
    let edited = edited_paths(executable, &segment.arguments);
    let anchor = match executed_path(executable, &segment.arguments) {
        Some(path) => std::fs::canonicalize(path).ok()?,
        None => edited.as_ref()?.first()?.clone(),
    };
    let root = super::super::contained_wrapper::sibling_project_root(&anchor, home)?;
    // The sandbox rooted there writes only the root itself, so every file an
    // in-place edit rewrites must lie in it, not in the main checkout the
    // sandbox can merely read.
    if edited
        .as_ref()
        .is_some_and(|files| files.iter().any(|file| !file.starts_with(&root)))
    {
        return None;
    }
    if anchor.starts_with(&workspace)
        || root.starts_with(&workspace)
        || workspace.starts_with(&root)
        || !temporary_anchor_trusted(&root, home)
        || words().any(|word| {
            let value = word_path(word);
            !value.is_empty()
                && !Path::new(value).is_absolute()
                && std::fs::symlink_metadata(cwd.join(value)).is_ok()
        })
    {
        return None;
    }
    names_readable(segment, &root, &readable_trees(&root)).then_some(root)
}

/// The absolute path a command runs from a sibling: the executable itself
/// (`<root>/node_modules/.bin/vite build`), the script an interpreter is given
/// first (`bun <root>/scripts/x.ts`), or the file `python3 -m py_compile`
/// checks, or the manifest `cargo --manifest-path` builds. A path that is
/// only an operand (`rm`, `jq`, `rg`, `cat <root>/f`) runs nothing from the
/// sibling, so it keeps its own proof or review.
fn executed_path<'a>(executable: &'a str, arguments: &'a [String]) -> Option<&'a str> {
    let absolute = |word: &&str| Path::new(word).is_absolute();
    if absolute(&executable) {
        return Some(executable);
    }
    let name = super::super::executable_basename(executable);
    if name == "cargo" {
        let options: Vec<&str> = arguments
            .iter()
            .map(String::as_str)
            .take_while(|argument| *argument != "--")
            .collect();
        return super::compiled::manifest_path(&options)
            .flatten()
            .filter(absolute);
    }
    let python = name == "python"
        || name.strip_prefix("python3").is_some_and(|minor| {
            minor.is_empty()
                || minor.strip_prefix('.').is_some_and(|minor| {
                    !minor.is_empty() && minor.bytes().all(|b| b.is_ascii_digit())
                })
        });
    // Node takes a heap size ahead of the script it runs; the script is
    // still the first operand after it.
    let arguments = match arguments {
        [flag, rest @ ..] if name == "node" && node_heap_size(flag) => rest,
        _ => arguments,
    };
    match arguments {
        [module, compiler, path, ..]
            if python
                && module == "-m"
                && matches!(compiler.as_str(), "py_compile" | "compileall") =>
        {
            Some(path.as_str()).filter(absolute)
        }
        [script, ..] if python || SCRIPT_RUNNERS.contains(&name) => {
            Some(script.as_str()).filter(absolute)
        }
        _ => None,
    }
}

/// The existing files an in-place stream edit rewrites, resolved, in order:
/// `sed -i '' 's/a/b/g' <root>/f …` or `perl -pi -e 's/a/b/g' <root>/f …`.
/// Such an edit runs nothing from the sibling, but it writes only the files it
/// names, so the same edit issued from their root confines it as tightly as a
/// `cd <root> &&` prefix would. `None` for any other command and for a
/// `perl` edit outside the shape `perl_edited_operands` reads. A relative
/// word that names a path from the session directory keeps the review in
/// `sibling_anchor`, and an absolute word that names nothing, such as a
/// `/^$/d` sed script, is no file.
fn edited_paths(executable: &str, arguments: &[String]) -> Option<Vec<PathBuf>> {
    let operands: Vec<&str> = match super::super::executable_basename(executable) {
        "sed" => {
            let in_place = |word: &String| {
                word == "--in-place"
                    || word.starts_with("--in-place=")
                    || word
                        .strip_prefix('-')
                        .filter(|flags| !flags.starts_with('-'))
                        .and_then(|flags| {
                            flags
                                .trim_start_matches(['E', 'n', 'r', 's'])
                                .strip_prefix('i')
                        })
                        .is_some()
            };
            if !arguments.iter().any(in_place) {
                return None;
            }
            arguments.iter().map(String::as_str).collect()
        }
        "perl" => perl_edited_operands(arguments)?,
        _ => return None,
    };
    let files: Vec<PathBuf> = operands
        .iter()
        .filter(|word| Path::new(word).is_absolute())
        .filter_map(|word| std::fs::canonicalize(word).ok())
        .collect();
    (!files.is_empty()).then_some(files)
}

/// The file operands of `perl -pi -e <expression> <file>…`, with only the
/// line-loop flags `-p`, `-n`, `-l`, `-a` and `-w` beside the in-place `-i`.
/// An `-i` cluster ends at the `i`, since anything after it is a backup
/// suffix; an expression cluster ends at its `e`.
fn perl_edited_operands(arguments: &[String]) -> Option<Vec<&str>> {
    let loop_flags = |flags: &str| flags.bytes().all(|byte| b"pnlaw".contains(&byte));
    let (mut in_place, mut expression, mut index) = (false, false, 0);
    while let Some(flags) = arguments.get(index).and_then(|word| word.strip_prefix('-')) {
        if flags.strip_suffix('i').is_some_and(loop_flags) {
            in_place = true;
            index += 1;
        } else if flags.strip_suffix('e').is_some_and(loop_flags) {
            arguments.get(index + 1)?;
            expression = true;
            index += 2;
        } else if !flags.is_empty() && loop_flags(flags) {
            index += 1;
        } else {
            return None;
        }
    }
    let files: Vec<&str> = arguments[index..].iter().map(String::as_str).collect();
    (in_place
        && expression
        && !files.is_empty()
        && files.iter().all(|file| Path::new(file).is_absolute()))
    .then_some(files)
}

/// Whether `word` is `--max-old-space-size=<megabytes>` with a size Node
/// accepts, the one launch option that only bounds the script's heap.
fn node_heap_size(word: &str) -> bool {
    word.strip_prefix("--max-old-space-size=")
        .is_some_and(|value| {
            !value.is_empty()
                && value.bytes().all(|byte| byte.is_ascii_digit())
                && matches!(value.parse::<u32>(), Ok(16..=131_072))
        })
}

/// Interpreters whose first operand is the script they run.
const SCRIPT_RUNNERS: &[&str] = &[
    "node", "bun", "deno", "tsx", "ts-node", "ruby", "perl", "sh", "bash",
];

/// Whether `root` lies in home or outside the shared temporary directories
/// (`/tmp`, `/var/folders`, `$TMPDIR`), or is a linked worktree whose shared
/// `.git` does.
fn temporary_anchor_trusted(root: &Path, home: &str) -> bool {
    let home = std::fs::canonicalize(home).ok();
    let mut temporary: Vec<PathBuf> = ["/tmp", "/private/tmp", "/var/folders"]
        .into_iter()
        .map(PathBuf::from)
        .chain(std::env::var_os("TMPDIR").map(PathBuf::from))
        .filter(|path| path.is_absolute())
        .collect();
    temporary.extend(
        temporary
            .iter()
            .filter_map(|path| std::fs::canonicalize(path).ok())
            .collect::<Vec<_>>(),
    );
    let trusted = |path: &Path| {
        home.as_ref().is_some_and(|home| path.starts_with(home))
            || !temporary.iter().any(|base| path.starts_with(base))
    };
    trusted(root)
        || super::super::worktree_writes::linked_worktree_dirs(root)
            .is_some_and(|(common, _)| trusted(&common))
}

/// Whether `text` holds a shell operator or command substitution outside
/// quotes. The parser already split every list and pipe into segments, so a
/// `|` left in the text of one segment is either a literal, such as the
/// delimiter in `sed -i '' 's|1.0|1.1|' f`, or a redirect the segment kept.
/// A quote left open keeps the review. The sink anchors the same plain
/// command through `sibling_run`, so both read the text alike.
fn unquoted_operator(text: &str) -> bool {
    let (mut single, mut double, mut escaped) = (false, false, false);
    for current in text.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        match current {
            '\\' if !single => escaped = true,
            '\'' if !double => single = !single,
            '"' if !single => double = !double,
            '`' if !single => return true,
            '<' | '>' | '|' | '&' | ';' if !single && !double => return true,
            _ => {}
        }
    }
    single || double
}

/// The trees the sandbox rooted at `root` can read: the root and, for a
/// linked worktree, its main checkout.
fn readable_trees(root: &Path) -> Vec<PathBuf> {
    let mut trees = vec![root.to_path_buf()];
    if let Some(checkout) = super::super::worktree_writes::linked_worktree_common_dir(root)
        .and_then(|common| common.parent().map(Path::to_path_buf))
    {
        trees.push(checkout);
    }
    trees
}

/// The path a word names: the value of a `--option=value` word, else the word.
fn word_path(word: &str) -> &str {
    match word.split_once('=') {
        Some((option, value)) if option.starts_with('-') => value,
        _ => word,
    }
}

/// Whether every word of `segment` that names an existing path from
/// `directory` resolves below one of `trees`.
///
/// An absolute program word is the launch itself, not a file the run reads.
/// `launch::outside` holds it to the session `PATH`'s executable roots with
/// the sibling root as the workspace, exactly as it holds a program launched
/// from the session's own repository, so a `~/<dir>/<program>` launcher the
/// home projection already expanded is not refused here for living outside
/// the sibling's trees. A relative program word still has to resolve inside
/// them.
fn names_readable(segment: &CommandSegmentV1, directory: &Path, trees: &[PathBuf]) -> bool {
    segment
        .executable
        .iter()
        .filter(|program| !Path::new(program.as_str()).is_absolute())
        .chain(&segment.arguments)
        .all(|word| {
            let value = word_path(word);
            let path = directory.join(value);
            value.is_empty()
                || std::fs::symlink_metadata(&path).is_err()
                || std::fs::canonicalize(&path)
                    .is_ok_and(|resolved| trees.iter().any(|tree| resolved.starts_with(tree)))
        })
}

#[cfg(test)]
#[path = "workspace_contained_sibling_cargo_tests.rs"]
mod cargo_tests;

#[cfg(test)]
#[path = "workspace_contained_sibling_unit_tests.rs"]
mod unit_tests;

//! One file step beside steps that only print: `cp a.md docs/b.md && echo ok`,
//! `mv draft.md docs/final.md; ls docs`, `cp a.ts b.ts; gh pr view 7`.
//!
//! Each of these file steps is proven on its own against the files on disk,
//! and the steps around it are read-only, so the question here is whether one
//! step can undo what was proven for another. `cp` without a recursive flag
//! reads through a link and writes a regular file, `touch` creates one, and
//! neither renames, links, removes or changes directory. `mv` is proven only
//! for a regular file taking a name that is free, and a recursive copy only
//! for a tree without links taking a new name. A later read therefore opens
//! the file its own proof saw, or one of these files, whose content passed
//! the same read proof as a source.
//!
//! A moved file or a copied tree must be the only file step: a second one
//! could write over the only copy of what the first one moved.
//!
//! The file must land in the project and take no part in a pipeline. A file
//! out of a hidden folder elsewhere, `cp ~/.tool/guide.md notes.md`, keeps the
//! question it had in a chain.

use super::readers::{gh_only_reads, gh_read, PRINTERS};
use super::{plain_segments, CHAIN_PEERS};
use crate::pretool::PathContext;
use crate::{CanonicalCommandV1, CommandSegmentV1};
use std::path::{Component, Path};

/// Whether `segment` prints and leaves every file alone, going by its name.
/// Its own proof still decides what it may read.
pub(super) fn only_prints(segment: &CommandSegmentV1, executable: &str) -> bool {
    (CHAIN_PEERS.contains(&executable) && executable != "cp")
        || PRINTERS.contains(&executable)
        || (executable == "gh" && gh_read(segment) && gh_only_reads(segment))
}

/// Whether every step of a chain is a plain file copy, a `touch` or a step
/// that only prints.
pub(super) fn copies_beside_reads(model: &CanonicalCommandV1, context: PathContext<'_>) -> bool {
    model.segments.len() > 1
        && plain_segments(model, |segment, executable| {
            only_prints(segment, executable)
                || executable == "touch"
                || (executable == "cp"
                    && !recursive(segment)
                    && !names_a_hidden_place(segment)
                    && lands_in_the_project(model, segment, context))
        })
}

/// Whether `segment` is the only step of its chain that is not a print. It
/// covers one `mv` or one recursive `cp`.
pub(in crate::pretool) fn lone_file_step(
    model: &CanonicalCommandV1,
    segment: &CommandSegmentV1,
    context: PathContext<'_>,
) -> bool {
    let prints = |step: &CommandSegmentV1| {
        step.executable
            .as_deref()
            .is_some_and(|executable| only_prints(step, executable))
    };
    model.segments.len() > 1
        && !names_a_hidden_place(segment)
        && lands_in_the_project(model, segment, context)
        && model.segments.iter().filter(|step| !prints(step)).count() == 1
        && plain_segments(model, |step, _| prints(step) || step == segment)
}

/// Whether a file step writes below the current folder and stands outside any
/// pipeline.
fn lands_in_the_project(
    model: &CanonicalCommandV1,
    segment: &CommandSegmentV1,
    context: PathContext<'_>,
) -> bool {
    let piped = segment.pipeline_index > 0
        || model
            .segments
            .iter()
            .skip_while(|step| *step != segment)
            .nth(1)
            .is_some_and(|next| next.pipeline_index > 0);
    let below = |target: &str| {
        let path = Path::new(target);
        !target.starts_with(['~', '$'])
            && !path.components().any(|part| part == Component::ParentDir)
            && (path.is_relative() || context.cwd.is_some_and(|cwd| path.starts_with(cwd)))
    };
    !piped && segment.arguments.last().is_some_and(|word| below(word))
}

/// Whether a file step names a hidden entry by a path from the home folder or
/// the root.
fn names_a_hidden_place(segment: &CommandSegmentV1) -> bool {
    segment
        .arguments
        .iter()
        .any(|word| word.starts_with(['~', '/', '$']) && word.contains("/."))
}

/// Whether a `cp` carries any flag but the ones that keep attributes or name
/// each copy. A flag this does not know counts as recursive.
fn recursive(segment: &CommandSegmentV1) -> bool {
    segment
        .arguments
        .iter()
        .take_while(|word| *word != "--")
        .any(|word| {
            word.starts_with("--")
                || word.strip_prefix('-').is_some_and(|letters| {
                    !letters
                        .chars()
                        .all(|letter| matches!(letter, 'c' | 'p' | 'v'))
                })
        })
}

#[cfg(test)]
mod tests {
    fn model(command: &str) -> crate::CanonicalCommandV1 {
        crate::parse_command(&crate::CommandModelRequestV1 {
            command: command.to_owned(),
            dialect: "posix".to_owned(),
            transport: "shell_string".to_owned(),
            extraction_provenance: "test".to_owned(),
        })
        .unwrap()
    }

    fn project() -> crate::pretool::PathContext<'static> {
        crate::pretool::PathContext {
            cwd: Some("/srv/app"),
            ..Default::default()
        }
    }

    #[test]
    fn plain_copies_share_a_chain_with_steps_that_only_print() {
        for (command, shared) in [
            ("cp a.md docs/b.md && echo ok", true),
            ("echo ok; cp -p a.md b.md; stat b.md", true),
            ("cp a.md b.md && cp a.md c.md", true),
            ("cp a.md b.md; gh pr view 7", true),
            ("cp a.md /srv/app/b.md && echo ok", true),
            ("cp a.md /srv/apps/b.md && echo ok", false),
            ("cp a.md ../b.md && echo ok", false),
            ("cp a.md ~/b.md && echo ok", false),
            ("cp a.md b.md | cat", false),
            ("cat b.md | cp a.md b.md", false),
            ("cp a.md b.md; cat b.md | head -3", true),
            ("cp a.md b.md", false),
            ("cp ~/.tool/guide.md b.md && ls", false),
            ("cp $HOME/.tool/guide.md b.md && ls", false),
            ("cp ~/notes/guide.md b.md && ls", true),
            ("cp -r docs copied && echo ok", false),
            ("cp -a docs copied && echo ok", false),
            ("cp -P link b.md && echo ok", false),
            ("cp --recursive docs copied && echo ok", false),
            ("cp a.md b.md && sed -i s/a/b/ b.md", false),
            ("cp a.md b.md && rm a.md", false),
            ("cp a.sh b.sh && sh b.sh", false),
            ("cp a.md b.md; gh pr merge 7", false),
            ("PATH=. cp a.md b.md && echo ok", false),
        ] {
            assert_eq!(
                super::copies_beside_reads(&model(command), project()),
                shared,
                "{command}"
            );
        }
    }

    #[test]
    fn a_move_must_be_the_only_file_step() {
        for (command, index, lone) in [
            ("mv a.md b.md && echo ok", 0, true),
            ("ls docs; mv a.md b.md; ls docs", 1, true),
            ("mv a.md b.md && cp c.md b.md", 0, false),
            ("mv a.md /srv/b.md && echo ok", 0, false),
            ("mv -v a.md b.md | cat", 0, false),
            ("mv ~/.tool/guide.md b.md && echo ok", 0, false),
            ("mv a.md b.md; mv c.md b.md", 0, false),
            ("mv a.md b.md; mv a.md b.md", 0, false),
            ("mv a.md b.md && touch a.md", 0, false),
            ("mv a.md b.md && python3 b.md", 0, false),
            // Asked about the step that prints, not the move.
            ("mv a.md b.md && echo ok", 1, false),
        ] {
            let model = model(command);
            assert_eq!(
                super::lone_file_step(&model, &model.segments[index], project()),
                lone,
                "{command}"
            );
        }
    }
}

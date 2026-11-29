//! A Rust `mod error;` is one line that says only where the module's code
//! is. When a prompt's word names such a module ("add a dedicated error"),
//! the map points into the module's own file, `src/error.rs`, by its outline
//! instead, which is where the change goes.
use super::super::{more, written_name, File, Kind};
use super::Pick;

/// The most of the module file's outline that stands for its declaration, so
/// the other definitions the prompt names still fit.
const MAX_MODULE_OUTLINE: usize = 3;

/// The outline of the file a Rust `mod name;` declaration at `at` in `file`
/// loads, from `files`, or `None` when the section is no such declaration or
/// the module's file was not read. A `#[path]` attribute moves the file
/// somewhere this does not follow, so such a declaration stays as it is.
pub(super) fn module_outline(files: &[File], file: usize, at: usize) -> Option<Vec<Pick>> {
    let item = &files[file];
    if !item.path.ends_with(".rs") {
        return None;
    }
    let opening = item.opening(at);
    let declared = opening
        .split_whitespace()
        .find(|word| *word != "pub" && !word.starts_with("pub("))
        == Some("mod");
    if !declared || !opening.ends_with(';') || moved(item, at) {
        return None;
    }
    let name = written_name(opening)?;
    let target = candidates(item.path, &name)
        .into_iter()
        .find_map(|path| (files.iter()).position(|f| f.path == path && f.kind == Kind::Source))?;
    let picks: Vec<Pick> = more::outline(&files[target])
        .take(MAX_MODULE_OUTLINE)
        .map(|at| Pick {
            file: target,
            at,
            base: false,
            whole: false,
        })
        .collect();
    (!picks.is_empty()).then_some(picks)
}

/// Whether a `#[path = ...]` attribute above the declaration names its file.
fn moved(file: &File, at: usize) -> bool {
    let section = &file.sections[at];
    let end = section.end.min(file.lines.len());
    file.lines
        .get(section.start - 1..end)
        .unwrap_or_default()
        .iter()
        .any(|line| line.trim_start().starts_with("#[path"))
}

/// Where `mod name;` in `path` loads from: beside a crate root or `mod.rs`,
/// else in the folder named for the declaring file.
fn candidates(path: &str, name: &str) -> [String; 2] {
    let (folder, file) = path.rsplit_once('/').unwrap_or(("", path));
    let stem = file.trim_end_matches(".rs");
    let folder = match (folder, stem) {
        (folder, "lib" | "main" | "mod") => folder.to_owned(),
        ("", stem) => stem.to_owned(),
        (folder, stem) => format!("{folder}/{stem}"),
    };
    let join = |rest: String| match folder.as_str() {
        "" => rest,
        folder => format!("{folder}/{rest}"),
    };
    [join(format!("{name}.rs")), join(format!("{name}/mod.rs"))]
}

#[cfg(test)]
mod tests {
    use super::candidates;

    #[test]
    fn a_module_loads_beside_a_crate_root_or_in_its_parent_folder() {
        assert_eq!(
            candidates("src/lib.rs", "error"),
            ["src/error.rs".to_owned(), "src/error/mod.rs".to_owned()]
        );
        assert_eq!(
            candidates("src/map/mod.rs", "core"),
            [
                "src/map/core.rs".to_owned(),
                "src/map/core/mod.rs".to_owned()
            ]
        );
        assert_eq!(
            candidates("src/map.rs", "core"),
            [
                "src/map/core.rs".to_owned(),
                "src/map/core/mod.rs".to_owned()
            ]
        );
        assert_eq!(
            candidates("main.rs", "cli"),
            ["cli.rs".to_owned(), "cli/mod.rs".to_owned()]
        );
    }
}

//! A Rust `mod error;` is one line that says only where the module's code
//! is. When a prompt's word names such a module ("add a dedicated error"),
//! the map points into the module's own file, `src/error.rs`, by its outline
//! instead, which is where the change goes.
use super::super::{written_name, File, Kind};
use super::Pick;

/// The most of the module file's outline that stands for its declaration, so
/// the other definitions the prompt names still fit.
const MAX_MODULE_OUTLINE: usize = 3;

/// The outline of the file a Rust `mod name;` declaration at `at` in `file`
/// loads, from `files`, or `None` when the section is no such declaration or
/// the module's file was not read. A `#[path]` attribute moves the file
/// somewhere this does not follow, and a declaration inside an inline
/// `mod outer { mod inner; }` loads from a folder this does not resolve, so
/// either declaration stays as it is.
pub(super) fn module_outline(files: &[File], file: usize, at: usize) -> Option<Vec<Pick>> {
    let item = &files[file];
    let opening = item.opening(at);
    // `mod error; // parsing errors` is still a declaration.
    let code = opening.split("//").next().unwrap_or(opening).trim_end();
    if !declares_module(item, at)
        || !code.ends_with(';')
        || item.parent[at].is_some()
        || moved(item, at)
    {
        return None;
    }
    let name = written_name(code)?;
    let target = candidates(item.path, &name)
        .into_iter()
        .find_map(|path| (files.iter()).position(|f| f.path == path && f.kind == Kind::Source))?;
    // A `mod.rs` that only lists its own modules (`mod buf_impl;`) says
    // nothing about the change: its outline is the definitions it holds,
    // however many `mod` lines come first.
    let held = &files[target];
    let picks: Vec<Pick> = (0..held.sections.len())
        .filter(|&at| held.parent[at].is_none() && held.sections[at].name.is_some())
        .filter(|&at| !declares_module(held, at))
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

/// Whether the section at `at` in a Rust `file` declares a module, as
/// `mod error;`, `pub(crate) mod tests {` or `pub(in crate::a) mod b;` do.
pub(super) fn declares_module(file: &File, at: usize) -> bool {
    if !file.path.ends_with(".rs") {
        return false;
    }
    let mut rest = file.opening(at).trim_start();
    if let Some(after) = rest.strip_prefix("pub") {
        let after = after.trim_start();
        rest = match after.strip_prefix('(') {
            Some(scope) => scope.split_once(')').map_or("", |(_, tail)| tail),
            None => after,
        };
    }
    rest.split_whitespace().next() == Some("mod")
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

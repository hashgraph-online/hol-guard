//! Which definitions the map shows: those the prompt names, the functions
//! left to be written in a file it names, and the types they build on.
use super::{more, rename, term_form, written_name, Asked, File, Kind, Sought};
#[path = "context_assistance_prompt_map_module.rs"]
mod module;
#[path = "context_assistance_prompt_map_protocol.rs"]
mod protocol;
pub(super) use protocol::members;

const MAX_NAMED_DEFINITIONS: usize = 6;
/// The most lines of the definition a file is named for shown whole when the
/// prompt places nothing else.
const MAX_STEM_LINES: usize = 30;
/// Same-named methods of other classes in a picked method's file.
const MAX_OVERRIDES: usize = 2;
/// Functions left to be written that stand in for a named file's outline.
const MAX_STUBS: usize = 2;
/// Definitions shown beside a function left to be written.
const MAX_HELPERS: usize = 3;
/// Section names, as `term_form` gives them, of a class's constructor.
const CONSTRUCTORS: [&str; 3] = ["init", "constructor", "new"];
/// File stems, as `term_form` gives them, that name no one subject.
const GENERIC_STEMS: [&str; 12] = [
    "index", "mod", "main", "lib", "init", "setup", "util", "utility", "helper", "common",
    "shared", "type",
];

pub(super) struct Pick {
    pub(super) file: usize,
    pub(super) at: usize,
    pub(super) base: bool,
    /// Named by the prompt, so it may be shown whole.
    pub(super) whole: bool,
}

/// The top-level definition of each name the prompt gives, in the prompt's
/// order: in source, not tests, and in the file defining the most of the
/// prompt's names when several do. A name written as code that no top-level
/// definition holds is a member, such as a method, found the same way, and
/// so is one the prompt writes after its class (`peekable.prepend`). Then
/// the types they build on that the same file defines, which the change
/// usually has to follow. With `outline`, a named file where nothing else
/// is picked stands for its first definitions.
pub(super) fn named_definitions(
    files: &[File],
    names: &[(&str, bool)],
    asked: &Asked,
    outline: bool,
) -> Vec<Pick> {
    // `cachedmethod` is the function the prompt writes, not the
    // `CachedMethod` class beside it.
    let spelled = |file: &File, at: usize| {
        written_name(file.opening(at)).is_some_and(|word| asked.spellings.contains(&word))
    };
    // `Buf` written as code is the `Buf` type, not the `mod buf;` beside it;
    // a plain word ("a dedicated error") can still name a module.
    let code_name = |name: &str| (asked.spellings.iter()).any(|word| term_form(word) == name);
    let top = |file: &File, name: &str| {
        let mut found = (0..file.sections.len()).filter(|&at| {
            file.parent[at].is_none()
                && file.sections[at].name.as_deref() == Some(name)
                && (!module::declares_module(file, at) || !code_name(name) || spelled(file, at))
        });
        let first = found.next()?;
        if spelled(file, first) {
            return Some(first);
        }
        Some(found.find(|&at| spelled(file, at)).unwrap_or(first))
    };
    // For a method, a file whose class also holds the prompt's other
    // methods (`update()` beside `add()`) is the one meant.
    let defining = |file: &File, member: bool| {
        names
            .iter()
            .filter(|(name, shaped)| {
                top(file, name).is_some()
                    || (member && *shaped && more::member(file, name, names).is_some())
            })
            .count()
    };
    // A file the prompt names holds the definition it means, even one named
    // like a test file (`src/jinja2/tests.py`).
    let in_named = |file: &File| more::named_in(file.path, &asked.named);
    // Sample code holds a word the prompt only mentions in passing, but not
    // a name it writes as code.
    let best = |name: &str, member: bool, shaped: bool| {
        (files.iter().enumerate())
            .filter(|(_, file)| file.kind == Kind::Source || in_named(file))
            .filter(|(_, file)| shaped || !more::sample(file.path))
            .filter_map(|(index, file)| {
                let at = if member {
                    more::member(file, name, names)
                } else {
                    top(file, name)
                };
                at.map(|at| (index, at))
            })
            .max_by(|(a, _), (b, _)| {
                let (a, b) = (&files[*a], &files[*b]);
                (in_named(a).cmp(&in_named(b)))
                    .then(defining(a, member).cmp(&defining(b, member)))
                    .then(
                        b.path
                            .matches('/')
                            .count()
                            .cmp(&a.path.matches('/').count()),
                    )
                    .then(b.path.cmp(a.path))
            })
    };
    // `peekable.prepend` is that method, not a `prepend` function elsewhere.
    let dotted = |name: &str| {
        (files.iter().enumerate())
            .filter(|(_, file)| file.kind == Kind::Source)
            .find_map(|(index, file)| {
                (0..file.sections.len())
                    .find(|&at| {
                        file.parent[at].is_some()
                            && file.sections[at].name.as_deref() == Some(name)
                            && asked.spellings.contains(&file.qualified(at))
                    })
                    .map(|at| (index, at))
            })
    };
    let mut picks: Vec<Pick> = Vec::new();
    for &(name, shaped) in names {
        let found = (shaped.then(|| dotted(name)).flatten())
            .or_else(|| best(name, false, shaped))
            .or_else(|| shaped.then(|| best(name, true, shaped)).flatten());
        // `ManyToMany.update` is that method, not the whole class it names.
        let found = found.map(|(file, at)| {
            let item = &files[file];
            let member = (0..item.sections.len()).find(|&inner| {
                item.parent[inner] == Some(at) && asked.spellings.contains(&item.qualified(inner))
            });
            (file, member.unwrap_or(at))
        });
        if let Some((file, at)) = found {
            if let Some(outline) = module::module_outline(files, file, at) {
                for pick in outline {
                    if !picks.iter().any(|p| p.file == pick.file && p.at == pick.at) {
                        picks.push(pick);
                    }
                }
                continue;
            }
            // A module outline may already hold it as an outline entry; a
            // name the prompt writes is still shown whole.
            match picks
                .iter_mut()
                .find(|pick| pick.file == file && pick.at == at)
            {
                Some(existing) => existing.whole = true,
                None => picks.push(Pick {
                    file,
                    at,
                    base: false,
                    whole: true,
                }),
            }
        }
    }
    // A fix to `SortedList.update` usually has to be made again in the
    // `SortedKeyList.update` overriding it further down the same file; its
    // first line points there without showing it. A method written with its
    // class (`Store.load`) means that class's only.
    // Each one goes right after the method it overrides, where it is read.
    let unscoped = |pick: &Pick| {
        let file = &files[pick.file];
        file.parent[pick.at].is_some() && !asked.spellings.contains(&file.qualified(pick.at))
    };
    let mut placed: Vec<Pick> = Vec::with_capacity(picks.len());
    for pick in std::mem::take(&mut picks) {
        let file = &files[pick.file];
        let name = file.sections[pick.at].name.as_deref();
        let scoped = !unscoped(&pick);
        let source = pick.file;
        let at_pick = pick.at;
        if let Some(early) = placed
            .iter_mut()
            .find(|p| p.file == source && p.at == at_pick)
        {
            // Placed early as an override, it keeps what the prompt gave it.
            *early = pick;
            continue;
        }
        placed.push(pick);
        if scoped {
            continue;
        }
        let same = (0..file.sections.len()).filter(|&at| {
            at != at_pick
                && file.parent[at].is_some()
                && !file.container(at)
                && file.sections[at].name.as_deref() == name
        });
        for at in same.take(MAX_OVERRIDES) {
            let taken = |p: &Pick| p.file == source && p.at == at;
            if !placed.iter().any(taken) {
                placed.push(Pick {
                    file: source,
                    at,
                    base: true,
                    whole: false,
                });
            }
        }
    }
    picks = placed;
    if picks.is_empty() {
        for (file, item) in files.iter().enumerate().filter(|(_, item)| in_named(item)) {
            // A function left to be written is the one a prompt naming only
            // its file means: "last is not implemented (more.py)".
            let pick = |at, whole| Pick {
                file,
                at,
                base: false,
                whole,
            };
            let stubs: Vec<usize> = (0..item.sections.len())
                .filter(|&at| !item.container(at) && rename::stubbed(item, at))
                .take(MAX_STUBS)
                .collect();
            if stubs.is_empty() && outline {
                picks.extend(more::outline(item).map(|at| pick(at, false)));
            }
            picks.extend(stubs.into_iter().map(|at| pick(at, true)));
        }
    }
    let helping = picks
        .iter()
        .find(|pick| {
            let file = &files[pick.file];
            pick.whole && !file.container(pick.at) && rename::stubbed(file, pick.at)
        })
        .map(|stub| helpers(files, stub, |name| best(name, false, true)))
        .unwrap_or_default();
    for (file, at) in helping {
        if !picks.iter().any(|pick| pick.file == file && pick.at == at) {
            picks.push(Pick {
                file,
                at,
                base: true,
                whole: true,
            });
        }
    }
    let mut bases = Vec::new();
    for pick in picks
        .iter()
        .filter(|pick| files[pick.file].container(pick.at))
    {
        let file = &files[pick.file];
        let opening = file.opening(pick.at);
        let words = opening.split(|c: char| !(c.is_alphanumeric() || c == '_'));
        for word in words.skip(2).filter(|word| !word.is_empty()) {
            let Some(at) = top(file, &term_form(word)) else {
                continue;
            };
            let taken = |p: &Pick| p.file == pick.file && p.at == at;
            if at != pick.at && !picks.iter().any(taken) && !bases.iter().any(taken) {
                bases.push(Pick {
                    file: pick.file,
                    at,
                    base: true,
                    whole: false,
                });
            }
        }
    }
    picks.extend(bases);
    picks.truncate(MAX_NAMED_DEFINITIONS);
    picks
}

/// What a function left to be written builds on: the constructor of the
/// class holding it, where the state it reads is set up (`ManyToMany.update`
/// needs `__init__`), and the definitions its docstring writes as code
/// (`zip_broadcast` raises ``UnequalIterablesError``), a method of the same
/// class first, then any found by `find`; then the nearest definition named
/// like it.
fn helpers(
    files: &[File],
    stub: &Pick,
    find: impl Fn(&str) -> Option<(usize, usize)>,
) -> Vec<(usize, usize)> {
    let file = &files[stub.file];
    let section = &file.sections[stub.at];
    let sibling = |name: &str| {
        let outer = file.parent[stub.at]?;
        (0..file.sections.len())
            .find(|&at| {
                at != stub.at
                    && file.parent[at] == Some(outer)
                    && file.sections[at].name.as_deref() == Some(name)
            })
            .map(|at| (stub.file, at))
    };
    let mut found: Vec<(usize, usize)> = CONSTRUCTORS
        .iter()
        .find_map(|&name| sibling(name))
        .into_iter()
        .collect();
    let body = (file.lines)
        .get(section.start - 1..section.end.min(file.lines.len()))
        .unwrap_or_default();
    for word in body.iter().flat_map(|line| written_as_code(line)) {
        let name = term_form(word);
        if found.len() == MAX_HELPERS || section.name.as_deref() == Some(name.as_str()) {
            continue;
        }
        let at = sibling(&name).or_else(|| find(&name));
        if let Some(at) = at.filter(|at| *at != (stub.file, stub.at) && !found.contains(at)) {
            found.push(at);
        }
    }
    // A function named like it, nearest first, is often written the same
    // way: `combination_index` beside `permutation_index`.
    let own = parts(&written_name(file.opening(stub.at)).unwrap_or_default());
    let alike = (0..file.sections.len())
        .filter(|&at| at != stub.at && file.parent[at] == file.parent[stub.at])
        .filter(|&at| !file.container(at) && !rename::stubbed(file, at))
        .filter(|&at| {
            written_name(file.opening(at))
                .is_some_and(|name| parts(&name).iter().any(|part| own.contains(part)))
        })
        .min_by_key(|&at| file.sections[at].start.abs_diff(section.start));
    if let Some(at) =
        alike.filter(|at| found.len() < MAX_HELPERS && !found.contains(&(stub.file, *at)))
    {
        found.push((stub.file, at));
    }
    found
}

/// The words of a name, lowercased, of three letters or more:
/// `combination_index` and `combinationIndex` are `combination` and `index`.
pub(super) fn parts(name: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut part = String::new();
    let mut lower = false;
    for c in name.chars() {
        if c == '_' || (c.is_uppercase() && lower) {
            parts.push(std::mem::take(&mut part));
        }
        lower = c.is_lowercase();
        if c != '_' {
            part.extend(c.to_lowercase());
        }
    }
    parts.push(part);
    parts.retain(|part| part.len() >= 3);
    parts
}

/// The names `line` writes between backticks: `name`, ``name``,
/// :func:`name` or `module.name()`, by their last part.
fn written_as_code(line: &str) -> impl Iterator<Item = &str> {
    let parts: Vec<&str> = line.split('`').collect();
    let last = parts.len().saturating_sub(1);
    (parts.into_iter().enumerate())
        .filter(move |(index, _)| (1..last).contains(index))
        .map(|(_, part)| part.trim_end_matches("()"))
        .filter(|part| {
            !part.is_empty()
                && part
                    .chars()
                    .all(|c| c.is_alphanumeric() || matches!(c, '_' | '.'))
        })
        .filter_map(|part| part.rsplit('.').next())
        .filter(|name| {
            name.chars()
                .next()
                .is_some_and(|c| c.is_alphabetic() || c == '_')
        })
}

/// For a prompt whose words are placed nowhere, the outline of the file it
/// names, else of the one source file named for one of its words: "add
/// metadata to route" is about `route.go`, though `route` is in every file of
/// the project, and "encoding a path gives %2520" about `encoding.ts`, though
/// no line of code says `encoding`.
pub(super) fn outlined(
    files: &[File],
    names: &[(&str, bool)],
    sought: &[Sought],
    asked: &Asked,
) -> Vec<Pick> {
    let named = named_definitions(files, names, asked, true);
    if !named.is_empty() || asked.changes || !asked.named.is_empty() {
        return named;
    }
    let stem = |file: &File| {
        let name = file.path.rsplit('/').next().unwrap_or(file.path);
        term_form(name.rsplit_once('.').map_or(name, |(stem, _)| stem))
    };
    let mut matching = (files.iter().enumerate())
        .filter(|(_, file)| file.kind == Kind::Source && !more::sample(file.path))
        .filter(|(_, file)| {
            let stem = stem(file);
            !GENERIC_STEMS.contains(&stem.as_str())
                && (sought.iter()).any(|item| !item.phrase && item.text == stem)
        });
    match (matching.next(), matching.next()) {
        (Some((index, file)), None) => {
            // The type the file is named for, `Route` in `route.go`, is what
            // a request about it changes: short, it is shown whole.
            let stem = stem(file);
            let named_for = |at: usize| {
                let section = &file.sections[at];
                section.name.as_deref() == Some(stem.as_str())
                    && section.end + 1 - section.start <= MAX_STEM_LINES
            };
            more::outline(file)
                .map(|at| Pick {
                    file: index,
                    at,
                    base: false,
                    whole: named_for(at),
                })
                .collect()
        }
        _ => Vec::new(),
    }
}

#[cfg(test)]
#[path = "context_assistance_prompt_map_pick_tests.rs"]
mod tests;

/// What a method sharing its name with one picked before it, in another
/// class of the same file, says: which one a change to usually belongs here too.
pub(super) fn overriding(files: &[File], before: &[Pick], pick: &Pick) -> Option<String> {
    let file = &files[pick.file];
    let name = file.sections[pick.at].name.as_deref()?;
    file.parent[pick.at]?;
    let earlier = before.iter().find(|other| {
        other.file == pick.file
            && other.at != pick.at
            && file.parent[other.at].is_some()
            && file.parent[other.at] != file.parent[pick.at]
            && file.sections[other.at].name.as_deref() == Some(name)
    })?;
    let other = file.qualified(earlier.at);
    let said = "usually belongs here too";
    Some(format!(
        "\n  the same method in another class: a change to `{other}` {said}"
    ))
}

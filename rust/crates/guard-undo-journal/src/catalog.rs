//! The rebuildable catalog: directories a package manager or a build
//! recreates, which the journal does not keep.
//!
//! A rule names a directory. It matches by name alone, or only when one of
//! its `beside` files sits next to the directory, or one of its `inside`
//! files sits in it. A rule with a `parent` matches only inside a directory
//! of that name, so `.yarn/cache` is rebuildable while `.yarn/patches`, which
//! holds installation inputs, is kept. The files are looked up without following links, so a
//! link cannot make a kept directory look rebuildable.

use std::ffi::OsStr;
use std::path::Path;
use std::sync::OnceLock;

use serde::Deserialize;

const DATA: &str = include_str!("../data/rebuildable-paths.v1.json");
const SCHEMA: &str = "guard-rebuildable-paths.v1";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    schema: String,
    #[allow(dead_code)]
    description: String,
    directories: Vec<Rule>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    name: String,
    #[serde(default)]
    parent: Option<String>,
    #[serde(default)]
    beside: Vec<String>,
    #[serde(default)]
    inside: Vec<String>,
}

/// The parsed catalog.
#[derive(Debug)]
pub struct Catalog {
    rules: Vec<Rule>,
}

impl Catalog {
    /// The catalog this build ships. A catalog that does not parse is a build
    /// defect a unit test catches; at run time it keeps everything.
    pub fn shipped() -> &'static Catalog {
        static SHIPPED: OnceLock<Catalog> = OnceLock::new();
        SHIPPED.get_or_init(|| Self::parse(DATA).unwrap_or(Catalog { rules: Vec::new() }))
    }

    fn parse(text: &str) -> Option<Catalog> {
        let document: Document = serde_json::from_str(text).ok()?;
        if document.schema != SCHEMA {
            return None;
        }
        let names_ok = document.directories.iter().all(|rule| {
            plain_name(&rule.name)
                && rule.parent.as_deref().is_none_or(plain_name)
                && rule.beside.iter().all(|name| plain_name(name))
                && rule.inside.iter().all(|name| plain_name(name))
        });
        names_ok.then_some(Catalog {
            rules: document.directories,
        })
    }

    /// Whether the directory `name`, inside `parent`, is rebuildable.
    pub fn rebuildable(&self, parent: &Path, name: &OsStr) -> bool {
        let Some(name) = name.to_str() else {
            return false;
        };
        let parent_name = parent.file_name().and_then(OsStr::to_str);
        self.rules.iter().any(|rule| {
            rule.name == name
                && rule
                    .parent
                    .as_deref()
                    .is_none_or(|wanted| parent_name == Some(wanted))
                && (rule.beside.is_empty() && rule.inside.is_empty()
                    || rule.beside.iter().any(|file| present(&parent.join(file)))
                    || rule
                        .inside
                        .iter()
                        .any(|file| present(&parent.join(name).join(file))))
        })
    }
}

fn plain_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn present(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|meta| !meta.file_type().is_symlink())
}

#[cfg(test)]
#[path = "catalog_tests.rs"]
mod tests;

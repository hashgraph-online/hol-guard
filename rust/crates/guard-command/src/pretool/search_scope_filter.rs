//! Claude `Grep` `glob` and `type` filters, modeled on ripgrep precedence.
//!
//! ripgrep applies `--glob` overrides before ignore files: an exclusion
//! always skips, and when any inclusion exists a file is searched exactly
//! when an inclusion matches, even if an ignore file lists it. `--type`
//! narrows only files that no override or ignore rule already decided.

use super::search_scope_glob::{expand_braces, glob_matches};
use serde_json::{Map, Value};
use std::borrow::Cow;

/// Code-only type definitions from ripgrep 15.1. Data types such as `sh`
/// (which includes `.env`), `json`, or `yaml` are deliberately absent, so
/// they never narrow the modeled scope.
const CODE_TYPES: &[(&str, &[&str])] = &[
    ("c", &["*.[chH]", "*.[chH].in", "*.cats"]),
    (
        "cpp",
        &[
            "*.[ChH]",
            "*.[ChH].in",
            "*.[ch]pp",
            "*.[ch]pp.in",
            "*.[ch]xx",
            "*.[ch]xx.in",
            "*.cc",
            "*.cc.in",
            "*.hh",
            "*.hh.in",
            "*.inl",
        ],
    ),
    ("cs", &["*.cs"]),
    ("css", &["*.css", "*.scss"]),
    ("dart", &["*.dart"]),
    ("go", &["*.go"]),
    ("js", &["*.cjs", "*.js", "*.jsx", "*.mjs", "*.vue"]),
    ("kotlin", &["*.kt", "*.kts"]),
    ("lua", &["*.lua"]),
    ("py", &["*.py", "*.pyi"]),
    ("rust", &["*.rs"]),
    ("scala", &["*.sbt", "*.scala"]),
    ("svelte", &["*.svelte", "*.svelte.ts"]),
    ("swift", &["*.swift"]),
    ("ts", &["*.cts", "*.mts", "*.ts", "*.tsx"]),
    ("vue", &["*.vue"]),
    ("zig", &["*.zig"]),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Override {
    Searched,
    Skipped,
    Undecided,
}

#[derive(Clone, Debug)]
pub(super) struct SearchFilter {
    include: Vec<String>,
    exclude: Vec<String>,
    types: &'static [&'static str],
    /// An inclusion that holds a `/` matches the path a walk reaches an
    /// entry by, not its name, so the walk must offer that path.
    path_shaped: bool,
    /// The search root's own path from the directory those paths are
    /// matched against, empty when the two are the same directory.
    base: String,
    /// Inclusions are stored lowercased and matched against lowercased
    /// names, for a host that may select names regardless of letter case.
    fold_case: bool,
    /// Every path a path-shaped inclusion may be matched against when the
    /// host's match base is unknown: an entry is selected when any of them,
    /// joined to its path from the root, matches. Empty means `base` alone.
    bases: Vec<String>,
    /// The host opens everything below a folder an inclusion names, so an
    /// entry is selected when its own name or any folder above it matches.
    whole_folders: bool,
}

impl SearchFilter {
    /// `None` means the filter cannot be modeled and no proof may be claimed.
    /// A path-shaped inclusion is never modeled here: see
    /// [`Self::from_input_with_bases`].
    pub(super) fn from_input(input: &Map<String, Value>) -> Option<Self> {
        Self::from_input_with_bases(input, None)
    }

    /// Like [`Self::from_input`], but a path-shaped inclusion such as
    /// `.github/workflows/*.yml` is modeled against every path in `bases`.
    /// ripgrep matches such a glob against an entry's path with the
    /// directory it runs in stripped off, and the host does not say which
    /// directory that is, so the caller lists every reading: the search
    /// root's path from each of its ancestors, and the whole path. An entry
    /// counts as selected when any reading matches, which selects at least
    /// what the host does.
    pub(super) fn from_input_with_bases(
        input: &Map<String, Value>,
        bases: Option<Vec<String>>,
    ) -> Option<Self> {
        let mut filter = Self {
            include: Vec::new(),
            exclude: Vec::new(),
            types: &[],
            path_shaped: false,
            base: String::new(),
            fold_case: false,
            bases: Vec::new(),
            whole_folders: false,
        };
        if let Some(kind) = input.get("type") {
            let kind = kind.as_str()?;
            filter.types = CODE_TYPES
                .iter()
                .find(|(name, _)| *name == kind)
                .map_or(&[][..], |(_, globs)| *globs);
        }
        let Some(glob) = input.get("glob") else {
            return Some(filter);
        };
        let glob = glob.as_str()?;
        // Hosts may split lists on whitespace or commas; that would add
        // globs this proof did not model.
        if glob.is_empty() || glob.contains(char::is_whitespace) || has_top_level_comma(glob) {
            return None;
        }
        // ripgrep reads a glob that starts with `#` as a comment and drops
        // it, so the search would run without the narrowing.
        if glob.starts_with('#') {
            return None;
        }
        let (negated, body) = match glob.strip_prefix('!') {
            Some(rest) => (true, rest),
            None => (false, glob),
        };
        let expanded = expand_braces(body).ok()?;
        for pattern in &expanded {
            glob_matches(pattern, "probe").ok()?;
        }
        if expanded.iter().any(|pattern| pattern.contains('/')) {
            // Path-shaped globs depend on ripgrep's match base. Without the
            // readings of that base an inclusion could reach ignored files,
            // so no proof is claimed; an exclusion is dropped so it never
            // hides a file.
            if negated {
                return Some(filter);
            }
            let bases = bases.filter(|bases| !bases.is_empty())?;
            if !single_width_wildcards_absent(glob)
                || expanded.iter().any(|pattern| {
                    pattern.starts_with('/')
                        || pattern.ends_with('/')
                        || pattern.contains("//")
                        || pattern.contains('\\')
                        || pattern.split('/').any(|part| part == "." || part == "..")
                })
            {
                return None;
            }
            filter.include = expanded;
            filter.path_shaped = true;
            filter.bases = bases;
            return Some(filter);
        }
        if negated {
            filter.exclude = expanded;
        } else {
            if !single_width_wildcards_absent(glob) {
                return None;
            }
            filter.include = expanded;
        }
        Some(filter)
    }

    /// The inclusions of shell `rg -g` options. A shell passes each glob
    /// whole. A glob that holds a `/` matches against the path from the
    /// search root, so it is modeled against that path; a glob without one
    /// matches a name at any depth. An inclusion overrides both the hidden
    /// and the ignore rules, so a glob that could select `.git` is modeled
    /// only when the walk can offer `.git` the same match.
    pub(super) fn from_rg_inclusions(globs: &[&str]) -> Option<Self> {
        let mut include = Vec::new();
        let mut path_shaped = false;
        for glob in globs {
            // A comment-shaped glob can be ignored, and some ripgrep
            // versions trim trailing whitespace before matching. The
            // bounded matcher does neither, so these inputs cannot narrow
            // a hidden-file proof across supported ripgrep versions.
            if glob.starts_with('!')
                || glob.starts_with('#')
                || glob.trim_end() != *glob
                || glob.contains('\\')
                || !single_width_wildcards_absent(glob)
            {
                return None;
            }
            for pattern in expand_braces(glob).ok()? {
                // A rooted glob, a directory glob and one that climbs out
                // each match against a base this walk does not model.
                if pattern.starts_with('/')
                    || pattern.ends_with('/')
                    || pattern.contains("//")
                    || pattern.split('/').any(|component| component == "..")
                {
                    return None;
                }
                // Reject a pattern the bounded matcher cannot evaluate.
                glob_matches(&pattern, "probe").ok()?;
                path_shaped |= pattern.contains('/');
                include.push(pattern);
            }
        }
        if !path_shaped
            && include
                .iter()
                .any(|pattern| glob_matches(pattern, ".git").unwrap_or(true))
        {
            // Without a path to match, the walk cannot model which `.git`
            // such a glob reaches, and it always skips that directory.
            return None;
        }
        (!include.is_empty()).then_some(Self {
            include,
            exclude: Vec::new(),
            types: &[],
            path_shaped,
            base: String::new(),
            fold_case: false,
            bases: Vec::new(),
            whole_folders: false,
        })
    }

    /// The pattern of a names-only glob tool (Claude and Qoder `Glob`, Oh My
    /// Pi `glob`), relative to the folder it lists. It is modeled as a
    /// ripgrep inclusion, which selects at least what each host's matcher
    /// does: a pattern without a `/` matches a name at any depth, and one
    /// with a `/` matches the path from that folder. Both sides are folded
    /// to lower case, so a host that ignores letter case selects no more.
    ///
    /// A leading `./` names the listed folder itself and is dropped. Any
    /// other `.` or `..` component is refused: the walk renders paths
    /// without them, so the proof could select less than the host.
    pub(super) fn from_glob_tool(pattern: &str) -> Option<Self> {
        let pattern = pattern.strip_prefix("./").unwrap_or(pattern);
        if pattern.split('/').any(|part| part == "." || part == "..") {
            return None;
        }
        let folded = pattern.to_lowercase();
        let mut filter = Self::from_rg_inclusions(&[folded.as_str()])?;
        filter.fold_case = true;
        Some(filter)
    }

    /// The last components of an Oh My Pi `grep` path glob. The host opens a
    /// file one of them names and every file below a folder one names, and
    /// reading each at any depth selects at least what the whole glob does.
    pub(super) fn from_path_glob_names(names: &[&str]) -> Option<Self> {
        let folded: Vec<String> = names.iter().map(|name| name.to_lowercase()).collect();
        let folded: Vec<&str> = folded.iter().map(String::as_str).collect();
        let mut filter = Self::from_rg_inclusions(&folded).filter(|filter| !filter.path_shaped)?;
        filter.fold_case = true;
        filter.whole_folders = true;
        Some(filter)
    }

    fn folded<'a>(&self, text: &'a str) -> Cow<'a, str> {
        if self.fold_case {
            Cow::Owned(text.to_lowercase())
        } else {
            Cow::Borrowed(text)
        }
    }

    /// A copy whose walk renders every entry under `base`, the search
    /// root's own path from the directory ripgrep matches a path-shaped
    /// inclusion against. Empty when the two are the same directory.
    pub(super) fn rooted_at(&self, base: String) -> Self {
        Self {
            base,
            ..self.clone()
        }
    }

    /// Where a walk of the search root starts its paths.
    pub(super) fn base(&self) -> &str {
        &self.base
    }

    /// Apply glob overrides to one entry. `relative` is the entry's path
    /// from the search root, which a path-shaped inclusion matches against.
    /// Directory exclusions are not modeled, so a directory is never
    /// skipped by one here; a directory no path-shaped inclusion can reach
    /// past holds nothing the search reads, so it is.
    pub(super) fn override_for(&self, name: &str, relative: &str, is_directory: bool) -> Override {
        if !is_directory
            && self
                .exclude
                .iter()
                .any(|pattern| glob_matches(pattern, name).unwrap_or(false))
        {
            return Override::Skipped;
        }
        if self.include.is_empty() {
            return Override::Undecided;
        }
        if self.includes(name, relative) {
            return Override::Searched;
        }
        if is_directory && (!self.path_shaped || self.reaches_past(relative)) {
            Override::Undecided
        } else {
            Override::Skipped
        }
    }

    /// Whether a link the walk meets can never be printed: it leads to a
    /// regular file, so the only name it adds is its own, and that name
    /// matches no inclusion. A listing host prints only the names its
    /// pattern selects, so neither the link's name nor where it leads is
    /// shown. A link to a folder, or one that does not resolve, is left to
    /// the walk's own screens.
    pub(super) fn never_prints_file_link(
        &self,
        name: &str,
        relative: &str,
        target: Option<&std::path::Path>,
    ) -> bool {
        target.is_some_and(std::path::Path::is_file)
            && matches!(self.override_for(name, relative, false), Override::Skipped)
    }

    /// Whether an inclusion can match a path below `relative`. A glob
    /// without a `/` matches a name at any depth, so it always can.
    fn reaches_past(&self, relative: &str) -> bool {
        self.readings(relative)
            .iter()
            .any(|reading| self.reaches_past_from(reading))
    }

    /// Every path an inclusion may be matched against for an entry at
    /// `relative`: that path alone, or under each reading of the base.
    fn readings<'a>(&self, relative: &'a str) -> Vec<Cow<'a, str>> {
        if self.bases.is_empty() {
            return vec![Cow::Borrowed(relative)];
        }
        self.bases
            .iter()
            .map(|base| match (base.is_empty(), relative.is_empty()) {
                (true, _) => Cow::Borrowed(relative),
                (false, true) => Cow::Owned(base.clone()),
                (false, false) => Cow::Owned(format!("{base}/{relative}")),
            })
            .collect()
    }

    fn reaches_past_from(&self, relative: &str) -> bool {
        self.include.iter().any(|pattern| {
            if !pattern.contains('/') {
                return true;
            }
            let mut components = pattern.split('/');
            for part in relative.split('/') {
                let Some(component) = components.next() else {
                    return false;
                };
                if component == "**" {
                    return true;
                }
                if !glob_matches(component, &self.folded(part)).unwrap_or(true) {
                    return false;
                }
            }
            components.next().is_some()
        })
    }

    /// Whether an inclusion matches against the path from ripgrep's match
    /// base rather than an entry's name.
    pub(super) fn is_path_shaped(&self) -> bool {
        self.path_shaped
    }

    /// Whether ripgrep's walk enters `.git` rather than passing it over as
    /// a hidden directory: only an inclusion that matches it does that.
    pub(super) fn selects_git(&self, name: &str, relative: &str) -> bool {
        self.path_shaped && self.includes(name, relative)
    }

    fn includes(&self, name: &str, relative: &str) -> bool {
        let readings = self.readings(relative);
        self.include.iter().any(|pattern| {
            if pattern.contains('/') {
                readings
                    .iter()
                    .any(|reading| glob_matches(pattern, &self.folded(reading)).unwrap_or(true))
            } else {
                let named = |name: &str| glob_matches(pattern, &self.folded(name)).unwrap_or(true);
                named(name) || (self.whole_folders && relative.split('/').any(named))
            }
        })
    }

    /// The inclusion patterns, as this filter models them.
    pub(super) fn inclusions(&self) -> &[String] {
        &self.include
    }

    pub(super) fn type_allows(&self, name: &str) -> bool {
        self.types.is_empty()
            || self
                .types
                .iter()
                .any(|pattern| glob_matches(pattern, name).unwrap_or(true))
    }
}

/// Whether a glob leaves out the two constructs this matcher reads a byte at
/// a time while a search reads them a character at a time.
///
/// `?` consumes one byte here and one character in both grep and ripgrep, so
/// `?.env` would model a multi-byte name as unselected while the search opens
/// it. A bracket is worse: `[[:punct:]]` is a named class to a search and an
/// ordinary set of bytes to `glob_matches`, so the two disagree about which
/// names it selects. An inclusion that holds either one is left unmodeled.
fn single_width_wildcards_absent(glob: &str) -> bool {
    !glob.contains(['?', '[', ']'])
}

fn has_top_level_comma(glob: &str) -> bool {
    let mut depth = 0_i32;
    for character in glob.chars() {
        match character {
            '{' => depth += 1,
            '}' => depth -= 1,
            ',' if depth == 0 => return true,
            _ => {}
        }
    }
    false
}

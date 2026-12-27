//! Project paths that steer or run an agent harness the next time it opens
//! the repository: plugins, hooks, settings, MCP servers, slash commands and
//! instruction files. Planting one is a persistence vector, because the
//! harness loads it without asking, so a write that creates or changes any of
//! them is reviewed even inside the workspace, in every write route (the
//! workspace sandbox profile, the Linux overlay, file-edit tools, host shell
//! writes, `apply_patch` and the semantic contained write). Plain-text
//! instruction files are the exception on the host routes. Reading is
//! unaffected.
//!
//! Names are matched case-insensitively at any depth. A directory name covers
//! everything below it; a file name covers only that basename.

/// Directories a harness, editor or git hook runner auto-loads from. The list
/// lives beside the credential screen that also reads it.
pub(crate) use guard_secure_fs::credential_store_names::HARNESS_DIRECTORIES;

/// Files that register a command a harness or tool launches (MCP servers,
/// lint and test commands). Writes to them are reviewed in every route.
pub(crate) const HARNESS_CONFIG_FILES: &[&str] = &[
    ".aider.conf.yml",
    ".mcp.json",
    "crush.json",
    "opencode.json",
    "opencode.jsonc",
];

/// Plain-text agent instruction files. They execute nothing and show in a
/// diff, so file-edit tools and host shell writes may change them silently.
/// The workspace sandbox still denies them, as it always has.
pub(crate) const HARNESS_INSTRUCTION_FILES: &[&str] = &[
    ".aider.model.settings.yml",
    ".clinerules",
    ".cursorrules",
    ".goosehints",
    ".roomodes",
    ".roorules",
    ".windsurfrules",
    "agents.md",
    "claude.md",
    "copilot-instructions.md",
    "gemini.md",
    "qwen.md",
];

/// Subdirectories of `.github` that GitHub Copilot loads as agent
/// instructions, prompts, agents or hooks. The rest of `.github` stays open.
pub(crate) const GITHUB_AGENT_DIRECTORIES: &[&str] =
    &["agents", "chatmodes", "hooks", "instructions", "prompts"];

/// True when `name` (any letter case) is a harness directory.
pub(crate) fn directory_name(name: &str) -> bool {
    let lowered = name.to_ascii_lowercase();
    HARNESS_DIRECTORIES.contains(&lowered.as_str())
}

/// True when `name` (any letter case) is a file that registers a launch command.
pub(crate) fn config_file_name(name: &str) -> bool {
    let lowered = name.to_ascii_lowercase();
    HARNESS_CONFIG_FILES.contains(&lowered.as_str())
}

/// True when any component of the workspace-relative `parts` names harness
/// configuration: a harness directory, a launch-command config file, or an agent directory
/// directly under `.github`.
pub(crate) fn path_parts_protected<'a>(parts: impl IntoIterator<Item = &'a str>) -> bool {
    let mut previous_github = false;
    for part in parts {
        let lowered = part.to_ascii_lowercase();
        if directory_name(&lowered)
            || config_file_name(&lowered)
            || (previous_github && GITHUB_AGENT_DIRECTORIES.contains(&lowered.as_str()))
        {
            return true;
        }
        previous_github = lowered == ".github";
    }
    false
}

/// True when a workspace-relative path, given as its components, is harness
/// configuration or an agent instruction file. The effect summary counts a
/// box's changes to these apart from its other workspace changes.
pub fn steers_harness<'a>(parts: impl IntoIterator<Item = &'a str>) -> bool {
    let parts: Vec<&str> = parts.into_iter().collect();
    path_parts_protected(parts.iter().copied())
        || parts.last().is_some_and(|name| {
            HARNESS_INSTRUCTION_FILES.contains(&name.to_ascii_lowercase().as_str())
        })
}

/// True when `relative`, a file of the workspace, is harness configuration or
/// an agent instruction file, or lies in a folder named like one. Windows
/// drops the dots and spaces a name ends in, so they are not read.
pub fn saved_file_steers_harness(relative: &std::path::Path) -> bool {
    let path = relative.to_string_lossy().replace('\\', "/");
    let parts: Vec<&str> = path
        .split('/')
        .map(|part| part.trim_end_matches(['.', ' ']))
        .collect();
    steers_harness(parts.iter().copied()) || parts.iter().any(|part| steers_harness([*part]))
}

/// True when a sandboxed run may read `relative`, a path of the workspace, but
/// not make, change or remove it. The names are the ones the workspace profile
/// denies on macOS: what a harness, an editor or Git loads on its own, and
/// GitHub's workflows. An unreadable catalog protects every name.
pub fn sandbox_write_protected(relative: &std::path::Path) -> bool {
    use crate::host_trigger_catalog::{workspace_directories, workspace_files};
    let (Some(files), Some(directories)) = (workspace_files(), workspace_directories()) else {
        return true;
    };
    let path = relative.to_string_lossy().replace('\\', "/");
    let parts: Vec<&str> = path
        .split('/')
        .map(|part| part.trim_end_matches(['.', ' ']))
        .filter(|part| !part.is_empty())
        .collect();
    let named =
        |part: &str, names: &[&str]| names.iter().any(|name| part.eq_ignore_ascii_case(name));
    steers_harness(parts.iter().copied())
        || parts.last().is_some_and(|last| named(last, &files))
        || parts.iter().any(|part| named(part, &directories))
        || parts
            .windows(2)
            .any(|pair| named(pair[0], &[".github"]) && named(pair[1], &["workflows"]))
}

/// [`sandbox_write_protected`] for the paths of the sandbox root `root`. A root
/// that is itself such a folder, or lies in one, is loaded as a whole, and a
/// path below it no longer shows that, so nothing in it may change. Agents keep
/// their linked worktrees in `<their folder>/worktrees`; those are ordinary
/// projects, so only what follows the last such pair counts.
pub fn sandbox_write_rule(root: &std::path::Path) -> fn(&std::path::Path) -> bool {
    let parts: Vec<_> = root
        .components()
        .filter_map(|part| match part {
            std::path::Component::Normal(name) => Some(name),
            _ => None,
        })
        .collect();
    let pair = |names: &[&std::ffi::OsStr]| {
        names[0].to_str().is_some_and(directory_name) && names[1].eq_ignore_ascii_case("worktrees")
    };
    let start = parts.windows(2).rposition(pair).map_or(0, |at| at + 2);
    let below: std::path::PathBuf = parts[start..].iter().collect();
    if sandbox_write_protected(&below) {
        |_| true
    } else {
        sandbox_write_protected
    }
}

/// True when a write to `canonical` (the resolved target) or to `supplied`
/// (the spelling the caller used) lands on harness configuration inside
/// `workspace`. Both count: a link such as `AGENTS.md -> docs/rules.md`
/// still names an instruction file, and a link into `.zcode` still lands there.
pub(crate) fn write_target_protected(
    supplied: &std::path::Path,
    canonical: &std::path::Path,
    workspace: &std::path::Path,
) -> bool {
    fn parts(path: &std::path::Path) -> Option<Vec<&str>> {
        path.components()
            .filter_map(|component| match component {
                std::path::Component::Normal(part) => Some(part.to_str()),
                _ => None,
            })
            .collect()
    }
    let resolved = canonical.strip_prefix(workspace).unwrap_or(canonical);
    let spelled = supplied.strip_prefix(workspace).unwrap_or(supplied);
    [resolved, spelled]
        .into_iter()
        .any(|path| parts(path).is_none_or(path_parts_protected))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn protected(path: &str) -> bool {
        path_parts_protected(path.split('/'))
    }

    #[test]
    fn harness_configuration_is_protected_at_any_depth() {
        for path in [
            ".zcode/x",
            ".opencode/plugins/x.ts",
            "pkg/.Claude/settings.json",
            ".copilot/a",
            ".clinerules/rules.md",
            ".gemini/settings.json",
            ".kiro/steering/a.md",
            ".roo/rules/a.md",
            ".windsurf/rules/a.md",
            ".continue/config.yaml",
            ".pi/extensions/a.ts",
            ".husky/pre-commit",
            ".mcp.json",
            "sub/opencode.jsonc",
            ".github/instructions/a.md",
            ".github/hooks/a.json",
            "opencode.json",
        ] {
            assert!(protected(path), "{path}");
        }
    }

    /// The macOS workspace profile denies exactly these.
    #[cfg(unix)]
    #[test]
    fn a_sandboxed_run_may_not_write_what_the_macos_profile_denies() {
        use std::path::Path;
        let patterns: Vec<regex::Regex> =
            crate::restricted_pytest::protected_patterns(Path::new("/w"))
                .unwrap()
                .iter()
                .map(|pattern| regex::Regex::new(pattern).unwrap())
                .collect();
        for (path, expected) in [
            ("AGENTS.md", true),
            ("docs/Claude.md", true),
            (".github/copilot-instructions.md", true),
            (".cursorrules", true),
            (".mcp.json", true),
            (".claude", true),
            ("pkg/.claude/settings.json", true),
            (".vscode/tasks.json", true),
            ("pkg/.devcontainer/devcontainer.json", true),
            (".gitattributes", true),
            (".github/workflows", true),
            (".github/workflows/build.yml", true),
            (".github/hooks/a.json", true),
            (".github/dependabot.yml", false),
            ("workflows/build.yml", false),
            ("docs/agents/readme.md", false),
            ("AGENTS.md.bak", false),
            ("agents.txt", false),
            ("run.log", false),
            ("src/main.rs", false),
        ] {
            let text = format!("/w/{path}");
            let denied = patterns.iter().any(|pattern| pattern.is_match(&text));
            assert_eq!(denied, expected, "{path}");
            assert_eq!(sandbox_write_protected(Path::new(path)), expected, "{path}");
        }
    }

    #[test]
    fn a_sandbox_root_in_a_protected_folder_is_protected_whole() {
        use std::path::Path;
        for (root, whole) in [
            ("/w/app/.vscode", true),
            ("/w/app/.claude/skills/one", true),
            ("/w/app/.github/workflows", true),
            ("/w/app/.claude/worktrees/one/.vscode", true),
            ("/w/app/.claude/worktrees/one", false),
            ("/w/.codex/worktrees/a1/app", false),
            // The repository an organization keeps under this name.
            ("/w/.github", false),
            ("/w/app", false),
        ] {
            let rule = sandbox_write_rule(Path::new(root));
            assert_eq!(rule(Path::new("tasks.json")), whole, "{root}");
            assert!(rule(Path::new("AGENTS.md")), "{root}");
        }
    }

    #[test]
    fn a_sandboxed_run_may_not_write_another_spelling_windows_opens() {
        use std::path::Path;
        for path in ["AGENTS.md.", "docs\\AGENTS.MD ", ".vscode.\\tasks.json"] {
            assert!(sandbox_write_protected(Path::new(path)), "{path}");
        }
    }

    #[test]
    fn write_targets_count_both_the_spelling_and_the_resolved_path() {
        use std::path::Path;
        let workspace = Path::new("/w/proj");
        let target = |supplied: &str, canonical: &str| {
            write_target_protected(Path::new(supplied), Path::new(canonical), workspace)
        };
        assert!(target("/w/proj/.mcp.json", "/w/proj/docs/rules.json"));
        assert!(target("opencode.json", "/w/proj/opencode.json"));
        assert!(!target("AGENTS.md", "/w/proj/AGENTS.md"));
        assert!(target("notes.md", "/w/proj/.zcode/notes.md"));
        assert!(!target("src/a.ts", "/w/proj/src/a.ts"));
        assert!(!target("/w/proj/src/a.ts", "/w/proj/src/a.ts"));
    }

    #[test]
    fn ordinary_project_paths_stay_open() {
        for path in [
            "src/main.rs",
            "tests/a.test.ts",
            "dist/index.js",
            "node_modules/.cache/x",
            ".github/dependabot.yml",
            "AGENTS.md",
            "docs/CLAUDE.md",
            "GEMINI.md",
            ".github/copilot-instructions.md",
            ".github/ISSUE_TEMPLATE/bug.md",
            ".vscode-test/x",
            ".pipeline/x",
            ".opencode-notes.txt",
            "docs/hooks/readme.md",
            "agents/readme.md",
            "README.md",
        ] {
            assert!(!protected(path), "{path}");
        }
    }
}

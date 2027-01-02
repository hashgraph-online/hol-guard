//! Scoring, diagnostics and ordering for the finite Claude category facts.
use super::*;

fn manifest_exists(p: &Package) -> Check {
    let mut findings = Vec::new();
    if !p.exists {
        findings.push(finding(
            "CLAUDE_MANIFEST_MISSING",
            "Claude manifest is missing",
            "The scanner could not find a plugin manifest or a local marketplace declaration.",
            "Add .claude-plugin/plugin.json or .claude-plugin/marketplace.json.",
            p.manifest_location,
            "medium",
        ));
    }
    Check::new(
        "Claude manifest exists",
        4,
        if p.exists {
            "Claude manifest found"
        } else {
            "Claude manifest missing"
        },
        findings,
    )
}

fn required_fields(p: &Package) -> Check {
    let (message, diagnostic) = if p.version_shape == VersionShape::Other {
        (
            "The optional Claude version must be a string.",
            Some(finding(
                "CLAUDE_VERSION_INVALID_TYPE",
                "Claude plugin version must be a string",
                "Claude Code expects a string when a manifest sets a version.",
                "Use a string version or omit the version field.",
                p.manifest_location,
                "medium",
            )),
        )
    } else if !p.name_nonempty_text {
        (
            "Missing required Claude fields: name",
            Some(finding(
                "CLAUDE_FIELD_MISSING_NAME",
                "Claude field \"name\" is missing",
                "The Claude manifest requires a non-empty \"name\" string.",
                "Add \"name\" to the Claude manifest.",
                p.manifest_location,
                "medium",
            )),
        )
    } else {
        ("Claude required fields are present.", None)
    };
    Check::new(
        "Claude manifest fields",
        5,
        message,
        diagnostic.into_iter().collect(),
    )
}

fn marketplace_entry(entry: Option<&Entry>) -> Check {
    let mut findings = Vec::new();
    if let Some(entry) = entry {
        let index = entry.index;
        if let Some(conflicts) = entry.conflicts.0 {
            findings.push(finding("CLAUDE_MARKETPLACE_COMPONENTS_CONFLICT",
                "Claude marketplace entry conflicts with plugin.json",
                format!("Claude Code cannot load plugins[{index}] with strict mode disabled and these component fields present: {}.", slot(conflicts)),
                "Move the declarations to plugin.json or enable strict mode for the entry.", entry.location, "medium"));
        }
        if entry.hooks_invalid {
            findings.push(finding("CLAUDE_MARKETPLACE_HOOKS_INVALID",
                "Claude marketplace hooks must use event arrays",
                format!("Claude Code expects plugins[{index}].hooks to be an inline object mapping events to matcher arrays."),
                "Declare hook matchers inline or move the hook file into the plugin manifest.", entry.location, "medium"));
        }
    }
    let applicable = !findings.is_empty();
    let message = if applicable {
        "The Claude marketplace entry has conflicting or unsupported fields."
    } else {
        "Not a Claude marketplace package."
    };
    Check {
        applicable,
        ..Check::new("Claude marketplace structure", 0, message, findings)
    }
}

fn marketplace_structure(p: &Package) -> Check {
    marketplace_structure_at(p, 0)
}

fn marketplace_structure_at(p: &Package, offset: usize) -> Check {
    if !p.marketplace {
        return marketplace_entry(p.entry.0.as_ref());
    }
    let mut findings = Vec::new();
    if p.root_strict_present {
        findings.push(finding("CLAUDE_MARKETPLACE_STRICT_INVALID",
            "Claude marketplace strict mode is not a root field",
            r#"Claude Code defines "strict" on each plugins[] entry, not at the marketplace root."#,
            r#"Remove root-level "strict". Set boolean "strict" on a plugin entry, or omit it to default to true."#,
            p.marketplace_location, "medium"));
    }
    let Some(plugins) = &p.plugins_strict.0 else {
        findings.insert(
            0,
            finding(
                "CLAUDE_MARKETPLACE_PLUGINS_MISSING",
                "Claude marketplace plugins array missing",
                r#"The Claude marketplace manifest must include a top-level "plugins" array."#,
                r#"Add "plugins": [] to .claude-plugin/marketplace.json."#,
                p.marketplace_location,
                "medium",
            ),
        );
        return Check::new(
            "Claude marketplace structure",
            4,
            r#"Claude marketplace must include a "plugins" array."#,
            findings,
        );
    };
    for (index, strict) in plugins.iter().enumerate() {
        if matches!(strict, StrictShape::Other) {
            findings.push(finding("CLAUDE_MARKETPLACE_STRICT_INVALID",
                "Claude marketplace plugin strict mode is invalid",
                format!(r#"plugins[{}] "strict" must be a boolean when present."#, offset + index),
                r#"Set "strict": true or false on the plugin entry, or omit it to default to true."#,
                p.marketplace_location, "medium"));
        }
    }
    let message = if findings.is_empty() {
        "Claude marketplace shape is valid."
    } else {
        r#"Claude marketplace "strict" must be a per-plugin boolean when present."#
    };
    Check::new("Claude marketplace structure", 4, message, findings)
}

fn relative_paths(p: &Package) -> Check {
    let invalid: Vec<_> = p
        .paths
        .iter()
        .filter(|path| path.shape == StringShape::Other)
        .map(|path| path.field.as_str())
        .collect();
    let message = if invalid.is_empty() {
        "Claude custom paths use ./ relative form.".to_owned()
    } else {
        format!(
            "Non-relative Claude paths found: {}",
            invalid
                .iter()
                .take(3)
                .copied()
                .collect::<Vec<_>>()
                .join(", ")
        )
    };
    let findings = invalid
        .into_iter()
        .map(|entry| {
            finding(
                "CLAUDE_PATH_NOT_RELATIVE",
                "Claude path is not relative",
                format!(r#"The value of "{entry}" does not start with "./"."#),
                r#"Use "./" relative paths for Claude plugin components."#,
                p.manifest_location,
                "low",
            )
        })
        .collect();
    Check::new("Claude custom paths are relative", 4, message, findings)
}

fn components(c: &Components) -> Check {
    let mut issues = Vec::new();
    let mut unchecked = c.default_unchecked;
    if unchecked {
        issues.push(finding(
            "CLAUDE_HOOKS_UNCHECKED",
            "Claude hooks were not checked",
            "The scanner could not safely inspect the plugin's default hook configuration.",
            "Use a regular hooks/hooks.json file inside the plugin directory.",
            c.default_location,
            "info",
        ));
    }
    for hook in &c.hooks {
        if hook.shape == HookShape::Unreadable {
            unchecked = true;
            issues.push(finding(
                "CLAUDE_HOOKS_UNCHECKED",
                "Claude hooks were not checked",
                "The scanner could not read the hook configuration as a bounded UTF-8 file.",
                "Use a small, regular UTF-8 JSON file inside the plugin directory.",
                hook.location,
                "info",
            ));
        } else if hook.shape != HookShape::EventObject || hook.events != hook.arrays {
            issues.push(finding(
                "CLAUDE_HOOKS_INVALID",
                "Claude hooks file has an invalid structure",
                "Hook files need a top-level hooks object mapping events to matcher arrays.",
                "Put the event map inside the hooks property and use an array for each event.",
                hook.location,
                "medium",
            ));
        }
    }
    for skill in &c.skills {
        if !skill.read {
            unchecked = true;
            issues.push(finding(
                "CLAUDE_SKILL_UNCHECKED",
                "Claude SKILL.md was not checked",
                "The scanner could not read the skill as a bounded UTF-8 file.",
                "Use a small, regular UTF-8 SKILL.md file inside the plugin directory.",
                skill.location,
                "info",
            ));
        } else if !(skill.opening && skill.closing && skill.name && skill.description) {
            issues.push(finding(
                "CLAUDE_SKILL_FRONTMATTER_INVALID",
                "Claude SKILL.md frontmatter is invalid",
                format!(
                    "{} is missing name/description frontmatter.",
                    slot(skill.location)
                ),
                "Add YAML frontmatter with at least name and description.",
                skill.location,
                "low",
            ));
        }
    }
    let message = if issues.is_empty() {
        "Claude hooks and skills passed parse checks.".to_owned()
    } else {
        format!("Claude hooks/skills issues detected: {}", issues.len())
    };
    Check {
        completed: !unchecked,
        ..Check::new("Claude hooks and skills are parseable", 5, message, issues)
    }
}

pub(super) fn package(p: &Package) -> Vec<Check> {
    package_at(p, 0)
}

pub(super) fn package_at(p: &Package, strict_offset: usize) -> Vec<Check> {
    let mut checks = vec![
        manifest_exists(p),
        required_fields(p),
        if strict_offset == 0 {
            marketplace_structure(p)
        } else {
            marketplace_structure_at(p, strict_offset)
        },
        relative_paths(p),
    ];
    if let Some(index) = p.entry_suffix.0 {
        for (i, check) in checks.iter_mut().enumerate() {
            if i != 2 {
                for finding in &mut check.findings {
                    finding.description.push_str(&format!(
                        " Check plugins[{index}] in the marketplace manifest."
                    ));
                }
            }
        }
    }
    if let Some(c) = &p.components.0 {
        checks.push(components(c));
    }
    checks
}

//! `cd DIR && rustfmt FILE.rs` takes the formatter's own proof in the new
//! directory, but only while that directory stays inside the workspace.

use super::exact_safe_cwd_compound;

struct Fixture {
    root: std::path::PathBuf,
    home: String,
    project: String,
    other: String,
}

impl Fixture {
    fn new() -> Self {
        let nonce = crate::unique_nanos::unique_nanos();
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/cwd-rustfmt-fixtures")
            .join(format!("fixture-{}-{nonce}", std::process::id()));
        for directory in ["home/.rustup", "project/src", "other/src"] {
            std::fs::create_dir_all(root.join(directory)).unwrap();
        }
        let root = crate::runtime_read_paths::canonicalize_text(&root).unwrap();
        std::fs::write(
            root.join("home/.rustup/settings.toml"),
            "version = \"12\"\ndefault_toolchain = \"stable\"\n",
        )
        .unwrap();
        std::fs::write(root.join("home/notes.rs"), "fn main() {}\n").unwrap();
        for project in ["project", "other"] {
            std::fs::write(root.join(project).join("src/lib.rs"), "pub fn one() {}\n").unwrap();
        }
        std::fs::write(root.join("project/src/tree.rs"), "mod child;\n").unwrap();
        std::fs::write(root.join("project/src/notes.txt"), "plain text\n").unwrap();
        let text = |name: &str| root.join(name).display().to_string();
        Self {
            home: text("home"),
            project: text("project"),
            other: text("other"),
            root,
        }
    }

    fn proven(&self, command: &str, rustup_override_absent: bool) -> bool {
        let model = crate::parse_command(&crate::CommandModelRequestV1 {
            command: command.to_owned(),
            dialect: "posix".to_owned(),
            transport: "shell_string".to_owned(),
            extraction_provenance: "guard-shell".to_owned(),
        })
        .unwrap();
        model.confidence == "exact"
            && exact_safe_cwd_compound(
                &model,
                false,
                crate::pretool::PathContext {
                    home_dir: Some(&self.home),
                    cwd: Some(&self.project),
                    rustup_override_absent,
                    ..Default::default()
                },
            )
    }
}

/// One POSIX shell word for a fixture path, so a checkout whose path holds a
/// space still parses as a single `cd` argument.
fn shell_word(path: &str) -> String {
    format!("'{}'", path.replace('\'', "'\\''"))
}

impl Drop for Fixture {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.root).ok();
    }
}

/// Formatting a file from a folder inside the workspace is the same bounded
/// write as formatting it from the workspace root, which already allows.
#[test]
fn rustfmt_after_a_cd_inside_the_workspace_takes_the_formatter_proof() {
    let fixture = Fixture::new();
    let project = &shell_word(&fixture.project);
    for command in [
        format!("cd {project}/src && rustfmt --edition 2021 --check lib.rs"),
        format!("cd {project}/src && rustfmt --edition 2021 lib.rs"),
        format!("cd {project}/src && rustfmt --check lib.rs"),
        format!("cd {project} && rustfmt --edition=2021 src/lib.rs"),
    ] {
        assert!(fixture.proven(&command, true), "{command}");
    }
}

/// The folder has to stay in the workspace, the target has to be a Rust
/// source without out-of-line modules, and the toolchain rustup would pick
/// has to be an official one. Each failure keeps the review.
#[test]
fn rustfmt_after_a_cd_outside_the_workspace_or_with_an_unproven_target_stays_reviewed() {
    let fixture = Fixture::new();
    let project = &shell_word(&fixture.project);
    let other = &shell_word(&fixture.other);
    let home = &shell_word(&fixture.home);
    for command in [
        // Another checkout and the home folder are not this workspace.
        format!("cd {other} && rustfmt --check src/lib.rs"),
        format!("cd {other}/src && rustfmt lib.rs"),
        format!("cd {home} && rustfmt notes.rs"),
        // The formatter's own screen still applies after the cd.
        format!("cd {project}/src && rustfmt notes.txt"),
        format!("cd {project}/src && rustfmt tree.rs"),
        format!("cd {project}/src && rustfmt +nightly lib.rs"),
        format!("cd {project}/src && rustfmt --config-path ../x lib.rs"),
        format!("cd {project}/src && rustfmt"),
        // A second step is a chain the two-segment form does not read.
        format!("cd {project}/src && rustfmt lib.rs && rm lib.rs"),
    ] {
        assert!(!fixture.proven(&command, true), "{command}");
    }
    // An environment that can select another toolchain keeps the review.
    let command = format!("cd {project}/src && rustfmt --check lib.rs");
    assert!(!fixture.proven(&command, false), "{command}");
    // So does a stored default naming a linked custom toolchain.
    std::fs::write(
        fixture.root.join("home/.rustup/settings.toml"),
        "default_toolchain = \"custom-formatter\"\n",
    )
    .unwrap();
    assert!(!fixture.proven(&command, true), "{command}");
}

/// `path` as an agent writes it: on Windows without the `\\?\` prefix a
/// resolved path carries and with forward slashes. Elsewhere it is unchanged.
fn agent_spelling(path: &str) -> String {
    path.strip_prefix(r"\\?\")
        .unwrap_or(path)
        .replace('\\', "/")
}

/// On Windows the resolved workspace starts `\\?\`, which no `cd` an agent
/// writes carries; the folder is compared in the same resolved form, so the
/// proof holds for the spelling agents use and still refuses other folders.
#[test]
fn rustfmt_after_a_cd_spelled_as_agents_write_paths_keeps_the_workspace_boundary() {
    let fixture = Fixture::new();
    let project = shell_word(&agent_spelling(&fixture.project));
    let other = shell_word(&agent_spelling(&fixture.other));
    let home = shell_word(&agent_spelling(&fixture.home));
    for command in [
        format!("cd {project}/src && rustfmt --edition 2021 --check lib.rs"),
        format!("cd {project}/src && rustfmt --edition 2021 lib.rs"),
    ] {
        assert!(fixture.proven(&command, true), "{command}");
    }
    for command in [
        format!("cd {other}/src && rustfmt lib.rs"),
        format!("cd {home} && rustfmt notes.rs"),
        format!("cd {project}/src && rustfmt notes.txt"),
    ] {
        assert!(!fixture.proven(&command, true), "{command}");
    }
}

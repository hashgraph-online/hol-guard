#![cfg(unix)]
use guard_command::pretool::evaluate_pre_tool_envelope_with_context;
use guard_contracts::PreToolResultV1;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

struct Fixture {
    root: PathBuf,
    home: PathBuf,
    project: PathBuf,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}
fn write(path: PathBuf, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}
fn fixture() -> Fixture {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/pretool-omp-home-documents")
        .join(format!(
            "home-{}-{}",
            std::process::id(),
            crate::unique_nanos::unique_nanos()
        ));
    std::fs::create_dir_all(&root).unwrap();
    let root = std::fs::canonicalize(root).unwrap();
    let home = root.join("home");
    let project = home.join("project");
    std::fs::create_dir_all(&project).unwrap();
    write(home.join(".agent/skills/demo/SKILL.md"), "inert skill\n");
    write(home.join(".ssh/id_rsa"), "synthetic sensitive fixture\n");
    Fixture {
        root,
        home,
        project,
    }
}
fn omp(fixture: &Fixture, tool: &str, input: Value) -> PreToolResultV1 {
    evaluate_pre_tool_envelope_with_context(
        "omp",
        "PreToolUse",
        &json!({"tool_name":tool,"tool_input":input}),
        None,
        None,
        fixture.home.to_str(),
        fixture.project.to_str(),
    )
}
fn allowed(result: &PreToolResultV1) -> bool {
    result.minimum_action == "allow"
}

#[test]
fn omp_home_document_reads_and_searches_keep_credential_and_link_floors() {
    let f = fixture();
    write(f.home.join(".agent/artifacts/report.md"), "Inert report\n");
    let skills = f.home.join(".agent/skills");
    let artifacts = f.home.join(".agent/artifacts");
    let selector = format!("{}/**/SKILL.md", skills.display());
    assert!(allowed(&omp(
        &f,
        "read",
        json!({"path": artifacts.join("report.md")})
    )));
    assert!(allowed(&omp(
        &f,
        "glob",
        json!({"path": selector, "hidden":true, "gitignore":false})
    )));
    assert!(allowed(&omp(
        &f,
        "grep",
        json!({"path": artifacts, "pattern":"Inert"})
    )));
    for path in [
        ".agent/artifacts/auth.md",
        ".agent/artifacts/.hidden/report.md",
        ".agent/auth.json",
    ] {
        write(f.home.join(path), "synthetic sensitive fixture\n");
        assert!(
            !allowed(&omp(&f, "read", json!({"path": f.home.join(path)}))),
            "{path}"
        );
    }
    write(
        skills.join("demo/credentials.md"),
        "synthetic sensitive fixture\n",
    );
    // The glob lists only the names its selector matches: a credential file
    // it cannot name stays out of the listing, one it can name holds it.
    assert!(allowed(&omp(
        &f,
        "glob",
        json!({"path": selector, "hidden":true, "gitignore":false})
    )));
    assert!(!allowed(&omp(
        &f,
        "glob",
        json!({"path": format!("{}/**/*.md", skills.display()), "hidden":true, "gitignore":false})
    )));
    assert!(!allowed(&omp(
        &f,
        "grep",
        json!({"path": artifacts, "pattern":"Inert"})
    )));
    assert!(!allowed(&omp(
        &f,
        "read",
        json!({"path": artifacts.join("../auth.json")})
    )));
    let link = artifacts.join("linked.md");
    std::os::unix::fs::symlink(f.home.join(".ssh/id_rsa"), &link).unwrap();
    assert!(!allowed(&omp(&f, "read", json!({"path": link}))));
}

#[test]
fn private_temp_creation_allows_only_the_unique_directory_form() {
    let f = fixture();
    assert!(allowed(&omp(&f, "bash", json!({"command":"mktemp -d"}))));
    for command in [
        "mktemp",
        "mktemp -u",
        "mktemp -d -u",
        "mktemp -d /etc/test.XXXXXX",
        "mktemp -d; rm -rf /tmp/other",
        "TMPDIR=/etc mktemp -d",
    ] {
        assert!(
            !allowed(&omp(&f, "bash", json!({"command":command}))),
            "{command}"
        );
    }
}

#[test]
fn omp_document_searches_refuse_hidden_descendants_and_benign_symlinks() {
    let f = fixture();
    let skills = f.home.join(".agent/skills");
    write(skills.join(".hidden/SKILL.md"), "inert hidden fixture\n");
    assert!(!allowed(&omp(
        &f,
        "grep",
        json!({"path":skills,"pattern":"inert"})
    )));
    let artifacts = f.home.join(".agent/artifacts");
    write(artifacts.join("report.md"), "Inert report\n");
    std::os::unix::fs::symlink(artifacts.join("report.md"), artifacts.join("linked.md")).unwrap();
    assert!(!allowed(&omp(
        &f,
        "grep",
        json!({"path":artifacts,"pattern":"Inert"})
    )));
}

fn bash_allowed(fixture: &Fixture, command: String) -> bool {
    allowed(&omp(fixture, "bash", json!({ "command": command })))
}

#[test]
fn omp_agent_root_listings_allow_names_only_and_keep_descendant_floors() {
    let f = fixture();
    write(f.home.join(".agent/artifacts/report.md"), "Inert report\n");
    let agent = f.home.join(".agent");
    let agent = agent.display();
    assert!(bash_allowed(&f, format!("ls {agent}")));
    assert!(bash_allowed(&f, format!("ls -R {agent}")));
    assert!(!bash_allowed(&f, format!("grep -r Inert {agent}")));
    assert!(!bash_allowed(
        &f,
        format!("ls -R {}", f.home.join(".ssh").display())
    ));
    for path in [".agent/artifacts/.hidden/report.md", ".agent/auth.json"] {
        let target = f.home.join(path);
        write(target.clone(), "synthetic sensitive fixture\n");
        assert!(!bash_allowed(&f, format!("ls -R {agent}")), "{path}");
        std::fs::remove_file(&target).unwrap();
    }
    let link = f.home.join(".agent/artifacts/linked.md");
    std::os::unix::fs::symlink(f.home.join(".ssh/id_rsa"), &link).unwrap();
    assert!(!bash_allowed(&f, format!("ls -R {agent}")));
}

#[test]
fn omp_agent_root_listing_refuses_a_linked_agent_root() {
    let f = fixture();
    let elsewhere = f.root.join("elsewhere");
    std::fs::rename(f.home.join(".agent"), &elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, f.home.join(".agent")).unwrap();
    let agent = f.home.join(".agent");
    // A plain `ls` of a linked directory is an older names-only listing; the
    // agent-root allowance only widens the recursive form, which still asks.
    assert!(!bash_allowed(&f, format!("ls -R {}", agent.display())));
}

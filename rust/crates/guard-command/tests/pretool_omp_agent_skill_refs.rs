//! Oh My Pi `agent://` and line-selected `skill://` reads. `agent://<id>`
//! returns a subagent's published output, which the host finds by listing its
//! session artifact directories, so the id is never a path. A skill read may
//! carry the same line window and `:raw` tail as any other line-selected
//! scheme.
#![cfg(unix)]

use guard_command::pretool::evaluate_pre_tool_envelope_with_context;
use guard_contracts::PreToolResultV1;
use serde_json::{json, Value};

struct Fixture {
    root: std::path::PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/pretool-omp-agent-skill-refs")
            .join(format!(
                "home-{}-{}",
                std::process::id(),
                crate::unique_nanos::unique_nanos()
            ));
        std::fs::create_dir_all(root.join("home/project")).unwrap();
        Self {
            root: std::fs::canonicalize(root).unwrap(),
        }
    }

    fn run(&self, harness: &str, tool: &str, input: Value) -> PreToolResultV1 {
        let home = self.root.join("home");
        evaluate_pre_tool_envelope_with_context(
            harness,
            "PreToolUse",
            &json!({"tool_name": tool, "tool_input": input}),
            None,
            None,
            home.to_str(),
            home.join("project").to_str(),
        )
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn read(fixture: &Fixture, path: &str) -> PreToolResultV1 {
    fixture.run("omp", "read", json!({"path": path}))
}

#[test]
fn skill_reads_take_the_line_selectors_the_host_peels() {
    let f = Fixture::new();
    for path in [
        "skill://example-skill:1-48",
        "skill://example-skill:1-48:raw",
        "skill://example-skill:49-:raw",
        "skill://example-skill:raw",
        "skill://example_skill/references/guide.md:10-20",
    ] {
        let result = read(&f, path);
        assert_eq!(result.minimum_action, "allow", "{path}");
        assert_eq!(result.reason_code, "native_omp_skill_read", "{path}");
    }
    for path in [
        "skill://example-skill:",
        "skill://example-skill:raw:raw",
        "skill://example-skill:1-2:3-4",
        "skill://example-skill:conflicts",
        "skill://example-skill:../../x",
        "skill://../x:1-5",
        "skill://:1-5",
    ] {
        let result = read(&f, path);
        assert_ne!(result.reason_code, "native_omp_skill_read", "{path}");
    }
}

#[test]
fn agent_output_reads_name_listed_outputs_never_paths() {
    let f = Fixture::new();
    for path in [
        "agent://SampleProbe",
        "agent://SampleProbe/model",
        "agent://Parent.Child",
        "agent://Parent.Child/reports/0/data",
        "agent://SampleProbe:1-40",
        "agent://SampleProbe:120-:raw",
    ] {
        let result = read(&f, path);
        assert_eq!(result.minimum_action, "allow", "{path}");
        assert_eq!(result.reason_code, "native_omp_agent_read", "{path}");
    }
    for path in [
        "agent://",
        "agent://all",
        "agent://ALL",
        "agent:///etc/passwd",
        "agent://../x",
        "agent://.hidden",
        "agent://SampleProbe/../../x",
        "agent://SampleProbe/",
        "agent://SampleProbe//model",
        "agent://SampleProbe/a/b/c/d/e/f/g/h/i",
        "agent://Sample Probe",
        "agent://SampleProbe%2f..",
        "agent://SampleProbe?progress",
        "agent://SampleProbe:raw:raw",
        "agent://~",
        "AGENT://SampleProbe",
    ] {
        let result = read(&f, path);
        assert_ne!(result.reason_code, "native_omp_agent_read", "{path}");
    }
    // A write to agent://<id> messages the agent; only the read is host-held
    // output, and no other harness has the scheme.
    for tool in ["write", "edit"] {
        let result = f.run(
            "omp",
            tool,
            json!({"path": "agent://SampleProbe", "content": "x"}),
        );
        assert_ne!(result.reason_code, "native_omp_agent_read", "{tool}");
    }
    let other = f.run("codex", "read", json!({"path": "agent://SampleProbe"}));
    assert_ne!(other.reason_code, "native_omp_agent_read");
}

#[test]
fn settings_reads_render_the_hosts_redacted_settings() {
    let f = Fixture::new();
    for path in [
        "cfg://",
        "cfg://models",
        "cfg://advisor",
        "cfg://tools/read",
        "cfg://tools.read.maxLines",
        "cfg://models:1-40",
    ] {
        let result = read(&f, path);
        assert_eq!(result.minimum_action, "allow", "{path}");
        assert_eq!(result.reason_code, "native_omp_settings_read", "{path}");
    }
    for path in [
        "cfg:///etc/passwd",
        "cfg://../x",
        "cfg://.hidden",
        "cfg://models/",
        "cfg://a/b/c/d/e",
        "cfg://models?x=1",
        "cfg://models#frag",
        "cfg://models%2f..",
        "cfg://models:raw:raw",
        "CFG://models",
    ] {
        let result = read(&f, path);
        assert_ne!(result.reason_code, "native_omp_settings_read", "{path}");
    }
    // A write changes a setting, behind the host's own prompt; it is never a read.
    for tool in ["write", "edit"] {
        let result = f.run(
            "omp",
            tool,
            json!({"path": "cfg://models/save", "content": "x"}),
        );
        assert_ne!(result.reason_code, "native_omp_settings_read", "{tool}");
    }
}

#[test]
fn a_bare_mcp_root_read_names_no_resource() {
    let f = Fixture::new();
    for path in ["mcp://", "mcp:///"] {
        let result = read(&f, path);
        assert_eq!(result.minimum_action, "allow", "{path}");
        assert_eq!(result.reason_code, "native_omp_mcp_root_read", "{path}");
    }
    // A resource URI is a request to an MCP server.
    for path in [
        "mcp://notes",
        "mcp://test://notes",
        "mcp:///etc/passwd",
        "mcp://notes/today",
        "MCP://",
        "mcp://?x=1",
    ] {
        let result = read(&f, path);
        assert_ne!(result.reason_code, "native_omp_mcp_root_read", "{path}");
        assert_ne!(result.minimum_action, "allow", "{path}");
    }
    for tool in ["write", "edit"] {
        let result = f.run("omp", tool, json!({"path": "mcp://", "content": "x"}));
        assert_ne!(result.reason_code, "native_omp_mcp_root_read", "{tool}");
    }
    let other = f.run("codex", "read", json!({"path": "mcp://"}));
    assert_ne!(other.reason_code, "native_omp_mcp_root_read");
}

/// Every host scheme takes the same line windows as a file read: the last
/// lines (`-N`), one line, `N+K` and comma lists. Each picks lines of the one
/// reference the host already resolves, so none reaches another target.
#[test]
fn host_references_take_every_line_window_a_file_read_does() {
    let f = Fixture::new();
    for (path, reason) in [
        ("local://14.log:-120", "native_omp_local_read"),
        ("local://notes.md:-40:raw", "native_omp_local_read"),
        ("local://paste-1.md:5", "native_omp_local_read"),
        ("artifact://7:-60", "native_omp_artifact_read"),
        ("artifact://7:raw:5-16,960-973", "native_omp_artifact_read"),
        ("artifact://1:5", "native_omp_artifact_read"),
        ("proc://bg_1:-200", "native_omp_proc_read"),
        ("proc://bg_1:5", "native_omp_proc_read"),
        ("skill://example-skill:-5", "native_omp_skill_read"),
        ("skill://example-skill:50+150", "native_omp_skill_read"),
        ("agent://SampleProbe:-30", "native_omp_agent_read"),
        ("cfg://models:19,59", "native_omp_settings_read"),
    ] {
        let result = read(&f, path);
        assert_eq!(result.minimum_action, "allow", "{path}");
        assert_eq!(result.reason_code, reason, "{path}");
    }
    for (path, reason) in [
        ("local://14.log:-", "native_omp_local_read"),
        ("local://14.log:-0", "native_omp_local_read"),
        ("local://14.log:0", "native_omp_local_read"),
        ("local://14.log:10-5", "native_omp_local_read"),
        ("local://14.log:-5:-6", "native_omp_local_read"),
        ("local://14.log:1,,2", "native_omp_local_read"),
        ("local://14.log:+5", "native_omp_local_read"),
        ("local://14.log:-5/../x", "native_omp_local_read"),
        ("artifact://7:-x", "native_omp_artifact_read"),
        ("proc://bg_1:-5:raw:raw", "native_omp_proc_read"),
        ("skill://example-skill:--5", "native_omp_skill_read"),
    ] {
        let result = read(&f, path);
        assert_ne!(result.reason_code, reason, "{path}");
    }
    let result = f.run("codex", "read", json!({"path": "local://14.log:-120"}));
    assert_ne!(result.reason_code, "native_omp_local_read");
}

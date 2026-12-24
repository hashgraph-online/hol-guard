use super::{is_host_trigger, segment_writes, writes};
use crate::pretool::workspace_contained_tests::{host, reason, workspace, CONTAINED};

fn model(command: &str) -> crate::CanonicalCommandV1 {
    crate::parse_command(&crate::CommandModelRequestV1 {
        command: command.to_owned(),
        dialect: "posix".to_owned(),
        transport: "shell_string".to_owned(),
        extraction_provenance: "guard-shell".to_owned(),
    })
    .unwrap()
}

/// Commands whose text shows a write to a file host tools act on.
const WRITES: [&str; 14] = [
    "printf '* filter=sample-sync\\n' > .gitattributes",
    "printf '* filter=sample-sync\\n' >> ./.gitattributes",
    "printf 'x\\n' >| \"docs/.gitattributes\"",
    "printf 'x\\n' > .GITATTRIBUTES",
    "echo '{}' > .vscode/tasks.json",
    "echo x | tee -a .gitattributes",
    "cp sample.txt .gitattributes",
    "cp templates/.gitattributes .",
    "mv sample.txt docs/.gitattributes",
    "rm .gitattributes",
    "sed -i.bak 's/a/b/' .gitattributes",
    "perl -pi -e 's/a/b/' .gitattributes",
    "dd if=sample.txt of=.gitattributes",
    "cp -t.idea sample.xml",
];

/// Commands that name such a file without writing it, or write another one.
const READS: [&str; 11] = [
    "cp .gitattributes docs/attributes-copy.txt",
    "cp .vscode/settings.json .",
    "cat .gitattributes",
    "grep -n filter .gitattributes > report.txt",
    "sed -n 1,5p .gitattributes",
    "git add .gitattributes",
    "git diff -- .gitattributes",
    "ls .vscode",
    "printf 'x\\n' > docs/gitattributes.txt",
    "cp sample.txt docs/vscode.txt",
    "touch notes.txt",
];

#[test]
fn a_spelled_write_to_a_host_trigger_file_is_seen() {
    for command in WRITES {
        assert!(writes(&model(command), command), "{command}");
    }
}

#[test]
fn a_read_or_another_file_is_not_such_a_write() {
    for command in READS {
        assert!(!writes(&model(command), command), "{command}");
        assert!(
            !model(command).segments.iter().any(segment_writes),
            "{command}"
        );
    }
}

#[test]
fn only_the_catalogs_names_count() {
    assert!(is_host_trigger("src/.gitattributes"));
    assert!(is_host_trigger("a/.devcontainer/setup.sh"));
    assert!(!is_host_trigger(".gitattributes.md"));
    assert!(!is_host_trigger(".gitattributes/readme.txt"));
    assert!(!is_host_trigger("notes.txt"));
}

/// The sandbox is a second wall: Guard's own review comes first.
#[test]
fn guard_reviews_the_write_before_any_run() {
    let root = workspace("host-triggers", true);
    std::fs::create_dir_all(root.join("docs")).unwrap();
    std::fs::write(root.join("sample.txt"), "x\n").unwrap();
    std::fs::write(root.join(".gitattributes"), "*.md text eol=lf\n").unwrap();
    for harness in ["omp", "claude-code", "codex"] {
        if host() {
            let ordinary = "npm run build > build.txt";
            assert_eq!(
                reason(harness, ordinary, &root, true),
                CONTAINED,
                "{harness}"
            );
        }
        for command in WRITES {
            assert_ne!(
                reason(harness, command, &root, true),
                CONTAINED,
                "{harness}: {command}"
            );
        }
    }
}

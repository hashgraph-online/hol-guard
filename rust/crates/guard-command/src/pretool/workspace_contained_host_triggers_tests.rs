use super::{is_host_trigger, steps_write, writes};
use crate::pretool::workspace_contained_tests::{host, reason, workspace, CONTAINED};
use std::path::{Path, PathBuf};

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
const WRITES: [&str; 48] = [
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
    // The folder is there, so the file keeps its name in it.
    "cp templates/.gitattributes docs",
    "install -m 644 templates/.gitattributes docs",
    "ln -s ../templates/.gitattributes docs",
    "cp sample.txt templates/.gitattributes docs",
    // An earlier step can make the folder, or move the shell.
    "mkdir out && cp templates/.gitattributes out",
    "cd docs && cp ../templates/.gitattributes notes",
    // The folder is the value of an option.
    "cp -t .vscode sample.xml",
    "cp -rt .vscode sample.xml",
    "cp --target-directory .vscode sample.xml",
    "cp --target-directory=.vscode sample.xml",
    "cp --target .vscode sample.xml",
    "cp -t docs templates/.gitattributes",
    "cp sample.txt -t .idea",
    "mv -t .idea sample.xml",
    "install -m 644 -t .vscode sample.xml",
    // A value that is read hides no file that is written.
    "touch -r sample.txt .gitattributes",
    "truncate -s 0 .gitattributes",
    "truncate -r sample.txt .gitattributes",
    "touch -- .gitattributes",
    "patch -i change.patch .gitattributes",
    "patch .gitattributes change.patch",
    "patch -i change.patch -o .gitattributes notes.txt",
    "patch -d .vscode -i ../change.patch tasks.json",
    "sed -i -f edits.sed .gitattributes",
    "sed -i.bake 's/a/b/' .gitattributes",
    "perl -i.bake -pe 's/a/b/' .gitattributes",
    "patch -x 1 .gitattributes",
    "patch --quoting-style shell .gitattributes",
    "cp sample.txt .gitattributes -S .bak",
    "cp sample.txt .gitattributes --suffix .bak",
    "rsync sample.txt .gitattributes --bwlimit 100",
    // A quoted or escaped name may hold a space.
    "printf x > \"docs notes/.gitattributes\"",
    "printf x > 'docs notes'/.gitattributes",
    "printf x > docs\\ notes/.gitattributes",
];

/// Commands that name such a file without writing it, or write another one.
const READS: [&str; 25] = [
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
    // The value of an option is only read.
    "cp -t docs .vscode/settings.json",
    "cp --target-directory docs .vscode/settings.json",
    "patch -i .vscode/example.patch notes.txt",
    "patch --input=.vscode/example.patch notes.txt",
    "patch notes.txt .vscode/example.patch",
    "touch -r .gitattributes notes.txt",
    "touch --reference .gitattributes notes.txt",
    "truncate -r .gitattributes notes.txt",
    "sed -i -f .vscode/edits.sed notes.txt",
    // So is the script itself.
    "sed -i 's/.vscode/editor/' notes.txt",
    "perl -pi -e 's/.vscode/editor/' notes.txt",
    "rsync -a --exclude .vscode src/ docs/",
    // Input, and a quoted name with a space, are not writes to one.
    "sort < .gitattributes > docs/sorted.txt",
    "printf x > \"docs notes/attributes.txt\"",
];

/// A folder that holds what the commands above name.
fn folder(name: &str) -> PathBuf {
    let root = workspace(name, true);
    std::fs::create_dir_all(root.join("docs")).unwrap();
    std::fs::write(root.join("sample.txt"), "x\n").unwrap();
    std::fs::write(root.join(".gitattributes"), "*.md text eol=lf\n").unwrap();
    root
}

#[test]
fn a_spelled_write_to_a_host_trigger_file_is_seen() {
    let root = folder("host-trigger-writes");
    for command in WRITES {
        assert!(writes(&model(command), command, &root), "{command}");
    }
}

#[test]
fn a_new_name_is_a_file_and_an_existing_folder_is_not() {
    let copy = "cp templates/.gitattributes docs";
    let root = folder("host-trigger-folder");
    assert!(steps_write(&model(copy), &root));
    assert!(!steps_write(&model(copy), Path::new("/no/such/folder")));
}

#[test]
fn a_read_or_another_file_is_not_such_a_write() {
    let root = folder("host-trigger-reads");
    for command in READS {
        assert!(!writes(&model(command), command, &root), "{command}");
        assert!(!steps_write(&model(command), &root), "{command}");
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
    let root = folder("host-triggers");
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

/// The plan for the checks before a publish reads the shape alone, so the
/// shape itself refuses such an output.
#[test]
fn a_checks_protected_output_has_no_shape_to_run() {
    let root = folder("host-trigger-shape");
    let shape = |text: &str| crate::pretool::workspace_exact_shape(text, &root);
    assert!(shape("npm run build > build.txt").is_some());
    for text in [
        "npm run build > .gitattributes",
        "npm run build 2>> docs/.gitattributes",
        "npm run build > .vscode/tasks.json",
        "npm run build && cp templates/.gitattributes docs",
    ] {
        assert!(shape(text).is_none(), "{text}");
    }
    let publish = " && git add sample.txt && git commit -m update";
    for harness in ["omp", "claude-code", "codex"] {
        let command = format!("npm run build > .gitattributes{publish}");
        assert_ne!(
            reason(harness, &command, &root, true),
            CONTAINED,
            "{harness}"
        );
    }
}

#![cfg(unix)]
//! `tar -t` prints an archive's member names and writes nothing.
use guard_command::pretool::{evaluate_pre_tool_envelope_with_execution_context, PathContext};
use serde_json::json;
use std::path::{Path, PathBuf};

fn write(path: PathBuf, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

/// A home holding one project with archives in it, removed when the guard
/// drops. The archive bytes do not matter: the decision reads only the command
/// and the names.
fn home() -> (tempfile::TempDir, PathBuf) {
    let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/pretool-tar-listing");
    std::fs::create_dir_all(&parent).unwrap();
    let root = tempfile::Builder::new()
        .prefix("home-")
        .tempdir_in(parent)
        .unwrap();
    let home = root.path().join("home");
    let project = home.join("project");
    std::fs::create_dir_all(project.join(".git")).unwrap();
    write(project.join("README.md"), "# Fixture\n");
    write(project.join("release/app-1.4.0.tgz"), "archive");
    write(project.join("release/app-1.4.1.tgz"), "archive");
    write(project.join("app.tar"), "archive");
    write(home.join("other/app.tgz"), "archive");
    write(home.join(".ssh/id_rsa"), "synthetic key\n");
    std::fs::create_dir_all(project.join("linked")).unwrap();
    std::os::unix::fs::symlink(home.join(".ssh/id_rsa"), project.join("linked/app.tgz")).unwrap();
    let home = std::fs::canonicalize(home).unwrap();
    (root, home)
}

fn action(home: &Path, harness: &str, command: &str, names: &[&str]) -> String {
    let environment = guard_contracts::GuardExecutionEnvironmentV1 {
        path: "/usr/bin:/bin".to_owned(),
        environment_digest: "0".repeat(64),
        environment_names: names.iter().map(|name| (*name).to_owned()).collect(),
        home: Some(home.to_str().unwrap().to_owned()),
        ..Default::default()
    };
    let cwd = home.join("project");
    let result = evaluate_pre_tool_envelope_with_execution_context(
        harness,
        "PreToolUse",
        &json!({"tool_name": "bash", "tool_input": {"command": command}}),
        None,
        None,
        PathContext {
            home_dir: home.to_str(),
            cwd: cwd.to_str(),
            ..PathContext::default()
        },
        Some(&environment),
    );
    format!("{} {}", result.minimum_action, result.reason_code)
}

#[test]
fn listing_a_tar_archive_proceeds() {
    let (_root, home) = home();
    for command in [
        "tar -tf app.tar",
        "tar -tzf release/app-1.4.0.tgz",
        "tar tzf release/app-1.4.0.tgz",
        "tar tf app.tar",
        "tar tfz release/app-1.4.0.tgz",
        "tar -tvf app.tar",
        "tar -tzvf release/app-1.4.0.tgz",
        "tar -t -z -f release/app-1.4.0.tgz",
        "tar -tf app.tar -v",
        "tar -tfapp.tar",
        "tar -tJf release/missing.tar.xz",
        "tar --list --gzip --file=release/app-1.4.0.tgz",
        "tar --list --file release/app-1.4.0.tgz",
        "tar --zstd -tf release/missing.tar.zst",
        "tar -tzf release/*.tgz",
        "tar -tzf release/app-1.4.0.tgz package/README.md",
        "tar -tzf release/app-1.4.0.tgz 'package/*.md'",
        "tar --exclude=node_modules -tf app.tar",
        "tar -tzf release/app-1.4.0.tgz | head -20",
        "tar -tzf release/app-1.4.0.tgz 2>/dev/null | sort | uniq | wc -l",
        "tar -tzf release/app-1.4.0.tgz | grep -i readme",
        "cat release/app-1.4.0.tgz | tar -tz",
        "cat release/app-1.4.0.tgz | tar tzf - | head",
        "tar -tf app.tar && cat README.md",
        "tar -tzf /tmp/guard-missing-app-1.4.0.tgz",
        "tar -tzf /tmp/guard-missing-app-1.4.0.tgz | head",
        "tar -tzf /tmp/guard-missing-app-1.4.0.tgz | grep -c .",
        "tar -tzf ../other/app.tgz",
        "tar -tzf ~/other/app.tgz",
        "ls release; tar -tzf release/app-1.4.0.tgz",
        "for a in release/app-1.4.0.tgz release/app-1.4.1.tgz; do tar -tzf \"$a\"; done",
        "gtar -tf app.tar",
        "bsdtar -tf app.tar",
    ] {
        for harness in ["claude-code", "codex", "omp", "cursor", "grok"] {
            let decided = action(&home, harness, command, &["PATH", "HOME"]);
            assert!(
                decided.starts_with("allow"),
                "{harness} {command}: {decided}"
            );
        }
    }
}

#[test]
fn a_tar_command_that_does_more_keeps_its_review() {
    let (_root, home) = home();
    for command in [
        // Other modes, alone or beside the listing.
        "tar -xzf release/app-1.4.0.tgz",
        "tar xzf release/app-1.4.0.tgz",
        "tar -czf out.tgz release",
        "tar -txf app.tar",
        "tar -tf app.tar -x",
        "tar -tf app.tar --extract",
        "tar -tf app.tar --delete README.md",
        "tar -tf app.tar -r README.md",
        // No mode at all.
        "tar -f app.tar",
        "tar -zf app.tar",
        // Options that start a program.
        "tar -tf app.tar -I ./run.sh",
        "tar -I './run.sh' -tf app.tar",
        "tar -tf app.tar --use-compress-program=./run.sh",
        "tar -tf app.tar --use-comp=./run.sh",
        "tar -tf app.tar --checkpoint=1 --checkpoint-action=exec=./run.sh",
        "tar -tf app.tar --to-command=./run.sh",
        "tar -tf app.tar --info-script=./run.sh",
        "tar -tMf app.tar -F ./run.sh",
        "tar -tf app.tar --rsh-command=./run.sh",
        // Options that name a further file or directory.
        "tar -tf app.tar -T names.txt",
        "tar -tf app.tar --exclude-from=names.txt",
        "tar -tf app.tar --index-file=out.txt",
        "tar -C .. -tf app.tar",
        "tar -tf app.tar -f release/app-1.4.0.tgz",
        // An archive on another machine.
        "tar -tf backup.example:app.tar",
        "tar -tf user@backup.example:release/app.tar",
        "tar --list --file=backup.example:app.tar",
        // Words the shell may turn into options.
        "tar -tf app.tar *",
        "tar -tf app.tar {README.md,--checkpoint-action=exec=run}",
        "tar -tf {app.tar,-x}",
        "tar -tzf release/*.tar",
        "tar -tfrelease/*.tgz",
        "touch -- --to-command=run.tgz; tar -tzf *.tgz",
        // A sensitive archive, by name or through a link.
        "tar -tf ~/.ssh/id_rsa",
        "tar -tzf linked/app.tgz",
        "tar -tzf linked/*.tgz",
        // A name tar reads as written and the path checks read as another.
        "tar -tf '~/other/app.tgz'",
        "tar -tf \\~/other/app.tgz",
        "tar --list --file=~/other/app.tgz",
        "tar -tf~/other/app.tgz",
        "tar -tf 'app.tar '",
        "tar -tf ' app.tar'",
        // An earlier step could put a link at a missing temporary name.
        "ln -s ~/.ssh/id_rsa /tmp/guard-missing-app.tgz; tar -tzf /tmp/guard-missing-app.tgz",
        "tar -xf app.tar -C /tmp; tar -tzf /tmp/guard-missing-app.tgz | head",
        // Nothing to read.
        "tar -t",
        "tar -tzf -",
        "tar -tzf",
        // Variables set in the command itself.
        "TAR_OPTIONS=--to-command=./run.sh tar -tf app.tar",
        "env TAR_OPTIONS=--to-command=./run.sh tar -tf app.tar",
        "export TAR_OPTIONS=--to-command=./run.sh; tar -tf app.tar",
        "TAPE=backup.example:app.tar; export TAPE; cat README.md | tar -t",
        "cat README.md | TAPE=backup.example:app.tar tar -t",
        "cat README.md | TAPE=release/app.tar tar -t",
        "cat README.md | env TAPE=backup.example:app.tar tar -t",
        "export TAPE=backup.example:app.tar; cat README.md | tar -t",
        "export TAPE=release/app.tar && cat README.md | tar -t",
        "GZIP=--keep tar -tzf release/app-1.4.0.tgz",
        "XZ_OPT=-T0 tar -tf app.tar",
    ] {
        let decided = action(&home, "claude-code", command, &["PATH", "HOME"]);
        assert!(!decided.starts_with("allow"), "{command}: {decided}");
    }
}

#[test]
fn an_inherited_tar_variable_keeps_the_review() {
    let (_root, home) = home();
    let command = "tar -tzf release/app-1.4.0.tgz";
    assert!(action(&home, "codex", command, &["PATH"]).starts_with("allow"));
    for name in [
        "TAR_OPTIONS",
        "tar_options",
        "TAR_READER_OPTIONS",
        "TAPE",
        "GZIP",
        "BZIP2",
        "XZ_OPT",
        "XZ_DEFAULTS",
    ] {
        let decided = action(&home, "codex", command, &["PATH", name]);
        assert!(!decided.starts_with("allow"), "{name}: {decided}");
    }
    // The variable is tar's own; a zip listing ignores it.
    assert!(
        action(&home, "codex", "unzip -l release/app.zip", &["TAR_OPTIONS"]).starts_with("allow")
    );
}

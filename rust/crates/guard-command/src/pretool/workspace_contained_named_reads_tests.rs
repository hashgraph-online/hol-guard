use super::{grantable, MAX_BYTES};
use crate::pretool::workspace_exact_shape;
use std::path::{Path, PathBuf};

struct Scratch {
    // Not hidden: a hidden component is never granted.
    directory: tempfile::TempDir,
}

impl Scratch {
    fn new() -> Self {
        Scratch {
            directory: tempfile::Builder::new()
                .prefix("named-reads")
                .tempdir()
                .unwrap(),
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.directory.path().canonicalize().unwrap().join(name)
    }

    fn file(&self, name: &str, text: &str) -> PathBuf {
        let path = self.path(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, text).unwrap();
        path
    }
}

fn workspace(scratch: &Scratch) -> PathBuf {
    let workspace = scratch.path("project");
    std::fs::create_dir_all(&workspace).unwrap();
    workspace
}

fn grants(command: &str, workspace: &Path) -> Option<Vec<PathBuf>> {
    workspace_exact_shape(command, workspace).map(|shape| shape.read_files)
}

#[test]
fn a_reader_is_granted_the_one_file_it_names() {
    let scratch = Scratch::new();
    let workspace = workspace(&scratch);
    let log = scratch.file("out/build.log", "error: step 2 failed\n");
    let shown = log.display();
    for command in [
        format!("cat {shown}"),
        format!("grep -n error {shown}"),
        format!("tail -n 5 {shown} | head -2"),
        format!("sed -n 1,5p {shown}"),
        format!("sed -n 1,5p {shown} | sed 's/a/b/' | awk '{{print $1}}'"),
    ] {
        assert_eq!(
            grants(&command, &workspace),
            Some(vec![log.clone()]),
            "{command}"
        );
    }
}

#[test]
fn a_command_that_could_change_the_file_is_not_admitted() {
    let scratch = Scratch::new();
    let workspace = workspace(&scratch);
    let log = scratch.file("build.log", "ok\n");
    let shown = log.display();
    for command in [
        format!("rm {shown}"),
        format!("sed -i s/a/b/ {shown}"),
        format!("sed -i.bak s/a/b/ {shown}"),
        format!("sed -n -i 1,2p {shown}"),
        format!("sed s/a/b/ {shown} -i"),
        format!("sed -n 1p {shown} | sed 's/a/b/w {shown}.out'"),
        format!("sed -n 1p {shown} | /usr/bin/sed 's/a/b/w {shown}.out'"),
        format!("sed -n 1p {shown} | sed -n 'w {shown}.out'"),
        format!("sed -n 1p {shown} | sed 's/a/b/e'"),
        format!("sed -n 1p {shown} | awk '{{print > \"{shown}.out\"}}'"),
        format!("sort -o {shown} notes.txt"),
        format!("chmod 600 {shown}"),
    ] {
        assert_eq!(grants(&command, &workspace), None, "{command}");
    }
    // The shape reads a redirected command without its redirect, as for any
    // target. It grants nothing, and the decision refuses the outside write.
    let command = format!("cat notes.txt > {shown}");
    assert_eq!(grants(&command, &workspace), Some(Vec::new()), "{command}");
    assert!(crate::pretool::workspace_contained::redirect_leaves(
        &command,
        &workspace,
        &[]
    ));
    // A `sed` script that writes the file names it in the script, not as an
    // operand. It is lent nothing, so the sandbox denies the write.
    let command = format!("sed -n 'w {shown}' notes.txt");
    assert_eq!(grants(&command, &workspace), Some(Vec::new()), "{command}");
    let command = format!("sed -n 'w {shown}' {shown}");
    assert_eq!(grants(&command, &workspace), None, "{command}");
    // Reading the file does not excuse writing it.
    let command = format!("cat {shown} > {shown}");
    assert!(crate::pretool::workspace_contained::redirect_leaves(
        &command,
        &workspace,
        &[]
    ));
    let launched = crate::parse_command(&crate::CommandModelRequestV1 {
        command: command.clone(),
        dialect: "posix".into(),
        transport: "shell_string".into(),
        extraction_provenance: "pre-tool-generic".into(),
    })
    .unwrap();
    assert!(launched.segments.iter().all(|segment| {
        super::super::reach::reaches_outside(
            segment,
            "cat",
            &workspace,
            &super::super::reach::Settled {
                fixed: super::super::fixed::Fixed {
                    temp: true,
                    home: true,
                    search: true,
                },
                granted: &[],
                granted_reads: &[(shown.to_string(), log.clone())],
            },
            0,
        )
    }));
}

#[test]
fn secrets_links_and_hidden_paths_get_no_grant() {
    let scratch = Scratch::new();
    let workspace = workspace(&scratch);
    let plain = scratch.file("plain.txt", "hello\n");
    let body = ["-----BEGIN ", "PRIVATE KEY-----\n", "AAAA\n"].concat();
    let refused = [
        scratch.file(".env", "A=1\n"),
        scratch.file(".hidden/notes.txt", "hello\n"),
        scratch.file("id_rsa", "hello\n"),
        scratch.file("ordinary-name.txt", &body),
        scratch.file("big.log", &"x".repeat(MAX_BYTES as usize + 1)),
        scratch.path("missing.txt"),
    ];
    for path in refused {
        assert_eq!(
            grantable("cat", path.to_str().unwrap(), &workspace),
            None,
            "{}",
            path.display()
        );
    }
    let symlink = scratch.path("alias.txt");
    std::os::unix::fs::symlink(&plain, &symlink).unwrap();
    assert_eq!(
        grantable("cat", symlink.to_str().unwrap(), &workspace),
        None
    );
    let folder = scratch.path("linked-folder");
    std::os::unix::fs::symlink(scratch.path(""), &folder).unwrap();
    let through = folder.join("plain.txt");
    assert_eq!(
        grantable("cat", through.to_str().unwrap(), &workspace),
        None
    );
    // A second name makes both names unreadable.
    std::fs::hard_link(&plain, scratch.path("second.txt")).unwrap();
    assert_eq!(grantable("cat", plain.to_str().unwrap(), &workspace), None);
}

#[test]
fn startup_files_and_folders_get_no_grant() {
    let scratch = Scratch::new();
    let workspace = workspace(&scratch);
    for name in [".zshrc", ".config/hooks/pre-run", ".git/hooks/pre-commit"] {
        let path = scratch.file(name, "true\n");
        assert_eq!(grantable("cat", path.to_str().unwrap(), &workspace), None);
    }
    // A folder is not a file.
    let folder = scratch.path("project");
    assert_eq!(grantable("cat", folder.to_str().unwrap(), &workspace), None);
}

/// A scratch folder directly in the account home, removed on drop.
fn home_folder() -> (tempfile::TempDir, PathBuf, String) {
    let home = crate::workspace_roots::host_home_directory().unwrap();
    let folder = tempfile::Builder::new()
        .prefix("named-reads-home")
        .tempdir_in(&home)
        .unwrap();
    let name = folder.path().file_name().unwrap().to_str().unwrap();
    let relative = format!("{name}/notes.txt");
    let file = folder.path().join("notes.txt");
    std::fs::write(&file, "one line\n").unwrap();
    (folder, file, relative)
}

#[test]
fn a_home_relative_spelling_is_granted_the_account_home_file() {
    let scratch = Scratch::new();
    let workspace = workspace(&scratch);
    let (_folder, file, relative) = home_folder();
    for command in [
        format!("cat ~/{relative}"),
        format!("grep -n line \"$HOME/{relative}\""),
        format!("head -n 1 ${{HOME}}/{relative}"),
    ] {
        assert_eq!(
            grants(&command, &workspace),
            Some(vec![file.clone()]),
            "{command}"
        );
    }
    for command in [
        format!("HOME=/tmp; cat ~/{relative}"),
        format!("unset HOME; cat \"$HOME/{relative}\""),
        format!("stat ~/{relative}"),
        format!("cat ~/{relative} > ~/{relative}.copy"),
        format!("rm ~/{relative}"),
    ] {
        assert_eq!(grants(&command, &workspace), None, "{command}");
    }
}

#[test]
fn a_named_file_is_never_handed_to_a_program_to_run() {
    let scratch = Scratch::new();
    let workspace = workspace(&scratch);
    let program = scratch.file("filter.sh", "cat\n");
    let shown = program.display();
    for command in [
        format!("rg --pre {shown} needle notes.txt"),
        format!("rg --pre={shown} needle notes.txt"),
        format!("rg --hostname-bin={shown} needle notes.txt"),
    ] {
        assert_eq!(grants(&command, &workspace), None, "{command}");
    }
    // The read proof refuses a filter file, so neither file is granted.
    let filter = scratch.file("filter.jq", ".name\n");
    let data = scratch.file("data.json", "{\"name\": \"x\"}\n");
    let command = format!("jq -f {} {}", filter.display(), data.display());
    assert_eq!(grants(&command, &workspace), None, "{command}");
}

#[test]
fn a_form_the_read_proof_refuses_gets_no_grant() {
    let scratch = Scratch::new();
    let workspace = workspace(&scratch);
    let data = scratch.file("data.json", "{\"name\": \"x\"}\n");
    let shown = data.display();
    for command in [
        format!("tail -F {shown}"),
        format!("tail -qF {shown}"),
        format!("tail -f --retry {shown}"),
        format!("tail -f -s 2 {shown}"),
        format!("head -f {shown}"),
        format!("jq -r '{{a: env}}' {shown}"),
        format!("jq -r input_filename {shown}"),
        format!("jq -r '@sh \"rm \\(.name)\"' {shown}"),
        format!("jq -r '\"\\(input)\"' {shown}"),
        format!("jq -r '\"\\($ENV.HOME)\"' {shown}"),
    ] {
        assert_eq!(grants(&command, &workspace), None, "{command}");
    }
    let command = format!("jq .name {shown}");
    assert_eq!(grants(&command, &workspace), Some(vec![data]), "{command}");
}

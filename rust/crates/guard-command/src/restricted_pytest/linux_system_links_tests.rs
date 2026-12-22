use super::*;
use std::os::unix::fs::symlink;

/// A folder with a mounted `tools` holding `run-1`, and an unmounted `other`.
fn tree() -> (tempfile::TempDir, PathBuf) {
    let tree = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(tree.path()).unwrap();
    for folder in ["tools", "other", "names", "shop"] {
        fs::create_dir(root.join(folder)).unwrap();
    }
    fs::write(root.join("tools/run-1"), "").unwrap();
    fs::write(root.join("other/private"), "").unwrap();
    (tree, root)
}

fn made(root: &Path, name: &str, trusted: bool) -> Vec<String> {
    arguments_with(
        &[root.join(name)],
        &[root.join("tools")],
        &[&root.join("shop")],
        &|_| trusted,
    )
}

fn link(text: &str, path: PathBuf) -> [String; 3] {
    [
        "--symlink".into(),
        text.into(),
        path.to_str().unwrap().into(),
    ]
}

#[test]
fn every_link_on_the_way_to_a_mounted_file_is_made() {
    let (_tree, root) = tree();
    symlink("names", root.join("short")).unwrap();
    symlink("../tools/run", root.join("names/run")).unwrap();
    symlink("run-1", root.join("tools/run")).unwrap();
    // The last link is inside the mount, so the box has it already.
    let wanted = [
        link("names", root.join("short")),
        link("../tools/run", root.join("names/run")),
    ]
    .concat();
    assert_eq!(made(&root, "short/run", true), wanted);
    assert!(made(&root, "tools/run", true).is_empty());
}

#[test]
fn a_link_that_leads_to_nothing_mounted_is_not_made() {
    let (_tree, root) = tree();
    symlink("../other/private", root.join("names/private")).unwrap();
    symlink("../other/absent", root.join("names/absent")).unwrap();
    symlink("loop", root.join("names/loop")).unwrap();
    for name in ["names/private", "names/absent", "names/loop"] {
        assert!(made(&root, name, true).is_empty(), "{name}");
    }
}

#[test]
fn a_link_that_someone_else_may_change_is_not_made() {
    let (_tree, root) = tree();
    symlink("../tools/run-1", root.join("names/run")).unwrap();
    assert!(!made(&root, "names/run", true).is_empty());
    assert!(made(&root, "names/run", false).is_empty());
    // A link anyone could have made in the temporary folder.
    assert!(!system_owned(&root.join("names/run")));
    assert!(arguments(&[root.join("names/run")], &[root.join("tools")], &[]).is_empty());
}

#[test]
fn a_link_in_the_workspace_is_followed_and_never_made() {
    let (_tree, root) = tree();
    symlink("../names/run", root.join("shop/run")).unwrap();
    symlink("../tools/run-1", root.join("names/run")).unwrap();
    assert_eq!(
        made(&root, "shop/run", true),
        link("../tools/run-1", root.join("names/run"))
    );
    assert!(made(&root, "shop/run", false).is_empty());
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use crate::restricted_pytest::profiles::{bubblewrap_argv, Input};
    use std::process::{Command, Output};

    const PYTHON: &str = "/usr/bin/python3";

    fn argv(root: &Path, executable: &Path, script: &str) -> Vec<String> {
        let (_, backend) = select_backend("linux", None, "/usr/bin:/bin").unwrap();
        for folder in ["shop", "private"] {
            fs::create_dir_all(root.join(folder)).unwrap();
        }
        bubblewrap_argv(&Input {
            profile_version: "pytest-restricted-v1".into(),
            workspace: root.join("shop"),
            cwd: root.join("shop"),
            private_root: root.join("private"),
            allowed_executables: vec![
                executable.to_path_buf(),
                executable.canonicalize().unwrap(),
                "/bin/sh".into(),
                Path::new("/bin/sh").canonicalize().unwrap(),
            ],
            backend_executable: backend,
            command: vec![
                executable.to_str().unwrap().into(),
                "-c".into(),
                script.into(),
            ],
            ..Input::default()
        })
        .unwrap()
    }

    fn run(root: &Path, executable: &Path, script: &str) -> Output {
        let argv = argv(root, executable, script);
        Command::new(&argv[0]).args(&argv[1..]).output().unwrap()
    }

    #[test]
    fn the_box_has_the_links_of_the_system_python_and_the_loader() {
        let (_tree, root) = tree();
        let argv = argv(&root, Path::new(PYTHON), "");
        for name in [PYTHON, "/lib64", "/bin"] {
            let Ok(text) = fs::read_link(name) else {
                continue;
            };
            let wanted = link(text.to_str().unwrap(), name.into());
            assert!(argv.windows(3).any(|words| words == wanted), "{name}");
        }
    }

    #[test]
    fn the_system_python_starts_also_from_an_environment_in_the_workspace() {
        let (_tree, root) = tree();
        let own = root.join("shop/python");
        symlink(PYTHON, &own).unwrap();
        for python in [Path::new(PYTHON), &own] {
            let script =
                "import subprocess; subprocess.run(['/bin/sh', '-c', 'echo ready'], check=True)";
            let output = run(&root, python, script);
            assert_eq!(output.stdout, b"ready\n", "{output:?}");
        }
    }

    #[test]
    fn a_started_run_still_reaches_nothing_outside_its_folders() {
        let (_tree, root) = tree();
        let home = std::env::var("HOME").unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let script = format!(
            r#"
import os, socket
def tried(work):
    try:
        work()
    except OSError:
        return "refused"
    return "done"
def write(path):
    with open(path, "w") as file:
        file.write("x")
print(tried(lambda: write("inside.txt")))
print(tried(lambda: open({private:?}).read()))
print(tried(lambda: os.listdir({home:?})))
print(tried(lambda: write("/usr/lib/guard-box-check")))
print(tried(lambda: socket.create_connection(("127.0.0.1", {port}), 2)))
"#,
            private = root.join("other/private"),
            port = listener.local_addr().unwrap().port(),
        );
        let output = run(&root, Path::new(PYTHON), &script);
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            "done\nrefused\nrefused\nrefused\nrefused\n",
            "{output:?}"
        );
        assert!(root.join("shop/inside.txt").is_file());
    }
}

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

/// The name the box starts for `name`, planned as `file`.
fn start(root: &Path, name: &str, file: &str, trusted: bool) -> Option<PathBuf> {
    start_name(
        &root.join(name),
        &root.join(file),
        &[root.join("tools")],
        &[&root.join("shop")],
        &|_| trusted,
    )
}

#[test]
fn a_program_the_box_lacks_starts_by_the_next_name_it_has() {
    let (_tree, root) = tree();
    symlink("run-1", root.join("tools/run")).unwrap();
    symlink(root.join("tools/run"), root.join("names/run")).unwrap();
    symlink("../names/run", root.join("other/run")).unwrap();
    symlink("../tools/run", root.join("shop/run")).unwrap();
    symlink("../shop/run", root.join("other/shop-run")).unwrap();
    let wanted = Some(root.join("tools/run"));
    for name in ["names/run", "other/run", "other/shop-run"] {
        assert_eq!(start(&root, name, "tools/run-1", false), wanted, "{name}");
    }
    // These the box has, or is given.
    for name in ["tools/run", "shop/run"] {
        assert_eq!(start(&root, name, "tools/run-1", false), None, "{name}");
    }
    assert_eq!(start(&root, "names/run", "tools/run-1", true), None);
}

#[test]
fn a_program_that_ends_outside_the_mounts_keeps_its_name() {
    let (_tree, root) = tree();
    symlink("../other/private", root.join("names/run")).unwrap();
    symlink("../other/absent", root.join("names/absent")).unwrap();
    symlink("loop", root.join("names/loop")).unwrap();
    for (name, file) in [
        ("names/run", "other/private"),
        ("names/absent", "other/absent"),
        ("names/loop", "names/loop"),
    ] {
        assert_eq!(start(&root, name, file, false), None, "{name}");
    }
}

#[test]
fn a_program_of_an_environment_keeps_its_name() {
    let (_tree, root) = tree();
    fs::create_dir_all(root.join("env/bin")).unwrap();
    symlink("../../tools/run-1", root.join("env/bin/run")).unwrap();
    symlink("../env/bin/run", root.join("names/run")).unwrap();
    symlink("env/bin", root.join("short")).unwrap();
    let names = ["env/bin/run", "names/run", "short/run"];
    for name in names {
        assert!(start(&root, name, "tools/run-1", false).is_some(), "{name}");
    }
    for marker in ["env/pyvenv.cfg", "env/bin/pyvenv.cfg"] {
        fs::write(root.join(marker), "").unwrap();
        for name in names {
            assert_eq!(start(&root, name, "tools/run-1", false), None, "{name}");
        }
        fs::remove_file(root.join(marker)).unwrap();
    }
}

#[test]
fn a_link_changed_since_the_plan_is_not_followed_to_its_new_file() {
    let (_tree, root) = tree();
    fs::write(root.join("tools/run-2"), "").unwrap();
    let name = root.join("names/run");
    symlink("../tools/run-1", &name).unwrap();
    let wanted = Some(root.join("tools/run-1"));
    assert_eq!(start(&root, "names/run", "tools/run-1", false), wanted);
    fs::remove_file(&name).unwrap();
    symlink("../tools/run-2", &name).unwrap();
    assert_eq!(start(&root, "names/run", "tools/run-1", false), None);
}

#[test]
fn only_the_name_of_the_planned_program_changes() {
    let (_tree, root) = tree();
    let name = root.join("names/run");
    symlink("../tools/run-1", &name).unwrap();
    let text = |path: &Path| path.to_str().unwrap().to_owned();
    let command = [text(&name), "-q".into(), text(&name)];
    let file = root.join("tools/run-1");
    let mounts = [root.join("tools")];
    let started = |allowed: &[PathBuf]| started(&command, allowed, &mounts, &[]);
    assert_eq!(
        started(&[name.clone(), file.clone()]),
        [text(&file), "-q".into(), text(&name)]
    );
    for allowed in [
        vec![],
        vec![name.clone()],
        vec![file.clone(), name.clone()],
        vec![name.clone(), root.join("tools/run-2"), file],
    ] {
        assert_eq!(started(&allowed), command, "{allowed:?}");
    }
}

#[test]
fn only_the_loader_the_program_and_a_python_need_links() {
    let allowed = [
        "/bin/sh",
        "/usr/bin/awk",
        "/usr/bin/python3",
        "/bin/python3.12",
    ];
    let names = needed(
        &allowed.map(PathBuf::from),
        &["/shop/run".into(), "/bin/ls".into()],
    );
    let wanted = [
        "/lib",
        "/lib64",
        "/usr/lib64",
        "/shop/run",
        "/usr/bin/python3",
        "/bin/python3.12",
    ];
    assert_eq!(names, wanted.map(PathBuf::from));
}

#[test]
fn a_link_is_made_only_in_the_places_named_for_it() {
    for name in [
        "/bin",
        "/sbin",
        "/usr/sbin",
        "/usr/bin",
        "/lib/run",
        "/usr/bin/tools/run",
        "/etc/alternatives/python3",
        "/proc/self",
        "/dev/fd",
    ] {
        assert!(!may_be_made(Path::new(name)), "{name}");
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use crate::restricted_pytest::profiles::{bubblewrap_argv, Input};
    use std::process::{Command, Output};

    const PYTHON: &str = "/usr/bin/python3";

    fn input(root: &Path, executable: &Path, script: &str) -> Input {
        let (_, backend) = select_backend("linux", None, "/usr/bin:/bin").unwrap();
        for folder in ["shop", "private"] {
            fs::create_dir_all(root.join(folder)).unwrap();
        }
        Input {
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
        }
    }

    fn argv(root: &Path, executable: &Path, script: &str) -> Vec<String> {
        bubblewrap_argv(&input(root, executable, script)).unwrap()
    }

    fn run(root: &Path, executable: &Path, script: &str) -> Output {
        let argv = argv(root, executable, script);
        Command::new(&argv[0]).args(&argv[1..]).output().unwrap()
    }

    #[test]
    fn the_box_has_the_links_of_the_system_python_and_the_loader() {
        let (_tree, root) = tree();
        let argv = argv(&root, Path::new(PYTHON), "");
        for name in [PYTHON, "/lib", "/lib64"] {
            let Ok(text) = fs::read_link(name) else {
                continue;
            };
            let wanted = link(text.to_str().unwrap(), name.into());
            assert!(argv.windows(3).any(|words| words == wanted), "{name}");
        }
    }

    /// The names of the links the box is given.
    fn given(argv: &[String]) -> Vec<&str> {
        argv.windows(3)
            .filter(|words| words[0] == "--symlink")
            .map(|words| words[2].as_str())
            .collect()
    }

    #[test]
    fn a_python_named_through_bin_starts_and_the_box_has_no_bin() {
        let (_tree, root) = tree();
        let own = root.join("names/python3");
        symlink("/bin/python3", &own).unwrap();
        for python in [Path::new("/bin/python3"), &own, Path::new(PYTHON)] {
            let argv = argv(&root, python, "");
            assert!(!argv.contains(&"/bin".to_owned()), "{argv:?}");
            for name in given(&argv) {
                assert!(LINKS.contains(&name) || name == PYTHON, "{name}");
            }
            let script = "import os; print('ready', os.path.lexists('/bin'))";
            let output = run(&root, python, script);
            assert_eq!(output.stdout, b"ready False\n", "{output:?}");
        }
    }

    #[test]
    fn a_text_tool_of_the_plan_brings_no_link() {
        let (_tree, root) = tree();
        let mut input = input(&root, Path::new(PYTHON), "");
        input.allowed_executables = crate::restricted_pytest::system_tools::with_text_tools(
            input.allowed_executables,
            &root.join("shop"),
        );
        assert!(input.allowed_executables.contains(&"/bin/sh".into()));
        let argv = bubblewrap_argv(&input).unwrap();
        assert!(!argv.contains(&"/bin".to_owned()), "{argv:?}");
        for name in given(&argv) {
            assert!(LINKS.contains(&name) || name == PYTHON, "{name}");
        }
    }

    #[test]
    fn the_system_python_starts_also_from_an_environment_in_the_workspace() {
        let (_tree, root) = tree();
        let own = root.join("shop/python");
        symlink(PYTHON, &own).unwrap();
        for python in [Path::new(PYTHON), &own] {
            let output = run(&root, python, "print('ready')");
            assert_eq!(output.stdout, b"ready\n", "{output:?}");
        }
    }

    #[test]
    fn the_system_python_starts_through_a_private_link_folder() {
        let (_tree, root) = tree();
        let own = root.join("names/python3");
        symlink(PYTHON, &own).unwrap();
        let output = run(&root, &own, "print('ready')");
        assert_eq!(output.stdout, b"ready\n", "{output:?}");
        // Neither the folder nor its link is in the box.
        let argv = argv(&root, &own, "");
        assert!(!argv.contains(&own.to_str().unwrap().to_owned()));
        // The same link beside an environment's settings is not replaced.
        fs::write(root.join("names/pyvenv.cfg"), "").unwrap();
        let output = run(&root, &own, "print('ready')");
        assert!(
            !output.status.success() && output.stdout.is_empty(),
            "{output:?}"
        );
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

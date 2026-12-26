//! `go build|test|vet` of a module the workspace holds.
use super::super::{split, Action, Program};
use super::arguments_admitted;
use std::fs;
use std::path::{Path, PathBuf};

fn write(path: &Path, text: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

const LOCAL_MODULE: &str = "module example.test/slugify\n\ngo 1.18\n";

/// A workspace root named `app` under a temporary home, holding one module.
fn module_root(module: &str) -> (tempfile::TempDir, PathBuf) {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap().join("app");
    fs::create_dir_all(root.join(".git")).unwrap();
    write(&root.join("go.mod"), module);
    write(&root.join("slug.go"), "package slugify\n");
    write(&root.join("slug_test.go"), "package slugify\n");
    (temp, root)
}

fn plan(root: &Path, directory: &str, command: &str) -> Option<Vec<Action>> {
    let home = root.parent()?.to_str()?;
    let cwd = root.join(directory);
    let chain = split(command, &cwd, Some(home))?;
    Some(chain.steps.into_iter().map(|step| step.action).collect())
}

fn go_arguments(actions: Option<Vec<Action>>) -> Option<Vec<String>> {
    match &actions?[..] {
        [Action::Run(run)] => match &run.program {
            Program::Go => Some(run.arguments.clone()),
            _ => None,
        },
        _ => None,
    }
}

#[test]
fn a_local_go_test_build_or_vet_is_a_contained_run() {
    let (_temp, root) = module_root(LOCAL_MODULE);
    for (command, arguments) in [
        (
            "go test -run 'TestSlug$' ./...",
            vec!["test", "-run", "TestSlug$", "./..."],
        ),
        (
            "go test -run '^$' -bench . ./...",
            vec!["test", "-run", "^$", "-bench", ".", "./..."],
        ),
        (
            "go test -v -count=1 -timeout 30s .",
            vec!["test", "-v", "-count=1", "-timeout", "30s", "."],
        ),
        ("go build ./...", vec!["build", "./..."]),
        ("go vet ./...", vec!["vet", "./..."]),
    ] {
        assert_eq!(
            go_arguments(plan(&root, "", command)),
            Some(arguments.into_iter().map(str::to_owned).collect()),
            "{command}"
        );
    }
}

#[test]
fn options_that_start_programs_or_write_outside_keep_the_review() {
    let (_temp, root) = module_root(LOCAL_MODULE);
    for command in [
        "go test -exec cmd.exe ./...",
        "go test -toolexec=calc.exe ./...",
        "go test -o C:/out.exe .",
        "go test -c .",
        "go test -coverprofile ../cover.out .",
        "go build -ldflags=-s ./...",
        "go test -overlay o.json .",
        "go test -modfile other.mod .",
        "go test -mod=mod .",
        "go -C .. test ./...",
        "go test -args -test.v .",
        "go test ../...",
        "go test example.test/slugify",
        "go test C:/elsewhere/...",
        "go test -race ./...",
        "go run .",
        "go get example.test/dep@v1.0.0",
        "go env -w GOFLAGS=-toolexec=x",
        "go mod tidy",
        "go build -run X ./...",
        "go test -p 64 ./...",
        "go build -p=64 ./...",
    ] {
        assert_eq!(go_arguments(plan(&root, "", command)), None, "{command}");
    }
}

#[test]
fn a_module_that_needs_another_module_keeps_the_review() {
    for module in [
        "module m\n\ngo 1.21\n\nrequire example.test/dep v1.0.0\n",
        "module m\n\ngo 1.21\n\nrequire (\n\texample.test/dep v1.0.0\n)\n",
        "module m\n\ngo 1.21\n\nreplace example.test/dep => ../dep\n",
        "module m\n\ngo 1.24\n\ntool example.test/gen\n",
    ] {
        let (_temp, root) = module_root(module);
        assert_eq!(
            go_arguments(plan(&root, "", "go test ./...")),
            None,
            "{module}"
        );
    }
}

#[test]
fn a_module_joined_by_a_go_work_keeps_the_review() {
    // A standalone module is admitted.
    let (_temp, root) = module_root(LOCAL_MODULE);
    assert!(go_arguments(plan(&root, "", "go test ./...")).is_some());
    // A go.work in the module's folder or above the root makes go resolve
    // imports through the workspace, which the sandbox turns off.
    for above in [false, true] {
        let (_temp, root) = module_root(LOCAL_MODULE);
        let place = if above {
            root.parent().unwrap()
        } else {
            root.as_path()
        };
        write(
            &place.join("go.work"),
            "go 1.21\n\nuse (\n\t./app\n\t./b\n)\n",
        );
        assert_eq!(
            go_arguments(plan(&root, "", "go test ./...")),
            None,
            "above={above}"
        );
    }
}

#[test]
fn a_run_outside_any_module_of_the_root_keeps_the_review() {
    let (_temp, root) = module_root(LOCAL_MODULE);
    fs::remove_file(root.join("go.mod")).unwrap();
    assert_eq!(go_arguments(plan(&root, "", "go test ./...")), None);
}

#[test]
fn a_run_below_the_module_root_keeps_the_review() {
    // The private copy holds only the folder the run starts in, so a
    // `go.mod` above it would not be there.
    let (_temp, root) = module_root(LOCAL_MODULE);
    write(&root.join("internal/x/x.go"), "package x\n");
    assert_eq!(go_arguments(plan(&root, "internal/x", "go test .")), None);
}

#[test]
fn patterns_hold_no_quote_and_never_start_as_an_option() {
    assert!(arguments_admitted(&["test", "-run", "Test(A|B)$", "."]).is_some());
    assert!(arguments_admitted(&["test", "-run", "a\"b", "."]).is_none());
    assert!(arguments_admitted(&["test", "-run", "-exec", "."]).is_none());
    assert!(arguments_admitted(&["test", "-run"]).is_none());
    assert!(arguments_admitted(&["test", "-count", "1;2", "."]).is_none());
    for pattern in [
        "C:/work/app",
        "-run=C:/work/app",
        "/work/app",
        "\\work\\app",
    ] {
        let (option, value) = pattern.split_once('=').unwrap_or(("-run", pattern));
        assert!(
            arguments_admitted(&["test", &format!("{option}={value}"), "."]).is_none(),
            "{pattern}"
        );
        assert!(
            arguments_admitted(&["test", option, value, "."]).is_none(),
            "{pattern}"
        );
    }
    assert!(arguments_admitted(&["test", "-run", "TestSlug/sub_case$", "."]).is_some());
}

#![cfg(windows)]

//! Package contexts and package manager launches on Windows: the same project
//! gives the same digest, every bound file changes it, and a launch can only be
//! reused when the program and script it starts are proven.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use guard_command::launch_identity::{
    bind_package_manager_entrypoint, build_runtime_launch_identity, resolved_runtime_launch_argv,
    runtime_launch_identity_is_reusable,
};
use guard_command::package_context_build::{
    build_package_execution_context, BuildInput, BuiltContext,
};
use serde_json::{json, Map, Value};

const NPX: &str = include_str!("fixtures/windows_launchers/npx.cmd.txt");
const SHIM: &str = include_str!("fixtures/windows_launchers/cmd-shim.cmd.txt");
const CLI: &str = r"node_modules\npm\bin\npx-cli.js";

struct Project {
    root: PathBuf,
    environment: BTreeMap<String, String>,
}

impl Drop for Project {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl Project {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!("context_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let project = Self {
            environment: BTreeMap::from([
                ("Path".to_owned(), text(&root.join("tools"))),
                ("USERPROFILE".to_owned(), text(&root.join("home"))),
                ("APPDATA".to_owned(), text(&root.join(r"home\roaming"))),
            ]),
            root,
        };
        project.write(r"tools\npx.cmd", NPX);
        project.write(r"tools\node.exe", "MZ node");
        project.write(&format!(r"tools\{CLI}"), "require('npx')\n");
        project.write(r"home\.npmrc", "fund=false\n");
        project.write(r"work\.git\HEAD", "ref: refs/heads/main\n");
        project.write(
            r"work\.git\config",
            "[remote \"origin\"]\n\turl = https://example.com/example-org/storefront.git\n",
        );
        project.write(
            r"work\package.json",
            r#"{"name":"storefront","dependencies":{"left":"1.0.0"}}"#,
        );
        project.write(
            r"work\package-lock.json",
            r#"{"name":"storefront","lockfileVersion":3,"packages":{}}"#,
        );
        project.write(r"work\.npmrc", "save-exact=true\n");
        project
    }

    fn write(&self, relative: &str, contents: &str) {
        let path = self.root.join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, contents).unwrap();
    }

    fn context_in(&self, workspace: &str, arguments: &[&str]) -> BuiltContext {
        let metadata: Map<String, Value> = json!({
            "package_manager": "npx",
            "manifest_paths": ["package.json"],
            "lockfile_paths": ["package-lock.json"],
        })
        .as_object()
        .unwrap()
        .clone();
        let arguments: Vec<String> = arguments.iter().map(|item| (*item).to_owned()).collect();
        build_package_execution_context(&BuildInput {
            workspace_dir: workspace,
            metadata: &metadata,
            executable: Some("npx"),
            executable_args: &arguments,
            environment: &self.environment,
            process_cwd: &text(&self.root),
            process_home: &text(&self.root.join("home")),
            process_home_env: None,
            process_path: None,
        })
        .expect("context")
    }

    fn context(&self) -> BuiltContext {
        self.context_in(&text(&self.root.join("work")), &["example-tool"])
    }

    fn launch(&self, command: &str, arguments: &[&str], bind: bool) -> Value {
        let arguments: Vec<Value> = arguments.iter().map(|item| json!(item)).collect();
        let environment = json!(self.environment);
        let search_path = self.environment["Path"].as_str();
        let mut identity = build_runtime_launch_identity(
            &json!(command),
            &arguments,
            true,
            true,
            Some(search_path),
            Some(&self.root.join("work")),
            None,
            Some(&environment),
        );
        if bind {
            bind_package_manager_entrypoint(&mut identity, Some(search_path), Some(&environment));
        }
        identity
    }

    fn reusable(&self, command: &str) -> bool {
        let identity = self.launch(command, &["example-tool"], true);
        let reusable = runtime_launch_identity_is_reusable(&identity);
        let argv = resolved_runtime_launch_argv(&identity, &["example-tool".to_owned()]);
        assert_eq!(argv.is_some(), reusable, "{command}: {identity}");
        reusable
    }
}

fn text(path: &Path) -> String {
    path.to_str().unwrap().to_owned()
}

fn component<'a>(context: &'a BuiltContext, name: &str) -> &'a str {
    let found = context.components.iter().find(|item| item.name == name);
    &found.expect("component").digest
}

#[test]
fn the_same_project_has_one_portable_digest() {
    let project = Project::new("same");
    let first = project.context();
    assert_eq!(first.non_portable_reason, None);
    assert!(first.portable);
    assert_eq!(first, project.context());
    let work = text(&project.root.join("work"));
    for spelling in [
        work.to_uppercase(),
        work.replace('\\', "/"),
        format!(r"{work}\"),
        format!(r"\\?\{work}"),
        format!(r"{work}\..\work"),
    ] {
        let respelled = project.context_in(&spelling, &["example-tool"]);
        assert_eq!(respelled, first, "{spelling}");
    }
}

#[test]
fn every_bound_file_and_the_arguments_change_the_digest() {
    let project = Project::new("changes");
    let first = project.context();
    let changes = [
        (
            r"work\package.json",
            r#"{"name":"storefront","dependencies":{"left":"2.0.0"}}"#,
            "manifests_and_lockfiles",
        ),
        (
            r"work\package-lock.json",
            r#"{"name":"storefront","lockfileVersion":2,"packages":{}}"#,
            "manifests_and_lockfiles",
        ),
        (
            r"work\.npmrc",
            "registry=https://registry.example.com/\n",
            "registry_and_proxy_configuration",
        ),
        (
            r"home\.npmrc",
            "registry=https://registry.example.com/\n",
            "registry_and_proxy_configuration",
        ),
        (r"tools\node.exe", "MZ other", "package_manager_executable"),
        (
            r"tools\node_modules\npm\bin\npx-cli.js",
            "require('other')\n",
            "package_manager_executable",
        ),
    ];
    for (file, contents, name) in changes {
        let original = std::fs::read_to_string(project.root.join(file)).unwrap();
        project.write(file, contents);
        let changed = project.context();
        assert_ne!(changed.digest, first.digest, "{file}");
        assert_ne!(component(&changed, name), component(&first, name), "{file}");
        project.write(file, &original);
        // A rewritten file with the same bytes is the same context.
        assert_eq!(project.context(), first, "{file}");
    }
    let work = text(&project.root.join("work"));
    assert_ne!(
        project.context_in(&work, &["other-tool"]).digest,
        first.digest
    );
}

#[test]
fn a_changed_launcher_is_no_longer_portable_and_never_repeats() {
    let project = Project::new("launcher");
    let first = project.context();
    project.write(r"tools\npx.cmd", &format!("{NPX}call other.cmd\r\n"));
    let changed = project.context();
    assert!(!changed.portable);
    assert_ne!(changed.digest, first.digest);
    assert!(!project.reusable("npx"));
}

#[test]
fn a_missing_program_is_reported_and_never_an_error() {
    let mut project = Project::new("missing");
    let missing = text(&project.root.join("absent"));
    project
        .environment
        .insert("Path".to_owned(), missing.clone());
    let context = project.context();
    assert!(!context.portable);
    assert!(context.non_portable_reason.is_some());

    // An absent entry before the real one is skipped.
    let tools = text(&project.root.join("tools"));
    project
        .environment
        .insert("Path".to_owned(), format!("{missing};;{tools}"));
    assert!(project.context().portable);

    // Without any PATH, the PATH of this process is not searched instead.
    project.environment.remove("Path");
    assert!(!project.context().portable);
}

#[test]
fn a_linked_worktree_shares_the_repository_identity() {
    let project = Project::new("worktree");
    let first = project.context();
    let gitdir = project.root.join(r"work\.git\worktrees\linked");
    project.write(r"work\.git\worktrees\linked\commondir", "../..\n");
    project.write(
        r"work\.git\worktrees\linked\HEAD",
        "ref: refs/heads/other\n",
    );
    // Git for Windows writes this path with forward slashes.
    let pointer = format!("gitdir: {}\n", text(&gitdir).replace('\\', "/"));
    project.write(r"linked\.git", &pointer);
    for file in ["package.json", "package-lock.json", ".npmrc"] {
        std::fs::copy(
            project.root.join("work").join(file),
            project.root.join("linked").join(file),
        )
        .unwrap();
    }
    let linked = project.context_in(&text(&project.root.join("linked")), &["example-tool"]);
    assert_eq!(linked.non_portable_reason, None);
    assert_eq!(
        component(&linked, "repository_identity"),
        component(&first, "repository_identity")
    );
}

#[test]
fn conflicting_spellings_of_one_variable_stop_the_build() {
    let mut project = Project::new("spelling");
    project
        .environment
        .insert("PATH".to_owned(), text(&project.root.join("other")));
    let metadata = Map::new();
    let result = build_package_execution_context(&BuildInput {
        workspace_dir: &text(&project.root.join("work")),
        metadata: &metadata,
        executable: Some("npx"),
        executable_args: &[],
        environment: &project.environment,
        process_cwd: &text(&project.root),
        process_home: &text(&project.root.join("home")),
        process_home_env: None,
        process_path: None,
    });
    assert!(result.is_err());
}

#[test]
fn a_launcher_starts_node_and_the_script_with_the_arguments_as_given() {
    let project = Project::new("argv");
    let hostile = [
        "a & b",
        "%PATH%",
        "\"quoted\" ^| c",
        "!name!",
        "",
        "--flag=\n",
        "x\\\"",
    ];
    let identity = project.launch("npx", &hostile, true);
    assert!(runtime_launch_identity_is_reusable(&identity), "{identity}");
    let arguments: Vec<String> = hostile.iter().map(|item| (*item).to_owned()).collect();
    let argv = resolved_runtime_launch_argv(&identity, &arguments).expect("argv");
    assert!(
        argv[0].to_lowercase().ends_with(r"\tools\node.exe"),
        "{argv:?}"
    );
    assert!(argv[1].ends_with(&format!(r"\tools\{CLI}")), "{argv:?}");
    assert_eq!(argv[2..], arguments[..]);
    assert_eq!(
        resolved_runtime_launch_argv(&identity, &["a\0b".to_owned()]),
        None
    );
    // The same launch without the package binding stays unproven.
    let unbound = project.launch("npx", &hostile, false);
    assert!(!runtime_launch_identity_is_reusable(&unbound));
    assert_eq!(resolved_runtime_launch_argv(&unbound, &arguments), None);
}

#[test]
fn a_file_changed_after_the_identity_was_taken_is_not_started() {
    for file in [
        r"tools\npx.cmd",
        r"tools\node.exe",
        r"tools\node_modules\npm\bin\npx-cli.js",
    ] {
        let project = Project::new("recheck");
        let identity = project.launch("npx", &[], true);
        assert!(resolved_runtime_launch_argv(&identity, &[]).is_some());
        project.write(file, "replaced with something longer than it was\n");
        assert_eq!(resolved_runtime_launch_argv(&identity, &[]), None, "{file}");
    }
}

#[test]
fn an_npm_installed_under_the_profile_is_the_one_bound() {
    let project = Project::new("prefix");
    let own = format!(r"home\roaming\npm\{CLI}");
    project.write(&own, "require('newer')\n");
    let script = |project: &Project| {
        let identity = project.launch("npx", &[], true);
        resolved_runtime_launch_argv(&identity, &[]).expect("argv")[1].clone()
    };
    assert!(script(&project).contains(r"\tools\"));
    project.write(
        r"tools\node_modules\npm\npmrc",
        "prefix=${APPDATA}\\npm\r\n",
    );
    assert!(script(&project).contains(r"\home\roaming\npm\"));
}

#[test]
fn a_moved_npm_prefix_leaves_the_launch_unproven() {
    let mut project = Project::new("moved");
    assert!(project.reusable("npx"));
    for name in ["npm_config_prefix", "NPM_CONFIG_USERCONFIG", "Prefix"] {
        project
            .environment
            .insert(name.to_owned(), r"C:\elsewhere".to_owned());
        assert!(!project.reusable("npx"), "{name}");
        project.environment.remove(name);
    }
    for (path, plain) in [
        (r"home\.npmrc", "fund=false\n"),
        (r"work\.npmrc", "save-exact=true\n"),
        (r"tools\etc\npmrc", ""),
        (r"tools\node_modules\npm\npmrc", ""),
    ] {
        for moved in [
            "prefix = C:\\elsewhere\n",
            "\"prefix\"=C:\\elsewhere\n",
            "fund=false\rglobalconfig=C:\\elsewhere\\npmrc\n",
            "${NAME}=C:\\elsewhere\n",
        ] {
            project.write(path, moved);
            assert!(!project.reusable("npx"), "{path}: {moved:?}");
        }
        project.write(path, plain);
        assert!(project.reusable("npx"), "{path}");
    }
}

#[test]
fn a_rustup_cargo_is_bound_to_the_toolchain_it_selects() {
    let mut project = Project::new("toolchain");
    project.write(r"tools\cargo.exe", "MZ cargo");
    let own = project.launch("cargo", &[], true);
    assert!(runtime_launch_identity_is_reusable(&own));
    assert!(own["entrypoint"].get("toolchain_sha256").is_none());

    project.write(r"tools\rustup.exe", "MZ cargo");
    assert!(!project.reusable("cargo"), "no toolchain to be found");
    project.write(r"home\.rustup\settings.toml", "default_toolchain = \"a\"\n");
    project.write(r"home\.rustup\toolchains\a\bin\cargo.exe", "MZ a");
    project.write(r"home\.rustup\toolchains\b\bin\cargo.exe", "MZ b");
    assert!(project.reusable("cargo"));

    let digest = |project: &Project| {
        project.launch("cargo", &[], true)["entrypoint"]["toolchain_sha256"]
            .as_str()
            .expect("bound toolchain")
            .to_owned()
    };
    let mut seen = vec![digest(&project)];
    assert_eq!(digest(&project), seen[0], "the same selection repeats");
    let mut changed = |project: &Project, what: &str| {
        let now = digest(project);
        assert!(!seen.contains(&now), "{what}");
        seen.push(now);
    };
    project.write(r"home\.rustup\settings.toml", "default_toolchain = \"b\"\n");
    changed(&project, "another default");
    project.write(
        r"work\rust-toolchain.toml",
        "[toolchain]\nchannel = \"a\"\n",
    );
    changed(&project, "the project names one");
    project.write(r"home\.rustup\toolchains\a\bin\cargo.exe", "MZ a, updated");
    changed(&project, "an updated toolchain");
    project
        .environment
        .insert("RUSTUP_TOOLCHAIN".to_owned(), "b".to_owned());
    changed(&project, "named by the environment");

    project.write(
        r"work\rust-toolchain.toml",
        "[toolchain]\npath = \"other\"\n",
    );
    assert!(!project.reusable("cargo"), "a toolchain in another folder");
}

#[test]
fn launches_that_are_not_proven_are_never_reusable() {
    let mut project = Project::new("unproven");
    assert!(project.reusable("npx"));

    project.write(r"tools\pnpm.cmd", SHIM);
    assert!(!project.reusable("pnpm"), "script is missing");
    project.write(r"tools\node_modules\pnpm\bin\pnpm.cjs", "main()\n");
    assert!(project.reusable("pnpm"));

    project.write(r"tools\npm.bat", NPX);
    assert!(!project.reusable("npm"), "not a .cmd launcher");
    project.write(r"tools\pip.exe", "MZ pip");
    assert!(!project.reusable("pip"), "starts a Python found elsewhere");
    project.write(r"tools\uv.exe", "MZ uv");
    assert!(project.reusable("uv"));
    project.write(r"tools\uv.shim", "path = elsewhere\n");
    assert!(!project.reusable("uv"), "forwards to another program");

    let options = |project: &mut Project, name: &str, value: &str| {
        project
            .environment
            .insert(name.to_owned(), value.to_owned());
    };
    options(&mut project, "Node_Options", "--require ./other.js");
    assert!(!project.reusable("npx"), "loads code before the script");
    options(&mut project, "Node_Options", "--no-addons");
    let identity = project.launch("npx", &[], true);
    assert_eq!(
        identity["entrypoint"]["environment_options"],
        json!(["--no-addons"])
    );
    options(&mut project, "NODE_OPTIONS", "--jitless");
    assert!(!project.reusable("npx"), "two values of one variable");
    project.environment.remove("NODE_OPTIONS");
    assert!(project.reusable("npx"));

    std::fs::remove_file(project.root.join(r"tools\node.exe")).unwrap();
    assert!(!project.reusable("npx"), "no Node to start");
    project.write(r"tools\node.cmd", "@echo off\r\n");
    assert!(!project.reusable("npx"), "Node is a script");
}

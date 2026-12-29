#![cfg(unix)]

//! What a saved approval for a package command is bound to on macOS and Linux
//! besides the project: the toolchain a rustup proxy starts, and the settings
//! files the environment or the user's home names.

use std::collections::BTreeMap;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};

use guard_command::launch_identity::{
    build_runtime_launch_identity, runtime_launch_identity_is_reusable,
};
use guard_command::package_context_build::{build_package_execution_context, BuildInput};
use serde_json::{json, Map, Value};

struct Project {
    folder: tempfile::TempDir,
    environment: BTreeMap<String, String>,
}

fn text(path: &Path) -> String {
    path.to_str().expect("utf-8 path").to_owned()
}

impl Project {
    fn new() -> Self {
        let folder = tempfile::tempdir().expect("folder");
        let project = Self {
            environment: BTreeMap::from([
                ("PATH".to_owned(), text(&folder.path().join("tools"))),
                ("HOME".to_owned(), text(&folder.path().join("home"))),
            ]),
            folder,
        };
        project.write("work/.git/HEAD", "ref: refs/heads/main\n");
        project.write("work/package.json", r#"{"name":"storefront"}"#);
        project.write("home/.keep", "");
        project
    }

    fn at(&self, relative: &str) -> PathBuf {
        self.folder.path().join(relative)
    }

    fn write(&self, relative: &str, contents: &str) {
        let path = self.at(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, contents).unwrap();
    }

    fn program(&self, relative: &str, body: &str) {
        self.write(relative, &format!("#!/bin/sh\n{body}\n"));
        let mode = std::fs::Permissions::from_mode(0o755);
        std::fs::set_permissions(self.at(relative), mode).unwrap();
    }

    fn set(&mut self, name: &str, value: &str) {
        self.environment.insert(name.to_owned(), value.to_owned());
    }

    fn cargo(&self, args: &[&str]) -> Value {
        let args: Vec<Value> = args.iter().map(|word| json!(word)).collect();
        build_runtime_launch_identity(
            &json!("cargo"),
            &args,
            true,
            true,
            self.environment.get("PATH").map(String::as_str),
            Some(&self.at("work")),
            None,
            Some(&json!(self.environment)),
        )
    }

    fn toolchain(&self) -> String {
        let identity = self.cargo(&[]);
        assert!(runtime_launch_identity_is_reusable(&identity));
        identity["entrypoint"]["toolchain_sha256"]
            .as_str()
            .expect("bound toolchain")
            .to_owned()
    }

    fn context(&self, manager: &str) -> String {
        let metadata: Map<String, Value> = json!({"package_manager": manager})
            .as_object()
            .unwrap()
            .clone();
        build_package_execution_context(&BuildInput {
            workspace_dir: &text(&self.at("work")),
            metadata: &metadata,
            executable: Some(manager),
            executable_args: &[],
            environment: &self.environment,
            process_cwd: &text(self.folder.path()),
            process_home: &text(&self.at("home")),
            process_home_env: None,
            process_path: None,
        })
        .expect("context")
        .digest
    }

    fn with_rustup() -> Self {
        let project = Self::new();
        project.program("tools/rustup", "exit 0");
        symlink("rustup", project.at("tools/cargo")).unwrap();
        project.write("home/.rustup/settings.toml", "default_toolchain = \"a\"\n");
        project.program("home/.rustup/toolchains/a/bin/cargo", "echo a");
        project.program("home/.rustup/toolchains/b/bin/cargo", "echo b");
        project
    }
}

#[test]
fn a_rustup_cargo_is_bound_to_the_toolchain_it_selects() {
    let mut project = Project::with_rustup();
    let mut seen = vec![project.toolchain()];
    assert_eq!(project.toolchain(), seen[0], "the same selection repeats");
    let mut changed = |project: &Project, what: &str| {
        let now = project.toolchain();
        assert!(!seen.contains(&now), "{what}");
        seen.push(now);
    };
    project.write("home/.rustup/settings.toml", "default_toolchain = \"b\"\n");
    changed(&project, "another default");
    project.write("rust-toolchain", "a\n");
    changed(&project, "a folder above the project names one");
    project.write("work/rust-toolchain.toml", "[toolchain]\nchannel = \"a\"\n");
    changed(&project, "the project names one");
    project.program("home/.rustup/toolchains/a/bin/cargo", "echo a, updated");
    changed(&project, "an updated toolchain");
    for program in ["rustc", "rustdoc"] {
        let file = format!("home/.rustup/toolchains/a/bin/{program}");
        project.program(&file, "echo a");
        changed(&project, program);
        project.program(&file, "echo a, updated");
        changed(&project, program);
    }
    project.program("home/.rustup/toolchains/c/bin/cargo", "echo c");
    changed(&project, "a new toolchain");
    project.set("RUSTUP_TOOLCHAIN", "b");
    changed(&project, "named by the environment");
}

#[test]
fn a_toolchain_given_as_a_folder_is_bound_too() {
    let mut project = Project::with_rustup();
    project.program("work/own/bin/cargo", "echo own");
    project.write("work/rust-toolchain.toml", "[toolchain]\npath = \"own\"\n");
    let by_file = project.toolchain();
    project.program("work/own/bin/cargo", "echo own, changed");
    assert_ne!(project.toolchain(), by_file);

    std::fs::remove_file(project.at("work/rust-toolchain.toml")).unwrap();
    project.program("other/bin/cargo", "echo other");
    let folder = text(&project.at("other"));
    let word = format!("+{folder}");
    let by_word = project.cargo(&[&word]);
    project.set("RUSTUP_TOOLCHAIN", &folder);
    let by_name = project.toolchain();
    project.program("other/bin/cargo", "echo other, changed");
    assert_ne!(project.toolchain(), by_name);
    project.environment.remove("RUSTUP_TOOLCHAIN");
    assert_ne!(project.cargo(&[&word]), by_word);
}

#[test]
fn a_proxy_under_a_second_name_is_recognised_and_a_plain_cargo_is_left_alone() {
    let project = Project::with_rustup();
    std::fs::remove_file(project.at("tools/cargo")).unwrap();
    std::fs::hard_link(project.at("tools/rustup"), project.at("tools/cargo")).unwrap();
    project.toolchain();

    std::fs::remove_file(project.at("tools/cargo")).unwrap();
    project.program("tools/cargo", "echo a cargo of its own");
    let identity = project.cargo(&[]);
    assert!(runtime_launch_identity_is_reusable(&identity));
    assert!(identity["entrypoint"].get("toolchain_sha256").is_none());
}

#[test]
fn a_selection_that_can_not_be_read_is_not_reusable() {
    let project = Project::with_rustup();
    std::fs::create_dir(project.at("work/rust-toolchain.toml")).unwrap();
    assert!(!runtime_launch_identity_is_reusable(&project.cargo(&[])));
}

#[test]
fn a_settings_file_named_by_the_environment_is_bound() {
    for (manager, name) in [
        ("npm", "NPM_CONFIG_USERCONFIG"),
        ("npm", "npm_config_userconfig"),
        ("npx", "npm_config_globalconfig"),
        ("uv", "UV_CONFIG_FILE"),
        ("pip", "PIP_CONFIG_FILE"),
    ] {
        // The project's folder and the one the request came from both count.
        for value in ["ABSOLUTE", "../settings/named", "settings/named"] {
            let mut project = Project::new();
            let absolute = text(&project.at("settings/named"));
            project.set(name, value.replace("ABSOLUTE", &absolute).as_str());
            project.write("settings/named", "registry=https://one.example/\n");
            let before = project.context(manager);
            assert_eq!(project.context(manager), before, "{manager} {name} repeats");
            project.write("settings/named", "registry=https://two.example/\n");
            assert_ne!(project.context(manager), before, "{manager} {name} {value}");
        }
    }
}

#[test]
fn a_settings_file_in_the_home_folder_is_bound() {
    for (manager, file) in [
        ("npm", ".npmrc"),
        ("pnpm", ".config/pnpm/rc"),
        ("pnpm", ".config/pnpm/auth.ini"),
        ("pnpm", ".config/pnpm/config.yaml"),
        ("pnpm", "Library/Preferences/pnpm/auth.ini"),
        ("pnpm", "Library/Preferences/pnpm/config.yaml"),
        ("yarn", ".yarnrc.yml"),
        ("bun", ".bunfig.toml"),
        ("pip", ".pip/pip.conf"),
        ("uv", ".config/uv/uv.toml"),
    ] {
        let project = Project::new();
        let before = project.context(manager);
        project.write(&format!("home/{file}"), "registry=https://two.example/\n");
        assert_ne!(project.context(manager), before, "{manager} {file}");
    }
}

#[test]
fn a_moved_settings_folder_is_followed_beside_a_named_file() {
    let mut project = Project::new();
    project.set("XDG_CONFIG_HOME", &text(&project.at("moved")));
    project.set("PIP_CONFIG_FILE", &text(&project.at("settings/pip.conf")));
    project.write("settings/pip.conf", "[global]\n");
    let before = project.context("uv");
    project.write("moved/uv/uv.toml", "index-url = \"https://two.example/\"\n");
    assert_ne!(project.context("uv"), before);
}

#[test]
fn a_renamed_yarn_file_is_bound_wherever_yarn_reads_it() {
    for name in ["YARN_RC_FILENAME", "yarn_rc_filename", "Yarn_Rc_Filename"] {
        for file in ["home/.team.yml", "work/.team.yml", ".team.yml"] {
            let mut project = Project::new();
            project.set(name, ".team.yml");
            let before = project.context("yarn");
            project.write(file, "npmRegistryServer: https://two.example/\n");
            assert_ne!(project.context("yarn"), before, "{name}: {file}");
        }
    }
}

#[test]
fn a_renamed_yarn_file_above_the_home_folder_is_left_out() {
    let mut project = Project::new();
    project.set("HOME", &text(&project.at("people/alice")));
    project.set("YARN_RC_FILENAME", ".team.yml");
    project.write("people/alice/.keep", "");
    let before = project.context("yarn");
    project.write(
        "people/.team.yml",
        "npmRegistryServer: https://two.example/\n",
    );
    assert_eq!(project.context("yarn"), before, "Yarn does not read it");
    project.write("people/alice/.team.yml", "enableScripts: false\n");
    assert_ne!(project.context("yarn"), before);
}

#[test]
fn registry_paths_that_differ_in_case_are_other_settings() {
    for (manager, file) in [
        ("npm", "home/.npmrc"),
        ("npm", "work/.npmrc"),
        ("pnpm", "home/.config/pnpm/auth.ini"),
        ("pnpm", "home/Library/Preferences/pnpm/auth.ini"),
    ] {
        let project = Project::new();
        project.write(file, "//registry.example/Team/:always-auth=true\n");
        let before = project.context(manager);
        project.write(file, "//registry.example/team/:always-auth=true\n");
        assert_ne!(project.context(manager), before, "{manager} {file}");
    }
}

#[test]
fn a_pip_file_found_from_one_folder_only_keeps_the_home_files_bound() {
    for file in ["work/pip.conf", "pip.conf"] {
        let mut project = Project::new();
        project.set("PIP_CONFIG_FILE", "pip.conf");
        project.write(file, "[global]\n");
        let before = project.context("pip");
        project.write("home/.pip/pip.conf", "[global]\nno-cache-dir = true\n");
        assert_ne!(project.context("pip"), before, "{file}");
    }
}

#[test]
fn two_settings_files_that_trade_contents_are_another_context() {
    let mut project = Project::new();
    project.set("NPM_CONFIG_USERCONFIG", &text(&project.at("a/npmrc")));
    project.set("NPM_CONFIG_GLOBALCONFIG", &text(&project.at("b/npmrc")));
    let one = "registry=https://one.example/\n";
    let two = "registry=https://two.example/\n";
    project.write("a/npmrc", one);
    project.write("b/npmrc", two);
    let before = project.context("npm");
    project.write("a/npmrc", two);
    project.write("b/npmrc", one);
    assert_ne!(project.context("npm"), before);
}

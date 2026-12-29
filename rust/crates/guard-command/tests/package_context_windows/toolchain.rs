//! What an identity binds when settings outside the program choose what it starts.

use super::*;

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
    for program in ["rustc.exe", "rustdoc.exe"] {
        let file = format!(r"home\.rustup\toolchains\a\bin\{program}");
        project.write(&file, "MZ a");
        changed(&project, program);
        project.write(&file, "MZ a, updated");
        changed(&project, program);
    }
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
fn only_a_setting_moves_the_toolchain_or_the_npm_prefix() {
    let project = Project::new("comments");
    project.write(r"tools\cargo.exe", "MZ cargo");
    project.write(r"tools\rustup.exe", "MZ cargo");
    project.write(r"home\.rustup\toolchains\a\bin\cargo.exe", "MZ a");
    let file = r"work\rust-toolchain.toml";
    for (text, reusable) in [
        (
            "# toolchain path, see docs/rust.md\n[toolchain]\nchannel = \"a\"\n",
            true,
        ),
        ("[toolchain]\nchannel = \"a\" # not C:\\rust\n", true),
        ("[toolchain]\nchannel = \"C:/rust\"\n", false),
        ("[toolchain]\nchannel = [\"a\"]\n", false),
        ("# one\ntoolchain.\"path\" = \"other\"\n", false),
        ("[toolchain\npath = \"other\"\n", false),
        ("a\n", true),
        ("C:/rust\n", false),
    ] {
        project.write(file, text);
        assert_eq!(project.reusable("cargo"), reusable, "{text}");
    }

    for (text, reusable) in [
        ("# prefix = C:\\old\n  ; prefix=C:\\old\n", true),
        ("# note\r\nprefix = C:\\old\r\n", false),
        ("fund=false # note\n\"prefix\"=C:\\old\n", false),
    ] {
        project.write(r"home\.npmrc", text);
        assert_eq!(project.reusable("npx"), reusable, "{text}");
    }
}

#[test]
fn a_toolchain_overwritten_in_place_is_another_toolchain() {
    let project = Project::new("samesize");
    project.write(r"tools\cargo.exe", "MZ cargo");
    project.write(r"tools\rustup.exe", "MZ cargo");
    let name = r"home\.rustup\toolchains\a\bin\cargo.exe";
    project.write(name, "MZ good");
    let path = project.root.join(name);
    let before = path.metadata().unwrap().modified().unwrap();
    let digest = || project.launch("cargo", &[], true)["entrypoint"]["toolchain_sha256"].clone();
    let first = digest();
    assert!(first.is_string());
    project.write(name, "MZ evil");
    let file = std::fs::File::options().write(true).open(&path).unwrap();
    file.set_modified(before).unwrap();
    drop(file);
    assert_ne!(digest(), first);
}

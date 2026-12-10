//! A runner whose `.bin` link lands in a per-platform package it pins, as Bun
//! links `esbuild` to `@esbuild/<os>-<cpu>/bin/esbuild`.

use super::*;

const PLATFORM: &str = "@esbuild/darwin-arm64";

/// An `esbuild` workspace whose executable is the platform package's binary.
/// `pin` is the runner's `optionalDependencies` entry and `installed` the
/// platform package's own version.
fn platform_workspace(root: &Path, pin: &str, installed: &str) -> PackageIntent {
    runner_workspace(root, "esbuild", "esbuild");
    write(
        &root.join("node_modules/esbuild/package.json"),
        &format!(
            r#"{{"name": "esbuild", "version": "{INSTALLED_VERSION}",
                "optionalDependencies": {{"{PLATFORM}": "{pin}"}}}}"#
        ),
    );
    write(
        &root.join(format!("node_modules/{PLATFORM}/package.json")),
        &format!(r#"{{"name": "{PLATFORM}", "version": "{installed}"}}"#),
    );
    write(
        &root.join(format!("node_modules/{PLATFORM}/bin/esbuild")),
        "\n",
    );
    let mut value = runner_intent(root, "esbuild", "esbuild");
    value.local_executions[0].local_executable = Some(evidence(
        &root.join(format!("node_modules/{PLATFORM}/bin/esbuild")),
    ));
    value
}

#[test]
fn a_binary_in_the_exactly_pinned_platform_package_is_routine() {
    let dir = TempDir::new().unwrap();
    let value = platform_workspace(dir.path(), INSTALLED_VERSION, INSTALLED_VERSION);
    assert!(routine_local_runner(&value));
}

#[test]
fn a_platform_package_at_another_release_is_not_routine() {
    let dir = TempDir::new().unwrap();
    let value = platform_workspace(dir.path(), INSTALLED_VERSION, "9.0.9");
    assert!(!routine_local_runner(&value));
}

#[test]
fn a_platform_pin_that_is_a_range_or_source_proves_nothing() {
    for pin in [
        "^9.1.0",
        "latest",
        "*",
        "file:../esbuild-darwin",
        "https://example.invalid/esbuild.tgz",
    ] {
        let dir = TempDir::new().unwrap();
        let value = platform_workspace(dir.path(), pin, INSTALLED_VERSION);
        assert!(!routine_local_runner(&value), "{pin}");
    }
}

/// A malformed release matched on both sides is still not one exact release.
#[test]
fn a_matching_wildcard_or_partial_release_is_not_routine() {
    for version in ["9.1.x", "9.1", "9.1.0.0", "09.1.0", "9.1.0-", "9.1.0+"] {
        let dir = TempDir::new().unwrap();
        let value = platform_workspace(dir.path(), version, version);
        assert!(!routine_local_runner(&value), "{version}");
    }
}

#[test]
fn prerelease_and_build_metadata_still_pin_one_release() {
    for version in ["9.1.0-rc.2", "9.1.0+build.5", "9.1.0-beta-1+sha.0a1"] {
        let dir = TempDir::new().unwrap();
        let value = platform_workspace(dir.path(), version, version);
        assert!(routine_local_runner(&value), "{version}");
    }
}

#[test]
fn a_binary_in_a_package_the_runner_does_not_pin_is_not_routine() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    let mut value = platform_workspace(root, INSTALLED_VERSION, INSTALLED_VERSION);
    write(
        &root.join("node_modules/other/package.json"),
        &format!(r#"{{"name": "other", "version": "{INSTALLED_VERSION}"}}"#),
    );
    write(&root.join("node_modules/other/bin/esbuild"), "\n");
    value.local_executions[0].local_executable =
        Some(evidence(&root.join("node_modules/other/bin/esbuild")));
    assert!(!routine_local_runner(&value));
}

#[test]
fn a_platform_package_pinned_only_as_a_dependency_is_not_routine() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    let value = platform_workspace(root, INSTALLED_VERSION, INSTALLED_VERSION);
    write(
        &root.join("node_modules/esbuild/package.json"),
        &format!(
            r#"{{"name": "esbuild", "version": "{INSTALLED_VERSION}",
                "dependencies": {{"{PLATFORM}": "{INSTALLED_VERSION}"}}}}"#
        ),
    );
    assert!(!routine_local_runner(&value));
}

#[test]
fn a_platform_package_under_another_name_is_not_routine() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    let value = platform_workspace(root, INSTALLED_VERSION, INSTALLED_VERSION);
    write(
        &root.join(format!("node_modules/{PLATFORM}/package.json")),
        &format!(r#"{{"name": "@esbuild/linux-x64", "version": "{INSTALLED_VERSION}"}}"#),
    );
    assert!(!routine_local_runner(&value));
}

#[test]
fn a_pinned_name_that_leaves_node_modules_is_not_routine() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    let mut value = platform_workspace(root, INSTALLED_VERSION, INSTALLED_VERSION);
    write(
        &root.join("node_modules/esbuild/package.json"),
        &format!(
            r#"{{"name": "esbuild", "version": "{INSTALLED_VERSION}",
                "optionalDependencies": {{"../vendor": "{INSTALLED_VERSION}"}}}}"#
        ),
    );
    write(
        &root.join("vendor/package.json"),
        &format!(r#"{{"name": "../vendor", "version": "{INSTALLED_VERSION}"}}"#),
    );
    write(&root.join("vendor/bin/esbuild"), "\n");
    value.local_executions[0].local_executable = Some(evidence(&root.join("vendor/bin/esbuild")));
    assert!(!routine_local_runner(&value));
}

/// The build tools a project pins and runs on every change qualify like its
/// test runners: none of them installs anything when it starts.
#[test]
fn pinned_build_tools_are_routine() {
    for name in ["esbuild", "rollup", "tsup", "vite"] {
        let dir = TempDir::new().unwrap();
        runner_workspace(dir.path(), name, name);
        assert!(
            routine_local_runner(&runner_intent(dir.path(), name, name)),
            "{name}"
        );
    }
}

/// `webpack` offers to install `webpack-cli` when it is missing, so it is not
/// a runner that can only start the pinned install.
#[test]
fn webpack_stays_out_of_the_routine_set() {
    let dir = TempDir::new().unwrap();
    runner_workspace(dir.path(), "webpack", "webpack");
    assert!(!routine_local_runner(&runner_intent(
        dir.path(),
        "webpack",
        "webpack"
    )));
}

/// Biome is published as `@biomejs/biome` and links `.bin/biome`, the same
/// alias shape as `tsc` inside `typescript`.
#[test]
fn biome_is_bound_through_its_scoped_package() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    runner_workspace(root, "biome", "@biomejs/biome");
    assert!(routine_local_runner(&runner_intent(
        root,
        "biome",
        "@biomejs/biome"
    )));
}

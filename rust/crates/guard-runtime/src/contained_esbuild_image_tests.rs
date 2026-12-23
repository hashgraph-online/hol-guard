use std::fs;
use std::os::unix::fs::PermissionsExt;

use super::*;

const MACH_O: &[u8] = b"\xcf\xfa\xed\xfe image";

/// A project whose `node_modules` holds esbuild `version` and this host's
/// binary with `image` bytes and `mode`.
fn project(version: &str, image: &[u8], mode: u32) -> tempfile::TempDir {
    let project = tempfile::tempdir().expect("project");
    let modules = project.path().join("node_modules");
    let manifest = modules.join("esbuild/package.json");
    fs::create_dir_all(manifest.parent().expect("parent")).expect("esbuild");
    let package = serde_json::json!({ "name": "esbuild", "version": version });
    fs::write(&manifest, package.to_string()).expect("manifest");
    let binary = modules
        .join("@esbuild")
        .join(format!("{}-{}", system().expect("os"), cpu().expect("cpu")))
        .join("bin/esbuild");
    fs::create_dir_all(binary.parent().expect("parent")).expect("bin");
    fs::write(&binary, image).expect("binary");
    fs::set_permissions(&binary, fs::Permissions::from_mode(mode)).expect("mode");
    project
}

#[test]
fn a_project_without_esbuild_needs_no_image() {
    let project = tempfile::tempdir().expect("project");
    let images = tempfile::tempdir().expect("images");
    assert!(snapshot(project.path(), images.path(), &["vitest", "vite"])
        .expect("no image")
        .is_none());
}

#[test]
fn the_image_is_a_private_copy_of_the_projects_binary() {
    let project = project("0.25.10", MACH_O, 0o755);
    let images = tempfile::tempdir().expect("images");
    let image = snapshot(project.path(), images.path(), &["vitest", "vite"])
        .expect("snapshot")
        .expect("image");
    assert_eq!(image.version, "0.25.10");
    assert_eq!(image.image, images.path().join("esbuild"));
    assert!(image.source.ends_with("bin/esbuild"));
    assert_eq!(fs::read(&image.image).expect("copy"), MACH_O);
    let mode = fs::metadata(&image.image).expect("copy").mode();
    assert_eq!(mode & 0o777, 0o500);
}

#[test]
fn a_shared_write_bit_under_a_private_directory_grants_nothing() {
    // A 0700 project directory keeps every other account from reaching the
    // 0777 image Bun-style unpacking leaves behind. The mode is set here:
    // a temporary directory under Linux's shared `/tmp` is created 0755.
    let project = project("0.25.10", MACH_O, 0o777);
    fs::set_permissions(project.path(), fs::Permissions::from_mode(0o700)).expect("private");
    let images = tempfile::tempdir().expect("images");
    assert!(snapshot(project.path(), images.path(), &["vitest", "vite"])
        .expect("snapshot")
        .is_some());
}

#[test]
fn an_image_that_is_not_an_executable_release_is_refused() {
    for (version, image, mode) in [
        ("0.25.10", b"#!/bin/sh\nexit 0\n".as_slice(), 0o755),
        ("0.25.10", MACH_O, 0o644),
        ("0.25.10", b"\xcf\xfa".as_slice(), 0o755),
        ("latest", MACH_O, 0o755),
        ("0.25", MACH_O, 0o755),
    ] {
        let project = project(version, image, mode);
        let images = tempfile::tempdir().expect("images");
        let failure = snapshot(project.path(), images.path(), &["vitest", "vite"]).err();
        assert_eq!(
            failure.map(|failure| failure.reason),
            Some(UNAVAILABLE.to_owned()),
            "{version} {mode:o}"
        );
        assert!(!images.path().join("esbuild").exists());
    }
}

#[test]
fn a_binary_outside_the_projects_modules_is_refused() {
    let project = project("0.25.10", MACH_O, 0o755);
    let outside = tempfile::tempdir().expect("outside");
    let elsewhere = outside.path().join("esbuild");
    fs::write(&elsewhere, MACH_O).expect("elsewhere");
    fs::set_permissions(&elsewhere, fs::Permissions::from_mode(0o755)).expect("mode");
    let binary = project
        .path()
        .join("node_modules/@esbuild")
        .join(format!("{}-{}", system().expect("os"), cpu().expect("cpu")))
        .join("bin/esbuild");
    fs::remove_file(&binary).expect("binary");
    std::os::unix::fs::symlink(&elsewhere, &binary).expect("link");
    let images = tempfile::tempdir().expect("images");
    assert!(snapshot(project.path(), images.path(), &["vitest", "vite"]).is_err());
}

#[test]
fn a_release_version_is_three_short_numbers() {
    for version in ["0.25.10", "1.0.0", "12345678.0.1"] {
        assert!(release_version(version), "{version}");
    }
    for version in [
        "",
        "1.0",
        "1.0.0.0",
        "1.0.0-beta",
        "123456789.0.0",
        "a.b.c",
        "1..0",
    ] {
        assert!(!release_version(version), "{version}");
    }
}

/// Install a package `name` at `version` under `modules`, with this host's
/// esbuild binary beside it when `name` is esbuild.
fn install(modules: &std::path::Path, name: &str, version: &str) {
    let manifest = modules.join(name).join("package.json");
    fs::create_dir_all(manifest.parent().expect("parent")).expect("package");
    let package = serde_json::json!({ "name": name, "version": version });
    fs::write(&manifest, package.to_string()).expect("manifest");
    if name == "esbuild" {
        let binary = modules
            .join("@esbuild")
            .join(format!("{}-{}", system().expect("os"), cpu().expect("cpu")))
            .join("bin/esbuild");
        fs::create_dir_all(binary.parent().expect("parent")).expect("bin");
        fs::write(&binary, MACH_O).expect("binary");
        fs::set_permissions(&binary, fs::Permissions::from_mode(0o755)).expect("mode");
    }
}

#[test]
fn the_image_is_the_esbuild_vite_loads_when_vite_carries_its_own() {
    // npm nests Vite's esbuild under Vite when the project pins another
    // version; Vitest loads Vite's, and esbuild refuses a binary of any
    // other version.
    let project = tempfile::tempdir().expect("project");
    let modules = project.path().join("node_modules");
    install(&modules, "esbuild", "0.25.12");
    install(&modules, "vitest", "3.2.7");
    install(&modules, "vite", "7.0.0");
    install(&modules.join("vite/node_modules"), "esbuild", "0.28.2");
    let images = tempfile::tempdir().expect("images");
    let image = snapshot(project.path(), images.path(), &["vitest", "vite"])
        .expect("snapshot")
        .expect("image");
    assert_eq!(image.version, "0.28.2");
    assert!(image
        .source
        .starts_with(modules.join("vite/node_modules").canonicalize().unwrap()));
}

#[test]
fn the_image_follows_vitest_to_its_own_vite() {
    let project = tempfile::tempdir().expect("project");
    let modules = project.path().join("node_modules");
    install(&modules, "esbuild", "0.25.12");
    install(&modules, "vite", "5.0.0");
    install(&modules, "vitest", "3.2.7");
    let nested = modules.join("vitest/node_modules");
    install(&nested, "vite", "7.0.0");
    install(&nested.join("vite/node_modules"), "esbuild", "0.28.2");
    let images = tempfile::tempdir().expect("images");
    let image = snapshot(project.path(), images.path(), &["vitest", "vite"])
        .expect("snapshot")
        .expect("image");
    assert_eq!(image.version, "0.28.2");
}

#[test]
fn the_image_resolves_beside_a_linked_vite_as_pnpm_lays_it_out() {
    // pnpm links `node_modules/vite` into its store, where Vite's esbuild
    // sits beside it rather than under it.
    let project = tempfile::tempdir().expect("project");
    let modules = project.path().join("node_modules");
    let store = modules.join(".pnpm/vite@7.0.0/node_modules");
    install(&store, "vite", "7.0.0");
    install(&store, "esbuild", "0.28.2");
    install(&modules, "esbuild", "0.25.12");
    std::os::unix::fs::symlink(store.join("vite"), modules.join("vite")).expect("link");
    let images = tempfile::tempdir().expect("images");
    let image = snapshot(project.path(), images.path(), &["vitest", "vite"])
        .expect("snapshot")
        .expect("image");
    assert_eq!(image.version, "0.28.2");
}

#[test]
fn a_vite_linked_outside_the_project_does_not_choose_the_image() {
    let project = tempfile::tempdir().expect("project");
    let outside = tempfile::tempdir().expect("outside");
    let modules = project.path().join("node_modules");
    install(&modules, "esbuild", "0.25.12");
    install(outside.path(), "vite", "7.0.0");
    install(
        &outside.path().join("vite/node_modules"),
        "esbuild",
        "0.28.2",
    );
    fs::create_dir_all(&modules).expect("modules");
    std::os::unix::fs::symlink(outside.path().join("vite"), modules.join("vite")).expect("link");
    let images = tempfile::tempdir().expect("images");
    let image = snapshot(project.path(), images.path(), &["vitest", "vite"])
        .expect("snapshot")
        .expect("image");
    assert_eq!(image.version, "0.25.12");
}

#[test]
fn a_tsx_run_keeps_the_esbuild_tsx_loads_when_vite_carries_another() {
    let project = tempfile::tempdir().expect("project");
    let modules = project.path().join("node_modules");
    install(&modules, "esbuild", "0.25.12");
    install(&modules, "tsx", "4.20.6");
    install(&modules, "vite", "7.0.0");
    install(&modules.join("vite/node_modules"), "esbuild", "0.28.2");
    let images = tempfile::tempdir().expect("images");
    let image = snapshot(project.path(), images.path(), &["tsx"])
        .expect("snapshot")
        .expect("image");
    assert_eq!(image.version, "0.25.12");
}

#[test]
fn the_platform_binary_is_taken_from_the_real_esbuild_package() {
    // pnpm links Vite's esbuild into the esbuild store. The platform
    // package is beside that real package, not beside Vite.
    let project = tempfile::tempdir().expect("project");
    let modules = project.path().join("node_modules");
    let vite_store = modules.join(".pnpm/vite@7.0.0/node_modules");
    let esbuild_store = modules.join(".pnpm/esbuild@0.28.2/node_modules");
    install(&vite_store, "vite", "7.0.0");
    install(&esbuild_store, "esbuild", "0.28.2");
    install(&modules, "esbuild", "0.25.12");
    install(&modules, "vitest", "3.2.7");
    fs::create_dir_all(&vite_store).expect("vite store");
    std::os::unix::fs::symlink(esbuild_store.join("esbuild"), vite_store.join("esbuild"))
        .expect("esbuild link");
    std::os::unix::fs::symlink(vite_store.join("vite"), modules.join("vite")).expect("vite link");
    let images = tempfile::tempdir().expect("images");
    let image = snapshot(project.path(), images.path(), &["vitest", "vite"])
        .expect("snapshot")
        .expect("image");
    assert_eq!(image.version, "0.28.2");
    assert!(image
        .source
        .starts_with(esbuild_store.canonicalize().unwrap()));
}

#[test]
fn a_worktree_that_borrows_its_packages_finds_the_esbuild_vite_loads() {
    // The linked `node_modules` holds only the links pnpm makes for the
    // project's own packages; esbuild sits in the store beside Vite.
    let checkout = tempfile::tempdir().expect("checkout");
    let modules = checkout.path().join("node_modules");
    let store = modules.join(".pnpm/vite@7.0.0/node_modules");
    install(&store, "vite", "7.0.0");
    install(&store, "esbuild", "0.28.2");
    std::os::unix::fs::symlink(store.join("vite"), modules.join("vite")).expect("vite link");
    let worktree = tempfile::tempdir().expect("worktree");
    std::os::unix::fs::symlink(&modules, worktree.path().join("node_modules")).expect("link");
    let images = tempfile::tempdir().expect("images");
    let image = snapshot(worktree.path(), images.path(), &["vitest", "vite"])
        .expect("snapshot")
        .expect("image");
    assert_eq!(image.version, "0.28.2");
    assert!(image.source.starts_with(store.canonicalize().unwrap()));
}

#[test]
fn a_package_outside_the_borrowed_modules_does_not_choose_the_image() {
    let checkout = tempfile::tempdir().expect("checkout");
    let outside = tempfile::tempdir().expect("outside");
    let modules = checkout.path().join("node_modules");
    install(&modules, "esbuild", "0.25.12");
    install(outside.path(), "vite", "7.0.0");
    install(
        &outside.path().join("vite/node_modules"),
        "esbuild",
        "0.28.2",
    );
    std::os::unix::fs::symlink(outside.path().join("vite"), modules.join("vite")).expect("link");
    let worktree = tempfile::tempdir().expect("worktree");
    std::os::unix::fs::symlink(&modules, worktree.path().join("node_modules")).expect("link");
    let images = tempfile::tempdir().expect("images");
    let image = snapshot(worktree.path(), images.path(), &["vitest", "vite"])
        .expect("snapshot")
        .expect("image");
    assert_eq!(image.version, "0.25.12");
}

#[test]
fn a_borrowed_runner_resolving_esbuild_outside_its_grant_fails_closed() {
    for version in ["0.25.12", "0.28.2"] {
        let checkout = tempfile::tempdir().expect("checkout");
        let modules = checkout.path().join("node_modules");
        install(&modules, "vitest", "3.2.7");
        install(&modules, "esbuild", "0.25.12");
        install(checkout.path(), "vite", "7.0.0");
        install(
            &checkout.path().join("vite/node_modules"),
            "esbuild",
            version,
        );
        std::os::unix::fs::symlink(checkout.path().join("vite"), modules.join("vite"))
            .expect("vite link");
        let worktree = tempfile::tempdir().expect("worktree");
        std::os::unix::fs::symlink(&modules, worktree.path().join("node_modules")).expect("link");
        let images = tempfile::tempdir().expect("images");
        assert!(snapshot(worktree.path(), images.path(), &["vitest", "vite"]).is_err());
        assert!(!images.path().join("esbuild").exists());
    }
}

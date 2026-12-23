use std::fs;

use super::tests::{credential_workspace, found};

/// A credential-named file in a package tree is withheld by its own name.
/// A package named for a secrets service is not a store: its manifest stays
/// readable, or every import of the package would fail.
#[test]
fn a_package_tree_is_screened_by_file_name_only() {
    let root = credential_workspace("package");
    let withheld = "node_modules/pkg/docs/brand-github-token.txt";
    let manifest = "node_modules/@scope/client-secrets-manager/package.json";
    for path in [withheld, manifest] {
        fs::create_dir_all(root.join(path).parent().unwrap()).unwrap();
        fs::write(root.join(path), "synthetic\n").unwrap();
    }
    let names = found(&root).unwrap();
    assert!(names.contains(&root.join(withheld)), "{names:?}");
    assert!(!names.contains(&root.join(manifest)), "{names:?}");
    let _ = fs::remove_dir_all(&root);
}

/// Every name of a withheld credential file is withheld, so a hard link
/// with an ordinary name does not hand its bytes to the box.
#[test]
fn an_ordinary_hard_link_to_a_credential_named_file_is_withheld() {
    let root = credential_workspace("credential-link");
    fs::hard_link(
        root.join("config/secrets/app.json"),
        root.join("notes/plain.txt"),
    )
    .unwrap();
    let names = found(&root).unwrap();
    for withheld in ["config/secrets/app.json", "notes/plain.txt"] {
        assert!(
            names.contains(&root.join(withheld)),
            "{withheld}: {names:?}"
        );
    }
    let _ = fs::remove_dir_all(&root);
}

/// A Cargo build directory names compiled files for their sources; a
/// directory called `target` with no manifest beside it is not one.
#[test]
fn cargo_build_output_named_for_a_test_is_not_withheld() {
    let root = credential_workspace("cargo");
    let output = "crate/target/debug/deps/secret_scan-0123abcd";
    let loose = "loose/target/secret_scan-0123abcd";
    for path in [output, loose, "crate/Cargo.toml"] {
        fs::create_dir_all(root.join(path).parent().unwrap()).unwrap();
        fs::write(root.join(path), "synthetic\n").unwrap();
    }
    let names = found(&root).unwrap();
    assert!(!names.contains(&root.join(output)), "{names:?}");
    assert!(names.contains(&root.join(loose)), "{names:?}");
    let _ = fs::remove_dir_all(&root);
}

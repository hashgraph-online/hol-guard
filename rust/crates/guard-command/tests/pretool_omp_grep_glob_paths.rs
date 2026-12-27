#![cfg(unix)]
//! An Oh My Pi `grep` whose `path` holds a glob searches only files below
//! the folder before the glob. It is allowed when a search of that whole
//! folder would be, with no ignore file narrowing it and no link below it
//! leading out, or when nothing its last part can name there is sensitive. A
//! sensitive file the glob can name, a link that leaves the folder, or a
//! selector that could climb out of it keeps review. Each path of a list
//! needs its own proof.

use guard_command::pretool::evaluate_pre_tool_envelope_with_context;
use guard_contracts::PreToolResultV1;
use serde_json::json;
use std::path::{Path, PathBuf};

struct Fixture {
    root: PathBuf,
    home: PathBuf,
    project: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn write(path: PathBuf, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

/// A project with TypeScript sources and docs, in a home that also holds a
/// key, a `.env` folder and a clean folder. The root stays below the target
/// directory: `$TMPDIR` on macOS resolves under `/private/var`, which the
/// sensitive-root screen rejects.
fn fixture(name: &str) -> Fixture {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/pretool-omp-grep-glob-paths")
        .join(format!(
            "{name}-{}-{}",
            std::process::id(),
            crate::unique_nanos::unique_nanos()
        ));
    std::fs::create_dir_all(&root).unwrap();
    let root = std::fs::canonicalize(root).unwrap();
    let home = root.join("home");
    let project = home.join("project");
    for file in [
        "project/src/index.ts",
        "project/src/lib/util.ts",
        "project/docs/guide.md",
        ".ssh/id_rsa",
        "secret-dir/.env",
        "clean/a.txt",
    ] {
        write(home.join(file), "synthetic fixture\n");
    }
    Fixture {
        root,
        home,
        project,
    }
}

fn grep(fixture: &Fixture, path: &str) -> PreToolResultV1 {
    evaluate_pre_tool_envelope_with_context(
        "omp",
        "PreToolUse",
        // The pattern matches every fixture file, so no sensitive file is
        // cleared by what it cannot print.
        &json!({"tool_name": "grep", "tool_input": {"pattern": "fixture", "path": path}}),
        None,
        None,
        fixture.home.to_str(),
        fixture.project.to_str(),
    )
}

fn allowed(result: &PreToolResultV1) -> bool {
    result.minimum_action == "allow"
}

#[test]
fn a_glob_below_a_clean_folder_is_allowed() {
    let f = fixture("clean");
    for path in [
        "src/**/*.ts",
        "src/*.ts",
        "src/lib/????.ts",
        "**/*.ts",
        "docs/*.md; src/**/*.ts",
        "src/index.ts; src/lib/*.ts",
    ] {
        let result = grep(&f, path);
        assert!(allowed(&result), "{path}: {}", result.reason_code);
        assert_eq!(result.reason_code, "native_bounded_search_scope", "{path}");
    }
}

#[test]
fn a_glob_that_can_name_a_sensitive_file_keeps_review_even_when_ignored() {
    let f = fixture("env");
    write(f.project.join("src/.env"), "synthetic fixture\n");
    write(f.project.join("src/lib/server.key"), "synthetic fixture\n");
    // An ignore file does not narrow the proof: a glob may select what it
    // excludes.
    write(f.project.join("src/.gitignore"), ".env\n*.key\n");
    for path in [
        "src/*",
        "src/**",
        "src/**/*",
        "src/.e*",
        "src/**/*.key",
        "src/**/*.KEY",
        "src/**/s*",
        "src/{index.ts,.env}",
        "src/**/*.{ts,key}",
        "docs/*.md; src/**/*.key",
    ] {
        assert!(!allowed(&grep(&f, path)), "{path}");
    }
    assert!(allowed(&grep(&f, "docs/*.md")));
}

#[test]
fn a_glob_that_cannot_name_the_sensitive_file_beside_it_is_allowed() {
    let f = fixture("beside");
    write(f.project.join("src/.env"), "synthetic fixture\n");
    write(f.project.join("src/lib/server.key"), "synthetic fixture\n");
    for path in [
        "src/*.ts",
        "src/**/*.ts",
        "src/**/*.{ts,tsx}",
        "**/*.md",
        "*.ts",
        "docs/*.md; src/*.ts",
        "docs/*.md,src/*.ts",
        "docs/*.md src/**/*.ts",
        "{src,docs}/**/*.{ts,md}",
    ] {
        let result = grep(&f, path);
        assert!(allowed(&result), "{path}: {}", result.reason_code);
    }
}

#[test]
fn a_folder_the_glob_names_is_searched_whole() {
    let f = fixture("named-folder");
    // The host opens every file below a folder its glob selects.
    write(
        f.project.join("src/suite.test.ts/deep/server.key"),
        "synthetic fixture\n",
    );
    for path in [
        "src/*.ts",
        "src/**/*.test.ts",
        "**/*.ts",
        "src/{suite,x}.test.ts",
    ] {
        assert!(!allowed(&grep(&f, path)), "{path}");
    }
    assert!(allowed(&grep(&f, "src/**/util*")));
}

#[test]
fn every_path_of_a_comma_or_space_list_needs_its_own_proof() {
    let f = fixture("lists");
    write(f.project.join("vault/server.key"), "synthetic fixture\n");
    for path in [
        "src/*.ts,vault",
        "src/*.ts,vault/*",
        "src/*.ts vault",
        "src/*.ts vault/*",
        "src/*.ts\tvault",
        "src/*.ts, vault",
        "src/*.ts,docs vault",
        "src/*.ts,vault/server.key",
        "src/*.ts ~/secret-dir",
        "src/*.ts,~/.ssh/*",
        "src,vault",
        "src vault",
        "vault,",
        "!vault-notes",
        "src/{index,lib/util}.ts,vault",
    ] {
        assert!(!allowed(&grep(&f, path)), "{path}");
    }
    for path in [
        "src/*.ts,docs",
        "src docs",
        "src/{index,other}.ts,docs/*.md",
    ] {
        let result = grep(&f, path);
        assert!(allowed(&result), "{path}: {}", result.reason_code);
    }
    // A folder whose own name holds the separator is one path.
    write(f.project.join("my notes, old/a.md"), "synthetic fixture\n");
    assert!(allowed(&grep(&f, "my notes, old")));
}

#[test]
fn every_path_of_a_listing_needs_its_own_proof() {
    let f = fixture("listings");
    let glob = |path: &str| {
        evaluate_pre_tool_envelope_with_context(
            "omp",
            "PreToolUse",
            &json!({"tool_name": "glob", "tool_input": {"path": path}}),
            None,
            None,
            f.home.to_str(),
            f.project.to_str(),
        )
    };
    for path in [
        "src/*.ts,~/secret-dir/**",
        "src/*.ts ~/secret-dir/**",
        "src/*.ts,/etc/**",
        "src/*.ts /etc/**",
        "src,~/secret-dir",
        "src ~/secret-dir",
    ] {
        assert!(!allowed(&glob(path)), "{path}");
    }
    for path in ["src/*.ts,docs/*.md", "src/*.ts docs/*.md"] {
        let result = glob(path);
        assert!(allowed(&result), "{path}: {}", result.reason_code);
    }
}

#[test]
fn an_excluding_entry_only_narrows_a_search() {
    let f = fixture("exclusions");
    assert!(allowed(&grep(&f, "src;!*.test.ts")));
    assert!(allowed(&grep(&f, "!*.test.ts")));
    write(f.project.join("vault/server.key"), "synthetic fixture\n");
    // Only an exclusion searches the whole session folder.
    assert!(!allowed(&grep(&f, "!*.test.ts")));
    assert!(!allowed(&grep(&f, "vault;!*.test.ts")));
    assert!(allowed(&grep(&f, "src;!*.test.ts")));
}

#[test]
fn a_named_directory_link_keeps_review() {
    let f = fixture("named-link");
    let secrets = f.project.join("secrets");
    write(secrets.join(".env"), "synthetic fixture\n");
    std::os::unix::fs::symlink(&secrets, f.project.join("src/suite.test.ts")).unwrap();
    for path in ["src/*.ts", "src/**/*.test.ts", "**/*.ts"] {
        assert!(!allowed(&grep(&f, path)), "{path}");
    }
    assert!(allowed(&grep(&f, "docs/*.md")));
}

#[test]
fn a_link_out_of_the_folder_keeps_review() {
    let f = fixture("links");
    // Even a link to a folder with no sensitive file leaves what the walk
    // proved.
    std::os::unix::fs::symlink(f.home.join("clean"), f.project.join("src/vendor")).unwrap();
    std::os::unix::fs::symlink(f.home.join(".ssh/id_rsa"), f.project.join("docs/key")).unwrap();
    std::os::unix::fs::symlink(f.project.join("src"), f.project.join("linked")).unwrap();
    for path in [
        "src/**/*.ts",
        "src/*.ts",
        "docs/*",
        "linked/*.ts",
        "**/*.ts",
    ] {
        assert!(!allowed(&grep(&f, path)), "{path}");
    }
}

#[test]
fn a_git_link_out_of_the_folder_keeps_review() {
    let f = fixture("git-link");
    // A `.git` link is still a link: the names walk skips only a real one.
    std::os::unix::fs::symlink(f.home.join("clean"), f.project.join("src/.git")).unwrap();
    for path in ["src/**/*.ts", "src/*.ts", "**/*.ts"] {
        assert!(!allowed(&grep(&f, path)), "{path}");
    }
    assert!(allowed(&grep(&f, "docs/*.md")));
}

#[test]
fn a_selector_that_could_leave_the_folder_keeps_review() {
    let f = fixture("escape");
    for path in [
        "src/**/../../../.ssh/*",
        "src/*/../../../secret-dir/*",
        "../project/src/*.ts",
        "../../home/.ssh/*",
        "~/.ss*/*",
        "~/*/.env",
        "src/{lib,../../.ssh}/*",
        "src/[.][.]/*",
        "src/\\*.ts",
        "/etc/*",
        "src/$HOME/*",
    ] {
        assert!(!allowed(&grep(&f, path)), "{path}");
    }
}

/// The gate's plugin kit lives in another checkout under the home, and the
/// session folder is a different project. A glob that cannot name the
/// environment file there is allowed even when the pattern occurs in that
/// file. A glob that can name it, and a link out of the folder, stay reviewed.
#[test]
fn an_absolute_test_glob_beside_an_env_file_in_another_checkout_is_allowed() {
    let f = fixture("plugin-kit");
    let kit = f.home.join("Code/ignore-rules/plugin-kit");
    write(
        kit.join("__tests__/unit-stage.test.ts"),
        "test('railStage', () => {});\n",
    );
    write(kit.join("src/stage.ts"), "export const railStage = 1;\n");
    write(
        kit.join("__tests__/fixtures/kit/.env.local"),
        "KEY=SYNTHETIC_MARKER_ONLY\n",
    );
    let tests = kit.join("__tests__").display().to_string();
    let src = kit.join("src").display().to_string();
    let search = |pattern: &str, path: &str| {
        evaluate_pre_tool_envelope_with_context(
            "omp",
            "PreToolUse",
            &json!({"tool_name": "grep", "tool_input": {"pattern": pattern, "path": path}}),
            None,
            None,
            f.home.to_str(),
            f.project.to_str(),
        )
    };
    for path in [
        format!("{tests}/*.test.ts"),
        format!("{tests}/*.test.ts;{src}/*.ts"),
        format!("{tests}/*.test.ts,{src}/*.ts"),
        format!("{tests}/*.test.ts {src}/*.ts"),
        format!("{tests}/**/*{{.test.ts,.spec.ts}}"),
    ] {
        // `KEY` occurs in the environment file. The globs do not name it.
        let result = search("KEY", &path);
        assert!(
            allowed(&result),
            "{path}: {} {}",
            result.reason_code,
            result.reason
        );
    }
    let named = format!("{tests}/**/*.local");
    assert!(!allowed(&search("KEY", &named)), "{named}");
    std::os::unix::fs::symlink(f.home.join("secret-dir"), kit.join("__tests__/linked")).unwrap();
    let linked = format!("{tests}/*.test.ts");
    assert!(!allowed(&search("KEY", &linked)), "link out of {linked}");
}

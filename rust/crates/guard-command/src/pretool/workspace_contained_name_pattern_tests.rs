//! A search that leaves Git's metadata out of its walk by name.
//!
//! The tree holds a `.env`, so on macOS no read-only proof admits a recursive
//! search of it and the workspace sandbox is the route these commands take.
//! Each one names `.git` only as a pattern to skip.

use super::workspace_contained_tests::{host, reason, workspace, CONTAINED};

fn searchable(name: &str) -> std::path::PathBuf {
    let ws = workspace(name, true);
    std::fs::create_dir_all(ws.join("src")).unwrap();
    std::fs::write(
        ws.join("src/lib.py"),
        "def match_case(word):\n    return word\n",
    )
    .unwrap();
    std::fs::write(ws.join(".env"), "API_TOKEN=fixture\n").unwrap();
    std::fs::write(ws.join("data.json"), "{}\n").unwrap();
    ws
}

#[test]
fn a_search_that_skips_git_metadata_by_name_runs_in_the_workspace_sandbox() {
    let ws = searchable("git-name-pattern");
    // The same search without the exclusion is the baseline: naming `.git`
    // only to skip it must not leave the search under review where the plain
    // walk is not. On Linux the plain walk can be proven read-only outright
    // while an exclusion still sends the search to the sandbox, so there
    // either route passes. On macOS, where Seatbelt always runs, both are
    // contained.
    let baseline = "grep -rn match_case .";
    for command in [
        "grep -RIn --exclude-dir=.git 'match_case(' .",
        "grep -RInE --exclude-dir=.git '(^|[^[:alnum:]_-])match_case([^[:alnum:]_-]|$)' . || true",
        "grep -rn --exclude-dir=.git --exclude-dir=node_modules match_case .",
        "find . -type f -not -path './.git/*' -print0 | xargs -0 grep -l match_case",
        "find . -path ./.git -prune -o -type f -print0 | xargs -0 grep -l match_case",
        "find . -type f ! -path '*/.git/*' -name '*.py' -print0 | xargs -0 grep -n match_case",
    ] {
        for harness in ["codex", "omp"] {
            let route = reason(harness, baseline, &ws, true);
            if cfg!(target_os = "macos") {
                assert_eq!(route, CONTAINED, "{harness}: {baseline}");
            }
            let got = reason(harness, command, &ws, true);
            assert!(
                got == route
                    || (host() && got == CONTAINED)
                    // Windows offers neither route for some of these and asks.
                    || (cfg!(windows) && got == "native_command_review_required"),
                "{harness}: {command}: {got} (plain walk: {route})"
            );
        }
    }
    let _ = std::fs::remove_dir_all(&ws);
}

#[test]
fn a_path_into_git_metadata_still_keeps_the_review() {
    let ws = searchable("git-name-operand");
    for command in [
        // Later inclusions can re-include an earlier exclusion.
        "rg --no-config --hidden -n url . -g '!**/.git/**' -g '**/config'",
        "rg --no-config --hidden -n url . --glob='!**/.git/**' --iglob '**/CONFIG'",
        // The metadata directory as the walk's root or a file operand.
        "grep -rn match_case .git",
        "find .git -name config",
        "find ./.git/hooks -type f -print0 | xargs -0 grep -l match_case",
        // A separated grep value can be the pattern of an earlier `-e`, which
        // makes the next word a file grep reads.
        "grep -rn --exclude-dir .git/hooks match_case .",
        "grep -n -e --exclude-dir .git/config",
        // `find` tests that open or write their argument.
        "find . -newer .git/HEAD -type f",
        "find . -name '*.py' -fprint .git/hooks/pre-commit",
        // The command `-exec` runs parses its own arguments, so a `-name`
        // there is grep's pattern and the next word a file grep reads.
        "find . -exec grep -e -name .git/HEAD \\;",
        "find . -type f -exec grep -e -name .git/HEAD {} +",
        // Only `grep` reads its name globs; another tool's same option
        // spelling is not a pattern.
        "cp --exclude-dir=.git src/lib.py .git/hooks/pre-commit",
    ] {
        for harness in ["codex", "omp"] {
            assert_ne!(
                reason(harness, command, &ws, true),
                CONTAINED,
                "{harness}: {command}"
            );
        }
    }
    let _ = std::fs::remove_dir_all(&ws);
}

/// `rg`'s own spelling of the same exclusion. `!` leaves out what the glob
/// matches, so naming `.git` there reaches nothing.
#[test]
fn a_ripgrep_glob_that_leaves_git_metadata_out_runs_like_the_plain_search() {
    let ws = searchable("git-rg-glob");
    for (plain, command) in [
        (
            "rg --no-config --hidden -n match_case .",
            "rg --no-config --hidden -n match_case . -g '!**/.git/**'",
        ),
        (
            "rg --no-config --hidden -n match_case .",
            "rg --no-config --hidden -n match_case . --glob='!**/.git/**' --glob '!node_modules/**'",
        ),
        (
            "rg --hidden -n match_case .",
            "rg --hidden -n match_case . -g '!**/.git/**'",
        ),
        (
            "rg --hidden -n match_case .",
            "rg --hidden -n match_case . --glob='!**/.git/**' --glob '!node_modules/**'",
        ),
        (
            "rg -F -U 'RIP\\\nGREP' .",
            "rg -F -U 'RIP\\\nGREP' . -g '!**/.git/**'",
        ),
        (
            "python3 -m json.tool data.json >/dev/null && rg -n match_case .",
            "python3 -m json.tool data.json >/dev/null && rg -n match_case . --glob '!**/.git/**'",
        ),
        (
            "python3 -m json.tool data.json >/dev/null && rg --no-config -n match_case .",
            "python3 -m json.tool data.json >/dev/null && rg --no-config -n match_case . --glob '!**/.git/**'",
        ),
    ] {
        for harness in ["codex", "omp"] {
            let route = reason(harness, plain, &ws, true);
            let got = reason(harness, command, &ws, true);
            assert!(
                got == route || (host() && got == CONTAINED),
                "{harness}: {command}: {got} (plain search: {route})"
            );
        }
    }
    let _ = std::fs::remove_dir_all(&ws);
}

#[test]
fn a_ripgrep_search_into_git_metadata_still_keeps_the_review() {
    let ws = searchable("git-rg-operand");
    for command in [
        // A glob without `!` brings the metadata in.
        "rg --hidden -n url . -g '**/.git/config'",
        "rg --hidden -n url . -g '!node_modules/**' --glob='.git/**'",
        // Later inclusions can re-include an earlier exclusion.
        "rg --no-config --hidden -n url . -g '!**/.git/**' -g '**/config'",
        "rg --no-config --hidden -n url . --glob='!**/.git/**' --iglob '**/CONFIG'",
        // The metadata directory as the walk's root, whatever is left out.
        "rg --no-config -n url .git -g '!**/.git/**'",
        "python3 -m json.tool data.json >/dev/null && rg --no-config -n url .git/config -g '!**/.git/**'",
        // `-e` and `--regexp` take the `-g`, so the next word is a file.
        "rg -n -e -g '!src/.git/config'",
        "rg -n --regexp --glob '!src/.git/config'",
        "rg --no-config -n --ignore-file -g '!src/.git/config' -e url",
        "rg --no-config -d -g '!src/.git/config' -e url",
        // A config file the command sets is read before its own options, and
        // a pattern spelled like the option does not turn it off.
        "export RIPGREP_CONFIG_PATH=rc; rg -n url . -g '!**/.git/**'",
        "export RIPGREP_\"CONFIG\"_PATH=rc && rg -n url . -g '!**/.git/**'",
        "export RIPGREP_CONFIG_PATH=rc && rg -e --no-config -g '!src/.git/config'",
        // Nothing after `--` is an option.
        "rg -n url -- -g '!src/.git/config'",
        // Another tool's `-g` is no glob.
        "cp -g '!src/.git/config' src/copy",
    ] {
        for harness in ["codex", "omp"] {
            assert_ne!(
                reason(harness, command, &ws, true),
                CONTAINED,
                "{harness}: {command}"
            );
        }
    }
    let _ = std::fs::remove_dir_all(&ws);
}

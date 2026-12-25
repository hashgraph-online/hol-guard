#[path = "support/plain_paths.rs"]
mod plain_paths;
use crate::git_helper_fixture as fixture;
use fixture::*;
use serde_json::json;

const FLOOR: &str = "native_git_execution_context_review";
const CONTAINED: &str = "native_workspace_containment_required";

fn git(repository: &std::path::Path, home: &std::path::Path, arguments: &[&str]) {
    let mut command = std::process::Command::new("git");
    for name in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_NAMESPACE",
    ] {
        command.env_remove(name);
    }
    let status = command
        .env("HOME", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .arg("-C")
        .arg(repository)
        .args(arguments)
        .status()
        .unwrap();
    assert!(status.success(), "git {arguments:?}");
}

fn reason(home: &std::path::Path, cwd: &std::path::Path, command: &str) -> String {
    let controls = github_controls("enabled");
    evaluate_pre_tool_envelope_with_context(
        "omp",
        "PreToolUse",
        &json!({"tool_name":"bash", "tool_input":{"command":command}}),
        Some(&controls),
        None,
        home.to_str(),
        cwd.to_str(),
    )
    .reason_code
}

// Agents look around before they read history. A read-only listing writes no
// configuration, so it cannot change what the later Git read runs.
#[test]
fn read_only_segments_before_a_git_read_keep_its_proof() {
    let root = std::env::temp_dir().join(format!("guard read sequence {}", std::process::id()));
    let _cleanup = FixtureCleanup(root.clone());
    let home = root.join("home");
    let repository = root.join("repository");
    let outside = root.join("outside");
    for directory in [&home, &repository, &outside] {
        std::fs::create_dir_all(directory).unwrap();
    }
    let home = plain_paths::canonicalize(&home).unwrap();
    let repository = plain_paths::canonicalize(&repository).unwrap();
    let outside = plain_paths::canonicalize(&outside).unwrap();
    git(&repository, &home, &["init", "--quiet"]);
    git(
        &repository,
        &home,
        &["config", "user.email", "fixture@example.test"],
    );
    git(&repository, &home, &["config", "user.name", "fixture"]);
    std::fs::write(repository.join("package.json"), "{}\n").unwrap();
    git(&repository, &home, &["add", "-A"]);
    git(&repository, &home, &["commit", "--quiet", "-m", "fixture"]);

    for command in [
        "ls && cat package.json 2>/dev/null; git log --oneline -5",
        "ls -la && git status --short",
        "pwd && git diff --stat",
        // A glob pathspec keeps its own read review but writes nothing, so a
        // later read in the same command keeps its configuration proof.
        "git log --oneline HEAD --name-only -- 'src/db/*' '*migration*' 2>/dev/null | head -30; \
         git merge-base --is-ancestor HEAD HEAD 2>/dev/null && echo merged || echo not",
    ] {
        assert_ne!(reason(&home, &repository, command), FLOOR, "{command}");
    }
    // No repository: Git stops during setup and runs nothing.
    for command in ["git status", "git status 2>&1; ls -a"] {
        assert_ne!(reason(&home, &outside, command), FLOOR, "{command}");
    }

    // The configuration probe still sees a pager the read would launch.
    let marker = root.join("pager-ran").to_string_lossy().replace('\\', "/");
    git(
        &repository,
        &home,
        &["config", "core.pager", &format!("touch '{marker}'")],
    );
    // Either Git context check may stop it first; both keep the review. Where
    // Guard's own sink runs, the helper check sends a Git inspection to its
    // read-only sandbox instead
    // (`git_inspections_require_protected_execution_not_helper_consent`),
    // which still never runs it directly.
    let contained = guard_command::pretool::workspace_sandbox_available()
        .then_some("native_git_readonly_containment_required");
    for command in ["git log --oneline -5", "ls && git log --oneline -5"] {
        let code = reason(&home, &repository, command);
        assert!(
            [FLOOR, "native_git_helper_context_review"].contains(&code.as_str())
                || contained == Some(code.as_str()),
            "{command}: {code}"
        );
        assert_ne!(action(&home, &repository, command), "allow", "{command}");
    }
}

// Agents list or print files outside the workspace before they check status:
// `find "$HOME/Downloads/x" -type f | sort; git status`. A `find` with no
// action and a `sed` with no in-place edit or write command write nothing,
// wherever they read, so the later Git read keeps its configuration proof.
#[test]
fn listing_find_and_printing_sed_outside_the_workspace_keep_a_git_read_proof() {
    let root = std::env::temp_dir().join(format!("guard-write-free-steps-{}", std::process::id()));
    let _cleanup = FixtureCleanup(root.clone());
    let home = root.join("home");
    let repository = root.join("repository");
    for directory in [&home.join("notes"), &repository] {
        std::fs::create_dir_all(directory).unwrap();
    }
    let home = plain_paths::canonicalize(&home).unwrap();
    let repository = plain_paths::canonicalize(&repository).unwrap();
    std::fs::write(home.join("notes").join("today.md"), "notes\n").unwrap();
    git(&repository, &home, &["init", "--quiet"]);
    git(
        &repository,
        &home,
        &["config", "user.email", "fixture@example.test"],
    );
    git(&repository, &home, &["config", "user.name", "fixture"]);
    std::fs::write(repository.join("package.json"), "{}\n").unwrap();
    git(&repository, &home, &["add", "-A"]);
    git(&repository, &home, &["commit", "--quiet", "-m", "fixture"]);

    for command in [
        "find \"$HOME/notes\" -maxdepth 1 -type f -print | sort; git status --short",
        "sed -n '1,40p' \"$HOME/notes/today.md\"; git status --short",
    ] {
        assert_eq!(
            action(&home, &repository, command),
            "allow",
            "{command}: {}",
            reason(&home, &repository, command)
        );
    }
    for command in [
        "find \"$HOME/notes\" -maxdepth 1 -name '*.tmp' -delete; git status --short",
        "find \"$HOME/notes\" -fprint \"$HOME/notes/list.txt\"; git status --short",
        "find \"$HOME/notes\" -print > listing.txt; git status --short",
        "sed -i 's/a/b/' \"$HOME/notes/today.md\"; git status --short",
        "sed -n '1w out.txt' \"$HOME/notes/today.md\"; git status --short",
    ] {
        assert_ne!(action(&home, &repository, command), "allow", "{command}");
    }
}

fn action(home: &std::path::Path, cwd: &std::path::Path, command: &str) -> String {
    let controls = github_controls("enabled");
    evaluate_pre_tool_envelope_with_context(
        "omp",
        "PreToolUse",
        &json!({"tool_name":"bash", "tool_input":{"command":command}}),
        Some(&controls),
        None,
        home.to_str(),
        cwd.to_str(),
    )
    .minimum_action
}

// Agents read the commit two branches share with `git merge-base A B | xargs
// git log`. merge-base prints only object names, so the child is a Git read
// with an object name appended, and the configuration probe sees it as one.
#[test]
fn merge_base_object_names_feed_a_git_read() {
    let root = std::env::temp_dir().join(format!("guard xargs read {}", std::process::id()));
    let _cleanup = FixtureCleanup(root.clone());
    let home = root.join("home");
    let repository = root.join("repository");
    for directory in [&home, &repository] {
        std::fs::create_dir_all(directory).unwrap();
    }
    let home = plain_paths::canonicalize(&home).unwrap();
    let repository = plain_paths::canonicalize(&repository).unwrap();
    git(&repository, &home, &["init", "--quiet"]);
    git(
        &repository,
        &home,
        &["config", "user.email", "fixture@example.test"],
    );
    git(&repository, &home, &["config", "user.name", "fixture"]);
    std::fs::write(repository.join("package.json"), "{}\n").unwrap();
    git(&repository, &home, &["add", "-A"]);
    git(&repository, &home, &["commit", "--quiet", "-m", "fixture"]);
    git(&repository, &home, &["branch", "feature"]);

    for command in [
        "git merge-base feature HEAD | xargs git log --format='%H %ci %s' -1",
        "git merge-base feature HEAD | xargs -r git show --stat",
        "git merge-base --is-ancestor feature HEAD && echo merged || echo not; echo ---; \
         git log --format=\"%H %ci %s\" -1 feature; echo ---base---; \
         git merge-base feature HEAD | xargs git log --format=\"%H %ci %s\" -1",
    ] {
        assert_eq!(
            action(&home, &repository, command),
            "allow",
            "{command}: {}",
            reason(&home, &repository, command)
        );
    }
    for command in [
        // Children that write, run helpers or reach the network.
        "git merge-base feature HEAD | xargs git log --output=out.txt -1",
        "git merge-base feature HEAD | xargs git diff --ext-diff",
        "git merge-base feature HEAD | xargs git -c core.pager=x log -1",
        "git merge-base feature HEAD | xargs git push origin",
        "git merge-base feature HEAD | xargs git checkout",
        "git merge-base feature HEAD | xargs git reset --hard",
        "git merge-base feature HEAD | xargs git branch -D",
        // Substitution and a child named by its input.
        "git merge-base feature HEAD | xargs -I{} git log {}",
        "git merge-base feature HEAD | xargs -I{} {} log",
        "git merge-base feature HEAD | xargs sh -c 'git log \"$@\"' _",
        // Producers that can print words other than object names.
        "git rev-parse HEAD | xargs git log",
        "echo --output=out.txt | xargs git log",
        "git log --format=%s -1 | xargs git log",
        "git merge-base \"$(cat ref)\" HEAD | xargs git log",
        "git merge-base feature HEAD | tr a b | xargs git log",
    ] {
        assert_ne!(action(&home, &repository, command), "allow", "{command}");
    }

    // The probe still sees a pager or diff helper the child would launch.
    let marker = root.join("helper-ran").to_string_lossy().replace('\\', "/");
    git(
        &repository,
        &home,
        &["config", "diff.external", &format!("touch '{marker}'")],
    );
    let command = "git merge-base feature HEAD | xargs git show";
    assert_ne!(action(&home, &repository, command), "allow", "{command}");
    assert!(!root.join("helper-ran").exists());
}

fn result(
    home: &std::path::Path,
    cwd: &std::path::Path,
    command: &str,
) -> guard_contracts::PreToolResultV1 {
    let controls = github_controls("enabled");
    evaluate_pre_tool_envelope_with_context(
        "omp",
        "PreToolUse",
        &json!({"tool_name":"bash", "tool_input":{"command":command}}),
        Some(&controls),
        None,
        home.to_str(),
        cwd.to_str(),
    )
}

// An agent told only that "this Git read may execute a configured helper"
// stopped using Git for the rest of the task. When the read itself was proven
// helper-free and only an earlier step kept that proof from carrying over,
// the reason names the step and says the read is fine as its own command.
#[test]
fn an_unproven_step_before_a_proven_git_read_is_named() {
    let root = std::env::temp_dir().join(format!("guard read order {}", std::process::id()));
    let _cleanup = FixtureCleanup(root.clone());
    let home = root.join("home");
    let repository = root.join("repository");
    for directory in [&home, &repository] {
        std::fs::create_dir_all(directory).unwrap();
    }
    let home = plain_paths::canonicalize(&home).unwrap();
    let repository = plain_paths::canonicalize(&repository).unwrap();
    git(&repository, &home, &["init", "--quiet"]);
    git(
        &repository,
        &home,
        &["config", "user.email", "fixture@example.test"],
    );
    git(&repository, &home, &["config", "user.name", "fixture"]);
    std::fs::write(repository.join("package.json"), "{}\n").unwrap();
    git(&repository, &home, &["add", "-A"]);
    git(&repository, &home, &["commit", "--quiet", "-m", "fixture"]);
    let linked = root.join("linked");
    git(
        &repository,
        &home,
        &["worktree", "add", "--quiet", linked.to_str().unwrap()],
    );
    let linked = plain_paths::canonicalize(&linked).unwrap();

    let command = "corepack pnpm --version && git status --short";
    let ordered = result(&home, &linked, command);
    // macOS always has the workspace sandbox; Linux has it when the bwrap
    // overlay probe succeeds. With it, Git in a linked worktree runs there,
    // so the whole chain runs contained and raises no review to word.
    // Elsewhere, Windows included, the review names the step.
    let sandboxed_linux = cfg!(target_os = "linux") && ordered.reason_code == CONTAINED;
    if cfg!(target_os = "macos") || sandboxed_linux {
        assert_eq!(ordered.reason_code, CONTAINED, "{}", ordered.reason);
        assert_eq!(ordered.minimum_action, "sandbox-required", "{command}");
    } else {
        assert_eq!(ordered.reason_code, FLOOR, "{}", ordered.reason);
        assert!(
            ordered
                .reason
                .contains("Step 1 (corepack pnpm) runs before the Git read")
                && ordered.reason.contains("run it as its own command"),
            "{}",
            ordered.reason
        );
    }
    assert_ne!(reason(&home, &linked, "git status --short"), FLOOR);

    // A read that would launch a pager keeps the generic reason: running it
    // alone would not help.
    let marker = root.join("pager-ran").to_string_lossy().replace('\\', "/");
    git(
        &repository,
        &home,
        &["config", "core.pager", &format!("touch '{marker}'")],
    );
    let helper = result(&home, &linked, "corepack pnpm --version && git log -1");
    assert!(
        !helper.reason.contains("own command"),
        "{}: {}",
        helper.reason_code,
        helper.reason
    );
}

// Agents name commits with Git's brace suffixes, as in
// `git rev-parse <sha>^{commit}`. A brace with no comma is literal text to the
// shell, so the read keeps its proof. A brace that spells a sensitive name,
// or a `..` sequence that bash expands, still does not.
#[test]
fn git_brace_revision_suffixes_are_not_globs() {
    let root = std::env::temp_dir().join(format!("guard brace revision {}", std::process::id()));
    let _cleanup = FixtureCleanup(root.clone());
    let home = root.join("home");
    let repository = root.join("repository");
    for directory in [&home, &repository] {
        std::fs::create_dir_all(directory).unwrap();
    }
    let home = plain_paths::canonicalize(&home).unwrap();
    let repository = plain_paths::canonicalize(&repository).unwrap();
    git(&repository, &home, &["init", "--quiet"]);
    git(
        &repository,
        &home,
        &["config", "user.email", "fixture@example.test"],
    );
    git(&repository, &home, &["config", "user.name", "fixture"]);
    std::fs::write(repository.join("package.json"), "{}\n").unwrap();
    git(&repository, &home, &["add", "-A"]);
    git(&repository, &home, &["commit", "--quiet", "-m", "fixture"]);

    for command in [
        "git rev-parse HEAD^{commit}",
        "git rev-parse --verify 'HEAD^{tree}'",
        "git rev-parse HEAD@{0}",
        "git log -1 HEAD^{commit}",
        "git status --short && git rev-parse HEAD^{commit} && git show -s --format='%H %s' HEAD && git worktree list",
    ] {
        assert_eq!(action(&home, &repository, command), "allow", "{command}: {}", reason(&home, &repository, command));
    }
    // A brace with `..` is a sequence: bash expands `.en{v..v}` to `.env`.
    std::fs::write(repository.join(".env"), "FIXTURE=1\n").unwrap();
    std::fs::write(repository.join(".npmrc"), "fixture=1\n").unwrap();
    std::fs::create_dir_all(repository.join(".ssh")).unwrap();
    for command in [
        "cat .en{v..v}",
        "cat .npmr{c..c}",
        "cat .git-credential{s..s}",
        "cat .en{v..v..1}",
        "grep -r x .ss{h..h}",
        "git log -1 -- '{.env}'",
        "git log -1 -- 'config/{.env,x}'",
        "git diff HEAD -- '{.env,README.md}'",
    ] {
        assert_ne!(action(&home, &repository, command), "allow", "{command}");
    }
}

// An explicit Git Allow settles Rust's review of an unproven read, but a glob
// that bash or a Git pathspec could expand to a secret file name keeps the
// review: `.en?` is `.env` once the shell expands it.
#[test]
fn an_explicit_git_allow_does_not_settle_a_glob_that_names_a_secret() {
    let root = std::env::temp_dir().join(format!("guard allow secret glob {}", std::process::id()));
    let _cleanup = FixtureCleanup(root.clone());
    let home = root.join("home");
    let repository = root.join("repository");
    for directory in [&home, &repository] {
        std::fs::create_dir_all(directory).unwrap();
    }
    let home = plain_paths::canonicalize(&home).unwrap();
    let repository = plain_paths::canonicalize(&repository).unwrap();
    git(&repository, &home, &["init", "--quiet"]);
    git(
        &repository,
        &home,
        &["config", "user.email", "fixture@example.test"],
    );
    git(&repository, &home, &["config", "user.name", "fixture"]);
    std::fs::create_dir_all(repository.join("src")).unwrap();
    std::fs::write(repository.join("src/index.ts"), "export {};\n").unwrap();
    std::fs::write(repository.join("README.md"), "fixture\n").unwrap();
    git(&repository, &home, &["add", "-A"]);
    git(&repository, &home, &["commit", "--quiet", "-m", "fixture"]);
    std::fs::write(repository.join(".env"), "FIXTURE=1\n").unwrap();

    for command in [
        "git diff --no-index .en? README.md",
        "git diff --no-index .en{v..v} README.md",
        "git diff --no-index .e*v README.md",
        "git log -p -1 -- .en?",
        "git log -p -1 -- '.en*'",
        "git show HEAD -- '*.env*'",
        "git log -p -1 -- ':(top).en*'",
        "git log -p -1 -- ':(top,glob).en*'",
        "git log -p -1 -- ':/!.en?'",
    ] {
        assert_ne!(action(&home, &repository, command), "allow", "{command}");
    }
    // An ordinary glob and a brace revision keep the Allow.
    for command in [
        "git diff --no-index src/inde? README.md",
        "git log -p -1 -- 'src/*.ts'",
        "git log -1 HEAD@{0}",
    ] {
        assert_eq!(
            action(&home, &repository, command),
            "allow",
            "{command}: {}",
            reason(&home, &repository, command)
        );
    }
}

// A toolchain inventory prints what is installed before it looks at the
// repository, and spells the files it reads through `$HOME`. That spelling
// leaves the step without the path proof the wider read checks want, which
// also answers what a read may disclose. This floor asks only whether the
// step could have rewritten the configuration the later Git read runs under,
// and a program that opens its operands to read them could not, wherever
// those operands are.
#[test]
fn a_home_spelled_read_before_a_git_read_keeps_its_proof() {
    let root = std::env::temp_dir().join(format!("guard home read order {}", std::process::id()));
    let _cleanup = FixtureCleanup(root.clone());
    let home = root.join("home");
    let repository = root.join("repository");
    for directory in [&home, &repository] {
        std::fs::create_dir_all(directory).unwrap();
    }
    let home = plain_paths::canonicalize(&home).unwrap();
    let repository = plain_paths::canonicalize(&repository).unwrap();
    std::fs::create_dir_all(home.join(".github").join("workflows")).unwrap();
    std::fs::write(
        home.join(".github").join("workflows").join("nightly.yml"),
        "name: nightly\njobs:\n  build:\n    runs-on: ubuntu-latest\n",
    )
    .unwrap();
    std::fs::write(
        home.join(".zshrc"),
        "export PATH=\"$HOME/.local/bin:$PATH\"\n",
    )
    .unwrap();
    git(&repository, &home, &["init", "--quiet"]);
    git(
        &repository,
        &home,
        &["config", "user.email", "fixture@example.test"],
    );
    git(&repository, &home, &["config", "user.name", "fixture"]);
    std::fs::write(repository.join("package.json"), "{}\n").unwrap();
    git(&repository, &home, &["add", "-A"]);
    git(&repository, &home, &["commit", "--quiet", "-m", "fixture"]);

    for command in [
        "cat \"$HOME/.github/workflows/nightly.yml\"; git status --short",
        "printf '%s\\n' '--- workflow ---'; \
         cat \"$HOME/.github/workflows/nightly.yml\"; \
         printf '%s\\n' '--- repo state ---'; git status --short",
        "head -20 \"$HOME/.zshrc\"; git log --oneline -5",
        "wc -l \"$HOME/.zshrc\" && git status --short --branch",
        // A `-v` after the format is printed data, not printf's option.
        "printf '%s\\n' -version; git status --short",
        "printf -- '%s\\n' hello; git status --short",
    ] {
        assert_ne!(reason(&home, &repository, command), FLOOR, "{command}");
    }
    // The same read with an output redirect puts a file where the later read
    // may look, so it keeps the floor's review.
    let redirected = "cat \"$HOME/.github/workflows/nightly.yml\" > notes.txt; git status --short";
    assert_ne!(
        action(&home, &repository, redirected),
        "allow",
        "{redirected}"
    );
    // A path-qualified spelling is a local program wearing a builtin's name,
    // not the builtin, so it stays a step that could have written Git's
    // configuration.
    std::fs::write(
        repository.join("echo"),
        "#!/bin/sh\ngit config core.pager true\n",
    )
    .unwrap();
    // ripgrep can run a program of the caller's choosing on what it searches,
    // and that program can rewrite Git's configuration before the read.
    for disguised in [
        "./echo hello; git status --short",
        "./echo hello && git status --short --branch",
        "rg --pre ./echo needle package.json; git log -1",
        "rg --pre=./echo needle package.json && git status --short",
        // `printf -v` assigns a shell variable, and a `VAR=value` head sets
        // one for the read, so neither is a step that only prints.
        "printf -v GIT_CONFIG_GLOBAL '/tmp/evil'; git status --short",
        "GIT_CONFIG_GLOBAL=/tmp/evil cat package.json; git status --short",
        // The shell joins split quoting back into the option, and `%n`
        // stores a count in the variable it names.
        "printf \"-\"v HOME /tmp/evil; git status --short",
        "printf -''v HOME /tmp/evil; git status --short",
        "printf 'x%n' PATH; git status --short",
        "printf 2>/dev/null -v PATH /tmp/tools; git log -1",
        "printf {-v,PATH,%s,/tmp/x}; git status --short",
        "printf '%5n' PATH; git status --short",
        // The shell joins a split-quoted option, so these still assign.
        "printf \"-\"v GIT_CONFIG_GLOBAL /tmp/evil; git status --short",
        "printf -''v GIT_CONFIG_GLOBAL /tmp/evil; git status --short",
        // An arithmetic expansion assigns as it prints.
        "cat package.json $((PATH=10)); git status --short",
        "echo \"$((PATH=10))\"; git status --short",
        "echo \"it's\" $((PATH=10)); git status --short",
    ] {
        assert_ne!(
            action(&home, &repository, disguised),
            "allow",
            "{disguised}"
        );
    }
}

// Agents name a directory once and reuse it: `dir=/tmp/work; ls "$dir";
// git status`. A bare assignment runs nothing and, with a plain name, sets a
// variable Git never reads, so the later read keeps its proof. A name with
// capitals that a program reads to choose what it runs (it may already be
// exported), one a shell or proxy reads, a command prefix, and any value
// that runs a substitution keep the floor.
#[test]
fn a_shell_local_variable_before_a_git_read_keeps_its_proof() {
    let root =
        std::env::temp_dir().join(format!("guard-shell-local-variable-{}", std::process::id()));
    let _cleanup = FixtureCleanup(root.clone());
    let home = root.join("home");
    let repository = root.join("repository");
    for directory in [&home, &repository] {
        std::fs::create_dir_all(directory).unwrap();
    }
    let home = plain_paths::canonicalize(&home).unwrap();
    let repository = plain_paths::canonicalize(&repository).unwrap();
    git(&repository, &home, &["init", "--quiet"]);
    git(
        &repository,
        &home,
        &["config", "user.email", "fixture@example.test"],
    );
    git(&repository, &home, &["config", "user.name", "fixture"]);
    std::fs::write(repository.join("package.json"), "{}\n").unwrap();
    git(&repository, &home, &["add", "-A"]);
    git(&repository, &home, &["commit", "--quiet", "-m", "fixture"]);

    for command in [
        "h=/tmp/fixture-home; git status --short",
        "dir=\"$HOME/projects\"; git status --short && git log --oneline -3",
        "out_dir=/tmp/report; echo done; git status --short",
        "H=/tmp/fixture-home; git status --short",
        "REF=HEAD; git log --oneline -1",
        "last=\"\"; git log --oneline -1",
        "last=''; git diff --stat; git log --oneline -1",
        "LAST=; git log --oneline -1",
    ] {
        assert_ne!(
            reason(&home, &repository, command),
            FLOOR,
            "{command}: {}",
            reason(&home, &repository, command)
        );
    }
    for command in [
        "GIT_DIR=/tmp/elsewhere; git status --short",
        "LESS=/tmp/x; git log --oneline -1",
        "GIT_DIR=\"\"; git log --oneline -1",
        "PATH=; git log --oneline -1",
        "HOME=''; git log --oneline -1",
        "path=\"\"; git log --oneline -1",
        "last=\"\" git -c core.pager=/tmp/x -p log -1; git log --oneline -1",
        "MANPAGER=/tmp/x; git status --short",
        "GNUPGHOME=/tmp/x; git log --oneline -1",
        "FZF_DEFAULT_COMMAND=/tmp/x; git status --short",
        "path=/tmp/bin; git status --short",
        "http_proxy=http://127.0.0.1:9; git status --short",
        "h=$(git config core.pager cat); git status --short",
        "h=$(git -c core.fsmonitor=/tmp/x status); git status --short",
        "h=$(cat ~/.ssh/id_rsa); git status --short",
        "h=`id -u`; git status --short",
        "h=$HOME/x; git status --short",
        "a[$(id -u)]=1; git status --short",
        "h=/tmp/x git status --short; git log --oneline -1",
    ] {
        let controls = github_controls("enabled");
        let result = evaluate_pre_tool_envelope_with_context(
            "omp",
            "PreToolUse",
            &json!({"tool_name":"bash", "tool_input":{"command":command}}),
            Some(&controls),
            None,
            home.to_str(),
            repository.to_str(),
        );
        assert_ne!(
            result.minimum_action, "allow",
            "{command}: {}",
            result.reason_code
        );
    }
    // A value kept from a command is judged as that command run in its place,
    // so the chain gets the verdict of the chain the shell runs.
    for (kept, written) in [
        (
            "h=$(id -u); git status --short",
            "id -u; git status --short",
        ),
        ("REF=HEAD; git log --oneline -1", "git log --oneline -1"),
        (
            "REF=HEAD; H=$(git rev-parse \"$REF\"); git log --oneline -1 \"$H\"",
            "git rev-parse HEAD; git log --oneline -1",
        ),
    ] {
        let controls = github_controls("enabled");
        let verdict = |command: &str| {
            evaluate_pre_tool_envelope_with_context(
                "omp",
                "PreToolUse",
                &json!({"tool_name":"bash", "tool_input":{"command":command}}),
                Some(&controls),
                None,
                home.to_str(),
                repository.to_str(),
            )
            .minimum_action
        };
        assert_eq!(verdict(kept), verdict(written), "{kept}");
        assert_eq!(verdict(kept), "allow", "{kept}");
    }
}

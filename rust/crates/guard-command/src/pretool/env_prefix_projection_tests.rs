use super::{bindable_setting, code_loading_setting, project, project_reviewed};
use crate::pretool::PathContext;

#[test]
fn inert_prefixes_are_removed_in_place() {
    for (command, expected) in [
        ("LC_ALL=C ls src", "ls src"),
        (
            "NO_COLOR=1 FORCE_COLOR=0 git status --short",
            "git status --short",
        ),
        ("env -u GH_TOKEN git -C repo status", "git -C repo status"),
        (
            "env -u GITHUB_TOKEN -u GH_TOKEN gh api repos/o/r --jq .full_name",
            "gh api repos/o/r --jq .full_name",
        ),
        (
            "env GH_TOKEN= GITHUB_TOKEN= gh repo view o/r --json name",
            "gh repo view o/r --json name",
        ),
        ("GH_TOKEN= gh repo view o/r", "gh repo view o/r"),
        ("GIT_PAGER=cat git log -3", "git log -3"),
        ("env --unset=GH_TOKEN -- git status", "git status"),
        (
            "env -u GIT_AUTHOR_NAME -u GIT_AUTHOR_EMAIL -u GIT_COMMITTER_NAME -u GIT_COMMITTER_EMAIL git commit -m 'test: isolate output'",
            "git commit -m 'test: isolate output'",
        ),
        ("env --unset=GIT_COMMITTER_DATE git commit --amend --no-edit", "git commit --amend --no-edit"),
        (
            "git status && LC_ALL=C rg -n 'a b' src | head -5",
            "git status && rg -n 'a b' src | head -5",
        ),
        ("TZ=\"UTC\" date", "date"),
        // An ordinary project setting carries a value the command reads for
        // itself; the screen above keeps every steering family reviewed.
        ("NODE_ENV=test node --test", "node --test"),
        ("env NODE_ENV=test ls", "ls"),
    ] {
        assert_eq!(project(command, PathContext::default()).as_deref(), Some(expected), "{command}");
    }
}

/// The settings in front of a command inside a subshell are read the way the
/// same settings are read without the parentheses: the `(` stays, the inert
/// prefix goes, and a prefix that could change execution keeps the command
/// unprojected as it would outside them.
#[test]
fn subshell_prefixes_are_read_like_bare_ones() {
    let context = PathContext {
        cwd: Some("/work/site"),
        ..PathContext::default()
    };
    for (command, expected) in [
        (
            "(LC_ALL=C ls src > out.log 2>&1)",
            "(ls src > out.log 2>&1)",
        ),
        (
            "( LC_ALL=C ls src > out.log 2>&1 )",
            "( ls src > out.log 2>&1 )",
        ),
        (
            "cd site && (NO_COLOR=1 git status --short > status.txt)",
            "cd site && (git status --short > status.txt)",
        ),
        (
            "(OUT_DIR=build/out ls -la . > list.txt)",
            "(ls -la . > list.txt)",
        ),
        ("ls && (TZ=UTC date)", "ls && (date)"),
    ] {
        assert_eq!(
            project(command, context).as_deref(),
            Some(expected),
            "{command}"
        );
    }
    for command in [
        "(PATH=/tmp/shim git status > out.log)",
        "(LD_PRELOAD=/tmp/x.so ls > out.log)",
        "(GH_TOKEN=$(gh auth token) gh api user > out.log)",
        "(NODE_OPTIONS=--require=/tmp/x.js node app.js > out.log)",
        // `((` opens arithmetic, not a subshell.
        "((LC_ALL=1)) && ls",
        // A quoted or escaped parenthesis is an ordinary character.
        "'('LC_ALL=C ls",
        "\\(LC_ALL=C ls",
        // A setting with nothing after it sets the subshell's own variable.
        "(LC_ALL=C)",
        "ls (LC_ALL=C ls)",
        // A relative value is read against the caller's directory only in the
        // first simple command, inside parentheses or not.
        "ls && (OUT_DIR=build/out ls)",
        "(cd .. && OUT_DIR=sibling/out ls)",
        "(cd ..; OUT_DIR=sibling/out ls)",
    ] {
        assert_eq!(project(command, context), None, "{command}");
    }
}

#[test]
fn commands_without_inert_prefix_are_not_projected() {
    for command in [
        "ls src",
        "git status && rg x",
        "echo FOO=1",
        "ls >FOO=1",
        // A name the shell itself reads is never ordinary, so it is reviewed.
        "REPORT_WINDOW=7d ls",
    ] {
        assert_eq!(project(command, PathContext::default()), None, "{command}");
    }
}

#[test]
fn execution_changing_prefixes_leave_the_command_untouched() {
    for command in [
        "PATH=/tmp/shim:$PATH git status",
        "PATH=/tmp/shim git status",
        "LD_PRELOAD=/tmp/x.so ls",
        "DYLD_INSERT_LIBRARIES=/tmp/x.dylib ls",
        "GIT_SSH_COMMAND='sh -c id' git fetch origin",
        "GIT_DIR=/tmp/other/.git git status",
        "GIT_CONFIG_GLOBAL=/tmp/cfg git status",
        "GH_HOST=evil.example gh api user",
        "GH_TOKEN=$(gh auth token --user other) gh repo view o/r",
        "GH_TOKEN=ghp_literal gh repo view o/r",
        "GITHUB_TOKEN=abc gh api user",
        "'LC_ALL=C' ls",
        "\"NO_COLOR=1\" ls",
        "L\"C_ALL\"=C ls",
        "NODE_OPTIONS=--require=/tmp/x.js node -v",
        "BASH_ENV=/tmp/rc bash -c true",
        "HOME=/tmp/fake git status",
        "XDG_CONFIG_HOME=/tmp/cfg git status",
        "PAGER=/tmp/pager git log",
        "GIT_PAGER='sh -c id' git log",
        "HTTPS_PROXY=http://proxy.example curl https://x.example",
        "https_proxy=http://proxy.example curl https://x.example",
        "RIPGREP_CONFIG_PATH=/tmp/rc rg x",
        "CURL_HOME=/tmp curl https://x.example",
        "FOO=`id` ls",
        "FOO=~/x ls",
        "FOO=1",
        "FOO=1 && rm -rf x",
        "env",
        "env -i git status",
        "env -C /tmp git status",
        "env -S 'sh -c id'",
        "env -u PATH git status",
        "env -u HOME git status",
        "env -u GIT_CONFIG_NOSYSTEM git status",
        "env -u GIT_DIR git status",
        "env -u GIT_AUTHOR_NAME -u GIT_INDEX_FILE git commit -m x",
        "env FOO=$(id) ls",
        "env -u",
        "API_KEY=abc tool run",
        "BASH_FUNC_ls%%='() { id; }' ls",
    ] {
        assert_eq!(project(command, PathContext::default()), None, "{command}");
    }
}

#[test]
fn settings_that_point_tools_at_files_or_code_are_never_inert() {
    for command in [
        "OPENSSL_CONF=/ws/evil.cnf git fetch origin",
        "OPENSSL_CONF=evil.cnf node -e 1",
        "SSLKEYLOGFILE=/tmp/keys git push origin feature",
        "ESBUILD_BINARY_PATH=/tmp/esbuild vitest run",
        "PYTEST_ADDOPTS=-pevil pytest -q",
        "DOTNET_STARTUP_HOOKS=/tmp/x.dll ls",
        "JDK_JAVA_OPTIONS=-javaagent:/tmp/a.jar ls",
        "LUA_INIT=@/tmp/x.lua ls",
        "PHPRC=/tmp ls",
        "MAKEFILES=/tmp/x.mk make -n",
        "REPORT_DIR=.tmp/report ls",
        "REPORT_WINDOW=/etc ls",
        "FEATURE=--evil ls",
        "WIDGET_MODULE=evil ls",
    ] {
        assert_eq!(project(command, PathContext::default()), None, "{command}");
    }
}

#[test]
fn guard_markers_cannot_be_unset() {
    for command in [
        "env -u HOL_GUARD_HOME git status",
        "env -u GUARD_SESSION git status",
        "env -u CLAUDECODE git status",
        "env -u CODEX_SANDBOX git status",
    ] {
        assert_eq!(project(command, PathContext::default()), None, "{command}");
    }
}

#[test]
fn reviewable_settings_project_and_name_the_first_setting() {
    let reviewed = project_reviewed(
        "REPORT_DIR=/ws/out REPORT_NOW=2026-10-11T12:00:00.000Z node scripts/report.mjs",
        Default::default(),
    )
    .unwrap();
    assert_eq!(reviewed.command, "node scripts/report.mjs");
    assert_eq!(reviewed.setting, "REPORT_DIR");
    let reviewed = project_reviewed(
        "env APP_REGION=eu LC_ALL=C git fetch origin",
        Default::default(),
    )
    .unwrap();
    assert_eq!(reviewed.command, "git fetch origin");
    assert_eq!(reviewed.setting, "APP_REGION");
}

#[test]
fn private_temp_settings_project_only_for_review() {
    for command in [
        r#"OUT_DIR="$TMPDIR/report-test" bunx vitest run a.test.ts"#,
        r#"OUT_DIR="${TMPDIR}/report-test" PORT=4173 bunx vitest run a.test.ts"#,
        "OUT_DIR=$TMPDIR/report-test bunx vitest run a.test.ts",
        r#"OUT_DIR="${TMPDIR:-/tmp}/report-test" bunx vitest run a.test.ts"#,
    ] {
        let reviewed =
            project_reviewed(command, Default::default()).unwrap_or_else(|| panic!("{command}"));
        assert_eq!(reviewed.command, "bunx vitest run a.test.ts", "{command}");
        assert_eq!(reviewed.setting, "OUT_DIR", "{command}");
        assert_eq!(project(command, PathContext::default()), None, "{command}");
    }
    for command in [
        r#"OUT_DIR="$HOME/report-test" bunx vitest run a.test.ts"#,
        r#"OUT_DIR="$TMPDIRS/x" bunx vitest run a.test.ts"#,
        r#"OUT_DIR="${TMPDIR:-/Users/nobody}/x" bunx vitest run a.test.ts"#,
        r#"OUT_DIR="${TMPDIR:-/tmpx}/x" bunx vitest run a.test.ts"#,
        r#"OUT_DIR="${TMPDIR:=/tmp}/x" bunx vitest run a.test.ts"#,
        r#"OUT_DIR="${TMPDIR:-/tmp/$HOME}/x" bunx vitest run a.test.ts"#,
        r#"OUT_DIR="$TMPDIR/$(id -un)" bunx vitest run a.test.ts"#,
        r#"OUT_DIR="$TMPDIR/*" bunx vitest run a.test.ts"#,
        r#"OUT_DIR='$TMPDIR/x' bunx vitest run a.test.ts"#,
        r#"TMPDIR=/Users/nobody OUT_DIR="$TMPDIR/x" bunx vitest run a.test.ts"#,
        r#"export TMPDIR=/Users/nobody; OUT_DIR="$TMPDIR/x" bunx vitest run a.test.ts"#,
    ] {
        assert!(
            project_reviewed(command, Default::default()).is_none(),
            "{command}"
        );
    }
}

#[test]
fn reviewed_projection_refuses_program_loader_and_credential_settings() {
    for command in [
        "LC_ALL=C ls",
        "ls src",
        "PATH=/tmp/shim git status",
        "LD_PRELOAD=/tmp/x.so ls",
        "DYLD_INSERT_LIBRARIES=/tmp/x.dylib ls",
        "GIT_SSH_COMMAND='sh -c id' git fetch origin",
        "GH_HOST=evil.example gh api user",
        "GH_TOKEN=ghp_literal gh repo view o/r",
        "API_TOKEN=abc node x.mjs",
        "HTTPS_PROXY=http://proxy.example node x.mjs",
        "BASH_ENV=/tmp/rc bash -c true",
        "HOME=/tmp/fake git status",
        "NODE_PATH=$OTHER/x node x.mjs",
        "NODE_PATH=`id` node x.mjs",
        "HOL_GUARD_MODE=off git status",
        "NODE_OPTIONS=--require=./x.js node x.mjs",
        "env OPENSSL_CONF=/ws/a.cnf git fetch origin",
        "RUSTFLAGS='-C linker=./x' cargo build",
        "RUSTC_WRAPPER=./x cargo build",
        "EDITOR=./x npm run release",
        "CC=./x npm run build",
        "PYTHONUSERBASE=/ws/site python x.py",
        "BUNDLE_GEMFILE=/ws/Gemfile bundle exec rake",
        "LESSOPEN='|/ws/x %s' less README.md",
        "LESSCLOSE=/ws/x less README.md",
        "'REPORT_DIR=out' node x.mjs",
        "PYTHONPATH=. aws s3 ls",
        "NODE_PATH=/ws/node_modules gh api user",
        "JAVA_HOME=/ws/jdk git status",
        "PYTHONPATH=src JAVA_HOME=/opt/jdk pytest -q",
        "PYTHONPATH=src NODE_OPTIONS=--require=./x.js python x.py",
        "PYTHONPATH='src tests' pytest -q",
        "PYTHONPATH=src::tests pytest -q",
        "NODE_PATH=-r node x.mjs",
        "PYTHONPATH=src hol-guard pytest-contained -- pytest -q",
    ] {
        assert!(
            project_reviewed(command, Default::default()).is_none(),
            "{command}"
        );
    }
}

#[test]
fn search_paths_are_reviewed_in_front_of_their_own_toolchain() {
    for (command, projected, setting) in [
        ("PYTHONPATH=src pytest -q", "pytest -q", "PYTHONPATH"),
        (
            "cd app && PYTHONPATH=src:tests python3.12 -m pytest",
            "cd app && python3.12 -m pytest",
            "PYTHONPATH",
        ),
        (
            "JAVA_HOME=/opt/jdk-21 ./gradlew build",
            "./gradlew build",
            "JAVA_HOME",
        ),
        (
            "env NODE_PATH=./node_modules node x.mjs",
            "node x.mjs",
            "NODE_PATH",
        ),
        (
            "REPORT_DIR=out PYTHONPATH=. python x.py",
            "python x.py",
            "REPORT_DIR",
        ),
    ] {
        let reviewed =
            project_reviewed(command, Default::default()).unwrap_or_else(|| panic!("{command}"));
        assert_eq!(reviewed.command, projected, "{command}");
        assert_eq!(reviewed.setting, setting, "{command}");
    }
}

#[test]
fn only_plain_data_settings_are_data_the_read_only_profiles_drop() {
    for command in [
        "REPORT_DIR=/tmp/report vitest run",
        "POSTHOG_REPORT_DIR=/tmp/posthog-report-tests LC_ALL=C bunx vitest run",
        "PORT=4173 REPORT_DIR=out vitest run",
    ] {
        let reviewed =
            project_reviewed(command, Default::default()).unwrap_or_else(|| panic!("{command}"));
        // Without the restricted launchers no setting is dropped.
        assert_eq!(reviewed.data_only, cfg!(unix), "{command}");
    }
    for command in [
        // An expansion, a search path, a temporary directory the profile
        // sets itself, a name the profile forwards, or an option-like value.
        "OUT_DIR=$TMPDIR/report-test bunx vitest run a.test.ts",
        "REPORT_DIR=out PYTHONPATH=. python x.py",
        "REPORT_DIR=out TMPDIR=/tmp/x vitest run",
        "REPORT_DIR=out VIRTUAL_ENV=/ws/.venv pytest -q",
        "REPORT_DIR=out NODE_PATH=/ws/node_modules vitest run",
        "REPORT_DIR=-r vitest run",
    ] {
        assert!(
            !project_reviewed(command, Default::default())
                .is_some_and(|reviewed| reviewed.data_only),
            "{command}"
        );
    }
}

#[test]
fn a_data_setting_keeps_only_a_profile_that_drops_it() {
    use super::super::result::{generic_action, generic_result};
    use guard_contracts::{PreToolActionTypeV1, PreToolOperationV1};
    let verdict = |minimum_action: &str, reason_code: &str| {
        let action = generic_action(
            "omp",
            "PreToolUse",
            PreToolActionTypeV1::Package,
            PreToolOperationV1::Execute,
            true,
            false,
        );
        generic_result(action, minimum_action, reason_code, "verdict")
    };
    let reviewed = |data_only| super::ReviewedProjection {
        command: "vitest run".into(),
        setting: "REPORT_DIR".into(),
        data_only,
        programs: vec!["vitest".into()],
    };
    let vitest = "native_vitest_readonly_containment_required";
    let raw = || verdict("review", "native_package_review");
    let joined = super::join_reviewed(verdict("sandbox-required", vitest), raw(), &reviewed(true));
    assert_eq!(
        (joined.minimum_action.as_str(), joined.reason_code.as_str()),
        ("sandbox-required", vitest)
    );
    // The workspace launcher builds its environment with the same restricted
    // filter, so the setting does not reach that run either. Which contained
    // profile a host picks for one command varies, and a review for the
    // prefixed spelling alone would follow the host rather than the command.
    let workspace = "native_workspace_containment_required";
    let joined = super::join_reviewed(
        verdict("sandbox-required", workspace),
        raw(),
        &reviewed(true),
    );
    assert_eq!(
        (joined.minimum_action.as_str(), joined.reason_code.as_str()),
        ("sandbox-required", workspace)
    );
    // A setting that is not data, and a route that hands the command the
    // session environment instead of a filtered one, both keep the review.
    for (reason_code, data_only) in [(vitest, false), ("native_bash_owner_required", true)] {
        let joined = super::join_reviewed(
            verdict("sandbox-required", reason_code),
            raw(),
            &reviewed(data_only),
        );
        assert_eq!(
            joined.reason_code, "native_command_review_required",
            "{reason_code}"
        );
    }
}

#[test]
fn code_loading_settings_are_named_for_the_block_reason() {
    for (command, setting) in [
        ("NODE_PATH=/ws/node_modules node x.mjs", Some("NODE_PATH")),
        (
            "env LC_ALL=C NODE_OPTIONS=--inspect node x.mjs",
            Some("NODE_OPTIONS"),
        ),
        ("REPORT_DIR=out CC=./x npm run build", Some("CC")),
        ("cd app && PYTHONPATH=. python x.py", Some("PYTHONPATH")),
        ("REPORT_DIR=out node x.mjs", None),
        // Turning plugin autoload off loads less code, so nothing to name.
        ("PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python -m pytest -q", None),
        (
            "PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTHONPATH=src python -m pytest",
            Some("PYTHONPATH"),
        ),
        (
            "PYTEST_DISABLE_PLUGIN_AUTOLOAD=0 python -m pytest",
            Some("PYTEST_DISABLE_PLUGIN_AUTOLOAD"),
        ),
        // A setting the projection removes stopped nothing, so the reason
        // skips it and names the one that did.
        ("NODE_OPTIONS=--max-old-space-size=4096 npm test", None),
        (
            "NODE_OPTIONS=--max-old-space-size=4096 NODE_PATH=/ws node x.mjs",
            Some("NODE_PATH"),
        ),
        ("echo NODE_PATH=/ws | cat", None),
        ("node x.mjs NODE_PATH=/ws", None),
        ("NODE-PATH=/ws node x.mjs", None),
    ] {
        assert_eq!(
            code_loading_setting(command).as_deref(),
            setting,
            "{command}"
        );
    }
}

#[test]
fn prefixes_before_guard_launchers_are_never_projected() {
    for command in [
        "FOO=1 hol-guard pytest-contained -- pytest -q",
        "env -u GH_TOKEN hol-guard pytest-contained -- pytest -q",
        "NO_COLOR=1 /usr/local/bin/hol-guard status",
    ] {
        assert_eq!(project(command, PathContext::default()), None, "{command}");
    }
}

#[test]
fn a_one_time_approval_binds_only_plain_reviewable_settings() {
    for (name, value) in [
        ("DEPLOY_ALLOW_BACKGROUND", "1"),
        ("REPORT_WINDOW", "7d"),
        ("RELEASE_CHANNEL", "beta.2"),
        ("EMPTY_FLAG", ""),
    ] {
        assert!(bindable_setting(name, value), "{name}={value}");
    }
    for (name, value) in [
        // Names that swap the program, the loader, the shell or credentials.
        ("PATH", "/tmp/bin"),
        ("HOME", "/tmp/home"),
        ("BASH_ENV", "x"),
        ("LD_PRELOAD", "x"),
        ("GIT_SSH_COMMAND", "x"),
        ("HOL_GUARD_HOME", "x"),
        ("NODE_OPTIONS", "--max-old-space-size=4096"),
        ("NODE_PATH", "/work/node_modules"),
        ("DEPLOY_TOKEN", "x"),
        ("HTTPS_PROXY", "x"),
        // Values a program could read as a path, a list or text to parse.
        ("DEPLOY_TARGET", "/etc/hosts"),
        ("DEPLOY_TARGET", "$(id)"),
        ("DEPLOY_TARGET", "a b"),
        ("DEPLOY_TARGET", "-rf"),
        ("DEPLOY_TARGET", "~/x"),
        ("1BAD", "1"),
        ("BAD-NAME", "1"),
    ] {
        assert!(!bindable_setting(name, value), "{name}={value}");
    }
    assert!(!bindable_setting("DEPLOY_TARGET", &"x".repeat(129)));
}

#[test]
fn a_bare_exec_in_front_of_a_setting_is_read_past() {
    // `exec` hands the shell's process to the command behind it, so these run
    // what the bare spelling runs. Before this the projection stopped at the
    // first word, so a setting the compatibility layer refuses, `NODE_OPTIONS`
    // among them, left the command on its own floor instead of the one its
    // bare spelling earns.
    for (command, expected) in [
        ("exec env -u NODE_OPTIONS npm test", "npm test"),
        (
            "exec env -u GH_TOKEN git -C repo status",
            "git -C repo status",
        ),
        (
            "git status && exec env -u GH_TOKEN gh repo view o/r",
            "git status && gh repo view o/r",
        ),
    ] {
        assert_eq!(
            project(command, PathContext::default()).as_deref(),
            Some(expected),
            "{command}"
        );
    }
}

#[test]
fn an_exec_the_projection_cannot_read_past_leaves_the_command_alone() {
    // `-c` runs with an empty environment and `-a` renames the program, so
    // neither spelling runs what the bare one runs. `exec` with nothing behind
    // it sets up redirections for the shell itself. And an `exec` that removes
    // no setting is the command the caller wrote, not a prefix of one.
    for command in [
        "exec -c env -u NODE_OPTIONS npm test",
        "exec -a sh env -u NODE_OPTIONS npm test",
        "exec > /tmp/log",
        "exec npm test",
        // `exec` is the command word, so the shell hands `LC_ALL=C` to it as
        // the program to run rather than recognizing it as an assignment.
        "exec LC_ALL=C ls src",
        // `-u PATH` is refused by `strip_env_options` whether or not a
        // launcher stands in front of it, so reading past `exec` reaches the
        // same refusal the bare spelling reaches.
        "exec env -u PATH npm test",
    ] {
        assert_eq!(project(command, PathContext::default()), None, "{command}");
    }
}

#[test]
fn bounded_home_and_pwd_search_paths_reach_reviewed_projection() {
    for (command, expected) in [
        ("PYTHONPATH=$HOME/x pytest -q", "pytest -q"),
        ("PYTHONPATH=${PWD}/src pytest -q", "pytest -q"),
    ] {
        let reviewed =
            project_reviewed(command, Default::default()).unwrap_or_else(|| panic!("{command}"));
        assert_eq!(reviewed.command, expected, "{command}");
        assert_eq!(reviewed.setting, "PYTHONPATH", "{command}");
    }
}

#[test]
fn search_path_expansions_cannot_rebind_home_or_pwd() {
    for command in [
        "HOME=/tmp/fake PYTHONPATH=$HOME/x pytest -q",
        "PWD=/tmp/fake PYTHONPATH=$PWD/src pytest -q",
        "env HOME=/tmp/fake PYTHONPATH=$HOME/x pytest -q",
    ] {
        assert!(
            project_reviewed(command, Default::default()).is_none(),
            "{command}"
        );
    }
}

/// A line break that ends a command reads as the `;` it means; the projected
/// text keeps the line break.
#[test]
fn settings_on_later_lines_are_read_like_settings_after_a_semicolon() {
    for (command, expected) in [
        ("LC_ALL=C ls\nrm -rf x", "ls\nrm -rf x"),
        ("git status\nLC_ALL=C ls src", "git status\nls src"),
        ("cd web &&\nNO_COLOR=1 npm test", "cd web &&\nnpm test"),
        ("echo \"a\nb\"\nLC_ALL=C ls", "echo \"a\nb\"\nls"),
        (
            "cat > a.txt <<'EOF'\nit's\nEOF\nLC_ALL=C ls src",
            "cat > a.txt <<'EOF'\nit's\nEOF\nls src",
        ),
        (
            "LC_ALL=C cat <<EOF\nx\nEOF\necho done",
            "cat <<EOF\nx\nEOF\necho done",
        ),
    ] {
        assert_eq!(
            project(command, PathContext::default()).as_deref(),
            Some(expected),
            "{command:?}"
        );
    }
    for command in [
        // A backslash joins the two lines into one word.
        "git status \\\nLC_ALL=C ls src",
        // A comment can hide a quote from the shell.
        "# don't\nLC_ALL=C ls src",
        // A quote left open never ends.
        "echo 'a\nLC_ALL=C ls src",
        // A setting inside a quoted line is part of that word.
        "echo 'a\nLC_ALL=C ls src'",
        // A heredoc left open runs to the end of the text.
        "cat <<EOF\nx\nLC_ALL=C ls src",
        // A body holding `<<` is not placed.
        "cat <<EOF\nx << 2\nEOF\nLC_ALL=C ls src",
        // The setting sits in a heredoc body, which is input.
        "cat <<EOF\nLC_ALL=C ls src\nEOF",
    ] {
        assert_eq!(
            project(command, PathContext::default()),
            None,
            "{command:?}"
        );
    }
}

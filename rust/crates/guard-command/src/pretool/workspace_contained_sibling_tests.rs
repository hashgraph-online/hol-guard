//! `cd <sibling repository root> && …` runs contained in that root.
use crate::native_command_controls::CompiledNativeCommandControls;
use crate::native_command_program::packaged_command_program;
use guard_contracts::NativeCommandControlBindingV1;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(0);

fn controls() -> CompiledNativeCommandControls {
    let program = packaged_command_program().unwrap();
    let mut binding: NativeCommandControlBindingV1 = serde_json::from_value(serde_json::json!({
        "schema": "guard.native-command-control-binding.v1",
        "program_digest": program.program_digest, "catalog_digest": program.catalog_digest,
        "trust_digest": program.trust_digest, "health": "protected",
        "revision": 1, "managed_revision": 0, "effective_digest": "", "layers": []
    }))
    .unwrap();
    binding.effective_digest = binding.compute_effective_digest().unwrap();
    CompiledNativeCommandControls::new(&binding).unwrap()
}

fn host() -> bool {
    crate::pretool::workspace_contained::sandbox_available()
}

fn reason(harness: &str, home: &Path, cwd: &Path, command: &str) -> String {
    let controls = controls();
    crate::pretool::evaluate_pre_tool_envelope_with_context(
        harness,
        "PreToolUse",
        &serde_json::json!({"tool_name": "bash", "tool_input": {"command": command}}),
        Some(&controls),
        None,
        home.to_str(),
        cwd.to_str(),
    )
    .reason_code
}

/// The stamped shell environment a harness sends with a command, naming the
/// HOME the shell would expand `~` from.
#[cfg(unix)]
fn environment(home: &Path) -> guard_contracts::GuardExecutionEnvironmentV1 {
    guard_contracts::GuardExecutionEnvironmentV1 {
        path: std::env::var("PATH").unwrap_or_default(),
        environment_names: vec!["HOME".to_owned(), "PATH".to_owned()],
        environment_digest: "0".repeat(64),
        home: Some(home.to_string_lossy().into_owned()),
        git_pager_disabled: false,
        pager_disabled: false,
        xdg_config_home: None,
        git_config_no_system: false,
        ..Default::default()
    }
}

/// The same evaluation for a command that spells its directory from home.
/// A harness stamps the shell's HOME on the way in, and `~` proves only when
/// that HOME is the declared one. The runtime rebuilds the path context from
/// that stamp, so the fixture's home has to arrive stamped: without it the
/// runtime reads its own HOME, which is never a fixture's.
#[cfg(unix)]
fn home_result(
    harness: &str,
    home: &Path,
    cwd: &Path,
    command: &str,
) -> guard_contracts::PreToolResultV1 {
    let controls = controls();
    let environment = environment(home);
    crate::pretool::evaluate_pre_tool_envelope_with_execution_context(
        harness,
        "PreToolUse",
        &serde_json::json!({"tool_name": "bash", "tool_input": {"command": command}}),
        Some(&controls),
        None,
        crate::pretool::PathContext {
            literal_words: &[],
            guard_home: None,
            home_dir: home.to_str(),
            cwd: cwd.to_str(),
            shell_home_matches: true,
            cdpath_unset: false,
            rustup_override_absent: false,
            go_toolchain_inert: false,
            cargo_config_inert: false,
            cargo_compiler_inert: false,
            npm_config_inert: false,
            pip_config_inert: false,
            python_environment_inert: false,
            perl_environment_inert: false,
            ripgrep_config_absent: false,
            gem_config_absent: false,
            http_config_absent: false,
            openssl_config_absent: false,
            ffreport_absent: false,
            psql_environment: Default::default(),
            creates_nothing: false,
        },
        Some(&environment),
    )
}

/// What the containment screens read besides the command itself, so a
/// spelling that loses containment names the evidence that refused it
/// rather than only the reason it ended with.
fn evidence(result: &guard_contracts::PreToolResultV1) -> String {
    let Some(extensions) = result.command_extensions.as_ref() else {
        return format!("{} without extension evidence", result.reason_code);
    };
    let rules: Vec<String> = extensions
        .observations
        .iter()
        .map(|observation| {
            format!(
                "{} {:?}",
                observation.rule_id, observation.uncertainty_reasons
            )
        })
        .collect();
    let permissions: Vec<String> = extensions
        .permission_observations
        .iter()
        .map(|observation| {
            format!(
                "{} {:?}",
                observation.permission_id, observation.uncertainty_reasons
            )
        })
        .collect();
    format!(
        "{} action={:?} sensitive={} uncertain={} error={:?} rules={rules:?} permissions={permissions:?}",
        result.reason_code,
        result.action.action_type,
        result.action.sensitive_target,
        extensions.binding.uncertainty_count,
        extensions.evaluation_error,
    )
}

/// A main checkout, a linked worktree beside it, an unrelated clone and a
/// plain directory, all below a private home.
fn fixture() -> (PathBuf, PathBuf, PathBuf) {
    // `/tmp`, not `$TMPDIR`: macOS puts the latter below `/private/var`,
    // which the path proofs judge as its own location rather than a home.
    let root = Path::new("/tmp").join(format!(
        "guard-sibling-{}-{}",
        std::process::id(),
        NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&root);
    let projects = root.join("home/projects");
    let (main, tree) = (projects.join("app"), projects.join("app-report"));
    let admin = main.join(".git/worktrees/app-report");
    for directory in [
        &admin,
        &tree.join("scripts"),
        &projects.join("other/.git"),
        &projects.join("plain"),
    ] {
        std::fs::create_dir_all(directory).unwrap();
    }
    let home = crate::runtime_read_paths::canonicalize_text(&root.join("home")).unwrap();
    let (main, tree) = (
        crate::runtime_read_paths::canonicalize_text(&main).unwrap(),
        crate::runtime_read_paths::canonicalize_text(&tree).unwrap(),
    );
    let admin = crate::runtime_read_paths::canonicalize_text(&admin).unwrap();
    for config in [main.join(".git/config"), projects.join("other/.git/config")] {
        std::fs::write(config, "[core]\n\tbare = false\n").unwrap();
    }
    std::fs::write(admin.join("commondir"), "../..\n").unwrap();
    std::fs::write(
        admin.join("gitdir"),
        format!("{}\n", tree.join(".git").display()),
    )
    .unwrap();
    std::fs::write(tree.join(".git"), format!("gitdir: {}\n", admin.display())).unwrap();
    for project in [
        &main,
        &tree,
        &projects.join("other"),
        &projects.join("plain"),
    ] {
        std::fs::write(project.join("package.json"), "{}").unwrap();
    }
    (home, main, tree)
}

/// Whether a command that runs from the other root is contained where it
/// should be. The Windows sandbox takes only the steps it can bound, which
/// `on_windows` names; the others ask there.
fn contained_from_root(reason: &str, on_windows: bool) -> bool {
    contained(reason) == if cfg!(windows) { on_windows } else { host() }
}

fn contained(reason: &str) -> bool {
    reason.ends_with("_containment_required")
}

/// The home projection the containment screens start from, asked against this
/// module's fixture. `as_absolute_cd` answers `None` for every spelling it
/// cannot prove, so a home-spelled list that keeps its review says nothing
/// about which proof refused it; the steps below name them one at a time.
#[cfg(unix)]
#[test]
fn the_home_projection_answers_for_a_sibling_root() {
    let (home, main, tree) = fixture();
    worktree_packages(&main, &tree);
    let context = crate::pretool::PathContext {
        literal_words: &[],
        guard_home: None,
        home_dir: home.to_str(),
        cwd: main.to_str(),
        shell_home_matches: true,
        cdpath_unset: false,
        rustup_override_absent: false,
        go_toolchain_inert: false,
        cargo_config_inert: false,
        cargo_compiler_inert: false,
        npm_config_inert: false,
        pip_config_inert: false,
        python_environment_inert: false,
        perl_environment_inert: false,
        ripgrep_config_absent: false,
        gem_config_absent: false,
        http_config_absent: false,
        openssl_config_absent: false,
        ffreport_absent: false,
        psql_environment: Default::default(),
        creates_nothing: false,
    };
    assert_eq!(
        crate::pretool::directory_targets::verified_cwd_target("~/projects/app-report", context)
            .as_deref(),
        tree.to_str(),
        "verified target"
    );
    let model = crate::parse_command(&crate::CommandModelRequestV1 {
        command: "cd ~/projects/app-report && ./tools/report 2>&1 | tail -15".to_owned(),
        dialect: "posix".into(),
        transport: "shell_string".into(),
        extraction_provenance: "test".into(),
    })
    .unwrap();
    let projected = crate::pretool::workspace_contained::home_cd::as_absolute_cd(&model, context)
        .expect("a projected list");
    assert_eq!(
        projected.text,
        format!(
            "cd {} && ./tools/report 2>&1 | tail -15",
            crate::test_shell_paths::shell_word(&tree)
        ),
        "projected text"
    );
    let _ = std::fs::remove_dir_all(home.parent().unwrap());
}

#[test]
fn a_list_after_cd_into_a_sibling_root_runs_contained_there() {
    let (home, main, tree) = fixture();
    let other = tree.parent().unwrap().join("other");
    for command in [
        format!(
            "cd {} && node scripts/report.mjs && cat reports/weekly.md",
            crate::test_shell_paths::shell_word(&tree)
        ),
        format!(
            "cd {} && npm run build && ls dist",
            crate::test_shell_paths::shell_word(&tree)
        ),
        // A removal is contained there exactly as it is in the session's own root.
        format!(
            "cd {} && ls && rm notes.txt",
            crate::test_shell_paths::shell_word(&tree)
        ),
        // Git in a linked worktree is bounded as it is in the root itself: the
        // sink grants the shared Git directory the worktree's index lives in.
        format!(
            "cd {} && git add -A && git status",
            crate::test_shell_paths::shell_word(&tree)
        ),
        format!(
            "cd {} && npm run build && cat package.json",
            crate::test_shell_paths::shell_word(&other)
        ),
        // The sink resolves the root itself, so a failed `cd` never leaves
        // the rest running in the session directory; `;` peels like `&&`.
        format!(
            "cd {}; node scripts/report.mjs",
            crate::test_shell_paths::shell_word(&tree)
        ),
        format!(
            "cd {} ; npm run build && ls dist",
            crate::test_shell_paths::shell_word(&tree)
        ),
        // `..` into a linked worktree of the session's repository is that
        // worktree's root, as the checkout a chain creates beside it is.
        "cd ../app-report && node scripts/report.mjs && cat reports/weekly.md".to_owned(),
    ] {
        let reason = reason("omp", &home, &main, &command);
        let on_windows = command.ends_with("&& ls && rm notes.txt");
        assert!(
            contained_from_root(&reason, on_windows),
            "{command}: {reason}"
        );
    }
    let _ = std::fs::remove_dir_all(home.parent().unwrap());
}

/// A run that reports its own status: agents end a sibling-root command with
/// `; echo "<label>$?"` so the status survives the filter that bounds the
/// output. The sink peels that tail before it lexes the text, and the
/// classifier reads the same suffix, so the list is the one the root runs.
#[test]
fn a_status_echo_after_a_sibling_cd_stays_contained() {
    let (home, main, tree) = fixture();
    for command in [
        format!(
            "cd {} && npm run build; echo \"build=$?\"",
            crate::test_shell_paths::shell_word(&tree)
        ),
        format!(
            "cd {} && node scripts/report.mjs 2>&1 | tail -3; echo \"rc=$?\"",
            crate::test_shell_paths::shell_word(&tree)
        ),
        format!(
            "cd {}; npm run build; echo rc=$?",
            crate::test_shell_paths::shell_word(&tree)
        ),
        // A report that names no status prints its own label however the run
        // ends, so it reads nothing either.
        format!(
            "cd {} && npm run build; echo done",
            crate::test_shell_paths::shell_word(&tree)
        ),
        format!(
            "cd {} && npm run build && echo PASS",
            crate::test_shell_paths::shell_word(&tree)
        ),
        format!(
            "cd {} && npm run build || echo FAIL",
            crate::test_shell_paths::shell_word(&tree)
        ),
        format!(
            "cd {} && npm run build && echo PASS || echo FAIL",
            crate::test_shell_paths::shell_word(&tree)
        ),
        // Work after the echo is another step of the sequenced list, read
        // from the root like the steps before it.
        format!(
            "cd {} && npm run build; echo \"rc=$?\" && ls dist",
            crate::test_shell_paths::shell_word(&tree)
        ),
    ] {
        assert_eq!(
            contained(&reason("omp", &home, &main, &command)),
            host(),
            "{command}"
        );
    }
    // Not the tail the sink peels: a quoting the sink cannot read.
    let unreadable_quoting = format!(
        "cd {} && npm run build; echo 'rc=$?'",
        crate::test_shell_paths::shell_word(&tree)
    );
    assert!(
        !contained(&reason("omp", &home, &main, &unreadable_quoting)),
        "{unreadable_quoting}"
    );
    let _ = std::fs::remove_dir_all(home.parent().unwrap());
}

#[test]
fn a_sibling_cd_the_sink_would_not_rebase_keeps_its_review() {
    let (home, main, _tree) = fixture();
    let projects = main.parent().unwrap();
    for command in [
        // A climb into a directory with no repository has no root either.
        "cd ../plain && npm run build && ls dist".to_owned(),
        "cd .. && npm run build && ls dist".to_owned(),
        // No repository at all.
        format!(
            "cd {}/plain && npm run build && ls dist",
            crate::test_shell_paths::shell_word(projects)
        ),
        format!(
            "cd {} && npm run build && ls dist",
            crate::test_shell_paths::shell_word(projects)
        ),
        // `;` after a cd into a plain directory still has no root to rebase.
        format!(
            "cd {}/plain; npm run build",
            crate::test_shell_paths::shell_word(projects)
        ),
        format!(
            "cd {}/plain 2>/dev/null; npm run build",
            crate::test_shell_paths::shell_word(projects)
        ),
        // The rest still faces every check it would from that root.
        format!(
            "cd {}/app-report && npm run build && curl https://example.com",
            crate::test_shell_paths::shell_word(projects)
        ),
        format!(
            "cd {}/app-report && npm run build && cat ../app/.git/config",
            crate::test_shell_paths::shell_word(projects)
        ),
        format!(
            "cd {}/app-report && npm run build && rm -rf .",
            crate::test_shell_paths::shell_word(projects)
        ),
    ] {
        assert!(
            !contained(&reason("omp", &home, &main, &command)),
            "{command}"
        );
    }
    assert!(!contained(&reason(
        "cursor",
        &home,
        &main,
        &format!(
            "cd {}/app-report && npm run build && ls dist",
            crate::test_shell_paths::shell_word(projects)
        )
    )));
    // A climb into another repository beside the checkout names the same
    // root its absolute spelling names, and runs where that spelling runs.
    for command in [
        "cd ../other && npm run build && ls dist".to_owned(),
        format!(
            "cd {}/other && npm run build && ls dist",
            crate::test_shell_paths::shell_word(projects)
        ),
    ] {
        assert_eq!(
            contained(&reason("omp", &home, &main, &command)),
            host(),
            "{command}"
        );
    }
    let _ = std::fs::remove_dir_all(home.parent().unwrap());
}

/// Scripts in the linked worktree: a package whose `node_modules` links into
/// the main checkout, as a worktree shares its installs, and a package whose
/// link leaves both trees. Returns the directory outside home holding the
/// link target and a config file.
#[cfg(unix)]
fn worktree_packages(main: &Path, tree: &Path) -> PathBuf {
    let outside = tree
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("elsewhere");
    for directory in [
        main.join("web/node_modules/.bin"),
        outside.join("node_modules/.bin"),
        tree.join("web"),
        tree.join("stray"),
        tree.join("tools"),
    ] {
        std::fs::create_dir_all(directory).unwrap();
    }
    for file in [
        main.join("web/node_modules/.bin/report"),
        main.join("web/node_modules/.bin/vite"),
        outside.join("node_modules/.bin/report"),
        outside.join("report.config.js"),
        tree.join("scripts/report.sh"),
        tree.join("tools/report"),
    ] {
        std::fs::write(file, "#!/bin/sh\n").unwrap();
    }
    std::os::unix::fs::symlink(main.join("web/node_modules"), tree.join("web/node_modules"))
        .unwrap();
    std::os::unix::fs::symlink(
        outside.join("node_modules"),
        tree.join("stray/node_modules"),
    )
    .unwrap();
    outside
}

/// Agents spell the same directory from home. The proof and the sink expand
/// an unquoted leading `~` to the same root, so a build written that way is
/// contained exactly as the absolute spelling of it is.
#[cfg(unix)]
#[test]
fn a_home_spelled_sibling_root_runs_contained_from_that_root() {
    let (home, main, tree) = fixture();
    worktree_packages(&main, &tree);
    for (written, spelled) in [
        (
            "cd ~/projects/app-report && ./tools/report 2>&1 | tail -15",
            format!(
                "cd {} && ./tools/report 2>&1 | tail -15",
                crate::test_shell_paths::shell_word(&tree)
            ),
        ),
        (
            "cd ~/projects/app-report/scripts && ./report.sh 2>&1 | tail -15",
            format!(
                "cd {}/scripts && ./report.sh 2>&1 | tail -15",
                crate::test_shell_paths::shell_word(&tree)
            ),
        ),
        (
            "cd ~/projects/app-report/web && ./node_modules/.bin/report build",
            format!(
                "cd {}/web && ./node_modules/.bin/report build",
                crate::test_shell_paths::shell_word(&tree)
            ),
        ),
    ] {
        let absolute = home_result("omp", &home, &main, &spelled);
        assert_eq!(
            contained(&absolute.reason_code),
            host(),
            "{spelled}: {}",
            evidence(&absolute)
        );
        let written_result = home_result("omp", &home, &main, written);
        assert_eq!(
            written_result.reason_code,
            absolute.reason_code,
            "{written}\n  written:  {}\n  absolute: {}",
            evidence(&written_result),
            evidence(&absolute)
        );
    }
    let _ = std::fs::remove_dir_all(home.parent().unwrap());
}

#[cfg(unix)]
#[test]
fn one_command_below_a_sibling_root_runs_contained_from_that_root() {
    let (home, main, tree) = fixture();
    worktree_packages(&main, &tree);
    for command in [
        format!(
            "cd {}/scripts && ./report.sh",
            crate::test_shell_paths::shell_word(&tree)
        ),
        format!(
            "cd {}/scripts && ./report.sh 2>&1 | tail -15",
            crate::test_shell_paths::shell_word(&tree)
        ),
        // The root itself with an output filter is not the `&&` list above.
        format!(
            "cd {} && ./tools/report 2>&1 | tail -15",
            crate::test_shell_paths::shell_word(&tree)
        ),
        // A worktree package reads its installs from the main checkout,
        // which the sandbox mounts read-only for a linked worktree.
        format!(
            "cd {}/web && ./node_modules/.bin/report build",
            crate::test_shell_paths::shell_word(&tree)
        ),
        // The sink resolves the directory first, so `;` and a silenced `cd`
        // never run the command from the session directory.
        format!(
            "cd {}/scripts; ./report.sh",
            crate::test_shell_paths::shell_word(&tree)
        ),
        format!(
            "cd {}/scripts 2>/dev/null; ./report.sh",
            crate::test_shell_paths::shell_word(&tree)
        ),
        format!(
            "cd {0}/web 2>/dev/null; {0}/web/node_modules/.bin/vite build",
            crate::test_shell_paths::shell_word(&tree)
        ),
        // A stage the sink peels is applied to the command's own output in
        // the root, so counting its lines is the same work as bounding them.
        format!(
            "cd {}/scripts && ./report.sh | wc -l",
            crate::test_shell_paths::shell_word(&tree)
        ),
    ] {
        assert_eq!(
            contained(&reason("omp", &home, &main, &command)),
            host(),
            "{command}"
        );
    }
    let _ = std::fs::remove_dir_all(home.parent().unwrap());
}

#[cfg(unix)]
#[test]
fn a_command_below_a_sibling_root_reaching_outside_it_keeps_its_review() {
    let (home, main, tree) = fixture();
    let outside = worktree_packages(&main, &tree);
    let config = outside.join("report.config.js");
    for command in [
        // The link resolves outside the repository and its main checkout.
        format!(
            "cd {}/stray && ./node_modules/.bin/report build",
            crate::test_shell_paths::shell_word(&tree)
        ),
        format!(
            "cd {}/web && ./node_modules/.bin/report build --config {}",
            crate::test_shell_paths::shell_word(&tree),
            config.display()
        ),
        format!(
            "cd {}/web && ./node_modules/.bin/report build --config={}",
            crate::test_shell_paths::shell_word(&tree),
            config.display()
        ),
        // The peel reads `cd <dir> 2>/dev/null; <core>` without a filter
        // chain, so this spelling still reaches neither the peel nor the
        // list the sink rejoins.
        format!(
            "cd {}/scripts 2>/dev/null; ./report.sh | wc -l",
            crate::test_shell_paths::shell_word(&tree)
        ),
        // After `;` the command must also stay readable from the root, where
        // `../other` is the unrelated clone.
        format!(
            "cd {}/web; ./node_modules/.bin/report build ../other/package.json",
            crate::test_shell_paths::shell_word(&tree)
        ),
        // Only an unquoted leading `~` expands to home. A quoted one is a
        // literal directory name, and `~+`, `~-` and `~N` name the stack.
        "cd '~/projects/app-report/scripts' && ./report.sh 2>&1 | tail -15".to_owned(),
        "cd ~+/projects/app-report/scripts && ./report.sh 2>&1 | tail -15".to_owned(),
        "cd ~1/projects/app-report/scripts && ./report.sh 2>&1 | tail -15".to_owned(),
        // Home itself is no sibling root, and neither is a plain directory.
        "cd ~ && ./report.sh 2>&1 | tail -15".to_owned(),
        "cd ~/projects/plain && npm run build 2>&1 | tail -15".to_owned(),
    ] {
        assert!(
            !contained(&reason("omp", &home, &main, &command)),
            "{command}"
        );
    }
    assert!(!contained(&reason(
        "cursor",
        &home,
        &main,
        &format!(
            "cd {}/scripts && ./report.sh",
            crate::test_shell_paths::shell_word(&tree)
        )
    )));
    // A climb below a sibling root runs where its absolute spelling runs.
    for command in [
        "cd ../app-report/scripts && ./report.sh".to_owned(),
        format!(
            "cd {}/scripts && ./report.sh",
            crate::test_shell_paths::shell_word(&tree)
        ),
    ] {
        assert_eq!(
            contained(&reason("omp", &home, &main, &command)),
            host(),
            "{command}"
        );
    }
    // A host with a sandbox holds a Vite build to its own read-only output
    // profile instead, which `contained` reads as contained.
    if !host() {
        let command = format!(
            "cd {}/web && ./node_modules/.bin/vite build --config {}",
            crate::test_shell_paths::shell_word(&tree),
            config.display()
        );
        assert!(
            !contained(&reason("omp", &home, &main, &command)),
            "{command}"
        );
    }
    let _ = std::fs::remove_dir_all(home.parent().unwrap());
}

/// A script in the linked worktree, a tool installed in the unrelated clone,
/// and a script in a private temporary directory outside home.
fn sibling_scripts(home: &Path, tree: &Path) -> PathBuf {
    let other = tree.parent().unwrap().join("other");
    let loose = home.parent().unwrap().join("loose");
    for directory in [other.join("node_modules/vite/bin"), loose.clone()] {
        std::fs::create_dir_all(directory).unwrap();
    }
    for file in [
        tree.join("scripts/report.py"),
        tree.join("scripts/report.ts"),
        other.join("node_modules/vite/bin/vite.js"),
        tree.parent().unwrap().join("plain/probe.py"),
        loose.join("probe.py"),
    ] {
        std::fs::write(file, "").unwrap();
    }
    loose
}

#[test]
fn a_script_in_a_sibling_repository_runs_contained_from_its_root() {
    let (home, main, tree) = fixture();
    sibling_scripts(&home, &tree);
    let other = tree.parent().unwrap().join("other");
    for command in [
        format!(
            "python3 {}/scripts/report.py --top 40",
            crate::test_shell_paths::shell_word(&tree)
        ),
        // The compile writes `__pycache__` beside the module, in that root.
        format!(
            "python3 -m py_compile {}/scripts/report.py",
            crate::test_shell_paths::shell_word(&tree)
        ),
        format!(
            "bun {}/scripts/report.ts --help",
            crate::test_shell_paths::shell_word(&tree)
        ),
        format!(
            "bun {0}/node_modules/vite/bin/vite.js build --root {0}",
            crate::test_shell_paths::shell_word(&other)
        ),
        // A heap size ahead of the script leaves the script as the program.
        format!(
            "node --max-old-space-size=4096 {}/node_modules/vite/bin/vite.js build",
            crate::test_shell_paths::shell_word(&other)
        ),
    ] {
        let reason = reason("omp", &home, &main, &command);
        let on_windows = command.contains("/node_modules/vite/bin/vite.js build");
        assert!(
            contained_from_root(&reason, on_windows),
            "{command}: {reason}"
        );
    }
    let _ = std::fs::remove_dir_all(home.parent().unwrap());
}

#[test]
fn a_script_outside_a_sibling_repository_keeps_its_review() {
    let (home, main, tree) = fixture();
    let loose = sibling_scripts(&home, &tree);
    let script = tree.join("scripts/report.py");
    for command in [
        format!(
            "bun {}/probe.py",
            crate::test_shell_paths::shell_word(&loose)
        ),
        // An operand outside the trees the rooted sandbox can read.
        format!(
            "python3 {} {}/probe.py",
            crate::test_shell_paths::shell_word(&script),
            crate::test_shell_paths::shell_word(&loose)
        ),
        // A sibling path that is only an operand runs nothing from there.
        format!("rm {}", crate::test_shell_paths::shell_word(&script)),
        format!("cat {}", crate::test_shell_paths::shell_word(&script)),
        format!(
            "jq . {}/package.json",
            crate::test_shell_paths::shell_word(&tree)
        ),
        format!(
            "rg -n report {}/scripts",
            crate::test_shell_paths::shell_word(&tree)
        ),
        format!(
            "python3 -c 1 {}",
            crate::test_shell_paths::shell_word(&script)
        ),
        format!(
            "node --max-old-space-size=4096 {}/node_modules/vite/bin/vite.js {}/probe.py",
            crate::test_shell_paths::shell_word(&tree.parent().unwrap().join("other")),
            crate::test_shell_paths::shell_word(&loose)
        ),
    ] {
        let reason = reason("omp", &home, &main, &command);
        // The Windows sandbox reads only the folders it is given, so a build
        // tool runs in it and cannot open an operand outside its repository.
        let unreadable = cfg!(windows) && command.starts_with("node ");
        assert_eq!(contained(&reason), unreadable, "{command}: {reason}");
    }
    // A relative operand names a file in the session's own checkout, which
    // the workspace sandbox already reads, so the clean script runs contained.
    // A setting, a pipe or a list around the clean script stays in the same
    // read-only sandbox, so it runs contained as well.
    for command in [
        format!(
            "python3 {} package.json",
            crate::test_shell_paths::shell_word(&script)
        ),
        format!(
            "REPORT=1 python3 {}",
            crate::test_shell_paths::shell_word(&script)
        ),
        format!(
            "python3 {} | wc -l",
            crate::test_shell_paths::shell_word(&script)
        ),
        format!(
            "python3 {} && ls",
            crate::test_shell_paths::shell_word(&script)
        ),
    ] {
        assert_eq!(
            contained(&reason("omp", &home, &main, &command)),
            host(),
            "{command}"
        );
    }
    // A plain home directory or a private temporary one has no root, but a
    // clean single script there still runs as a read-only grant of that file.
    for command in [
        format!(
            "python3 {}/plain/probe.py",
            tree.parent().unwrap().display()
        ),
        format!(
            "python3 {}/probe.py",
            crate::test_shell_paths::shell_word(&loose)
        ),
    ] {
        assert_eq!(
            contained(&reason("omp", &home, &main, &command)),
            host(),
            "{command}"
        );
    }
    let command = format!("python3 {}", crate::test_shell_paths::shell_word(&script));
    assert!(!contained(&reason("cursor", &home, &main, &command)));
    let _ = std::fs::remove_dir_all(home.parent().unwrap());
}

#[cfg(unix)]
#[test]
fn a_setting_after_a_sibling_cd_runs_contained_from_that_root() {
    let (home, main, tree) = fixture();
    worktree_packages(&main, &tree);
    // The sandbox runs the text as issued from the sibling root, where the
    // command without its setting is contained too.
    let command = format!(
        "cd {}/web && REPORT_DIR=/tmp/report ./node_modules/.bin/report build",
        crate::test_shell_paths::shell_word(&tree)
    );
    assert_eq!(
        contained(&reason("omp", &home, &main, &command)),
        host(),
        "{command}"
    );
    for command in [
        format!(
            "cd {}/web && NODE_OPTIONS=--require=./x.js ./node_modules/.bin/report build",
            crate::test_shell_paths::shell_word(&tree)
        ),
        format!(
            "cd {}/stray && REPORT_DIR=/tmp/report ./node_modules/.bin/report build",
            crate::test_shell_paths::shell_word(&tree)
        ),
    ] {
        assert!(
            !contained(&reason("omp", &home, &main, &command)),
            "{command}"
        );
    }
    let _ = std::fs::remove_dir_all(home.parent().unwrap());
}

#[test]
fn a_temporary_or_enclosing_repository_is_no_sibling_root() {
    let (home, main, tree) = fixture();
    sibling_scripts(&home, &tree);
    let root = home.parent().unwrap().to_path_buf();
    // A fresh `git init` below `/tmp`, outside home.
    std::fs::create_dir_all(root.join("scratch/.git")).unwrap();
    std::fs::write(root.join("scratch/run.py"), "").unwrap();
    // A linked worktree below `/tmp` of the checkout in home.
    let (linked, admin) = (root.join("linked"), main.join(".git/worktrees/linked"));
    std::fs::create_dir_all(&admin).unwrap();
    std::fs::create_dir_all(linked.join("scripts")).unwrap();
    std::fs::write(admin.join("commondir"), "../..\n").unwrap();
    std::fs::write(admin.join("gitdir"), format!("{}/.git\n", linked.display())).unwrap();
    std::fs::write(
        linked.join(".git"),
        format!("gitdir: {}\n", admin.display()),
    )
    .unwrap();
    std::fs::write(linked.join("scripts/run.py"), "").unwrap();
    std::fs::create_dir_all(tree.join("web")).unwrap();
    let run = |cwd: &Path, script: PathBuf| {
        contained(&reason(
            "omp",
            &home,
            cwd,
            &format!("python3 {}", crate::test_shell_paths::shell_word(&script)),
        ))
    };
    // Neither is a sibling root; a clean script still runs as a one-file read grant.
    assert_eq!(run(&main, root.join("scratch/run.py")), host());
    assert_eq!(run(&main, linked.join("scripts/run.py")), host());
    assert_eq!(
        run(&tree.join("web"), tree.join("scripts/report.py")),
        host()
    );
    let _ = std::fs::remove_dir_all(root);
}

/// A quoted operator in a peeled stage stays contained.
///
/// The classifier reads a stage the way a shell does, where `'|'` is an
/// ordinary character inside quotes. A peeled stage keeps that reading: the
/// sink hands the runtime the stage's lexed words and the runtime execs the
/// program with them, so `-d|` and `tr '|' x` arrive as arguments and no
/// shell reads the character again. The words a stage may carry when the
/// sink has to write it back as text instead are screened by `rejoined_words`
/// in `contained_output_filters`, which keeps a quoted `|` there only where
/// the sink can single-quote it back.
#[test]
fn a_quoted_operator_in_a_peeled_stage_stays_contained() {
    let (home, main, _tree) = fixture();
    let projects = main.parent().unwrap();
    for stage in ["cut -d'|' -f2", "tr '|' x"] {
        let command = format!(
            "cd {}/other && npm run build | {stage}",
            crate::test_shell_paths::shell_word(projects)
        );
        assert_eq!(
            contained(&reason("omp", &home, &main, &command)),
            host(),
            "{command}"
        );
    }
    let _ = std::fs::remove_dir_all(home.parent().unwrap());
}

#[path = "workspace_contained_sibling_cat_tests.rs"]
mod cat;

#[cfg(unix)]
#[path = "workspace_contained_sibling_chain_tests.rs"]
mod chain;

#[path = "checkout_named_cd_tests.rs"]
mod checkout_named_cd_tests;

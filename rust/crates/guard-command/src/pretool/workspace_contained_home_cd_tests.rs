//! Each guard the home projection applies, named one at a time.
//!
//! `as_absolute_cd` answers `None` for every spelling it cannot prove, so a
//! single failed projection says nothing about which proof refused it. The
//! steps below ask them in order, so a change that moves one of them points
//! at itself rather than at the whole projection.
use super::super::super::{directory_targets, PathContext};
use super::as_absolute_cd;
use crate::CommandModelRequestV1;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(0);

/// A home with a checkout and a sibling worktree below it, spelled the way
/// the host reports them.
fn fixture() -> (PathBuf, PathBuf, PathBuf) {
    let root = Path::new("/tmp").join(format!(
        "guard-home-cd-{}-{}",
        std::process::id(),
        NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&root);
    let projects = root.join("home/projects");
    std::fs::create_dir_all(projects.join("app")).unwrap();
    std::fs::create_dir_all(projects.join("app-report/tools")).unwrap();
    let home = root.join("home").canonicalize().unwrap();
    (
        home.clone(),
        home.join("projects/app").canonicalize().unwrap(),
        home.join("projects/app-report").canonicalize().unwrap(),
    )
}

fn parse(command: &str) -> crate::CanonicalCommandV1 {
    crate::parse_command(&CommandModelRequestV1 {
        command: command.to_owned(),
        dialect: "posix".into(),
        transport: "shell_string".into(),
        extraction_provenance: "test".into(),
    })
    .unwrap()
}

#[cfg(unix)]
#[test]
fn every_guard_the_home_projection_applies_admits_a_plain_cd() {
    let (home, main, _tree) = fixture();
    let command = "cd ~/projects/app-report && ./tools/report 2>&1 | tail -15";
    let context = PathContext {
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
    let model = parse(command);
    assert_eq!(model.confidence, "exact", "confidence");
    assert!(!model.path_overridden, "path_overridden");
    assert!(model.wrapper_chain.is_empty(), "model wrapper chain");
    let first = model.segments.first().expect("a first segment");
    assert_eq!(first.executable.as_deref(), Some("cd"), "executable");
    assert_eq!(first.pipeline_index, 0, "pipeline index");
    assert!(first.environment_names.is_empty(), "environment names");
    assert!(first.wrapper_chain.is_empty(), "segment wrapper chain");
    assert!(!first.path_overridden, "segment path overridden");
    assert_eq!(
        first.arguments,
        vec!["~/projects/app-report".to_owned()],
        "arguments"
    );
    assert!(
        directory_targets::home_targets_unquoted(first),
        "home targets unquoted: {}",
        first.text
    );
    let chars: Vec<char> = model.normalized_text.chars().collect();
    let source: String = chars[first.span.start..first.span.end].iter().collect();
    assert_eq!(source, "cd ~/projects/app-report", "segment source");
    assert_eq!(
        directory_targets::verified_cwd_target("~/projects/app-report", context).as_deref(),
        home.join("projects/app-report").to_str(),
        "verified target"
    );
    let projected = as_absolute_cd(&model, context).expect("a projected list");
    assert_eq!(
        projected.text,
        format!(
            "cd {} && ./tools/report 2>&1 | tail -15",
            home.join("projects/app-report").display()
        ),
        "projected text"
    );
    let _ = std::fs::remove_dir_all(home.parent().unwrap());
}

#[test]
fn whole_workspace_runs_plan_the_projected_home_directory() {
    let (home, _, tree) = fixture();
    std::fs::create_dir_all(tree.join(".git")).unwrap();
    std::fs::write(
        tree.join("Cargo.toml"),
        "[package]\nname = \"example-report\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    let context = PathContext {
        home_dir: home.to_str(),
        cwd: tree.to_str(),
        ..PathContext::default()
    };
    for tail in ["cargo test --offline", "cargo test --offline && echo done"] {
        let issued = format!("cd ~/projects/app-report/tools && {tail}");
        assert!(crate::pretool::workspace_exact_shape(&issued, &tree).is_none());
        let projected = crate::pretool::generic::contained_target(&issued, context)
            .expect("the sink must receive the same spelling as admission");
        assert_eq!(
            projected,
            format!("cd {} && {tail}", tree.join("tools").display())
        );
        let shape = crate::pretool::workspace_exact_shape(&projected, &tree)
            .expect("the projected text must plan from the repository root");
        assert!(crate::pretool::workspace_runs_whole(&shape));
    }
    for target in [
        "'~/projects/app-report/tools'",
        "~/projects/missing",
        "~other/tools",
    ] {
        let command = format!("cd {target} && cargo test --offline");
        assert!(crate::pretool::generic::contained_target(&command, context).is_none());
    }
    let _ = std::fs::remove_dir_all(home.parent().unwrap());
}

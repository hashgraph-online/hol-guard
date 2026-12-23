#![cfg(unix)]

//! rustfmt runs that print instead of writing: `--check`, `--emit stdout` and
//! a run on standard input, and in chains of such runs. Explicit rustup
//! toolchain selectors stay reviewed. Each still reads only plain Rust sources, and a
//! rewrite still has to be the whole command.

use crate::pretool_sibling_sequence_reads::{check_with, decide_stamped, space, write};

#[test]
fn printing_rustfmt_runs_are_allowed_in_every_spelling() {
    let (space, _cleanup) = space("rustfmt-read-modes");
    let project = space.project.display();
    write(&space.project.join("src/lib.rs"), "pub fn one() {}\n");
    write(&space.project.join("src/report.rs"), "pub fn two() {}\n");
    let lib = format!("{project}/src/lib.rs");
    let report = format!("{project}/src/report.rs");
    let key = format!("{}/.ssh/id_rsa", space.home.display());
    check_with(
        decide_stamped,
        &space,
        &[
            format!("rustfmt --edition 2021 --emit stdout {lib}"),
            format!("rustfmt --emit=stdout --edition=2021 {lib}"),
            format!("rustfmt --edition 2021 --check < {lib}"),
            format!("rustfmt --edition 2021 --emit stdout < {lib}"),
            format!("rustfmt --edition 2021 < {lib}"),
            format!("cat {lib} | rustfmt --edition 2021 --emit stdout"),
            format!("rustfmt --check {lib}; rustfmt --check {report}"),
            format!("rustfmt --check {lib} && rustfmt --emit stdout {report}"),
            format!("rustfmt --edition 2021 --emit stdout {lib} > {project}/formatted.rs"),
            format!("rustfmt --emit stdout < {lib} | diff - {lib}"),
        ],
        &[
            // A rewrite next to another step is not the whole command.
            format!("rustfmt --check {lib}; rustfmt {report}"),
            format!("rustfmt {lib} && rustfmt --check {report}"),
            // A printing run after a step that may write.
            format!("touch {lib}; rustfmt --check {lib}"),
            // Explicit toolchain selection can install a missing formatter, even for a print.
            format!("rustfmt +1.89 --edition 2021 --emit stdout {lib}"),
            format!("rustfmt +stable --edition 2021 --check {lib}"),
            format!("rustfmt +nightly-2026-01-05 --check {lib}"),
            // A rewrite through a selector, a custom name, a late selector.
            format!("rustfmt +stable {lib}"),
            format!("rustfmt +mytools --check {lib}"),
            format!("rustfmt +1.89.100 --check {lib}"),
            format!("rustfmt --check +stable {lib}"),
            // Modes that write, or that this proof does not read.
            format!("rustfmt --emit files {lib}; true"),
            format!("rustfmt --emit json {lib}"),
            // A stage beside a named-file run could swap the file mid-read.
            format!("rustfmt --emit stdout {lib} | head -20"),
            // Nothing feeds standard input.
            "rustfmt --check".to_owned(),
            // Standard input taken from a credential.
            format!("rustfmt --check < {key}"),
            format!("rustfmt --emit stdout < {key}"),
            format!("cat {key} | rustfmt --emit stdout"),
        ],
    );
}

/// The intrinsic review survives the envelope with a risk reason, rather than
/// becoming the overridable generic non-recognition reason.
#[test]
fn explicit_rustfmt_selector_retains_its_risk_floor() {
    let (space, _cleanup) = space("rustfmt-selector-floor");
    let project = space.project.display();
    write(&space.project.join("src/lib.rs"), "pub fn one() {}\n");
    let lib = format!("{project}/src/lib.rs");
    let commands = [
        format!("rustfmt +1.89 --edition 2021 --emit stdout {lib}"),
        format!("rustfmt +stable --check {lib}"),
        "rustfmt +stable --version".to_owned(),
        format!("rustfmt --check +stable {lib}"),
        format!("rustfmt --check {lib}; rustfmt +stable --emit stdout {lib}"),
    ];
    for harness in ["codex", "claude-code"] {
        for command in &commands {
            let result = decide_stamped(&space, harness, command);
            assert_eq!(
                result.minimum_action, "review",
                "{harness} `{command}`: {}",
                result.reason_code
            );
            assert_eq!(
                result.reason_code,
                "native_rustfmt_toolchain_selector_review"
            );
            assert_eq!(result.decision, "deny");
        }
        let result = decide_stamped(&space, harness, &format!("rustfmt --check {lib}"));
        assert_eq!(result.decision, "allow");
    }
}

#[test]
fn mixed_rustfmt_rewrite_retains_its_risk_floor() {
    let (space, _cleanup) = space("rustfmt-mixed-rewrite-floor");
    let project = space.project.display();
    write(&space.project.join("src/lib.rs"), "pub fn one() {}\n");
    let lib = format!("{project}/src/lib.rs");
    for harness in ["codex", "claude-code"] {
        for command in [
            format!("rustfmt --edition 2021 --check {lib}; rustfmt --edition 2021 {lib}"),
            format!("rustfmt {lib} && rustfmt --check {lib}"),
        ] {
            let result = decide_stamped(&space, harness, &command);
            assert_eq!(result.minimum_action, "review", "{harness}: {command}");
            assert_eq!(result.reason_code, "native_rustfmt_mixed_rewrite_review");
            assert_eq!(result.decision, "deny");
        }
        let result = decide_stamped(
            &space,
            harness,
            &format!("rustfmt --check {lib}; rustfmt --emit stdout {lib}"),
        );
        assert_eq!(result.decision, "allow");
    }
}

/// A verified workspace-relative cwd change is the existing standalone
/// mutation proof, not a second formatter or an unrelated write. A different
/// directory or a later step must not acquire that proof.
#[test]
fn scoped_cwd_rustfmt_rewrite_preserves_the_existing_proof() {
    let (space, _cleanup) = space("rustfmt-cwd-rewrite-floor");
    let project = space.project.display();
    let home = space.home.display();
    write(&space.project.join("src/lib.rs"), "pub fn one() {}\n");
    write(&space.home.join("fixture.rs"), "pub fn outside() {}\n");
    for harness in ["codex", "claude-code"] {
        for command in [
            format!("cd {project}/src && rustfmt --edition 2021 lib.rs"),
            "cd src && rustfmt --edition 2021 lib.rs".to_owned(),
        ] {
            let result = decide_stamped(&space, harness, &command);
            assert_eq!(
                result.decision, "allow",
                "{harness}: {command}: {}",
                result.reason_code
            );
        }
        for command in [
            "pwd; cd src && rustfmt lib.rs".to_owned(),
            "ls && cd src && rustfmt lib.rs".to_owned(),
            format!("pwd; cd {project}/src && rustfmt lib.rs"),
            format!("ls && cd {project}/src && rustfmt lib.rs"),
            format!("git status --short && cd {project}/src && rustfmt lib.rs"),
            format!("cd {project}/src; rustfmt lib.rs"),
            format!("cd {home} && rustfmt fixture.rs"),
            format!("cd {project}/src && rustfmt lib.rs && pwd"),
            format!("cd {project}/src && rustfmt --check lib.rs; rustfmt lib.rs"),
        ] {
            let result = decide_stamped(&space, harness, &command);
            assert_eq!(result.minimum_action, "review", "{harness}: {command}");
            assert_eq!(result.reason_code, "native_rustfmt_mixed_rewrite_review");
            assert_eq!(result.decision, "deny");
        }
    }
}

/// The shell's own output redirect is screened beside the formatter proof, so
/// a printing run that lands outside the working directory keeps its review.
#[test]
fn a_print_redirected_outside_the_project_stays_reviewed() {
    let (space, _cleanup) = space("rustfmt-redirect-floor");
    let project = space.project.display();
    let home = space.home.display();
    write(&space.project.join("src/lib.rs"), "pub fn one() {}\n");
    let lib = format!("{project}/src/lib.rs");
    check_with(
        decide_stamped,
        &space,
        &[format!(
            "rustfmt --edition 2021 --emit stdout {lib} > {project}/formatted.rs"
        )],
        &[
            format!("rustfmt --edition 2021 --emit stdout {lib} > {home}/.zshrc"),
            format!("rustfmt --edition 2021 --emit stdout {lib} >> {home}/.zshrc"),
            format!("rustfmt --edition 2021 --check {lib} > {home}/.zshrc"),
            format!("rustfmt --edition 2021 --emit stdout {lib} > {home}/.ssh/authorized_keys"),
            format!("rustfmt --edition 2021 --emit stdout {lib} > /etc/hosts"),
        ],
    );
}

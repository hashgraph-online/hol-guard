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

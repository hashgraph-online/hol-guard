//! Emit the shared implementation identity; catalog generation lives in
//! `guard-command-catalog-data` so crate-local edits stay off that path.
#[path = "../../build_support/command_identity.rs"]
mod command_identity;
fn main() {
    let target = std::env::var("TARGET").expect("Cargo sets the native build target");
    println!("cargo:rustc-env=HOL_GUARD_RELEASE_TARGET={target}");
    let package = std::path::PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap());
    command_identity::emit(package.parent().unwrap().parent().unwrap());
}

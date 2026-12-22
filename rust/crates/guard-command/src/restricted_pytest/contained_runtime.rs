//! Whether a contained profile would refuse the runtime the session launches.
//!
//! The profiles start only an approved Node, Bun or Python. A runtime outside
//! that list, such as one from a version manager the list does not name, is
//! refused at launch, after the call was already routed, so the user sees a
//! failed command with nothing to approve. The hook asks first.
use super::*;

/// The program a contained profile launches, as the command spells it.
#[derive(Clone, Copy, Debug)]
pub(crate) enum ContainedRuntime<'a> {
    Node(&'a str),
    Bun(&'a str),
    Python(&'a str),
}

/// `true` only when the program is found and the profile would not start it.
/// A program that is not found, or a directory no profile plans from, is left
/// to the checks that already answer for it.
pub(crate) fn contained_runtime_refused(
    runtime: ContainedRuntime<'_>,
    directory: &Path,
    home: Option<&Path>,
    search_path: &str,
) -> bool {
    let Ok(workspace) = validation::resolve_workspace_with_home(directory, home) else {
        return false;
    };
    let (ContainedRuntime::Node(program)
    | ContainedRuntime::Bun(program)
    | ContainedRuntime::Python(program)) = runtime;
    let Ok(executable) = resolve_executable(program, &workspace, search_path) else {
        return false;
    };
    match runtime {
        ContainedRuntime::Node(_) => !approved_node(&executable, &workspace, home),
        ContainedRuntime::Bun(_) => !bun::approved_bun(&executable, home),
        ContainedRuntime::Python(_) => {
            let mut command = vec![program.to_owned()];
            if !program.ends_with("pytest") && !program.ends_with("py.test") {
                command.extend(["-m".to_owned(), "pytest".to_owned()]);
            }
            resolve_pytest_executable(&command, &workspace, &workspace, search_path)
                .and_then(|(launch, executable)| {
                    allowed_executables(
                        &executable,
                        &launch,
                        &command,
                        &workspace,
                        &workspace,
                        search_path,
                    )
                })
                .is_err()
        }
    }
}

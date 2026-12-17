use super::*;

#[test]
fn only_python_multiprocessing_semaphores_are_reachable() {
    let input = Input {
        profile_version: WORKSPACE_CONTAINED_PROFILE.into(),
        workspace: PathBuf::from("/w/proj"),
        cwd: PathBuf::from("/w/proj"),
        private_root: PathBuf::from("/private/tmp/guard-private"),
        ..Input::default()
    };
    let profile = workspace_profile::compose(&input, &[], &[]).unwrap();
    let ipc: Vec<&str> = profile
        .lines()
        .filter(|line| line.contains("ipc-"))
        .collect();
    assert_eq!(ipc, [workspace_profile::PYTHON_SEMAPHORES]);
    assert_eq!(
        workspace_profile::PYTHON_SEMAPHORES,
        "(allow ipc-posix-sem (ipc-posix-name-prefix \"/mp-\"))"
    );
}

use super::*;

#[test]
fn a_socket_in_the_home_folder_is_lent_with_the_workspace_as_its_root() {
    let home = tempfile::tempdir().expect("home");
    let workspace = tempfile::tempdir().expect("workspace");
    let socket = home.path().join(HOME_SOCKETS[0]);
    std::fs::create_dir_all(socket.parent().expect("parent")).expect("dir");
    let _listener = std::os::unix::net::UnixListener::bind(&socket).expect("bind");
    let engine = lend(home.path(), workspace.path()).expect("engine");
    assert_eq!(engine.socket(), socket.canonicalize().expect("resolved"));
    assert!(engine.inside(workspace.path().to_str().expect("utf-8")));
    // A path below the workspace could be swapped for a link before the
    // engine mounts it, so only the workspace itself is mounted unasked.
    let below = workspace.path().join("data");
    assert!(!engine.inside(below.to_str().expect("utf-8")));
    assert!(!engine.inside(home.path().to_str().expect("utf-8")));
}

#[test]
fn a_plain_file_or_a_socket_in_the_workspace_is_not_an_engine() {
    let workspace = tempfile::tempdir().expect("workspace");
    let planted = workspace.path().join("docker.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&planted).expect("bind");
    assert!(!usable(
        &planted.canonicalize().expect("resolved"),
        workspace.path()
    ));

    let elsewhere = tempfile::tempdir().expect("elsewhere");
    let file = elsewhere.path().join("docker.sock");
    std::fs::write(&file, b"").expect("write");
    assert!(!usable(&file, workspace.path()));
}

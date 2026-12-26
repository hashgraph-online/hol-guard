/// Tries again while a writer that is still finishing adds files.
pub(super) fn remove_fixture(guard_home: &std::path::Path) {
    for _ in 0..50 {
        match std::fs::remove_dir_all(guard_home) {
            Err(error) if error.kind() == std::io::ErrorKind::DirectoryNotEmpty => {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            removed => return removed.expect("remove edge generation fixture"),
        }
    }
    panic!("edge generation fixture kept filling up");
}

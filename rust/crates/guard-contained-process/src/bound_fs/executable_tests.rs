use super::*;

fn source(bytes: &[u8]) -> (tempfile::TempDir, PathBuf, File) {
    let folder = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(folder.path()).unwrap();
    let path = root.join("program.exe");
    fs::write(&path, bytes).unwrap();
    let file = File::open(&path).unwrap();
    (folder, root, file)
}

#[test]
fn a_copied_executable_holds_every_byte_of_its_source() {
    let bytes: Vec<u8> = (0..2_500_001u32).map(|value| value as u8).collect();
    let (_folder, root, mut file) = source(&bytes);
    // A handle that was read before is copied from its start all the same.
    file.seek(SeekFrom::Start(100)).unwrap();
    let target = root.join("copy.exe");
    copy_executable(&mut file, bytes.len(), &target).unwrap();
    assert!(fs::read(&target).unwrap() == bytes);
    let again = root.join("again.exe");
    let digest = copy_digested(&mut file, bytes.len(), &again).unwrap();
    assert!(fs::read(&again).unwrap() == bytes);
    assert_eq!(digest, hex::encode(Sha256::digest(&bytes)));
}

#[test]
fn an_executable_over_the_limit_is_not_copied() {
    let (_folder, root, mut file) = source(b"12345");
    let target = root.join("copy.exe");
    let error = copy_executable(&mut file, 4, &target).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(!target.exists());
}

#[test]
fn a_copy_never_replaces_a_file_that_is_already_there() {
    let (_folder, root, mut file) = source(b"new");
    let target = root.join("copy.exe");
    fs::write(&target, b"old").unwrap();
    let error = copy_executable(&mut file, 64, &target).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
    assert_eq!(fs::read(&target).unwrap(), b"old");
}

#[cfg(unix)]
#[test]
fn a_folder_is_not_copied_as_an_executable() {
    let folder = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(folder.path()).unwrap();
    let mut file = File::open(&root).unwrap();
    assert!(copy_executable(&mut file, usize::MAX, &root.join("copy.exe")).is_err());
}

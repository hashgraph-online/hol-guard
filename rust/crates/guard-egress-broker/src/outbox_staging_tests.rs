use std::process::Output;

use super::*;

fn git(dir: &Path, args: &[&str]) -> Output {
    let output = Command::new("git")
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "Example Author")
        .env("GIT_AUTHOR_EMAIL", "author@example.test")
        .env("GIT_COMMITTER_NAME", "Example Author")
        .env("GIT_COMMITTER_EMAIL", "author@example.test")
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn commit(dir: &Path, path: &str, text: &str) -> String {
    let file = dir.join(path);
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(file, text).unwrap();
    git(dir, &["add", "-A"]);
    git(dir, &["commit", "-q", "-m", path]);
    String::from_utf8(git(dir, &["rev-parse", "HEAD"]).stdout)
        .unwrap()
        .trim()
        .to_owned()
}

fn pack(dir: &Path, range: &str) -> Vec<u8> {
    let mut child = Command::new("git")
        .args(["pack-objects", "--stdout", "--revs", "-q"])
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{range}\n").as_bytes())
        .unwrap();
    child.wait_with_output().unwrap().stdout
}

#[test]
fn staging_indexes_a_pack_and_answers_history_questions() {
    let root = tempfile::tempdir().unwrap();
    let work = root.path().join("work");
    std::fs::create_dir_all(&work).unwrap();
    git(&work, &["init", "-q", "-b", "main"]);
    let first = commit(&work, "README.md", "one\n");
    let second = commit(&work, ".github/workflows/ci.yml", "on: push\n");
    let staging = Staging::open(Path::new("git"), &root.path().join("staging")).unwrap();
    // Opening again finds the same repository.
    Staging::open(Path::new("git"), &root.path().join("staging")).unwrap();
    assert!(staging.index(&mut &pack(&work, &second)[..]));
    assert_eq!(staging.is_ancestor(&first, &second), Some(true));
    assert_eq!(staging.is_ancestor(&second, &first), Some(false));
    assert_eq!(staging.is_ancestor(&"9".repeat(40), &second), None);
    assert_eq!(
        staging.changed(&first, &second, &[".github/workflows"]),
        Some(vec![".github/workflows/ci.yml".to_owned()])
    );
    assert_eq!(staging.changed(&first, &second, &["src"]), Some(Vec::new()));
    let objects = staging.new_objects(&[&second], &[&first]).unwrap();
    assert!(objects
        .iter()
        .any(|(_, path)| path == ".github/workflows/ci.yml"));
    assert!(!objects.iter().any(|(_, path)| path == "README.md"));
    let ids: Vec<&str> = objects.iter().map(|(id, _)| id.as_str()).collect();
    let mut blobs = Vec::new();
    staging
        .read_objects(&ids, 1 << 20, |object| {
            if object.kind == "blob" {
                blobs.push(object.body.to_vec());
            }
        })
        .unwrap();
    assert_eq!(blobs, [b"on: push\n".to_vec()]);
    assert!(staging.read_objects(&ids, 4, |_| {}).is_none());
    assert!(staging
        .read_objects(&[&"9".repeat(40)], 1 << 20, |_| {})
        .is_none());
    assert!(staging.new_objects(&[&"9".repeat(40)], &[]).is_none());
    assert!(staging.keep("remote/one", &first));
    assert!(!staging.keep("remote/bad", &"9".repeat(40)));
    assert_eq!(staging.kept(), [first]);
}

/// A pack of exactly the objects named in `ids`, reachable or not.
fn pack_of(dir: &Path, ids: &[String]) -> Vec<u8> {
    let mut child = Command::new("git")
        .args(["pack-objects", "--stdout", "-q"])
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{}\n", ids.join("\n")).as_bytes())
        .unwrap();
    child.wait_with_output().unwrap().stdout
}

#[test]
fn a_pushed_pack_names_every_object_it_carries() {
    let root = tempfile::tempdir().unwrap();
    let work = root.path().join("work");
    std::fs::create_dir_all(&work).unwrap();
    git(&work, &["init", "-q", "-b", "main"]);
    let first = commit(&work, "README.md", "one\n");
    let second = commit(&work, "src/lib.rs", "two\n");
    let stray = work.join("stray.txt");
    std::fs::write(&stray, "an object no pushed tip reaches\n").unwrap();
    let stray = String::from_utf8(git(&work, &["hash-object", "-w", "stray.txt"]).stdout)
        .unwrap()
        .trim()
        .to_owned();
    let staging = Staging::open(Path::new("git"), &root.path().join("staging")).unwrap();
    assert!(staging.index(&mut &pack(&work, &first)[..]));
    // A thin pack on top of what staging holds, plus the stray blob.
    let listed = String::from_utf8(
        git(
            &work,
            &["rev-list", "--objects", &second, &format!("^{first}")],
        )
        .stdout,
    )
    .unwrap();
    let mut ids: Vec<String> = listed
        .lines()
        .map(|line| line.split(' ').next().unwrap().to_owned())
        .collect();
    ids.push(stray.clone());
    let pack = pack_of(&work, &ids);
    let pushed = staging.index_pushed(&pack).unwrap();
    let name = pushed.pack.clone().expect("a new pack");
    // The same pack again writes nothing new, so nothing may drop it.
    assert!(staging.index_pushed(&pack).unwrap().pack.is_none());
    let shipped = pushed.ids;
    let mut expected = ids.clone();
    expected.sort();
    let mut shipped_sorted = shipped.clone();
    shipped_sorted.sort();
    assert_eq!(shipped_sorted, expected);
    assert!(shipped.contains(&stray));
    assert!(!shipped.contains(&first));
    assert!(staging.index_pushed(b"PACK\0\0\0\x02garbage").is_none());
    staging.drop_pack(&name);
    assert!(!staging.has(&stray));
}

#[test]
fn staging_past_its_quota_starts_over() {
    let root = tempfile::tempdir().unwrap();
    let session = root.path().join("session");
    Staging::open(Path::new("git"), &session.join("remote")).unwrap();
    assert!(reserve(&session, 1024));
    assert!(session.join("remote").join("HEAD").is_file());
    std::fs::write(session.join("remote").join("filler"), vec![0u8; 4096]).unwrap();
    assert!(!reserve(&session, MAX_STAGED + 1));
    assert!(session.join("remote").join("HEAD").is_file());
    assert!(reserve(&session, MAX_STAGED - 1024));
    assert!(!session.exists());
    assert!(reserve(&root.path().join("absent"), 1));
}

#[test]
fn a_broken_pack_is_not_indexed() {
    let root = tempfile::tempdir().unwrap();
    let staging = Staging::open(Path::new("git"), &root.path().join("staging")).unwrap();
    assert!(!staging.index(&mut &b"PACK\0\0\0\x02garbage"[..]));
}

#[cfg(unix)]
#[test]
fn the_staging_directory_is_private() {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("staging");
    Staging::open(Path::new("git"), &dir).unwrap();
    let mode = std::fs::metadata(&dir).unwrap().permissions().mode();
    assert_eq!(mode & 0o077, 0);
}

/// The runtime hands the outbox the first system git it trusts, which on
/// macOS is the Apple git at `/usr/bin/git` (2.39 on current releases). That
/// git refuses a `--not` line on `rev-list --stdin`, which made every
/// routine push read as unknown there.
#[test]
fn new_objects_works_with_the_system_git() {
    let system = Path::new("/usr/bin/git");
    if !system.is_file() {
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let work = root.path().join("work");
    std::fs::create_dir_all(&work).unwrap();
    git(&work, &["init", "-q", "-b", "main"]);
    let first = commit(&work, "README.md", "one\n");
    let second = commit(&work, "CHANGE.md", "two\n");
    let staging = Staging::open(system, &root.path().join("staging")).unwrap();
    assert!(staging.index(&mut &pack(&work, &second)[..]));
    let objects = staging.new_objects(&[&second], &[&first]).unwrap();
    assert!(objects.iter().any(|(_, path)| path == "CHANGE.md"));
    assert!(!objects.iter().any(|(_, path)| path == "README.md"));
}

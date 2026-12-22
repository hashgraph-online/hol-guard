use std::fs;
use std::os::unix::fs::{symlink, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::Barrier;

use super::{needs, ready, ready_name, refill_seeds, root, MAX_AGE, RETRY_AFTER};
use crate::contained_cache_seed::{could_install, seed_from, CACHE_DIRECTORY};

const SEEDS: &[(&str, &str)] = &[("pip", "pip-cache")];

/// A home and a Guard home on the session's volume, in the build tree, with
/// one host cache.
struct Fixture {
    home: PathBuf,
    guard_home: PathBuf,
    sessions: Vec<PathBuf>,
    name: &'static str,
}

impl Fixture {
    fn new(name: &'static str) -> Self {
        let base = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/guard-cache-spare-tests")
            .join(format!("{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("home/pip-cache/index")).unwrap();
        fs::create_dir_all(base.join("guard")).unwrap();
        fs::write(base.join("home/pip-cache/index/entry"), "host").unwrap();
        let base = base.canonicalize().unwrap();
        Self {
            home: base.join("home"),
            guard_home: base.join("guard"),
            sessions: Vec::new(),
            name,
        }
    }

    fn host(&self) -> PathBuf {
        self.home.join("pip-cache")
    }

    fn spares(&self) -> PathBuf {
        root(&self.guard_home)
    }

    fn refill(&self) {
        refill_seeds(&self.guard_home, &self.home, SEEDS, 0);
    }

    fn session(&mut self) -> PathBuf {
        let id = format!(
            "spare-{}-{}-{}",
            self.name,
            self.sessions.len(),
            std::process::id()
        );
        let session = crate::contained_session_tmp::create("claude-code", &id).unwrap();
        self.sessions.push(session.clone());
        session
    }

    /// A run that installs nothing, so only a spare can seed it.
    fn run(&self, session: &Path) -> Vec<&'static str> {
        self.run_command(session, "python3 build.py")
    }

    fn run_command(&self, session: &Path, command: &str) -> Vec<&'static str> {
        let take = could_install(&["/bin/sh".into(), "-c".into(), command.into()]);
        seed_from(session, &self.home, &self.guard_home, SEEDS, (take, &[]))
    }

    fn entries(&self, part: &str) -> Vec<PathBuf> {
        fs::read_dir(self.spares())
            .unwrap()
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| path.to_string_lossy().contains(part))
            .collect()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        for session in &self.sessions {
            let _ = fs::remove_dir_all(session);
        }
        if let Some(base) = self.home.parent() {
            let _ = fs::remove_dir_all(base);
        }
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[test]
fn a_spare_is_taken_by_one_session_and_never_returns() {
    let mut fixture = Fixture::new("once");
    fixture.refill();
    assert_eq!(fixture.entries(".ready-").len(), 1);
    let first = fixture.session();
    assert_eq!(fixture.run(&first), ["pip"]);
    let entry = first.join(CACHE_DIRECTORY).join("pip/index/entry");
    assert_eq!(fs::read_to_string(&entry).unwrap(), "host");
    assert!(fixture.entries(".ready-").is_empty());
    // What the box writes stays in that session.
    fs::write(&entry, "changed in the box").unwrap();
    assert_eq!(
        fs::read_to_string(fixture.host().join("index/entry")).unwrap(),
        "host"
    );
    let second = fixture.session();
    assert!(fixture.run(&second).is_empty(), "no spare is left");
    fixture.refill();
    assert_eq!(fixture.run(&second), ["pip"]);
    let entry = second.join(CACHE_DIRECTORY).join("pip/index/entry");
    assert_eq!(fs::read_to_string(entry).unwrap(), "host");
}

#[test]
fn two_sessions_racing_for_one_spare_get_it_once() {
    let mut fixture = Fixture::new("race");
    fixture.refill();
    let sessions = [fixture.session(), fixture.session()];
    let barrier = Barrier::new(sessions.len());
    let taken: usize = std::thread::scope(|scope| {
        let runs: Vec<_> = sessions
            .iter()
            .map(|session| {
                let (fixture, barrier) = (&fixture, &barrier);
                scope.spawn(move || {
                    barrier.wait();
                    fixture.run(session).len()
                })
            })
            .collect();
        runs.into_iter().map(|run| run.join().unwrap()).sum()
    });
    assert_eq!(taken, 1);
}

#[test]
fn a_half_made_or_poisoned_spare_is_never_taken_and_is_thrown_away() {
    let mut fixture = Fixture::new("poisoned");
    let spares = fixture.spares();
    let host = fixture.host();
    fs::create_dir_all(spares.join("pip.building-1/index")).unwrap();
    let elsewhere = fixture.home.join("elsewhere");
    fs::create_dir_all(&elsewhere).unwrap();
    fs::write(elsewhere.join("planted"), "planted").unwrap();
    // A link, a file and a directory that are not what their names say.
    let target = fs::metadata(&elsewhere).unwrap().ino();
    symlink(
        &elsewhere,
        spares.join(ready_name("pip", now(), target, &host)),
    )
    .unwrap();
    fs::write(spares.join(ready_name("pip", now(), 1, &host)), "").unwrap();
    fs::create_dir(spares.join(ready_name("pip", now(), 2, &host))).unwrap();
    // A true clone of another host cache, and one that is too old.
    let other = spares.join("other");
    fs::create_dir(&other).unwrap();
    let inode = fs::metadata(&other).unwrap().ino();
    fs::rename(
        &other,
        spares.join(ready_name("pip", now(), inode, &elsewhere)),
    )
    .unwrap();
    let old = spares.join("old");
    fs::create_dir(&old).unwrap();
    let inode = fs::metadata(&old).unwrap().ino();
    let made = now() - MAX_AGE.as_secs() - 60;
    fs::rename(&old, spares.join(ready_name("pip", made, inode, &host))).unwrap();

    assert!(ready(&spares, "pip", &host).is_none());
    let session = fixture.session();
    assert!(fixture.run(&session).is_empty());
    assert!(!session.join(CACHE_DIRECTORY).join("pip").exists());

    fixture.refill();
    assert!(fixture.entries(".building-").is_empty());
    assert_eq!(fixture.entries(".ready-").len(), 1);
    // Removing the link never removed what it pointed at.
    assert!(elsewhere.join("planted").exists());
    assert_eq!(fixture.run(&session), ["pip"]);
}

#[test]
fn a_fresh_spare_is_kept_and_an_old_one_is_replaced() {
    let fixture = Fixture::new("refresh");
    fixture.refill();
    let first = fixture.entries(".ready-");
    fixture.refill();
    assert_eq!(fixture.entries(".ready-"), first);
    let age = ready(&fixture.spares(), "pip", &fixture.host())
        .unwrap()
        .age;
    assert!(age.as_secs() < 60);
    let inode = fs::metadata(&first[0]).unwrap().ino();
    let made = now() - 2 * 24 * 60 * 60;
    let aged = ready_name("pip", made, inode, &fixture.host());
    fs::rename(&first[0], fixture.spares().join(&aged)).unwrap();
    fixture.refill();
    let now_ready = fixture.entries(".ready-");
    assert_eq!(now_ready.len(), 1);
    assert!(!now_ready[0].ends_with(&aged));
}

#[test]
fn a_refill_waits_its_turn_keeps_the_free_floor_and_stays_uninstalled() {
    let fixture = Fixture::new("limits");
    refill_seeds(&fixture.guard_home, &fixture.home, SEEDS, u64::MAX);
    assert!(fixture.entries(".ready-").is_empty());
    assert!(!needs(&fixture.guard_home, &fixture.home, SEEDS), "waits");
    // The short mark expires.
    let past = std::time::SystemTime::now() - RETRY_AFTER - std::time::Duration::from_secs(60);
    fs::File::options()
        .write(true)
        .open(fixture.spares().join("pip.wait"))
        .unwrap()
        .set_modified(past)
        .unwrap();
    assert!(needs(&fixture.guard_home, &fixture.home, SEEDS));
    let lock = fs::File::create(fixture.spares().join("pip.lock")).unwrap();
    lock.lock().unwrap();
    fixture.refill();
    assert!(fixture.entries(".ready-").is_empty());
    lock.unlock().unwrap();
    fixture.refill();
    assert_eq!(fixture.entries(".ready-").len(), 1);
    fs::remove_dir_all(&fixture.guard_home).unwrap();
    fixture.refill();
    assert!(!fixture.guard_home.exists());
}

#[test]
fn a_plain_tool_leaves_the_spare_for_a_later_install() {
    let mut fixture = Fixture::new("plain");
    fixture.refill();
    let session = fixture.session();
    assert!(fixture.run_command(&session, "git status && ls").is_empty());
    assert_eq!(fixture.entries(".ready-").len(), 1);
    assert!(!needs(&fixture.guard_home, &fixture.home, SEEDS));
    assert_eq!(fixture.run_command(&session, "bash setup.sh"), ["pip"]);
}

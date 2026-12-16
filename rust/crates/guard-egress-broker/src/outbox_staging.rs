//! The staging repository (GSB-T090, T091).
//!
//! One bare repository per pinned remote, owned by the broker and never
//! visible in a box. It holds what the remote already has, fetched by the
//! broker over its own lent route, and each pack a box pushes. The outbox
//! reads ref updates and objects here, so a decision rests on real objects
//! rather than on anything the box says about them.
//!
//! Every git process here runs with no system or user configuration, no
//! hooks, no network protocol and no replacement objects.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// The id of the empty tree, the base a first push compares against.
pub(crate) const EMPTY_TREE: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
/// The most bytes one pack may hold, fetched or pushed.
pub(crate) const MAX_PACK: u64 = 1024 * 1024 * 1024;
/// The most objects a push may add before the outbox stops reading it.
pub(crate) const MAX_OBJECTS: usize = 200_000;
/// The most refs the staging repository keeps as fetch bases.
const MAX_KEPT: usize = 64;
/// The most bytes one session's staging repositories hold together.
pub(crate) const MAX_STAGED: u64 = 4 * 1024 * 1024 * 1024;
/// The most files the quota walk counts before it calls staging full.
const MAX_STAGED_FILES: usize = 100_000;

/// The git program and the bare repository it works on.
pub(crate) struct Staging {
    program: PathBuf,
    dir: PathBuf,
}

/// What a pushed pack left in staging.
#[derive(Debug)]
pub(crate) struct Pushed {
    /// Every object the pack carries.
    pub ids: Vec<String>,
    /// The pack's name, when indexing it wrote a new pack; `None` when
    /// staging held the same pack already.
    pub pack: Option<String>,
}

/// Make room under `root`, one session's staging, for `need` more bytes.
/// Staging is a cache of what the remotes hold and what pushes carried,
/// rebuilt on demand, so a session past its quota starts it over empty.
/// The caller holds the outbox's work lock: nothing else is using it.
/// `false` when `need` alone passes the quota or the room cannot be made.
pub(crate) fn reserve(root: &Path, need: u64) -> bool {
    if need > MAX_STAGED {
        return false;
    }
    if used(root).is_some_and(|used| used.saturating_add(need) <= MAX_STAGED) {
        return true;
    }
    match std::fs::remove_dir_all(root) {
        Ok(()) => true,
        Err(error) => error.kind() == io::ErrorKind::NotFound,
    }
}

/// The bytes of every file under `root`; `None` when the walk cannot finish.
fn used(root: &Path) -> Option<u64> {
    let mut total = 0u64;
    let mut files = 0usize;
    let mut stack = vec![root.to_owned()];
    while let Some(dir) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => return None,
        };
        for entry in entries {
            let entry = entry.ok()?;
            let meta = entry.path().symlink_metadata().ok()?;
            files += 1;
            if files > MAX_STAGED_FILES {
                return None;
            }
            if meta.is_dir() {
                stack.push(entry.path());
            } else {
                total = total.saturating_add(meta.len());
            }
        }
    }
    Some(total)
}

/// One object read back from staging.
pub(crate) struct Object<'a> {
    pub kind: &'a str,
    pub body: &'a [u8],
}

impl Staging {
    /// Open the staging repository at `dir`, creating it when absent.
    pub fn open(program: &Path, dir: &Path) -> io::Result<Self> {
        let staging = Staging {
            program: program.to_owned(),
            dir: dir.to_owned(),
        };
        if !dir.join("HEAD").is_file() {
            create_private(dir)?;
            let status = staging
                .base()
                .args(["init", "--quiet", "--bare"])
                .arg(dir)
                .status()?;
            if !status.success() {
                return Err(io::Error::other("staging repository init failed"));
            }
        }
        Ok(staging)
    }

    fn base(&self) -> Command {
        let mut command = Command::new(&self.program);
        command
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", &self.dir)
            .env("LC_ALL", "C")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_ATTR_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_LITERAL_PATHSPECS", "1")
            .env("GIT_NO_REPLACE_OBJECTS", "1")
            .args([
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "protocol.allow=never",
                "-c",
                "core.fsmonitor=false",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        command
    }

    fn git(&self) -> Command {
        let mut command = self.base();
        command.arg("--git-dir").arg(&self.dir);
        command
    }

    fn output(&self, args: &[&str]) -> Option<Vec<u8>> {
        let output = self.git().args(args).stdout(Stdio::piped()).output().ok()?;
        output.status.success().then_some(output.stdout)
    }

    /// Whether the object is here.
    pub fn has(&self, id: &str) -> bool {
        self.git()
            .args(["cat-file", "-e", id])
            .status()
            .is_ok_and(|s| s.success())
    }

    /// Index one pack read from `pack`. A thin pack is completed from
    /// objects already here; a base that is missing fails the index.
    pub fn index(&self, pack: &mut impl Read) -> bool {
        self.index_pack(pack).is_some()
    }

    /// Index a pushed pack and name every object it carries, reachable from
    /// the pushed tips or not: the remote stores them all. A base that
    /// `--fix-thin` appended from staging is not among them, since it starts
    /// where the pushed pack's trailer stood. `None` when the pack cannot be
    /// indexed or listed, or carries too many objects.
    pub fn index_pushed(&self, pack: &[u8]) -> Option<Pushed> {
        let before = self.packs();
        let name = self.index_pack(&mut &pack[..])?;
        let fresh = !before.contains(&name);
        let pushed = self.list_pushed(pack, &name);
        if pushed.is_none() && fresh {
            self.drop_pack(&name);
        }
        Some(Pushed {
            ids: pushed?,
            pack: fresh.then_some(name),
        })
    }

    fn list_pushed(&self, pack: &[u8], name: &str) -> Option<Vec<String>> {
        let trailer = (name.len() / 2) as u64;
        let end = (pack.len() as u64).checked_sub(trailer)?;
        let index = std::fs::File::open(
            self.dir
                .join("objects")
                .join("pack")
                .join(format!("pack-{name}.idx")),
        )
        .ok()?;
        let output = self
            .git()
            .arg("show-index")
            .stdin(index)
            .stdout(Stdio::piped())
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let mut ids = Vec::new();
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            let mut fields = line.split(' ');
            let (Some(offset), Some(id)) = (fields.next(), fields.next()) else {
                return None;
            };
            let offset = offset.parse::<u64>().ok()?;
            if !crate::outbox_wire::is_id(id) || ids.len() >= MAX_OBJECTS {
                return None;
            }
            if offset < end {
                ids.push(id.to_owned());
            }
        }
        Some(ids)
    }

    /// The names of the packs staging holds.
    fn packs(&self) -> Vec<String> {
        let Ok(entries) = std::fs::read_dir(self.dir.join("objects").join("pack")) else {
            return Vec::new();
        };
        entries
            .filter_map(|entry| {
                let name = entry.ok()?.file_name().into_string().ok()?;
                let id = name.strip_prefix("pack-")?.strip_suffix(".pack")?;
                Some(id.to_owned())
            })
            .collect()
    }

    /// Remove a pack a refused push left, which nothing in staging names.
    pub fn drop_pack(&self, name: &str) {
        if !crate::outbox_wire::is_id(name) {
            return;
        }
        let pack = self.dir.join("objects").join("pack");
        for suffix in ["pack", "idx", "rev", "keep", "promisor", "mtimes"] {
            let _ = std::fs::remove_file(pack.join(format!("pack-{name}.{suffix}")));
        }
    }

    /// Index one pack and return the name git gave it.
    fn index_pack(&self, pack: &mut impl Read) -> Option<String> {
        let max = format!("--max-input-size={MAX_PACK}");
        let mut child = self
            .git()
            .args(["index-pack", "--stdin", "--fix-thin", &max])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .ok()?;
        let copied = child
            .stdin
            .take()
            .map(|mut stdin| io::copy(&mut pack.take(MAX_PACK + 1), &mut stdin).is_ok());
        let output = child.wait_with_output().ok()?;
        if copied != Some(true) || !output.status.success() {
            return None;
        }
        let text = String::from_utf8(output.stdout).ok()?;
        let (_, name) = text.trim_end().split_once('\t')?;
        crate::outbox_wire::is_id(name).then(|| name.to_owned())
    }

    /// Keep `id` as a fetch base under `name`.
    pub fn keep(&self, name: &str, id: &str) -> bool {
        let reference = format!("refs/outbox/{name}");
        self.git()
            .args(["update-ref", &reference, id])
            .status()
            .is_ok_and(|s| s.success())
    }

    /// The ids kept as fetch bases, for an upload-pack `have` list.
    pub fn kept(&self) -> Vec<String> {
        let Some(output) = self.output(&["for-each-ref", "--format=%(objectname)", "refs/outbox/"])
        else {
            return Vec::new();
        };
        String::from_utf8_lossy(&output)
            .lines()
            .filter(|id| crate::outbox_wire::is_id(id))
            .take(MAX_KEPT)
            .map(str::to_owned)
            .collect()
    }

    /// Whether `old` is an ancestor of `new`; `None` when the history to
    /// decide it is not all here.
    pub fn is_ancestor(&self, old: &str, new: &str) -> Option<bool> {
        let status = self
            .git()
            .args(["merge-base", "--is-ancestor", old, new])
            .status()
            .ok()?;
        match status.code() {
            Some(0) => Some(true),
            Some(1) => Some(false),
            _ => None,
        }
    }

    /// The paths under `paths` that differ between `base` and `new`.
    pub fn changed(&self, base: &str, new: &str, paths: &[&str]) -> Option<Vec<String>> {
        let mut args = vec![
            "diff-tree",
            "-r",
            "--no-renames",
            "--name-only",
            "-z",
            base,
            new,
            "--",
        ];
        args.extend_from_slice(paths);
        let output = self.output(&args)?;
        Some(
            output
                .split(|b| *b == 0)
                .filter(|name| !name.is_empty())
                .map(|name| String::from_utf8_lossy(name).into_owned())
                .collect(),
        )
    }

    /// The objects reachable from `news` and from none of `nots`, each with
    /// the path git found it at. `None` when the walk needs an object that
    /// is not here or the push adds too many.
    pub fn new_objects(&self, news: &[&str], nots: &[&str]) -> Option<Vec<(String, String)>> {
        let mut child = self
            .git()
            .args(["rev-list", "--objects", "--stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .ok()?;
        let mut input = String::new();
        for id in news {
            input.push_str(id);
            input.push('\n');
        }
        // `^id` rather than a `--not` line: git before 2.42 refuses pseudo
        // options on `rev-list --stdin` ("options not supported in --stdin
        // mode"), and macOS ships such a git at /usr/bin/git.
        for id in nots {
            input.push('^');
            input.push_str(id);
            input.push('\n');
        }
        let mut stdin = child.stdin.take()?;
        let stdout = child.stdout.take()?;
        let objects = std::thread::scope(|scope| {
            let writer = scope.spawn(move || stdin.write_all(input.as_bytes()));
            let mut objects = Vec::new();
            let mut complete = true;
            for line in BufReader::new(stdout).split(b'\n') {
                let Ok(line) = line else {
                    complete = false;
                    break;
                };
                let line = String::from_utf8_lossy(&line).into_owned();
                let (id, path) = line.split_once(' ').unwrap_or((line.as_str(), ""));
                if !crate::outbox_wire::is_id(id) || objects.len() >= MAX_OBJECTS {
                    complete = false;
                    break;
                }
                objects.push((id.to_owned(), path.to_owned()));
            }
            let written = writer.join().is_ok_and(|w| w.is_ok());
            (complete && written).then_some(objects)
        });
        let status = child.wait().ok()?;
        if !status.success() {
            return None;
        }
        objects
    }

    /// Read each object in `ids` and hand it to `visit`, stopping with
    /// `None` once `budget` bytes have been read or an object is missing.
    pub fn read_objects(
        &self,
        ids: &[&str],
        budget: u64,
        mut visit: impl FnMut(Object<'_>),
    ) -> Option<()> {
        let mut child = self
            .git()
            .args(["cat-file", "--batch"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .ok()?;
        let mut input = String::with_capacity(ids.len() * 41);
        for id in ids {
            input.push_str(id);
            input.push('\n');
        }
        let mut stdin = child.stdin.take()?;
        let stdout = child.stdout.take()?;
        let read = std::thread::scope(|scope| {
            let writer = scope.spawn(move || stdin.write_all(input.as_bytes()));
            let mut reader = BufReader::new(stdout);
            let mut spent = 0u64;
            let mut read = Some(());
            for _ in ids {
                let mut header = String::new();
                if reader.read_line(&mut header).is_err() {
                    read = None;
                    break;
                }
                let mut fields = header.trim_end().split(' ');
                let (Some(_), Some(kind), Some(size)) =
                    (fields.next(), fields.next(), fields.next())
                else {
                    read = None;
                    break;
                };
                let Ok(size) = size.parse::<u64>() else {
                    read = None;
                    break;
                };
                spent += size;
                if spent > budget {
                    read = None;
                    break;
                }
                let mut body = vec![0u8; size as usize + 1];
                if reader.read_exact(&mut body).is_err() {
                    read = None;
                    break;
                }
                body.pop();
                visit(Object { kind, body: &body });
            }
            drop(reader);
            let _ = writer.join();
            read
        });
        let _ = child.kill();
        let _ = child.wait();
        read
    }
}

#[cfg(unix)]
fn create_private(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
}

#[cfg(not(unix))]
fn create_private(dir: &Path) -> io::Result<()> {
    std::fs::create_dir_all(dir)
}

#[cfg(test)]
#[path = "outbox_staging_tests.rs"]
mod tests;

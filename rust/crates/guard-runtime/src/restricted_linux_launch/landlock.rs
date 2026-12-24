//! Strict ABI-3 Landlock grants anchored to verified no-follow descriptors.
use super::device_tree::SHARED_MEMORY;
use super::plan::{Plan, Result};
use ::landlock::{
    Access, AccessFs, BitFlags, CompatLevel, Compatible, PathBeneath, Ruleset, RulesetAttr,
    RulesetCreated, RulesetCreatedAttr, RulesetStatus, ABI,
};
use nix::fcntl::{open, OFlag};
use nix::sys::stat::Mode;
use std::fs::File;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

const EXECUTE: u64 = 1;
const WRITE_FILE: u64 = 1 << 1;
const READ_FILE: u64 = 1 << 2;
const READ_DIR: u64 = 1 << 3;
const HANDLED: u64 = (1 << 15) - 1;
const WRITE_DIRECTORY: u64 = HANDLED & !(EXECUTE | READ_FILE | READ_DIR | (1 << 6) | (1 << 11));

struct Boundary {
    ruleset: Option<RulesetCreated>,
}
impl Boundary {
    fn grant(
        &mut self,
        path: &Path,
        access: u64,
        directory: Option<bool>,
        identity: Option<(u64, u64)>,
        device: bool,
        verified: bool,
    ) -> Result<()> {
        if !path.is_absolute() {
            return Err("Linux access plans require absolute paths.");
        }
        let descriptor = open(
            path,
            OFlag::O_PATH | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW,
            Mode::empty(),
        )
        .map_err(|_| "Could not resolve the Linux access boundary.")?;
        let file = File::from(descriptor);
        let m = file
            .metadata()
            .map_err(|_| "Could not resolve the Linux access boundary.")?;
        let evidence = super::admission::Evidence {
            mode: m.mode(),
            device: m.dev(),
            inode: m.ino(),
            links: m.nlink(),
            major: libc::major(m.rdev()),
            minor: libc::minor(m.rdev()),
        };
        let access = super::admission::rights(
            path, access, directory, identity, device, &evidence, verified,
        )?;
        let flags = BitFlags::<AccessFs>::from_bits(access)
            .map_err(|_| "Could not install the Linux access boundary.")?;
        let ruleset = self
            .ruleset
            .take()
            .ok_or("Could not install the Linux access boundary.")?
            .add_rule(PathBeneath::new(&file, flags))
            .map_err(|_| "Could not install the Linux access boundary.")?;
        self.ruleset = Some(ruleset);
        Ok(())
    }
}

/// Whether `shared_memory` is still the directory the launcher mounted for this
/// run, where POSIX semaphores and shared memory live. A launch that mounted
/// none, or sees another directory there, grants nothing.
fn is_run_shared_memory(shared_memory: &Path, mounted: Option<(u64, u64)>) -> bool {
    std::fs::symlink_metadata(shared_memory)
        .is_ok_and(|shared| shared.is_dir() && mounted == Some((shared.dev(), shared.ino())))
}

/// The memory map of one process, spelled without the `self` link.
fn own_maps(process: u32) -> PathBuf {
    PathBuf::from(format!("/proc/{process}/maps"))
}

pub(super) fn enforce(plan: &Plan) -> Result<()> {
    if !matches!(std::env::consts::ARCH, "x86_64" | "aarch64") {
        return Err("Unsupported Linux syscall architecture; execution was not started.");
    }
    // HardRequirement rejects kernels below ABI 3 instead of dropping rights.
    let ruleset = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::from_all(ABI::V3))
        .map_err(|_| "Landlock ABI 3 or later is required; execution was not started.")?
        .create()
        .map_err(|_| "Could not create the Linux access boundary.")?;
    let mut boundary = Boundary {
        ruleset: Some(ruleset),
    };
    for path in &plan.read_roots {
        boundary.grant(path, READ_FILE | READ_DIR, Some(true), None, false, false)?;
    }
    // The plan holds one identity for each read file and none for another path,
    // so the identities name every grant without a lookup for each file.
    if plan.read_identities.len() != plan.read_files.len() {
        return Err("Linux read target changed after discovery.");
    }
    for (path, identity) in &plan.read_identities {
        // Only a file the launch hashed against its package record may have other names.
        let verified = plan.linked_files.contains(path);
        boundary.grant(
            path,
            READ_FILE,
            Some(false),
            Some(*identity),
            false,
            verified,
        )?;
    }
    for path in &plan.list_roots {
        boundary.grant(path, READ_DIR, Some(true), None, false, false)?;
    }
    for path in &plan.write_roots {
        boundary.grant(
            path,
            WRITE_DIRECTORY | READ_FILE | READ_DIR,
            Some(true),
            None,
            false,
            false,
        )?;
    }
    for path in &plan.executables {
        boundary.grant(path, EXECUTE | READ_FILE, Some(false), None, false, false)?;
    }
    for path in &plan.device_files {
        boundary.grant(
            path,
            READ_FILE
                | if path == Path::new("/dev/null") {
                    WRITE_FILE
                } else {
                    0
                },
            Some(false),
            None,
            true,
            false,
        )?;
    }
    if is_run_shared_memory(Path::new(SHARED_MEMORY), plan.shared_memory) {
        boundary.grant(
            Path::new(SHARED_MEMORY),
            WRITE_DIRECTORY | READ_FILE | READ_DIR,
            Some(true),
            None,
            false,
            false,
        )?;
    }
    // A program on JavaScriptCore stops at once when it cannot read where its
    // own stack is. The command replaces this process and keeps its number, so
    // this is the command's own list of mapped files and that of no other process.
    boundary.grant(
        &own_maps(std::process::id()),
        READ_FILE,
        Some(false),
        None,
        false,
        false,
    )?;
    let status = boundary
        .ruleset
        .take()
        .ok_or("Could not enforce the Linux access boundary.")?
        .restrict_self()
        .map_err(|_| "Could not enforce the Linux access boundary.")?;
    if status.ruleset != RulesetStatus::FullyEnforced || !status.no_new_privs {
        return Err("Could not enforce the Linux access boundary.");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{enforce, is_run_shared_memory, own_maps, Plan};
    use ::landlock::{AccessFs, LandlockStatus, Ruleset, RulesetAttr, ABI};
    use std::fs::File;
    use std::os::unix::fs::MetadataExt;
    use std::path::PathBuf;

    #[test]
    fn only_the_shared_memory_this_launch_mounted_is_granted() {
        let root = tempfile::tempdir().expect("temp root");
        let shared = root.path().join("shm");
        std::fs::create_dir(&shared).expect("shm directory");
        let metadata = std::fs::symlink_metadata(&shared).expect("metadata");
        let mounted = Some((metadata.dev(), metadata.ino()));
        assert!(is_run_shared_memory(&shared, mounted));
        assert!(!is_run_shared_memory(&shared, None), "nothing mounted");
        assert!(
            !is_run_shared_memory(root.path(), mounted),
            "another directory"
        );
        let link = root.path().join("link");
        std::os::unix::fs::symlink(&shared, &link).expect("link");
        assert!(!is_run_shared_memory(&link, mounted), "a symlink");
    }

    /// What the kernel says of its Landlock, asked apart from `enforce`. `None`
    /// when Landlock is there and a plain ruleset still could not be applied.
    fn kernel_landlock() -> Option<LandlockStatus> {
        std::thread::spawn(|| {
            let ruleset = Ruleset::default().handle_access(AccessFs::Execute).ok()?;
            Some(ruleset.create().ok()?.restrict_self().ok()?.landlock)
        })
        .join()
        .expect("asked thread")
    }

    /// Only a kernel without ABI 3 excuses a boundary test, and not where the
    /// machine must have a box.
    fn excused(kernel: Option<LandlockStatus>, box_required: bool) -> bool {
        let lacks_abi_3 = match kernel {
            Some(LandlockStatus::Available { effective_abi, .. }) => effective_abi < ABI::V3,
            Some(LandlockStatus::NotEnabled | LandlockStatus::NotImplemented) => true,
            None => false,
        };
        lacks_abi_3 && !box_required
    }

    #[test]
    fn only_a_kernel_without_abi_3_excuses_a_boundary_test() {
        let with = |effective_abi| {
            Some(LandlockStatus::Available {
                effective_abi,
                kernel_abi: None,
            })
        };
        for (kernel, lacks_abi_3) in [
            (Some(LandlockStatus::NotImplemented), true),
            (Some(LandlockStatus::NotEnabled), true),
            (with(ABI::V1), true),
            (with(ABI::V2), true),
            (with(ABI::V3), false),
            (with(ABI::V4), false),
            (None, false),
        ] {
            assert_eq!(excused(kernel, false), lacks_abi_3, "{kernel:?}");
            assert!(!excused(kernel, true), "{kernel:?} where a box is required");
        }
    }

    /// The boundary holds one thread, so a thread of this test can stand in for
    /// the command: it is refused exactly what a boxed command is refused.
    #[test]
    fn a_command_reads_its_own_memory_map_and_no_other_process_file() {
        if excused(
            kernel_landlock(),
            std::env::var_os("GUARD_REQUIRE_BOX").is_some(),
        ) {
            eprintln!("skipped: this kernel has no Landlock ABI 3");
            return;
        }
        let mut other = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .expect("another process");
        let own = std::process::id();
        // Every other file of this process that it can open without a box, and
        // every file of the other process, so a new kernel entry is covered too.
        let readable = |process: u32| -> Vec<PathBuf> {
            std::fs::read_dir(format!("/proc/{process}"))
                .expect("process folder")
                .map(|entry| entry.expect("process file").path())
                .filter(|path| path.is_file() && File::open(path).is_ok())
                .collect()
        };
        let mut refused = readable(own);
        refused.retain(|path| *path != own_maps(own));
        refused.extend(readable(other.id()));
        refused.push("/proc/mounts".into());
        for name in ["environ", "mem", "cmdline", "smaps", "mountinfo"] {
            let path = PathBuf::from(format!("/proc/{own}/{name}"));
            assert!(refused.contains(&path), "readable without a box: {path:?}");
        }
        for name in ["maps", "environ", "mem", "cmdline"] {
            let path = PathBuf::from(format!("/proc/{}/{name}", other.id()));
            assert!(refused.contains(&path), "readable without a box: {path:?}");
        }
        let plan = Plan {
            command: vec![],
            read_roots: vec![],
            read_files: vec![],
            list_roots: vec![],
            write_roots: vec![],
            executables: vec![],
            device_files: vec![],
            read_identities: Default::default(),
            write_identities: Default::default(),
            mapping_records: serde_json::json!([]),
            linked_files: Default::default(),
            shared_memory: None,
        };
        let seen = std::thread::spawn(move || {
            enforce(&plan).expect("boundary");
            let opened = |path: &std::path::Path| {
                File::open(path)
                    .map(|_| ())
                    .map_err(|error| error.raw_os_error())
            };
            let own_answers = [own_maps(own), "/proc/self/maps".into()].map(|path| opened(&path));
            let answers: Vec<_> = refused
                .iter()
                .map(|path| (path.clone(), opened(path)))
                .collect();
            let listed = std::fs::read_dir("/proc").is_ok();
            (own_answers, answers, listed)
        })
        .join();
        other.kill().expect("stop");
        other.wait().expect("stopped");
        let (own_answers, answers, listed) = seen.expect("boxed thread");
        assert_eq!(own_answers, [Ok(()), Ok(())]);
        for (path, answer) in answers {
            assert_eq!(answer, Err(Some(libc::EACCES)), "{path:?}");
        }
        assert!(!listed, "the process list stays closed");
    }
}

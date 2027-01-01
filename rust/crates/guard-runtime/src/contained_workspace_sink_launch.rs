//! One contained run: the sandboxed process, the Git bootstrap outside it,
//! and the private scratch both use.

use std::io::Write;
use std::os::unix::fs::DirBuilderExt;

#[cfg(target_os = "linux")]
use super::overlay::OverlayRoot;
use super::plan_check::Plan;
use super::*;
use guard_command::contained_stage_clock::{self as clock, Stage};
#[cfg(any(not(target_os = "linux"), test))]
#[path = "contained_workspace_sink_before.rs"]
mod before;
#[cfg(not(target_os = "linux"))]
#[path = "contained_workspace_sink_box_marks.rs"]
mod box_marks;
#[cfg(not(target_os = "linux"))]
use super::{git_watch::Watch, journal::Kept};
#[cfg(target_os = "macos")]
pub(crate) use box_marks::{close_for_launcher, open_for_launcher};
#[path = "contained_workspace_sink_environment.rs"]
mod environment_setup;
pub(super) use environment_setup::{restricted_environment, session_environment};

/// Everything one contained run needs besides its argv.
pub(super) struct Launch<'a> {
    /// Rebind a widened plan after preparing each backend, including a
    /// command that follows an earlier prefix in the same workspace.
    pub(super) recheck_grant: &'a dyn Fn() -> Outcome<()>,
    pub(super) plan: &'a Plan,
    pub(super) workspace: &'a Path,
    pub(super) workspace_text: &'a str,
    /// Read by the Seatbelt profile, and on Linux only to keep a derived root
    /// from being the home or above it: no part of the home is mounted there.
    pub(super) home: &'a str,
    /// The Guard home: no derived root or prompted read may reach it.
    pub(super) guard_home: &'a Path,
    pub(super) private: &'a PrivateRoot,
    pub(super) exec_roots: &'a [String],
    pub(super) write_denials: &'a [String],
    /// What the user's own prompts named this session, read-only.
    pub(super) session_reads: &'a [String],
    /// The folders of `session_reads` the user allowed. Linux fails the
    /// launch when it cannot mount one, rather than leave it out.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(super) approved_reads: &'a [String],
    /// The directory this session's contained runs share as `$TMPDIR`.
    pub(super) session_tmp: Option<&'a str>,
    /// Contained entry is on for the harness, so the sibling checkouts the
    /// workspace's manifests depend on by path are read-only roots.
    pub(super) derive_roots: bool,
    pub(super) signals: &'a process::Signals,
    /// Kept when the run failed on a blocked connection to this machine.
    pub(super) loopback: grant::LoopbackNote<'a>,
    /// The broker session, when the egress broker is on for the harness.
    /// Without one the box has no network.
    pub(super) egress: Option<&'a super::egress::Egress>,
    /// Written into every deny rule of a Seatbelt profile, so the resident
    /// can count this run's denials. Linux has no such log.
    #[cfg_attr(target_os = "linux", allow(dead_code))]
    pub(super) run_id: Option<&'a str>,
    /// Keeps each change the run makes in the workspace before it lands.
    pub(super) journal: &'a super::journal::Keeper,
    /// Set when git in the box could not record an upstream (GSB-T142),
    /// with the denial note held back until the host tries to record it.
    pub(super) upstream_refused: std::cell::Cell<Option<Option<&'static str>>>,
    /// Set when git in the box could not write repository configuration
    /// (GSB-T142), with the denial note held back until the host settles it.
    pub(super) config_refused: std::cell::Cell<Option<Option<&'static str>>>,
    /// Set when Git's data could not be checked after a run, so no Git that
    /// Guard would start outside the box may follow it.
    pub(super) git_unchecked: std::cell::Cell<bool>,
}

impl Launch<'_> {
    fn heard(&self, seen: process::Seen) {
        match seen {
            process::Seen::LoopbackDenied => self.loopback.keep(),
            process::Seen::UpstreamRefused(note) => self.upstream_refused.set(Some(note)),
            process::Seen::ConfigRefused(note) => self.config_refused.set(Some(note)),
        }
    }

    pub(super) fn contained(&self, argv: &[String]) -> Outcome<i32> {
        self.contained_with(argv, self.exec_roots, Some(self.journal))
    }

    /// Run one of the runtime's own probes in this run's box: the same box
    /// and environment, with the runtime executable also allowed to run.
    pub(super) fn probe(&self, argv: &[String], executable: &str) -> Outcome<i32> {
        let mut exec_roots = self.exec_roots.to_vec();
        exec_roots.push(executable.to_owned());
        self.contained_with(argv, &exec_roots, None)
    }

    fn contained_with(
        &self,
        argv: &[String],
        exec_roots: &[String],
        journal: Option<&super::journal::Keeper>,
    ) -> Outcome<i32> {
        let private_root = path_text(&self.private.path)?;
        // The account's `pip --user` packages, read-only. A run whose link
        // cannot be made goes without them.
        let user_site = super::pytest::link_user_site(&self.private.path)
            .ok()
            .flatten();
        let mut environment = restricted_environment(
            self.workspace_text,
            self.workspace_text,
            &private_root,
            &[],
            user_site.as_deref(),
            &[],
        )?;
        super::egress::write_git_config(&self.private.path, self.egress).map_err(|_| {
            Failure::new(
                SANDBOX_UNAVAILABLE,
                "The workspace sandbox directory is unavailable.",
            )
        })?;
        clock::time(Stage::CacheSeeding, || {
            link_private_caches(&format!("{private_root}/tmp"), exec_roots)
        })?;
        environment.insert("PATH".into(), self.plan.sandbox_path.clone());
        environment.insert("GIT_CONFIG_NOSYSTEM".into(), "1".into());
        environment.insert(
            "GIT_CONFIG_GLOBAL".into(),
            format!("{private_root}/gitconfig"),
        );
        environment.insert("GIT_TERMINAL_PROMPT".into(), "0".into());
        if let Some(tmp) = self.session_tmp {
            let home = Path::new(self.home);
            let (tmp, guard_home) = (Path::new(tmp), self.guard_home);
            let workspace = self.workspace;
            session_environment(tmp, home, guard_home, argv, workspace, &mut environment);
        }
        if let Some(git) = trusted_git(self.workspace) {
            environment.extend(identity(self.workspace, &git, self.private));
        }
        if let Some(egress) = self.egress {
            egress
                .apply(&self.private.path.join("tmp"), &mut environment)
                .map_err(|_| {
                    Failure::new(
                        SANDBOX_UNAVAILABLE,
                        "The workspace sandbox directory is unavailable.",
                    )
                })?;
        }
        #[cfg(target_os = "macos")]
        environment.extend(
            guard_command::restricted_pytest::server_setting(
                argv,
                Some(self.workspace_text),
                std::env::var("HOME").ok().as_deref(),
            )
            .map(|(name, value)| (name.to_owned(), value)),
        );
        // Last, so the time between this look and the box is as short as it
        // can be: the profile names a path, not the file behind it.
        if !super::plan_check::reads_unchanged(&self.plan.pinned_reads) {
            return Err(Failure::invalid(READS_CHANGED));
        }
        self.sandboxed(
            argv,
            &environment,
            exec_roots,
            user_site.as_deref(),
            journal,
        )
    }

    /// Run the command under this host's sandbox: a Seatbelt profile.
    #[cfg(not(target_os = "linux"))]
    fn sandboxed(
        &self,
        argv: &[String],
        environment: &BTreeMap<String, String>,
        exec_roots: &[String],
        user_site: Option<&str>,
        journal: Option<&super::journal::Keeper>,
    ) -> Outcome<i32> {
        // Every process the box holds ends with the run (GSB-T051).
        let preparing = clock::start(Stage::Profile);
        let marks = box_marks::Marks::for_run(self.guard_home)?;
        let request = json!({
            "profile_version": self.plan.profile_version,
            "capabilities": self.plan.capabilities,
            "home": self.home,
            "guard_home": path_text(self.guard_home)?,
            "workspace": self.workspace_text,
            "cwd": self.workspace_text,
            "private_root": path_text(&self.private.path)?,
            "allowed_executables": [],
            "read_only_roots": self.plan.read_only_roots,
            "output_roots": [],
            "user_site_root": user_site,
            "exec_roots": exec_roots,
            "write_denials": self.write_denials,
            "linked_git": self.plan.linked_git,
            "scratch_root": self.plan.scratch_root,
            "session_reads": self.session_reads,
            "session_tmp": self.session_tmp,
            "derive_roots": self.derive_roots,
            "command": argv,
            "backend_executable": wire_path(Path::new(&self.plan.backend_executable)),
            "withhold_served_ports": !guard_command::restricted_pytest::carries_server_setting(environment),
            "broker_port": self.egress.map(|egress| egress.port),
            "denial_tag": self.run_id.map(|id| format!(
                "{}{id}",
                guard_command::restricted_pytest::DENIAL_TAG_PREFIX
            )),
            "box_marker": marks.marker(),
            "box_sentinel": marks.sentinel(),
        });
        let compile = || native("macos_profile", request);
        // The runtime's own probes write nothing in the workspace, so they
        // have nothing to keep and no Git data to check.
        let (profile, watch) = match journal {
            None => (compile()?, None),
            Some(_) => {
                let places = super::git_watch::Places::settled(self)?;
                let (marker, sentinel) = (marks.marker(), marks.sentinel());
                let (profile, watch) = before::side_by_side(
                    compile,
                    || Watch::begin(&places, marker.as_deref(), sentinel.as_deref()),
                    Watch::forget,
                )?;
                (profile, Some(watch))
            }
        };
        let forget = |watch: Option<Watch>| {
            if let Some(watch) = watch {
                watch.forget();
            }
        };
        let Value::String(profile) = profile else {
            forget(watch);
            return Err(unavailable("invalid_reply"));
        };
        let mut backend = vec![
            self.plan.backend_executable.clone(),
            "-p".to_owned(),
            profile,
            "--".to_owned(),
        ];
        backend.extend(argv.iter().cloned());
        // After the checks, however long they took: the grant must still hold.
        // Last of all the undo copy, so an edit made while the checks ran is
        // part of what it keeps, and no copy exists of a run they stopped.
        let taken = (self.recheck_grant)().and_then(|()| {
            journal
                .map(|keeper| Kept::take(keeper, self.workspace, &self.plan.linked_git))
                .transpose()
        });
        let kept = match taken {
            Ok(kept) => kept,
            Err(failure) => {
                forget(watch);
                return Err(failure);
            }
        };
        drop(preparing);
        let code = process::run_backend(
            &backend,
            environment,
            self.workspace,
            &self.private.path,
            self.signals,
            self.signals.run_seconds,
            process::Notes::Workspace(&|seen| self.heard(seen)),
            self.run_id.is_some(),
        );
        let _ending = clock::start(Stage::Teardown);
        // Before the undo record closes, so nothing left running writes after.
        marks.end_all(&self.signals.output);
        let (Some(watch), Some(kept)) = (watch, kept) else {
            return code;
        };
        // Also before it: a link this check moves is part of what changed.
        watch.finish(self);
        let settled = kept.settle();
        let code = code?;
        settled.map(|()| code)
    }

    /// Run the command under this host's sandbox: a bubblewrap overlay.
    ///
    /// Linux has no profile to compile. The run gets fresh namespaces with
    /// the workspace as an overlay's lower layer, so every write it makes
    /// lands in a private upper layer, and the writes the plan's denials
    /// admit are copied back after it exits. Both halves are the operations
    /// `guard-command` already owns — the argv and the copy back — so the
    /// sink reaches them in process rather than through a Python launcher.
    /// A run that timed out copies nothing back.
    #[cfg(target_os = "linux")]
    fn sandboxed(
        &self,
        argv: &[String],
        environment: &BTreeMap<String, String>,
        exec_roots: &[String],
        _user_site: Option<&str>,
        journal: Option<&super::journal::Keeper>,
    ) -> Outcome<i32> {
        let preparing = clock::start(Stage::Profile);
        let workspace = std::fs::canonicalize(self.workspace).map_err(|_| {
            Failure::new(
                SANDBOX_UNAVAILABLE,
                "The workspace sandbox directory is unavailable.",
            )
        })?;
        let linked = !self.plan.linked_git.is_null();
        // Removing the overlay is teardown: declared before the root and
        // begun by a guard declared after it, so it times the removal on every
        // exit, a timeout or a refused copy back included.
        let removing = clock::Deferred::new(Stage::Teardown);
        let overlay = OverlayRoot::create(linked).ok_or_else(|| {
            Failure::new(
                SANDBOX_UNAVAILABLE,
                "The workspace sandbox directory is unavailable.",
            )
        })?;
        // The layers go when the root is dropped; a signal that ends the sink
        // before the command starts exits without dropping it, so the handler
        // is given the same root to remove.
        self.signals.clean_up_overlay(overlay.path.clone());
        let _removing_on_exit = removing.begin_on_drop();
        let workspace_text = path_text(&workspace)?;
        let upper = path_text(&overlay.upper())?;
        let mut request = json!({
            "backend_executable": wire_path(Path::new(&self.plan.backend_executable)),
            "workspace": workspace_text,
            "private_root": path_text(&self.private.path)?,
            "upper": upper,
            "work": path_text(&overlay.work())?,
            "exec_roots": exec_roots,
            "read_files": plan_paths(&self.plan.read_only_roots)?,
            "command": argv,
            "home": self.home,
            "guard_home": path_text(self.guard_home)?,
            "scratch_root": self.plan.scratch_root,
            "session_reads": self.session_reads,
            "approved_reads": self.approved_reads,
            "session_tmp": self.session_tmp,
            "derive_roots": self.derive_roots,
            "pinned": super::plan_check::pins_for_box(&self.plan.pinned_reads)?,
        });
        let pins = if self.plan.pinned_reads.is_empty() {
            None
        } else {
            let pins = crate::contained_pin_check::Listener::open(&self.private.path)
                .map_err(|_| unavailable("pin_check"))?;
            let runtime = super::launcher::path().map_err(|_| unavailable("pin_check"))?;
            request["pin_check"] = pins
                .request(&runtime)
                .ok_or_else(|| unavailable("pin_check"))?;
            Some(pins)
        };
        if let Some(route) = self
            .egress
            .and_then(|egress| egress.linux_route(&self.private.path))
        {
            request["broker"] = route;
        }
        if linked {
            request["linked_git"] = self.plan.linked_git.clone();
            request["shared_upper"] = Value::String(path_text(&overlay.shared_upper())?);
            request["shared_work"] = Value::String(path_text(&overlay.shared_work())?);
        }
        let Value::Array(words) = native("workspace_bubblewrap_argv", request)? else {
            return Err(unavailable("invalid_reply"));
        };
        let backend = process::limits::backend(words, &workspace, argv)
            .ok_or_else(|| unavailable("invalid_reply"))?;
        drop(preparing);
        (self.recheck_grant)()?;
        let ran = process::run_backend(
            &backend,
            environment,
            &workspace,
            &self.private.path,
            self.signals,
            self.signals.run_seconds,
            process::Notes::Workspace(&|seen| self.heard(seen)),
            // Linux keeps no denial log to tag.
            false,
        );
        // Nothing ran when a granted path differed, or when the box never
        // got as far as looking.
        let ran = match pins {
            Some(pins) => ran.and_then(|code| match pins.answer() {
                crate::contained_pin_check::Answer::Matched => Ok(code),
                crate::contained_pin_check::Answer::Changed => Err(Failure::invalid(READS_CHANGED)),
                crate::contained_pin_check::Answer::Silent => Err(process::never_ran()),
            }),
            None => ran,
        };
        // A box that never started leaves the overlay empty, and bubblewrap
        // gives no status that tells its setup failure from a command that
        // wrote the same first words and exit status. A run that ends as a
        // sandbox outage therefore still has its overlay applied, under the
        // same checks, so a command that only looks like one keeps its writes.
        if matches!(&ran, Err(failure) if failure.reason != SANDBOX_UNAVAILABLE) {
            return ran;
        }
        let mut applied = json!({
            "workspace": workspace_text,
            "upper": upper,
            "write_denials": self.write_denials,
        });
        if linked {
            applied["linked_git"] = self.plan.linked_git.clone();
            applied["shared_upper"] = Value::String(path_text(&overlay.shared_upper())?);
        }
        let mut layers = vec![(overlay.upper(), workspace.clone())];
        if let Some(common) = self.plan.linked_git.get("common").and_then(Value::as_str) {
            layers.push((overlay.shared_upper(), PathBuf::from(common)));
        }
        let outage = ran.is_err();
        // Check every layer before keeping its undo record, so a change the
        // copy back refuses leaves no record that would restore over later
        // edits. The apply below checks again and applies.
        let copying = clock::start(Stage::Teardown);
        native("check_workspace_overlay", applied.clone())
            .map_err(|copy| super::overlay::copy_back_failure(copy, outage))?;
        super::journal::keep_layers(journal, &layers)?;
        native("apply_workspace_overlay", applied)
            .map_err(|copy| super::overlay::copy_back_failure(copy, outage))?;
        drop(copying);
        // Its writes were kept, so the outage cannot claim it never ran.
        ran.map_err(|failure| match failure.reason.as_str() {
            SANDBOX_UNAVAILABLE => Failure::with_exit(
                SANDBOX_UNAVAILABLE,
                "The workspace sandbox reported a failure. The command may have run; \
                 any changes it made in the workspace were kept.",
                failure.exit_code,
            ),
            _ => failure,
        })
    }
}

/// Run `git init` outside the sandbox: it rewrites the write-denied
/// `.git/config`.
pub(super) fn bootstrap_init(
    arguments: &Value,
    workspace: &Path,
    private: &PrivateRoot,
) -> Outcome<()> {
    let arguments: Vec<String> = arguments
        .as_array()
        .and_then(|items| {
            items
                .iter()
                .map(|item| item.as_str().map(str::to_owned))
                .collect()
        })
        .ok_or_else(|| Failure::invalid("Invalid workspace sandbox bootstrap."))?;
    let dot_git = workspace.join(".git");
    let git = trusted_git(workspace)
        .filter(|_| std::fs::symlink_metadata(&dot_git).is_err())
        .ok_or_else(|| Failure::new(SANDBOX_UNAVAILABLE, "Git initialization is unavailable."))?;
    let template = private.path.join("template");
    let home = private.path.join("init-home");
    let mut builder = std::fs::DirBuilder::new();
    builder.mode(0o700);
    builder
        .create(&template)
        .and_then(|()| builder.create(&home))
        .map_err(|_| Failure::new(SANDBOX_UNAVAILABLE, "Git initialization is unavailable."))?;
    let mut command = vec![
        git.to_string_lossy().into_owned(),
        "init".to_owned(),
        format!("--template={}", template.display()),
    ];
    command.extend(arguments);
    let environment = BTreeMap::from([
        ("PATH".to_owned(), "/usr/bin:/bin".to_owned()),
        ("HOME".to_owned(), home.to_string_lossy().into_owned()),
        ("GIT_CONFIG_NOSYSTEM".to_owned(), "1".to_owned()),
        ("GIT_CONFIG_GLOBAL".to_owned(), "/dev/null".to_owned()),
        ("GIT_TERMINAL_PROMPT".to_owned(), "0".to_owned()),
    ]);
    let completed = process::run_captured(
        &command,
        &environment,
        workspace,
        &private.path,
        BOOTSTRAP_TIMEOUT,
    );
    let Some(completed) = completed else {
        return Err(Failure::with_exit(
            "pytest_restricted_git_init_failed",
            "git init failed.",
            1,
        ));
    };
    let _ = std::io::stdout().write_all(&completed.stdout);
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().write_all(&completed.stderr);
    let _ = std::io::stderr().flush();
    if completed.code != 0 {
        return Err(Failure::with_exit(
            "pytest_restricted_git_init_failed",
            "git init failed.",
            completed.code,
        ));
    }
    Ok(())
}

/// Author and committer from the host's global Git configuration.
fn identity(workspace: &Path, git: &Path, private: &PrivateRoot) -> BTreeMap<String, String> {
    let mut found = BTreeMap::new();
    let home = crate::claude_hook_bridge::home_directory().unwrap_or_default();
    let environment = BTreeMap::from([
        ("PATH".to_owned(), "/usr/bin:/bin".to_owned()),
        ("HOME".to_owned(), home.to_string_lossy().into_owned()),
        ("GIT_CONFIG_NOSYSTEM".to_owned(), "1".to_owned()),
    ]);
    for (key, part) in [("user.name", "NAME"), ("user.email", "EMAIL")] {
        let command = [
            git.to_string_lossy().into_owned(),
            "config".to_owned(),
            "--global".to_owned(),
            "--get".to_owned(),
            key.to_owned(),
        ];
        let Some(completed) = process::run_captured(
            &command,
            &environment,
            workspace,
            &private.path,
            IDENTITY_TIMEOUT,
        ) else {
            continue;
        };
        let Ok(text) = std::str::from_utf8(&completed.stdout) else {
            continue;
        };
        let value = crate::guard_store_json::py_strip(text);
        if completed.code == 0 && !value.is_empty() && !value.contains(['\n', '\0']) {
            found.insert(format!("GIT_AUTHOR_{part}"), value.to_owned());
            found.insert(format!("GIT_COMMITTER_{part}"), value.to_owned());
        }
    }
    found
}

/// The Git a host command in `cwd` would run, when it is a trusted binary.
pub(super) fn trusted_git(cwd: &Path) -> Option<PathBuf> {
    let snapshot: BTreeMap<String, String> = environment()
        .into_iter()
        .filter(|(name, _)| name.starts_with("GIT_") || GIT_SNAPSHOT_NAMES.contains(&name.as_str()))
        .collect();
    let home = crate::claude_hook_bridge::home_directory()?;
    let groups = crate::edge_git_push::groups()?;
    crate::git_execution_safety_binary::resolve_trusted_git(cwd, &snapshot, &home, &groups)
}

/// Owner-only scratch for one contained run, removed when dropped.
pub(super) struct PrivateRoot {
    pub(super) path: PathBuf,
}

impl PrivateRoot {
    pub(super) fn create() -> Option<Self> {
        let template = std::env::temp_dir().join("hol-guard-workspace-XXXXXX");
        let created = nix::unistd::mkdtemp(&template).ok()?;
        let Ok(path) = std::fs::canonicalize(&created) else {
            let _ = std::fs::remove_dir(&created);
            return None;
        };
        // One owner only: its drop removes the directory.
        let root = Self { path };
        let mut builder = std::fs::DirBuilder::new();
        builder.mode(0o700);
        builder.create(root.path.join("home")).ok()?;
        builder.create(root.path.join("tmp")).ok()?;
        if let Some(home) = crate::claude_hook_bridge::home_directory() {
            seed_safety_guide(&home, &root.path.join("home"));
        }
        Some(root)
    }
}

/// The largest safety guide copied into the private home.
const MAX_SAFETY_GUIDE_BYTES: u64 = 64 * 1024;

/// Link the host caches a contained run reads into the tree it owns.
///
/// Cargo takes its locks inside `CARGO_HOME`, so a contained run needs one it
/// can write; the fetched crate sources it only reads stay where the host
/// keeps them, linked in under the names cargo looks for. A link may name an
/// entry below a cache rather than the cache itself, which leaves the
/// directory holding it one the run owns and can add to. Nothing is linked
/// when the native side grants no cache, and the plan's own executable roots
/// decide that: a run the plan gave no cache to is not handed a link naming
/// one either.
fn link_private_caches(private_tmp: &str, exec_roots: &[String]) -> Outcome<()> {
    let Value::Array(links) = native(
        "private_links",
        json!({ "private_tmp": private_tmp, "roots": exec_roots }),
    )?
    else {
        return Err(unavailable("invalid_reply"));
    };
    for entry in links {
        let (Some(Value::String(link)), Some(Value::String(target))) =
            (entry.get("link"), entry.get("target"))
        else {
            return Err(unavailable("invalid_reply"));
        };
        let link = Path::new(link);
        if let Some(parent) = link.parent() {
            std::fs::DirBuilder::new()
                .mode(0o700)
                .recursive(true)
                .create(parent)
                .map_err(|_| {
                    Failure::new(
                        SANDBOX_UNAVAILABLE,
                        "The workspace sandbox directory is unavailable.",
                    )
                })?;
        }
        let _ = std::os::unix::fs::symlink(target, link);
    }
    Ok(())
}

/// Copy Guard's safety guide into the private home, so the
/// `~/.hol-support/SAFETY.md` that classification admits reads the same text
/// inside the sandbox. `.hol-support` and the guide are opened relative to
/// descriptors without following links, and only a regular file with one link
/// is copied: a link or directory swapped in at either step would otherwise
/// put another file in reach of the sandboxed command. A guide that cannot be
/// copied is left out and the read fails in the sandbox.
pub(super) fn seed_safety_guide(home: &Path, private_home: &Path) {
    use nix::fcntl::{open, openat, OFlag};
    use nix::sys::stat::Mode;
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let directory_flags =
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    let Ok(home) = open(
        home,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
        Mode::empty(),
    ) else {
        return;
    };
    let Ok(directory) = openat(&home, ".hol-support", directory_flags, Mode::empty()) else {
        return;
    };
    let file_flags = OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC;
    let Ok(file) = openat(&directory, "SAFETY.md", file_flags, Mode::empty()) else {
        return;
    };
    let mut file = std::fs::File::from(file);
    let Ok(metadata) = file.metadata() else {
        return;
    };
    if !metadata.file_type().is_file()
        || metadata.nlink() != 1
        || metadata.len() > MAX_SAFETY_GUIDE_BYTES
    {
        return;
    }
    let mut text = Vec::new();
    if (&mut file)
        .take(MAX_SAFETY_GUIDE_BYTES + 1)
        .read_to_end(&mut text)
        .is_err()
        || text.len() as u64 > MAX_SAFETY_GUIDE_BYTES
    {
        return;
    }
    let target = private_home.join(".hol-support");
    let mut builder = std::fs::DirBuilder::new();
    builder.mode(0o700);
    if builder.create(&target).is_err() {
        return;
    }
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(target.join("SAFETY.md"))
        .and_then(|mut copy| copy.write_all(&text));
    if written.is_err() {
        let _ = std::fs::remove_file(target.join("SAFETY.md"));
    }
}

impl Drop for PrivateRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

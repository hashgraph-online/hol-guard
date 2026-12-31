//! A snapshot run whose workspace is the box layer's copy (`windows_box`).
//!
//! The launch is parsed against the live workspace, where its tools and
//! dependencies are installed, and then pointed at the copy. The runner takes
//! its private snapshot from the copy and publishes back into the copy.
use super::*;

pub(crate) const REASON: &str = "workspace_box_not_applied";

/// Why a run ended that Node could not have finished: see the preload.
pub(crate) const READS_A_PROGRAM: &str =
    "A Node.js program of the command reads the output of another program it starts, which the \
     Windows sandbox cannot do";

/// The text that runs before a Node.js program does. A program that creates
/// the file it names only gets its own run dropped.
pub(super) fn preload(launch: &Launch) -> Option<&'static str> {
    let bun = |name: &std::ffi::OsStr| name.eq_ignore_ascii_case("bun.exe");
    let node = launch.node && !launch.executable.file_name().is_some_and(bun);
    node.then_some(include_str!("windows_node_preload.cjs.txt"))
}

/// The names a run in the layer never gets a copy of, relative to `root`.
pub(crate) struct Withholding {
    patterns: Vec<Regex>,
    root: PathBuf,
    cargo: bool,
}

impl Withholding {
    /// `cargo` also withholds the build folder of every crate under `root`.
    pub(crate) fn new(root: &Path, cargo: bool) -> Result<Self, RestrictedPytestError> {
        let patterns = guard_command::credential_patterns::patterns()
            .iter()
            .map(|pattern| Regex::new(pattern))
            .collect::<Result<_, _>>()
            .map_err(|_| error(UNAVAILABLE, "Credential patterns are unavailable."))?;
        Ok(Self {
            patterns,
            root: root.to_path_buf(),
            cargo,
        })
    }

    pub(crate) fn names(&self, relative: &Path) -> bool {
        withheld(&self.patterns, None)(relative)
            || (self.cargo && cargo_output_folder(&self.root, relative))
    }
}

/// What a run printed and the status it ended with.
#[derive(Debug, Default)]
pub(crate) struct Ended {
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
    pub(crate) status: i32,
    /// Why Guard ended the run before it was done, when it did.
    pub(crate) cut_short: Option<&'static str>,
}

/// A run that has no answer. Only one that was not started may be asked about
/// as if nothing had happened.
#[derive(Debug)]
pub(crate) enum Unran {
    NotStarted(RestrictedPytestError),
    Ended(RestrictedPytestError),
}

/// A run read against the live workspace and not yet started.
pub(crate) struct Prepared(Launch);

pub(crate) fn prepare(arguments: &[String]) -> Result<Prepared, RestrictedPytestError> {
    let launch = parse(arguments)?;
    // The layer leaves a virtual environment out, so a run that copies one
    // from the workspace would not find it there.
    if launch.environment.is_some() {
        return Err(error(
            REASON,
            "The run needs an environment folder the sandbox copy leaves out.",
        ));
    }
    Ok(Prepared(launch))
}

impl Prepared {
    pub(crate) fn cargo(&self) -> bool {
        self.0.cargo.is_some()
    }

    /// Runs against `copy`, the layer's copy of `live`, and copies the run's
    /// changes into it. A run that left a withheld name is an error. With
    /// `merged` the program writes its errors to its output, as `2>&1` does.
    pub(crate) fn run_on(mut self, live: &Path, copy: &Path, merged: bool) -> Result<Ended, Unran> {
        let moved = || {
            Unran::NotStarted(error(
                REASON,
                "The run is not in the workspace that was copied.",
            ))
        };
        let live = canonical(live).ok_or_else(moved)?;
        let copy = canonical(copy).ok_or_else(moved)?;
        if self.0.workspace != live {
            return Err(moved());
        }
        let folder = self.0.cwd.strip_prefix(&live).map_err(|_| moved())?;
        self.0.cwd = canonical(&copy.join(folder)).ok_or_else(moved)?;
        self.0.workspace = copy;
        let started = std::cell::Cell::new(false);
        let refused = std::cell::Cell::new(false);
        let output = capture(&self.0, true, merged, &started, &refused).map_err(|error| {
            if started.get() {
                Unran::Ended(error)
            } else {
                Unran::NotStarted(error)
            }
        })?;
        let mut ended = Ended {
            stdout: output.stdout,
            stderr: output.stderr,
            status: output.exit_code.unwrap_or(1),
            cut_short: None,
        };
        if output.output_limited {
            ended.cut_short = Some("A program of the command printed more than Guard keeps");
            ended
                .stderr
                .extend_from_slice(b"\n[HOL Guard truncated protected evaluation output]\n");
        }
        if output.timed_out {
            ended.stderr.extend_from_slice(
                format!(
                    "HOL Guard stopped protected evaluation after its {}-second deadline.\n",
                    self.0.timeout.as_secs()
                )
                .as_bytes(),
            );
            ended.status = 124;
            ended.cut_short = Some("A program of the command ran out of time");
        }
        let python = self.0.python.as_ref();
        if let Some(note) = python.and_then(|python| python.failure_note(ended.status)) {
            ended
                .stderr
                .extend_from_slice(format!("{note}\n").as_bytes());
        }
        if refused.get() {
            ended.cut_short = Some(READS_A_PROGRAM);
        }
        Ok(ended)
    }
}

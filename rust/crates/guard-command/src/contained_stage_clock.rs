//! Stage timers for one contained run.
//!
//! A contained run is a chain of steps before and after the command itself:
//! the decision, the compiled profile, the search for protected names with a
//! second name, the root and grant checks, the cache links, the spawn, the
//! sink's second receipt and the teardown. The sink times each one so the
//! metrics report can say which cost the most. This is measurement only: no
//! stage reads a result of another, and nothing here decides anything.
//!
//! The clock is per thread, because one sink process runs one run on one
//! thread. Stages are exclusive: while a stage nested inside another is
//! open, the outer stage is paused, so the durations of one run add up to at
//! most its wall time and no step is counted twice.
//!
//! A [`StageTimes`] holds, for each stage, how many intervals were timed and
//! their total in microseconds. It never holds a command, a path, a secret or
//! any payload, so it can be saved and reported.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::time::Instant;

use serde::de::Error as _;
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// The most one stage may total: one day, the longest a run record carries.
const MAX_MICROS: u64 = 24 * 60 * 60 * 1_000_000;

/// One step of a contained run that Guard times.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// Asking the user's rules whether the command may run.
    Decision,
    /// Preparing the box: the plan, the compiled profile or mount list, the
    /// scratch directory, the change journal and the broker session.
    Profile,
    /// Searching the roots for protected files that have a second name.
    ProtectedNames,
    /// Reading the grants and checking the roots they widen.
    RootsAndGrants,
    /// Linking the shared tool caches into the box.
    CacheSeeding,
    /// Linux: reading the box's programs and the folders they run from.
    BoxPrograms,
    /// Linux: indexing the workspace for the box.
    BoxWorkspaceIndex,
    /// Linux: indexing the system, runtime and read-only folders.
    BoxSystemIndex,
    /// Linux: reading and hashing the files the box maps.
    BoxMappings,
    /// Linux: writing the box's plan.
    BoxPlan,
    /// Building the child process and starting it.
    Spawn,
    /// The sink's second receipt, taken after planning and before launch.
    SinkReceipt,
    /// Ending the box: the copy back, the marks and the scratch removal.
    Teardown,
}

/// Every stage, in the order a run reaches them.
pub const STAGES: [Stage; 13] = [
    Stage::Decision,
    Stage::Profile,
    Stage::ProtectedNames,
    Stage::RootsAndGrants,
    Stage::CacheSeeding,
    Stage::BoxPrograms,
    Stage::BoxWorkspaceIndex,
    Stage::BoxSystemIndex,
    Stage::BoxMappings,
    Stage::BoxPlan,
    Stage::Spawn,
    Stage::SinkReceipt,
    Stage::Teardown,
];

impl Stage {
    /// The name a record and the report use.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Decision => "decision",
            Self::Profile => "profile_preparation",
            Self::ProtectedNames => "protected_name_search",
            Self::RootsAndGrants => "root_and_grant_checks",
            Self::CacheSeeding => "cache_seeding",
            Self::BoxPrograms => "box_programs",
            Self::BoxWorkspaceIndex => "box_workspace_index",
            Self::BoxSystemIndex => "box_system_index",
            Self::BoxMappings => "box_mappings",
            Self::BoxPlan => "box_plan",
            Self::Spawn => "spawn",
            Self::SinkReceipt => "sink_receipt",
            Self::Teardown => "teardown",
        }
    }

    /// The stage a record names, or `None` for any other word.
    pub fn from_name(name: &str) -> Option<Self> {
        STAGES.into_iter().find(|stage| stage.name() == name)
    }

    const fn index(self) -> usize {
        self as usize
    }
}

/// How often one stage ran and how long it took in all.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StageTime {
    /// The intervals timed.
    pub count: u32,
    /// Their total, in microseconds.
    pub micros: u64,
}

/// The stage timers of one run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StageTimes([StageTime; STAGES.len()]);

impl StageTimes {
    /// What `stage` recorded.
    pub fn get(&self, stage: Stage) -> StageTime {
        self.0[stage.index()]
    }

    /// Whether no stage was timed.
    pub fn is_empty(&self) -> bool {
        self.0.iter().all(|time| time.count == 0)
    }

    /// Add an interval of `micros` to `stage`.
    pub fn add(&mut self, stage: Stage, micros: u64) {
        let time = &mut self.0[stage.index()];
        time.count = time.count.saturating_add(1);
        time.micros = time.micros.saturating_add(micros).min(MAX_MICROS);
    }

    /// Add time to `stage` without counting a new interval.
    fn extend(&mut self, stage: Stage, micros: u64) {
        let time = &mut self.0[stage.index()];
        time.micros = time.micros.saturating_add(micros).min(MAX_MICROS);
    }

    /// The timed stages, by name, in run order.
    pub fn timed(&self) -> impl Iterator<Item = (&'static str, StageTime)> + '_ {
        STAGES
            .into_iter()
            .map(|stage| (stage.name(), self.get(stage)))
            .filter(|(_, time)| time.count > 0)
    }
}

impl Serialize for StageTimes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        for (name, time) in self.timed() {
            map.serialize_entry(name, &time)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for StageTimes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let named = BTreeMap::<String, StageTime>::deserialize(deserializer)?;
        let mut times = Self::default();
        for (name, time) in named {
            let stage = Stage::from_name(&name)
                .ok_or_else(|| D::Error::custom("unknown contained-run stage"))?;
            if time.micros > MAX_MICROS {
                return Err(D::Error::custom("contained-run stage time out of range"));
            }
            times.0[stage.index()] = time;
        }
        Ok(times)
    }
}

struct Open {
    stage: Stage,
    resumed: Instant,
}

#[derive(Default)]
struct Clock {
    times: StageTimes,
    open: Vec<Open>,
}

thread_local! {
    static CLOCK: RefCell<Clock> = RefCell::new(Clock::default());
}

fn micros_since(since: Instant, now: Instant) -> u64 {
    u64::try_from(now.saturating_duration_since(since).as_micros()).unwrap_or(MAX_MICROS)
}

/// An open interval of one stage. It ends when dropped.
#[must_use = "a stage is timed until its timer is dropped"]
pub struct Timer {
    stage: Stage,
}

/// Start timing `stage`, pausing the stage it is nested in.
pub fn start(stage: Stage) -> Timer {
    let now = Instant::now();
    let _ = CLOCK.try_with(|clock| {
        let mut clock = clock.borrow_mut();
        let paused = clock.open.last().map(|open| (open.stage, open.resumed));
        if let Some((outer, resumed)) = paused {
            clock.times.extend(outer, micros_since(resumed, now));
        }
        clock.open.push(Open {
            stage,
            resumed: now,
        });
    });
    Timer { stage }
}

impl Drop for Timer {
    fn drop(&mut self) {
        let now = Instant::now();
        let _ = CLOCK.try_with(|clock| {
            let mut clock = clock.borrow_mut();
            let Some(position) = clock.open.iter().rposition(|open| open.stage == self.stage)
            else {
                return;
            };
            let open = clock.open.remove(position);
            clock.times.add(open.stage, micros_since(open.resumed, now));
            if position == clock.open.len() {
                if let Some(outer) = clock.open.last_mut() {
                    outer.resumed = now;
                }
            }
        });
    }
}

/// Run `work`, timed as `stage`.
pub fn time<T>(stage: Stage, work: impl FnOnce() -> T) -> T {
    let _timer = start(stage);
    work()
}

/// A timer that starts later than it is made, for a stage that ends with a
/// scope: declare it before the values whose drop it times, and it ends when
/// the scope does. It starts at [`Deferred::begin`], or when the guard from
/// [`Deferred::begin_on_drop`] drops: declared after those values, that guard
/// drops first on every exit, early returns included, so their drops are
/// timed however the scope ends.
pub struct Deferred {
    stage: Stage,
    timer: Cell<Option<Timer>>,
}

impl Deferred {
    pub fn new(stage: Stage) -> Self {
        Self {
            stage,
            timer: Cell::new(None),
        }
    }

    /// Start the interval, once.
    pub fn begin(&self) {
        let began = self.timer.take().unwrap_or_else(|| start(self.stage));
        self.timer.set(Some(began));
    }

    /// A guard that starts the interval when it drops.
    #[must_use = "the interval starts when the guard drops"]
    pub fn begin_on_drop(&self) -> BeginOnDrop<'_> {
        BeginOnDrop(self)
    }
}

/// Starts a [`Deferred`] interval when dropped.
pub struct BeginOnDrop<'a>(&'a Deferred);

impl Drop for BeginOnDrop<'_> {
    fn drop(&mut self) {
        self.0.begin();
    }
}

/// What this thread's run has timed so far.
pub fn snapshot() -> StageTimes {
    CLOCK
        .try_with(|clock| clock.borrow().times)
        .unwrap_or_default()
}

/// Clear this thread's timers, for the start of a run.
pub fn reset() {
    let _ = CLOCK.try_with(|clock| *clock.borrow_mut() = Clock::default());
}

#[cfg(test)]
#[path = "contained_stage_clock_tests.rs"]
mod tests;

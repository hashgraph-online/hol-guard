//! The native sink's read-only Vitest run.
//!
//! Guard's own sink asks the resident about the planned argv from every
//! directory the run touches, copies the project's esbuild into a private
//! image the sandbox may start once the resident allows its service ping,
//! and preloads a fixed `localhost` answer into every Node runtime the run
//! starts, so tests reach a local server without opening the OS resolver.
//! This replays those steps for a Vitest run of the plain shape.

use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt;

use super::readonly::{self, ReadonlyPlan};
use super::*;
use guard_command::contained_argv::{transforms_through_esbuild, tsx_package_dir};

/// The note for a failed run whose output names a denied write.
const READ_ONLY_WRITE_NOTE: &str = "This run hit a denied file operation (EPERM or EROFS). HOL Guard runs these tests with the project read-only; only $TMPDIR is writable. If a test writes reports, caches or other files into the project, point that output at $TMPDIR and run the same command again.";

/// The fixed `localhost` answer each Node runtime of the run loads first.
/// It supplies a local address, not a DNS or network grant: other names
/// still use Node's ordinary resolver under the unchanged OS deny boundary.
/// It also lets `process.memoryUsage()` answer when the sandbox refuses the
/// `/proc` read behind it, without granting that read, and drops the refused
/// save of Vitest's own results cache, which would fail a run that passed.
const LOCALHOST_RESOLUTION: &str = r#"
const dns = require('node:dns');
const originalLookup = dns.lookup.bind(dns);
const originalPromiseLookup = dns.promises.lookup.bind(dns.promises);
function local(hostname, options) {
  if (hostname !== 'localhost' && hostname !== 'localhost.') return null;
  const value = typeof options === 'number' ? {family: options} : (options || {});
  const family = value.family === 6 || value.family === 'IPv6' ? 6 : 4;
  const address = family === 6 ? '::1' : '127.0.0.1';
  return value.all ? [{address, family}] : {address, family};
}
dns.lookup = function(hostname, options, callback) {
  if (typeof options === 'function') {callback = options; options = undefined;}
  const result = local(hostname, options);
  if (!result) return originalLookup(hostname, options, callback);
  if (typeof callback !== 'function') throw new TypeError('lookup requires callback');
  queueMicrotask(() => Array.isArray(result) ? callback(null, result) : callback(null, result.address, result.family));
};
dns.promises.lookup = async function(hostname, options) {
  return local(hostname, options) || originalPromiseLookup(hostname, options);
};
// Worker threads can supply execArgv that omits the parent's fixed preload.
const threads = require('node:worker_threads');
const OriginalWorker = threads.Worker;
threads.Worker = class extends OriginalWorker {
  constructor(filename, options = {}) {
    const execArgv = [...(options.execArgv || process.execArgv)];
    if (!execArgv.includes(__filename)) execArgv.push('--require', __filename);
    super(filename, {...options, execArgv});
  }
};
// The sandbox grants nothing under /proc, so libuv cannot read the resident
// set size and process.memoryUsage() throws. Worker pools such as tinypool
// call it after every task, and the throw drops that task's result: the run
// finishes its tests and then waits forever. A refused read answers with
// V8's own heap figures, which need no /proc access; any other error still
// throws.
const v8 = require('node:v8');
const originalMemoryUsage = process.memoryUsage;
const originalRss = originalMemoryUsage.rss;
const refused = (error) => error && (error.code === 'EACCES' || error.code === 'EPERM');
function heapUsage() {
  const heap = v8.getHeapStatistics();
  return {
    rss: heap.total_physical_size,
    heapTotal: heap.total_heap_size,
    heapUsed: heap.used_heap_size,
    external: heap.external_memory || 0,
    arrayBuffers: 0,
  };
}
function memoryUsage() {
  try {
    return originalMemoryUsage.call(process);
  } catch (error) {
    if (refused(error)) return heapUsage();
    throw error;
  }
}
memoryUsage.rss = function() {
  try {
    return originalRss.call(originalMemoryUsage);
  } catch (error) {
    if (refused(error)) return heapUsage().rss;
    throw error;
  }
};
process.memoryUsage = memoryUsage;
// Vitest ends each run by saving its results cache below node_modules/.vite,
// to order the next run. The project is read-only here, so the save is
// refused, and Vitest then reports the run as failed although its tests
// passed. Only that one save is dropped, the folder it would make included;
// any other refused write still fails.
const files = require('node:fs').promises;
const cacheFolder = /[\\/]node_modules[\\/]\.vite([\\/]vitest)?([\\/][0-9a-f]{32,40})?$/;
const cacheFile = /^(.*)[\\/]results\.json$/;
function dropRefusedSave(name, saves) {
  const original = files[name];
  files[name] = async function(target, ...rest) {
    try {
      return await original.call(this, target, ...rest);
    } catch (error) {
      if (typeof target === 'string' && saves(target) && error && refusals.includes(error.code)) return undefined;
      throw error;
    }
  };
}
// A refused recursive mkdir answers ENOENT when nothing is there yet, and so
// does the save that then finds its folder missing.
const refusals = ['EROFS', 'EACCES', 'EPERM', 'ENOENT'];
dropRefusedSave('mkdir', (target) => cacheFolder.test(target));
dropRefusedSave('writeFile', (target) => {
  const file = cacheFile.exec(target);
  return file !== null && cacheFolder.test(file[1]);
});
require('node:module').syncBuiltinESMExports();
"#;

/// Run `plan`, the Vitest run Guard's own sink planned for `payload`.
pub(super) fn run(
    payload: &Map<String, Value>,
    workspace: &Path,
    authority: &Authority<'_>,
    mut plan: ReadonlyPlan,
    timeout: u64,
    signals: &process::Signals,
) -> Outcome<i32> {
    let route = readonly::VITEST_ROUTE;
    readonly::authorize_route(authority, payload, route, Stage::SinkReceipt)?;
    // Check the planned Node run too, from every directory it touches:
    // selecting another directory cannot shed the original project's denies.
    let mut contexts = vec![path_text(workspace)?];
    if !contexts.contains(&plan.cwd) {
        contexts.push(plan.cwd.clone());
    }
    for directory in &contexts {
        let asked = readonly::with_command(payload, &plan.command, Some(directory));
        readonly::authorize_route(authority, &asked, route, Stage::SinkReceipt)?;
    }
    // Scratch setup is profile preparation; its removal is teardown on every exit.
    let teardown = clock::Deferred::new(Stage::Teardown);
    let private = clock::time(Stage::Profile, readonly::private_root)?;
    signals.clean_up(private.path.clone());
    let images = clock::time(Stage::Profile, Images::create)?;
    signals.clean_up(images.path.clone());
    let _teardown_on_exit = teardown.begin_on_drop();
    let required = transforms_through_esbuild(&plan.command);
    let image = transform_image(payload, authority, &mut plan, &contexts, &images, required)?;
    let mut environment = readonly::environment(&plan, &private)?;
    if let Some(image) = &image {
        environment.insert("ESBUILD_BINARY_PATH".into(), path_text(&image.image)?);
    }
    readonly::node_runtime::settle(
        payload,
        workspace,
        authority,
        &plan,
        &mut environment,
        signals,
        timeout,
    )?;
    let preload = path_text(&write_preload(&private.path)?)?;
    plan.command
        .splice(1..1, ["--require".to_owned(), preload.clone()]);
    // Vitest supplies its own worker execArgv, so Guard's preload has to
    // travel in NODE_OPTIONS to reach them. It joins what the Node sink
    // already settled: Guard's own options and, behind them, the inert
    // NODE_OPTIONS the command wrote in front of the runner.
    let quoted = serde_json::to_string(&preload).map_err(|_| unavailable("invalid_reply"))?;
    let settled = environment.remove("NODE_OPTIONS").unwrap_or_default();
    let preload_option = format!("--require {quoted}");
    let options = [settled.trim(), preload_option.as_str()]
        .into_iter()
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    environment.insert("NODE_OPTIONS".into(), options);
    readonly::launch(
        &plan,
        &private,
        &environment,
        signals,
        timeout,
        process::Notes::ReadOnly(READ_ONLY_WRITE_NOTE),
    )
}

/// The private copy of the project's esbuild `plan` may start, once the
/// resident allows its service ping from every directory in `contexts`.
///
/// A Vitest run always needs it. A build that never loads esbuild (tsc, a
/// plain JavaScript config) runs without one when it cannot be prepared.
pub(super) fn transform_image(
    payload: &Map<String, Value>,
    authority: &Authority<'_>,
    plan: &mut ReadonlyPlan,
    contexts: &[String],
    images: &Images,
    required: bool,
) -> Outcome<Option<esbuild_image::Image>> {
    let anchor = tsx_package_dir(&plan.command).unwrap_or_else(|| PathBuf::from(&plan.cwd));
    let snapshot = || {
        let project = native(
            "nearest_project_root",
            json!({
                "cwd": wire_path(&anchor),
                "workspace": plan.workspace,
                "value": "node_modules/esbuild/package.json",
            }),
        )?;
        let Value::String(project) = project else {
            return Err(unavailable("invalid_reply"));
        };
        // tsx resolves esbuild from its own package. Following Vite here
        // would hand tsx a binary whose version it refuses.
        let follow: &[&str] = if tsx_package_dir(&plan.command).is_some() {
            &["tsx"]
        } else {
            &["vitest", "vite"]
        };
        esbuild_image::snapshot(Path::new(&project), &images.path, follow)
    };
    let image = match snapshot() {
        Err(_) if !required => None,
        image => image?,
    };
    if let Some(image) = &image {
        let ping = [
            path_text(&image.source)?,
            format!("--service={}", image.version),
            "--ping".to_owned(),
        ];
        for directory in contexts {
            let asked = readonly::with_command(payload, &ping, Some(directory));
            let response = authority
                .authorize(&asked)
                .ok_or_else(Failure::unauthorized)?;
            if !capability_allowed(&response, readonly::VITEST_ROUTE) {
                return Err(Failure::unauthorized());
            }
        }
        plan.allowed_executables.push(path_text(&image.image)?);
    }
    Ok(image)
}

/// Whether the resident lets the run start the transform image: allowed
/// outright, or read as a capability of this read-only Vitest run.
fn capability_allowed(response: &Map<String, Value>, route: readonly::Route) -> bool {
    response.get("observe_mode") != Some(&Value::Bool(true))
        && (super::split::proven(response) || readonly::readonly_route(response) == Some(route))
}

/// Write the `localhost` preload, read-only, into the run's private root.
fn write_preload(private: &Path) -> Outcome<PathBuf> {
    let source = private.join("localhost-resolution.cjs");
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o400)
        .open(&source)
        .and_then(|mut file| file.write_all(LOCALHOST_RESOLUTION.as_bytes()));
    written.map_err(|_| {
        Failure::new(
            SANDBOX_UNAVAILABLE,
            "The read-only sandbox directory is unavailable.",
        )
    })?;
    Ok(source)
}

/// The directory that holds the run's transform image, apart from its
/// writable scratch, removed when dropped.
pub(super) struct Images {
    pub(super) path: PathBuf,
}

impl Images {
    pub(super) fn create() -> Outcome<Self> {
        let unavailable = || {
            Failure::new(
                SANDBOX_UNAVAILABLE,
                "The read-only sandbox directory is unavailable.",
            )
        };
        let template = std::env::temp_dir().join("hol-guard-vitest-images-XXXXXX");
        let created = nix::unistd::mkdtemp(&template).map_err(|_| unavailable())?;
        let Ok(path) = std::fs::canonicalize(&created) else {
            let _ = std::fs::remove_dir(&created);
            return Err(unavailable());
        };
        Ok(Self { path })
    }
}

impl Drop for Images {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[cfg(test)]
#[path = "contained_vitest_sink_tests.rs"]
mod tests;

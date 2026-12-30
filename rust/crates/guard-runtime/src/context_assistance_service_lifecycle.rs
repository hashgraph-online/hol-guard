use super::*;

pub(super) fn configure(
    shared: &Mutex<State>,
    mut settings: AssistanceSettings,
    generation: Option<u64>,
) -> Result<(), String> {
    let old = {
        let mut state = lock(shared)?;
        if state.closed {
            return Err("native_context_assistance_shutdown".into());
        }
        if generation.is_some_and(|generation| generation != state.generation) {
            return Err("native_context_assistance_context_stale".into());
        }
        // Stop revokes authority before waiting for cleanup or disk I/O. A
        // concurrent read of the older on-disk opt-in must not reverse it.
        if state.stopping {
            if !settings.requested.enabled && settings.diagnostic.is_none() {
                state.stopping = false;
                // Also invalidate readers that started during Stop and saw
                // the old disk bytes before opt-out was persisted.
                state.generation = state
                    .generation
                    .checked_add(1)
                    .ok_or("native_context_assistance_generation_exhausted")?;
            } else {
                settings.requested.enabled = false;
                settings.effective.enabled = false;
            }
        }
        if !state.stopping
            && state
                .cutover
                .as_ref()
                .is_some_and(|f| settings == f.source || settings == f.target)
        {
            return Ok(());
        }
        if state.settings == settings {
            return Ok(());
        }
        if let Some(job) = &state.pending {
            job.cancel.store(true, Ordering::Release);
        }
        state.generation = state
            .generation
            .checked_add(1)
            .ok_or("native_context_assistance_generation_exhausted")?;
        state.cutover = None;
        state.settings = settings;
        state.error = None;
        state.last_check = None;
        // A crash streak belongs to the worker these settings replace.
        state.crashes = 0;
        state.crashed_at = None;
        // New settings start fresh: the next request may wake the worker
        // they describe without waiting out an earlier wake's retry window.
        state.woke = None;
        revoke_runtime(&mut state)
    };
    await_cleanup(old);
    Ok(())
}

pub(super) fn await_cleanup(actor: Option<Arc<RuntimeActor<Engine>>>) -> bool {
    actor
        .as_ref()
        .is_none_or(|actor| actor.close_and_wait(Duration::from_millis(500)))
}

fn idle_elapsed(state: &State) -> bool {
    state.last_used.elapsed()
        >= Duration::from_secs(u64::from(
            state.settings.effective.limits.idle_shutdown_seconds,
        ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct HomeConfigStamp {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    mode: u32,
    #[cfg(unix)]
    uid: u32,
    #[cfg(unix)]
    gid: u32,
    len: u64,
    modified: Option<std::time::SystemTime>,
}

/// Returns a metadata stamp only for a regular, non-symlink, single-link
/// `config.toml`. Symlinks, hard links, or missing/unreadable files return
/// `None` so the caller falls back to full `read_home_config` validation.
fn trusted_config_stamp(home: &std::path::Path) -> Option<HomeConfigStamp> {
    let meta = std::fs::symlink_metadata(home.join("config.toml")).ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() != 1 {
            return None;
        }
        Some(HomeConfigStamp {
            dev: meta.dev(),
            ino: meta.ino(),
            mode: meta.mode(),
            uid: meta.uid(),
            gid: meta.gid(),
            len: meta.len(),
            modified: meta.modified().ok(),
        })
    }
    #[cfg(not(unix))]
    {
        Some(HomeConfigStamp {
            len: meta.len(),
            modified: meta.modified().ok(),
        })
    }
}

pub(super) fn start_watcher(
    weak: Weak<Mutex<State>>,
    generation: u64,
    home: PathBuf,
) -> std::io::Result<()> {
    std::thread::Builder::new()
        .name("guard-cigar-settings".into())
        .spawn(move || {
            let mut cached_home: Option<(HomeConfigStamp, serde_json::Map<String, Value>)> = None;
            loop {
                std::thread::sleep(Duration::from_secs(1));
                let Some(shared) = weak.upgrade() else {
                    break;
                };
                let (old, idle) = {
                    let Ok(mut state) = lock(&shared) else {
                        break;
                    };
                    if state.generation != generation || state.runtime.is_none() {
                        break;
                    }
                    let runtime = state.runtime.as_ref().expect("runtime checked above");
                    if !runtime.status().active {
                        // The actor owns heartbeats/SDK calls. Only atomic liveness is
                        // read while holding the settings state.
                        wake::record_closed(&mut state);
                        (revoke_runtime(&mut state), None)
                    } else if idle_elapsed(&state) {
                        (None, Some(Arc::clone(runtime)))
                    } else {
                        (None, None)
                    }
                };
                if old.is_some() {
                    await_cleanup(old);
                    break;
                }
                if let Some(actor) = idle {
                    // A granted project is the user's standing choice and lives only
                    // in this worker, so only an empty worker rests. It wakes on the
                    // next request without asking again.
                    let holds = actor
                        .call_until(Instant::now() + Duration::from_secs(2), |_, engine| {
                            Ok(engine.holds_scopes())
                        })
                        .ok();
                    let old = {
                        let Ok(mut state) = lock(&shared) else {
                            break;
                        };
                        if state.generation != generation
                            || !state
                                .runtime
                                .as_ref()
                                .is_some_and(|r| Arc::ptr_eq(r, &actor))
                        {
                            break;
                        }
                        // A check that could not answer proves nothing: keep the
                        // worker and the idle clock, and ask again next pass.
                        if holds == Some(true) {
                            state.last_used = Instant::now();
                            None
                        } else if holds == Some(false) && idle_elapsed(&state) {
                            wake::record_idle(&mut state);
                            revoke_runtime(&mut state)
                        } else {
                            None
                        }
                    };
                    if old.is_some() {
                        await_cleanup(old);
                        break;
                    }
                }
                let stamp = trusted_config_stamp(&home);
                let current = match (&stamp, &cached_home) {
                    (Some(now_stamp), Some((prev_stamp, home_map))) if now_stamp == prev_stamp => {
                        crate::guard_config_load::context_assistance_from_cached_home(
                            &home, home_map,
                        )
                    }
                    _ => {
                        cached_home = None;
                        match crate::guard_config_load::read_home_config(&home) {
                            Ok(home_map) => {
                                let res =
                                    crate::guard_config_load::context_assistance_from_cached_home(
                                        &home, &home_map,
                                    );
                                if let Some(after) = trusted_config_stamp(&home) {
                                    if stamp.as_ref() == Some(&after) {
                                        cached_home = Some((after, home_map));
                                    }
                                }
                                res
                            }
                            Err(err) => Err(err),
                        }
                    }
                }
                .unwrap_or_else(|_| AssistanceSettings::unavailable("configuration_unavailable"));
                if configure(&shared, current, Some(generation)).is_err() {
                    break;
                }
            }
        })
        .map(|_| ())
}

impl Service {
    pub(crate) fn stop(&self) -> Result<(), String> {
        let old = {
            let mut state = lock(&self.state)?;
            state.stopping = true;
            if let Some(job) = &state.pending {
                job.cancel.store(true, Ordering::Release);
            }
            state.generation = state
                .generation
                .checked_add(1)
                .ok_or("native_context_assistance_generation_exhausted")?;
            state.settings.requested.enabled = false;
            state.settings.effective.enabled = false;
            state.error = None;
            state.last_check = None;
            state.crashes = 0;
            state.crashed_at = None;
            revoke_runtime(&mut state)
        };
        await_cleanup(old);
        Ok(())
    }

    /// Resident teardown only. Reopening settings cannot restart this service.
    /// No persisted consent is changed, and no authority survives a new service.
    pub(crate) fn shutdown(&self) {
        let old = {
            // Poison recovery is limited to destructive in-memory cancellation.
            let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            state.closed = true;
            if let Some(job) = &state.pending {
                job.cancel.store(true, Ordering::Release);
            }
            state.generation = state.generation.saturating_add(1);
            state.settings.requested.enabled = false;
            state.settings.effective.enabled = false;
            state.last_check = None;
            revoke_runtime(&mut state)
        };
        self.switches.shutdown();
        await_cleanup(old);
    }
}

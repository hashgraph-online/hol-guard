//! `POST /v1/hooks/<harness>/readiness`, kept beside the hook route it
//! prepares for.

use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};

use super::admission::{truthy, Rejection, LATE_ANSWER_GRACE};
use super::{hook_scheduler, Hook, READINESS_WAIT};
use crate::daemon_edge::publication_watch::{self, Outcome};
use crate::daemon_edge::workspace_preparation::{self, Unready};
use crate::policy_store::policy_store_direct_lane::subdirectory;

impl Hook<'_> {
    pub(super) fn prepare_hook(
        &self,
        workspace: Option<&str>,
        expires: f64,
    ) -> Option<workspace_preparation::HookPreparation> {
        let remaining =
            Duration::from_secs_f64((expires - hook_scheduler::shared().now()).max(0.0));
        let deadline = Instant::now() + remaining;
        #[cfg(any(unix, windows))]
        if workspace.is_some_and(|workspace| {
            super::library::readiness::workspace_ready(self.config, workspace, deadline)
        }) {
            self.observe(Outcome::Ready);
            return Some(workspace_preparation::HookPreparation::observed());
        }
        let mut prepared =
            workspace_preparation::prepare_hook(deadline, |step, wait, registration_receipt| {
                let registration_probe = self.registration_probe(workspace, &step, deadline);
                let (remaining, reply_wait) = preparation_budgets(Instant::now(), deadline, wait)?;
                let args = json!({
                    "workspace": workspace,
                    "remaining_seconds": remaining.as_secs_f64(),
                    "workspace_preparation_version": workspace_preparation::VERSION,
                    "workspace_convergence": step,
                    "workspace_registration_probe": registration_probe,
                    "workspace_registration": {"receipt": registration_receipt},
                });
                #[cfg(any(unix, windows))]
                let args = request_readiness_proof(args);
                self.call_within("hook.prepare", args, reply_wait)
            });
        let failing = prepared.as_ref().and_then(|prepared| prepared.failing);
        let failure = prepared
            .as_mut()
            .map(|prepared| prepared.reply.get_mut("fail_safe"));
        match failure {
            None => self.observe(Outcome::Unanswered),
            Some(None) => self.observe(Outcome::Ready),
            Some(Some(refused)) => {
                let failure = refused.get_mut("policy_failure");
                let error = failure
                    .as_ref()
                    .and_then(|failure| failure.get("last_error"))
                    .and_then(Value::as_str);
                self.observe(Outcome::Refused(error, failing));
                if publication_watch::shared().repairing(Instant::now()) {
                    if let Some(Value::Object(failure)) = failure {
                        failure.insert("repairing".to_owned(), Value::Bool(true));
                    }
                }
            }
        }
        prepared
    }

    /// Tells the watch what this hook learned, and restarts the publishers
    /// when it was one refusal too many.
    fn observe(&self, outcome: Outcome<'_>) {
        if !publication_watch::shared().observe(outcome, Instant::now()) {
            return;
        }
        let guard_home = self.config.guard_home().to_path_buf();
        let restart = |home: &std::path::Path| {
            super::library::restart_publishers(home, "policy_publication_stuck");
        };
        // Off this thread: the hook still owes its caller an answer in time.
        // Without a thread it is done here, because a late answer to one hook
        // costs less than leaving every hook refused for the whole cooldown.
        let home = guard_home.clone();
        if std::thread::Builder::new()
            .name("daemon-publisher-restart".into())
            .spawn(move || restart(&home))
            .is_err()
        {
            restart(&guard_home);
        }
    }

    /// `POST /v1/hooks/<harness>/readiness`: prepares the workspace's policy
    /// before a host's timed hook starts.
    pub(super) fn readiness(&self, payload: &Map<String, Value>) -> (u16, Value, bool) {
        let not_ready = (
            503,
            json!({ "ready": false, "reason_code": "native_policy_not_ready" }),
            true,
        );
        let invalid = |rejection: &Rejection| {
            (
                400,
                json!({
                    "ready": false,
                    "reason_code": format!("invalid_{}", rejection.parameter.replace('-', "_")),
                }),
                true,
            )
        };
        let guard_home = self.settle(&[("guard-home", self.param("guard-home"), None)]);
        if let Err(rejection) = guard_home.require("guard-home") {
            self.audit_rejection(&rejection.to_value());
            return invalid(&rejection);
        }
        let candidate = self.raw_param("workspace").or_else(|| {
            let named = payload.get("workspace");
            if truthy(named) {
                named
            } else {
                payload.get("cwd")
            }
            .and_then(Value::as_str)
            .map(str::to_owned)
        });
        let directories = self.settle(&[("workspace", candidate, Some("hook-workspace"))]);
        let (workspace, rejection) = match directories.require("workspace") {
            Ok(workspace) => (workspace, None),
            Err(rejection) => (None, Some(rejection)),
        };
        // An unmanaged app's hooks never reach a workspace, so its refused
        // workspace is not audited.
        if self.unmanaged(&self.managed_harness(), std::time::Instant::now()) {
            return (
                200,
                json!({
                    "ready": true,
                    "native_required": false,
                    "workspace_acknowledged": false,
                    "worker_ready": true,
                }),
                true,
            );
        }
        if let Some(rejection) = rejection {
            self.audit_rejection(&rejection.to_value());
            return invalid(&rejection);
        }
        let Some(workspace) = workspace else {
            return (
                400,
                json!({ "ready": false, "reason_code": "workspace_required" }),
                true,
            );
        };
        let deadline = Instant::now() + READINESS_WAIT;
        #[cfg(any(unix, windows))]
        let already_ready =
            super::library::readiness::workspace_ready(self.config, &workspace, deadline);
        #[cfg(not(any(unix, windows)))]
        let already_ready = false;
        if !already_ready {
            if let Err(unready) = self.prepare_workspace(&workspace, deadline) {
                self.observe(match &unready {
                    Unready::Refused(error, failing) => {
                        Outcome::Refused(error.as_deref(), *failing)
                    }
                    Unready::Unanswered => Outcome::Unanswered,
                });
                return not_ready;
            }
        }
        self.observe(Outcome::Ready);
        (
            200,
            json!({
                "ready": true,
                "native_required": true,
                "native_route": "native_resident",
                "workspace_acknowledged": true,
                "worker_ready": true,
            }),
            true,
        )
    }

    fn prepare_workspace(&self, workspace: &str, deadline: Instant) -> Result<(), Unready> {
        workspace_preparation::converge(deadline, |step, wait, registration_receipt| {
            let registration_probe = self.registration_probe(Some(workspace), &step, deadline);
            let wait = wait.min(deadline.saturating_duration_since(Instant::now()));
            if wait.is_zero() {
                return None;
            }
            let args = json!({
                "workspace": workspace,
                "workspace_preparation_version": workspace_preparation::VERSION,
                "workspace_convergence": step,
                "workspace_registration_probe": registration_probe,
                "workspace_registration": {"receipt": registration_receipt},
            });
            #[cfg(any(unix, windows))]
            let args = request_readiness_proof(args);
            self.call_within("hook.ready", args, wait)
        })
    }

    fn registration_probe(
        &self,
        workspace: Option<&str>,
        step: &Value,
        deadline: Instant,
    ) -> Option<Value> {
        if step["action"] != "begin" {
            return None;
        }
        subdirectory::probe_registration(self.config.guard_home(), workspace?, deadline)
    }
}

/// During reply grace the worker can observe an ACK, with zero time to
/// register a workspace or wait for publication.
fn preparation_budgets(
    now: Instant,
    deadline: Instant,
    wait: Duration,
) -> Option<(Duration, Duration)> {
    let remaining = deadline.saturating_duration_since(now);
    let reply_remaining = (deadline + LATE_ANSWER_GRACE).saturating_duration_since(now);
    let reply_wait = (wait + LATE_ANSWER_GRACE).min(reply_remaining);
    (!reply_wait.is_zero()).then_some((remaining, reply_wait))
}

#[cfg(any(unix, windows))]
fn request_readiness_proof(mut args: Value) -> Value {
    args["readiness_proof_version"] = super::library::readiness::PROOF_VERSION.into();
    args
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_expired_preparation_can_observe_an_ack_only_during_reply_grace() {
        let deadline = Instant::now();
        let now = deadline + Duration::from_millis(1);
        assert_eq!(
            preparation_budgets(now, deadline, Duration::ZERO),
            Some((Duration::ZERO, LATE_ANSWER_GRACE - Duration::from_millis(1)))
        );
        assert_eq!(
            preparation_budgets(deadline + LATE_ANSWER_GRACE, deadline, Duration::ZERO),
            None
        );
    }
}

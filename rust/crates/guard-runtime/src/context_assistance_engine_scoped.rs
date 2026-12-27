use super::{allowed, current_sources, metadata, policy_current, Engine, Request};
use guard_context_assistance::{RuntimeError, VerifiedRuntime};
use serde_json::{json, Value};
use std::collections::BTreeMap;

impl Engine {
    pub(super) fn scoped(
        &mut self,
        runtime: &mut VerifiedRuntime,
        request: Request,
    ) -> Result<Value, RuntimeError> {
        let scope_id = match &request {
            Request::Refresh { scope_id }
            | Request::Withdraw { scope_id, .. }
            | Request::Compile { scope_id, .. }
            | Request::Explain { scope_id, .. } => scope_id,
            _ => return Err(RuntimeError::RequestInvalid),
        };
        if let Request::Withdraw { source_id, .. } = &request {
            return self.reset_scope(runtime, scope_id, Some(source_id));
        }
        let scope = self
            .scopes
            .get_mut(scope_id)
            .ok_or(RuntimeError::ScopeDenied)?;
        policy_current(&self.home, scope, runtime)?;
        match request {
            Request::Refresh { scope_id } => {
                let mut updated = BTreeMap::new();
                for source in scope.sources.values() {
                    let fresh = scope.root.read(&source.relative_path)?;
                    scope.graph.replace_source(
                        runtime,
                        &fresh.source_id,
                        fresh.documents.clone(),
                    )?;
                    updated.insert(fresh.source_id.clone(), fresh);
                }
                scope.clear_contexts();
                scope.sources = updated;
                Ok(metadata(&scope_id, scope))
            }
            Request::Withdraw {
                scope_id,
                source_id,
            } => {
                if !scope.sources.contains_key(&source_id) {
                    return Err(RuntimeError::ScopeDenied);
                }
                scope
                    .graph
                    .replace_source(runtime, &source_id, Vec::new())?;
                scope.sources.remove(&source_id);
                scope.clear_contexts();
                scope
                    .graph
                    .narrow_sources(runtime, allowed(&scope.sources, &scope.policy))?;
                scope.graph.create_view(
                    runtime,
                    "app",
                    allowed(&scope.sources, &scope.policy),
                    &scope.revision,
                    false,
                )?;
                scope.history.clear();
                Ok(metadata(&scope_id, scope))
            }
            Request::Compile { scope_id, query } => {
                if scope.app == "dashboard" && !scope.policy.features.review_briefs {
                    return Err(RuntimeError::ScopeDenied);
                }
                current_sources(scope)?;
                let required = if scope.policy.sources.native_policy_facts {
                    vec!["guard-policy-facts".into()]
                } else {
                    Vec::new()
                };
                scope.reserve_context();
                let context = scope
                    .graph
                    .compile(runtime, "app", &query, required, None)?;
                current_sources(scope)?;
                policy_current(&self.home, scope, runtime)?;
                let brief = context.brief().clone();
                let dependencies = context.dependencies(runtime)?;
                scope.contexts.insert(brief.snapshot_id.clone(), context);
                scope.history.expire(scope.policy.storage.retention_hours);
                scope.history.record_with_dependencies(
                    brief.clone(),
                    &scope.sources,
                    None,
                    &runtime.status().package_version,
                    &runtime.status().worker_fingerprint,
                    &dependencies,
                );
                Ok(json!({"brief":brief, "scope":metadata(&scope_id, scope), "current":true}))
            }
            Request::Explain { snapshot_id, .. } => {
                current_sources(scope)?;
                let context = scope
                    .contexts
                    .get(&snapshot_id)
                    .ok_or(RuntimeError::ContextStale)?;
                let explanation = scope.graph.explain(runtime, context)?;
                let brief = context.brief().clone();
                current_sources(scope)?;
                policy_current(&self.home, scope, runtime)?;
                Ok(json!({"brief":brief, "explanation":explanation, "current":true}))
            }
            _ => Err(RuntimeError::RequestInvalid),
        }
    }
}

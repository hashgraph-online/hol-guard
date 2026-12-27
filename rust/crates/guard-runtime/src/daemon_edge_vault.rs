//! The native Vault routes on the daemon edge.
//!
//! `/v1/vault/...` requests are answered exclusively in the native resident at
//! the daemon edge and never relayed to Python. Every request requires either
//! the daemon header token or a local dashboard session, and `POST` requests
//! require an allowed loopback origin. `/v1/vault/...` is intentionally excluded
//! from `hosted_dashboard_api_path`, so hosted origins are always refused.
//! Every response is sent with `Cache-Control: no-store`.

use serde_json::json;

use super::super::http::Request;
use super::{authorize_origin, authorize_token, json_response, refusals, NativeReads, ReadConfig};
use crate::vault_routes::{self, PlatformVaultBackend};

pub(super) fn owns(method: &str, path: &str) -> bool {
    vault_routes::owns(method, path)
}

pub(super) fn response(
    request: &Request<'_>,
    body: &[u8],
    config: &ReadConfig,
    reads: &NativeReads,
) -> Vec<u8> {
    let build = config.dashboard_build.as_deref();
    let refused = |refusal: refusals::Refusal| {
        let (status, body, cors_origin) = refusals::respond(request, &refusal, None, config, reads);
        json_response(status, &body, build, cors_origin.as_deref(), true)
    };
    if request.method == "POST" && authorize_origin(request).is_none() {
        return json_response(
            403,
            &json!({"ok": false, "error": "forbidden_origin"}),
            build,
            None,
            true,
        );
    }
    if super::discovery::query_names_token(request.query) {
        return refused(refusals::Refusal::QueryToken);
    }
    let Some(caller) = authorize_token(request, &config.token) else {
        return refused(refusals::Refusal::Unauthorized);
    };
    reads.report_activity();
    let backend = PlatformVaultBackend;
    let (status, answer) = vault_routes::serve(
        config.guard_home(),
        &backend,
        request.method,
        request.path,
        body,
    );
    json_response(status, &answer, build, caller.cors_origin.as_deref(), true)
}

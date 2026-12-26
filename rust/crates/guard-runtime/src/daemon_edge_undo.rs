//! The undo journal routes on the daemon edge (GSB-T134).
//!
//! `/v1/undo` and `/v1/undo/restore` are answered in the native resident and
//! never relayed to Python. Like the Vault routes they need the daemon token
//! or a local dashboard session, a `POST` needs an allowed loopback origin, and
//! hosted origins are always refused: `/v1/undo` is not a hosted dashboard
//! path. Every answer is sent with `Cache-Control: no-store`.

use serde_json::json;

use super::super::http::Request;
use super::{authorize_origin, authorize_token, json_response, refusals, NativeReads, ReadConfig};
use crate::undo_journal_routes;

pub(super) fn owns(method: &str, path: &str) -> bool {
    undo_journal_routes::owns(method, path)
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
    let (status, answer) =
        undo_journal_routes::serve(config.guard_home(), request.method, request.path, body);
    json_response(status, &answer, build, caller.cors_origin.as_deref(), true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon_route_paths::{
        hosted_dashboard_api_path, local_surface_session_allowed, requires_header_token,
    };

    #[test]
    fn the_routes_need_the_token_and_stay_off_the_hosted_list() {
        for path in ["/v1/undo", "/v1/undo/restore"] {
            assert!(requires_header_token(path), "{path}");
            assert!(!hosted_dashboard_api_path(path), "{path}");
            assert!(local_surface_session_allowed("POST", path), "{path}");
        }
        assert!(owns("GET", "/v1/undo"));
        assert!(owns("POST", "/v1/undo/restore"));
        assert!(!owns("DELETE", "/v1/undo"));
    }
}

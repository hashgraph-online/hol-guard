//! Network routes available to a local Dashboard session.

pub(crate) fn agent_network_dashboard_path(method: &str, path: &str) -> bool {
    match method {
        "GET" => matches!(
            path,
            "status"
                | "context/proposals"
                | "work"
                | "agents"
                | "audit"
                | "recovery"
                | "membership-updates"
        ),
        "POST" => {
            if matches!(
                path,
                "networks"
                    | "key-package"
                    | "invite-preview"
                    | "members"
                    | "members/remove"
                    | "commits"
                    | "commits/rekey"
                    | "join"
                    | "agents"
                    | "recovery"
                    | "connect-relay"
                    | "setup-messaging"
                    | "app-setup"
                    | "broker/quote"
                    | "broker/intent"
                    | "broker/register"
                    | "broker/registration"
                    | "broker/pair"
                    | "encrypt"
                    | "hooks/effect"
            ) {
                return true;
            }
            let parts: Vec<_> = path.split('/').collect();
            match parts.as_slice() {
                ["hooks", "effect", digest, "cancel"] => !digest.is_empty(),
                ["context", "proposals", package, "admit" | "reject" | "report" | "preview"] => {
                    !package.is_empty()
                }
                ["agents", agent, "approve" | "pause" | "revoke"] => !agent.is_empty(),
                ["work", work, "start" | "pause" | "stop" | "cancel" | "expire" | "result"] => {
                    !work.is_empty()
                }
                _ => false,
            }
        }
        _ => false,
    }
}

//! Local Dashboard only. Never accept a command, path or settings text from a client.
use super::{context_assistance::settings_gate, ReadConfig};
use crate::agent_network_local::{local_app_ids, network_epoch};
use crate::browser_driver_connect::{settings_path, write, Environment};
use crate::cloud_actions_host_config::{plan_server_text, remove_server_text};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// A person can take up to 15 minutes to approve on their phone. The binding
/// still refuses a file or launcher that changed in the meantime.
const REVIEW_LIFETIME: Duration = Duration::from_secs(16 * 60);

struct Review {
    id: String,
    binding: [u8; 32],
    created: Instant,
}

// One open review per local daemon. Neither settings nor credentials are cached.
static REVIEW: Mutex<Option<Review>> = Mutex::new(None);

#[path = "daemon_edge_cluster_connector.rs"]
mod connector;

pub(super) fn respond(config: &ReadConfig, payload: &Map<String, Value>) -> (u16, Value) {
    setup(config, payload).unwrap_or_else(|| (409, json!({"error":"app_setup_unavailable"})))
}

fn setup(config: &ReadConfig, input: &Map<String, Value>) -> Option<(u16, Value)> {
    let home = config.guard_home();
    let field = |name: &str| input.get(name)?.as_str();
    let app = field("app")?;
    let network = field("network_id")?;
    let device = field("device_ref")?;
    let action = field("action")?;
    if matches!(app, "grok-bot" | "muse-cloud") {
        return connector::setup(config, input, app, network, device, action);
    }
    let removing = matches!(action, "preview_remove" | "remove");
    let apply = match action {
        "check" | "preview" | "preview_remove" if input.len() == 4 => false,
        "apply" | "remove"
            if input.keys().all(|key| {
                matches!(
                    key.as_str(),
                    "action"
                        | "app"
                        | "network_id"
                        | "device_ref"
                        | "review_id"
                        | "approval_password"
                        | "approval_totp_code"
                        | "approval_gate_pulse"
                        | "approval_pulse_request_id"
                )
            }) =>
        {
            true
        }
        _ => return None,
    };
    let registration = local_app_ids(home, network, device, &[app])?;
    let environment = Environment::current()?;
    let relative = match app {
        "claude-code" => ".claude.json",
        "codex" => ".codex/config.toml",
        "cursor" => ".cursor/mcp.json",
        "gemini" => ".gemini/settings.json",
        "omp" => ".omp/agent/mcp.json",
        "grok" => ".grok/config.toml",
        "muse" => ".config/muse/settings.json",
        _ => return None,
    };
    let path = environment.home.join(relative);
    // Reuse only the server entry formats. Never use another app's settings
    // path or enable its Cloud integration for these command-line clients.
    let default_root = |key: &str, dir: &str| {
        std::env::var_os(key)
            .is_none_or(|value| value.is_empty() || Path::new(&value) == environment.home.join(dir))
    };
    let format = match app {
        "grok" if default_root("GROK_HOME", ".grok") => "codex",
        "muse" if default_root("XDG_CONFIG_HOME", ".config") => "claude-code",
        "gemini" if default_root("GEMINI_CLI_HOME", "") => "cursor",
        "omp" => {
            if !default_root("PI_CODING_AGENT_DIR", ".omp/agent")
                || ["OMP_PROFILE", "PI_PROFILE", "PI_CONFIG_DIR"]
                    .iter()
                    .any(|name| std::env::var_os(name).is_some_and(|v| !v.is_empty()))
            {
                return None;
            }
            "claude-code"
        }
        "grok" | "muse" | "gemini" => return None,
        _ if settings_path(app, &environment)? == path => app,
        _ => return None,
    };
    let launcher = environment
        .home
        .join("Library/Application Support/org.hol.guard.desktop/core/current-hol-guard");
    if !owned(&environment.home, &launcher, true) || !owned(&environment.home, &path, false) {
        return None;
    }
    let command = launcher.to_str()?;
    // Some clients expand variables in server commands before launch.
    if command
        .chars()
        .any(|c| c.is_control() || matches!(c, '$' | '`' | '"' | '\\'))
    {
        return None;
    }
    let launcher_digest = || {
        guard_secure_fs::read_stable(&launcher, 64 * 1024, false)
            .ok()
            .map(|file| Sha256::digest(file.bytes))
    };
    let reviewed_launcher = launcher_digest()?;
    let args = ["mcp", "serve", "--stdio"].map(String::from);
    let before = write::read_settings(&path).ok()?;
    let mut text = before
        .as_deref()
        .map(std::str::from_utf8)
        .transpose()
        .ok()?;
    if app == "omp" && !removing {
        // Oh My Pi's per-name switches take precedence over an individual entry.
        let settings = serde_json::from_str::<Value>(text.unwrap_or("{}")).ok()?;
        for key in ["disabledServers", "enabledServers"] {
            if let Some(names) = settings.get(key) {
                if names.as_array()?.iter().any(|name| name == "hol-guard") {
                    return Some((200, json!({"state":"check_settings"})));
                }
            }
        }
    }
    if app == "muse" {
        // Muse's settings CLI accepts unversioned JSON but the app refuses to start.
        let document = text.unwrap_or("{\"schema_version\":1}");
        if serde_json::from_str::<Value>(document).ok()?["schema_version"] != 1 {
            return None;
        }
        text = Some(document);
    }
    let plan = plan_server_text(format, text, "hol-guard", command, &args, &|_, entry| {
        entry
            .get("command")
            .and_then(Value::as_str)
            .is_some_and(|s| s == command || s == "hol-guard")
            && entry.get("args") == Some(&json!(args))
            && entry.keys().all(|k| {
                matches!(
                    k.as_str(),
                    "command" | "args" | "type" | "enabled" | "disabled"
                )
            })
            && entry.get("type").is_none_or(|v| v == "stdio")
    })?;
    let configured = plan.action == "already_connected" && plan.connected_as == ["hol-guard"];
    let removal = || remove_server_text(format, text?, "hol-guard", &plan.entry);
    let adding_server = !removing && matches!(plan.action, "add" | "create_file");
    let refresh = if app == "codex" && !removing && (configured || adding_server) {
        codex_tool_refresh(plan.after.as_deref().or(text)?).ok()?
    } else {
        None
    };
    let enabling_refresh = refresh.is_some();
    let after = if removing && configured {
        removal()?
    } else if let Some(updated) = refresh {
        updated
    } else if adding_server {
        plan.after?
    } else {
        let state = if configured {
            "configured"
        } else {
            "check_settings"
        };
        return Some((
            200,
            json!({"state":state, "removable":configured && removal().is_some()}),
        ));
    };
    // Looking must not replace a review that is open on another page.
    if action == "check" {
        let state = if configured {
            "configured"
        } else {
            "not_added"
        };
        return Some((200, json!({"state":state})));
    }
    let epoch = network_epoch(home).ok()?;
    let binding: [u8; 32] = Sha256::new()
        .chain_update(
            json!([
                home,
                network,
                device,
                epoch,
                app,
                registration,
                path,
                command,
                removing,
                before.is_some(),
                plan.action
            ])
            .to_string(),
        )
        .chain_update(reviewed_launcher)
        .chain_update(Sha256::digest(before.as_deref().unwrap_or_default()))
        .chain_update(Sha256::digest(after.as_bytes()))
        .finalize()
        .into();
    if !apply {
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).ok()?;
        let id = hex::encode(nonce);
        *REVIEW.lock().ok()? = Some(Review {
            id: id.clone(),
            binding,
            created: Instant::now(),
        });
        return Some((
            200,
            json!({"state":"review","review_id":id,"file":relative,
            "command":command,"create":before.is_none(),"removing":removing,
            "adding_server":adding_server,"enabling_refresh":enabling_refresh}),
        ));
    }
    let review_id = field("review_id")?;
    let matches_review = |review: &Review| {
        review.id == review_id
            && review.binding == binding
            && review.created.elapsed() <= REVIEW_LIFETIME
    };
    if !REVIEW.lock().ok()?.as_ref().is_some_and(matches_review) {
        return None;
    }
    if let Some((status, mut body, _)) = settings_gate(input, config) {
        body.as_object_mut()?
            .insert("state".into(), json!("approval_failed"));
        return Some((status, body));
    }
    if local_app_ids(home, network, device, &[app])? != registration
        || network_epoch(home).ok()? != epoch
        || !owned(&environment.home, &launcher, true)
        || !owned(&environment.home, &path, false)
        || launcher_digest()? != reviewed_launcher
    {
        return None;
    }
    {
        let mut slot = REVIEW.lock().ok()?;
        if !slot.as_ref().is_some_and(matches_review) {
            return None;
        }
        slot.take()?;
    }
    write::write_settings(&write::Write {
        path: &path,
        guard_home: home,
        harness: app,
        before: before.as_deref(),
        after: after.as_bytes(),
        must_swap: false,
    })
    .ok()?;
    Some((
        200,
        json!({"state":if removing { "removed" } else { "saved" }}),
    ))
}

fn codex_tool_refresh(text: &str) -> Result<Option<String>, toml_edit::TomlError> {
    const KEY: &str = "mcp_tool_list_changed";
    let mut document: toml_edit::DocumentMut = text.parse()?;
    let root = document.as_table_mut();
    if !root.contains_key("features") {
        root.insert("features", toml_edit::Item::Table(toml_edit::Table::new()));
    }
    let Some(features) = root
        .get_mut("features")
        .and_then(toml_edit::Item::as_table_like_mut)
    else {
        return Ok(None);
    };
    if features.contains_key(KEY) {
        return Ok(None);
    }
    features.insert(KEY, toml_edit::value(true));
    Ok(Some(document.to_string()))
}

// Require an existing private tree with no redirected components. Only the final
// settings file may be absent. A custom config root stays on the manual path.
fn owned(home: &Path, path: &Path, executable: bool) -> bool {
    let Ok(root) = home.metadata() else {
        return false;
    };
    if !home.is_absolute()
        || home.canonicalize().as_deref().ok() != Some(home)
        || root.uid() != nix::unistd::Uid::effective().as_raw()
        || root.mode() & 0o022 != 0
    {
        return false;
    }
    path.ancestors()
        .take_while(|p| *p != home)
        .all(|p| match p.symlink_metadata() {
            Ok(m) if m.uid() == root.uid() && m.mode() & 0o022 == 0 => {
                if p == path {
                    m.is_file() && m.nlink() == 1 && (!executable || m.mode() & 0o100 != 0)
                } else {
                    m.is_dir()
                }
            }
            Err(e) => !executable && p == path && e.kind() == std::io::ErrorKind::NotFound,
            _ => false,
        })
}

//! A separate encrypted inbox journal holds each agent's approved briefs.
//! Rebuild a private one-document CIGAR view on each scheduled invocation.
use super::*;
use crate::policy_store::context_assistance_registry::{load, BUILTIN_ID};
use guard_context_assistance::{ContextDocument, Limits};
use std::sync::{atomic::AtomicBool, Arc};

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Saved {
    #[serde(default)]
    epoch: Option<u64>,
    #[serde(default)]
    sent: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    task: Option<Task>,
    slot: String,
    until: i64,
    text: String,
}

pub(super) fn prune(saved: &mut Vec<Saved>, epoch: Option<u64>) -> bool {
    let before = saved.len();
    let now = chrono::Utc::now().timestamp();
    saved.retain(|b| b.until > now && epoch.is_none_or(|current| b.epoch == Some(current)));
    before != saved.len()
}

pub(super) struct Request {
    key: String,
    save: Option<String>,
}

impl Request {
    pub(super) fn parse(doc: &Value) -> Option<Self> {
        // open_documents authenticates both the package namespace and this
        // stable digest of the sender's project, audience and exact note.
        let (_, key) = doc["id"].as_str()?.rsplit_once(':')?;
        let text = doc["text"].as_str()?;
        let save = match text {
            "Recall project brief v1" => None,
            _ => {
                let body = text.strip_prefix("Save project brief v1\n")?;
                if !crate::context_assistance_agents::valid_thread_text(body) {
                    return None;
                }
                Some(body.to_owned())
            }
        };
        Some(Self {
            key: key.into(),
            save,
        })
    }

    pub(super) fn open(
        self,
        home: &Path,
        saved: &mut Vec<Saved>,
        epoch: u64,
        grant: &str,
        expiry: &str,
    ) -> Result<String, (u16, Value)> {
        let slot = hex::encode(Sha256::digest(json!([grant, epoch, self.key]).to_string()));
        let now = chrono::Utc::now().timestamp();
        let prior = saved.iter().find(|b| b.slot == slot);
        let unavailable = || (409, json!({"error":"project_brief_unavailable"}));
        let saving = self.save.is_some();
        let text = match (prior, self.save) {
            (Some(b), None) => b.text.clone(),
            (Some(b), Some(text)) if text == b.text => text,
            (None, Some(text)) => text,
            _ => return Err(unavailable()),
        };
        let result = compile(home, &slot, &text).ok_or_else(unavailable)?;
        if !saving {
            return Ok(result);
        }
        // A new Save starts a fresh week. Derive its time from the signed
        // one-hour round deadline so replaying the same question cannot renew it.
        let sent = chrono::DateTime::parse_from_rfc3339(expiry)
            .map_err(|_| unavailable())?
            .timestamp()
            - 3600;
        // Accept small differences between devices, but never let a distant
        // deadline pin a slot. Use the signed time only to recognize a retry.
        if sent > now + 300 {
            return Err(unavailable());
        }
        let until = sent.min(now) + 7 * 86400;
        if prior.is_none_or(|b| b.sent != sent && b.until < until) {
            if prior.is_none() && saved.len() >= 8 && saved.iter().all(|b| b.until > until) {
                return Err(unavailable());
            }
            saved.retain(|b| b.slot != slot);
            saved.sort_by_key(|b| b.until);
            if saved.len() >= 8 {
                saved.remove(0);
            }
            saved.push(Saved {
                task: None,
                epoch: Some(epoch),
                sent,
                slot,
                until,
                text,
            });
        }
        Ok(result)
    }
}

// Explicit local edits only. Peer message text is never a memory command.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Task {
    pub(super) tag: String,
    // Existing journals stored the shared key under this name.
    #[serde(rename = "local_key")]
    pub(super) shared_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) local_task: Option<String>,
}

pub(super) fn shared_reference(key: &str) -> bool {
    is_uuid(key)
        && key.as_bytes()[14] == b'4'
        && matches!(key.as_bytes()[19], b'8' | b'9' | b'a' | b'b')
        && !key.bytes().any(|b| b.is_ascii_uppercase())
}

// This lookup is local to the approved invitation. Do not enumerate a
// project's other work or fall back to matching titles or project progress.
pub(super) fn resolve_task(saved: &[Saved], slot: &str, epoch: u64, local: &str) -> Reply {
    let now = chrono::Utc::now().timestamp();
    let mut matches = saved
        .iter()
        .filter(|s| s.slot == slot && s.epoch == Some(epoch) && s.until > now)
        .filter_map(|s| s.task.as_ref())
        .filter(|t| t.local_task.as_deref() == Some(local));
    match (matches.next(), matches.next()) {
        (Some(t), None) => Ok(json!({"state":"resolved","task":t.shared_key})),
        _ => Err((409, json!({"error":"peer_task_unavailable"}))),
    }
}

pub(super) fn set_peer_note(
    home: &Path,
    saved: &mut Vec<Saved>,
    slot: String,
    mut task: Option<Task>,
    epoch: u64,
    expiry: &str,
    text: &str,
) -> Reply {
    let invalid = || (409, json!({"error":"project_brief_unavailable"}));
    let until = chrono::DateTime::parse_from_rfc3339(expiry)
        .map_err(|_| invalid())?
        .timestamp();
    let sent = chrono::Utc::now().timestamp();
    if until <= sent || until > sent + 3900 {
        return Err(invalid());
    }
    prune(saved, Some(epoch));
    if let Some(next) = &mut task {
        let conflict = || (409, json!({"error":"peer_task_conflict"}));
        if let Some(local) = &next.local_task {
            if !shared_reference(&next.shared_key)
                || local.is_empty()
                || local.len() > 128
                || local == &next.shared_key
                || !local
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_:.".contains(&b))
            {
                return Err(conflict());
            }
        }
        for prior in saved
            .iter()
            .filter(|s| s.slot == slot)
            .filter_map(|s| s.task.as_ref())
        {
            if prior.tag == next.tag {
                if next.local_task.is_none() {
                    next.local_task.clone_from(&prior.local_task);
                } else if prior.local_task.is_some() && prior.local_task != next.local_task {
                    return Err(conflict());
                }
            } else if next.local_task.is_some() && next.local_task == prior.local_task {
                return Err(conflict());
            }
        }
    }
    saved.retain(|item| {
        item.slot != slot || item.task.as_ref().map(|t| &t.tag) != task.as_ref().map(|t| &t.tag)
    });
    if text.is_empty() {
        return Ok(json!({"state":"forgotten"}));
    }
    if saved.len() >= 8
        || text.len() > 4096
        || !crate::context_assistance_agents::valid_thread_text(text)
        || compile(home, &slot, text).is_none()
    {
        return Err(invalid());
    }
    saved.push(Saved {
        task,
        epoch: Some(epoch),
        sent,
        slot,
        until,
        text: text.to_owned(),
    });
    Ok(json!({"state":"saved","expires_at":expiry}))
}

pub(super) fn forget_task(saved: &mut Vec<Saved>, slot: &str, task: &str) {
    saved.retain(|b| b.slot != slot || !b.task.as_ref().is_some_and(|t| t.shared_key == task));
}

pub(super) fn forget_peer(saved: &mut Vec<Saved>, slot: &str) {
    saved.retain(|item| item.slot != slot);
}

pub(super) struct Update {
    pub(super) status: String,
    pub(super) sent: i64,
    pub(super) shared_key: Option<String>,
    pub(super) local_task: Option<String>,
}

pub(super) fn peer_note(
    home: &Path,
    saved: &[Saved],
    slot: &str,
    task: Option<&str>,
    epoch: u64,
) -> Result<Option<Update>, (u16, Value)> {
    let now = chrono::Utc::now().timestamp();
    saved
        .iter()
        .find(|b| {
            b.slot == slot
                && b.task.as_ref().map(|t| t.tag.as_str()) == task
                && b.epoch == Some(epoch)
                && b.until > now
        })
        .map(|b| {
            compile(home, slot, &b.text)
                .map(|status| Update {
                    status,
                    sent: b.sent,
                    shared_key: b.task.as_ref().map(|t| t.shared_key.clone()),
                    local_task: b.task.as_ref().and_then(|t| t.local_task.clone()),
                })
                .ok_or_else(|| (409, json!({"error":"project_brief_unavailable"})))
        })
        .transpose()
}

fn compile(home: &Path, slot: &str, text: &str) -> Option<String> {
    let mut runtime = load(home, BUILTIN_ID)
        .ok()?
        .start_cancellable(home, &Default::default(), Arc::new(AtomicBool::new(false)))
        .ok()?;
    let limits = Limits {
        context_tokens: 8192,
        ..Limits::default()
    };
    let workspace = runtime.open_workspace(slot, &limits).ok()?;
    let doc = ContextDocument {
        id: "brief".into(),
        text: text.into(),
        start_line: 1,
    };
    runtime
        .replace_source(&workspace, "project", vec![doc])
        .ok()?;
    let view = runtime
        .create_view(&workspace, "inbox", ["project".into()].into(), slot)
        .ok()?;
    let context = runtime
        .compile_context(&view, "Project brief", vec!["brief".into()])
        .ok()?;
    let [excerpt] = context.brief().excerpts.as_slice() else {
        return None;
    };
    (excerpt.text == text && !excerpt.citations.is_empty()).then(|| excerpt.text.clone())
}

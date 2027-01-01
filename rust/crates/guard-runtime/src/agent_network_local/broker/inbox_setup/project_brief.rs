//! A separate encrypted inbox journal holds each agent's approved briefs.
//! Rebuild a private one-document CIGAR view on each scheduled invocation.
use super::*;
use crate::policy_store::context_assistance_registry::{load, BUILTIN_ID};
use guard_context_assistance::{ContextDocument, Limits};
use std::sync::{atomic::AtomicBool, Arc};

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Saved {
    slot: String,
    until: i64,
    text: String,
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
    ) -> Result<String, (u16, Value)> {
        let slot = hex::encode(Sha256::digest(json!([grant, epoch, self.key]).to_string()));
        let now = chrono::Utc::now().timestamp();
        saved.retain(|b| b.until > now);
        let prior = saved.iter().find(|b| b.slot == slot);
        let unavailable = || (409, json!({"error":"project_brief_unavailable"}));
        let text = match (prior, self.save) {
            (Some(b), None) => b.text.clone(),
            (Some(b), Some(text)) if text == b.text => text,
            (None, Some(text)) => text,
            _ => return Err(unavailable()),
        };
        let result = compile(home, &slot, &text).ok_or_else(unavailable)?;
        if prior.is_none() {
            // Retries must not extend access or push other briefs out.
            if saved.len() >= 8 {
                saved.remove(0);
            }
            saved.push(Saved {
                slot,
                until: now + 7 * 86400,
                text,
            });
        }
        Ok(result)
    }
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

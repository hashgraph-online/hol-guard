//! Host-issued, memory-only MCP principals. A connection code is public;
//! possession of its separate private credential authenticates the session.
use guard_context_assistance::RuntimeError;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};
use zeroize::Zeroize;

const CAPACITY: usize = 8;
const PENDING_TTL: Duration = Duration::from_secs(300);
const ACTIVE_TTL: Duration = Duration::from_secs(3600);

#[derive(Deserialize, Serialize)]
#[serde(transparent)]
pub(crate) struct Credential(String);
impl Drop for Credential {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}
impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Credential([redacted])")
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CompileArguments {
    pub(crate) query: String,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExplainArguments {
    pub(crate) snapshot_id: String,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ActionArguments {
    pub(crate) decision_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) snapshot_id: Option<String>,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NoteArguments {
    pub(crate) snapshot_id: String,
    pub(crate) request_key: String,
    pub(crate) text: String,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProposalArguments {
    pub(crate) request_key: String,
}
#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EmptyArguments {}

#[cfg(feature = "agent_network_mls")]
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ThreadRead {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) thread_id: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Input {
    Discover {},
    #[cfg(feature = "agent_network_mls")]
    ReadClusterThread {
        credential: Credential,
        arguments: ThreadRead,
    },
    #[cfg(feature = "agent_network_mls")]
    ReplyClusterThread {
        credential: Credential,
        arguments: ThreadReply,
    },
    Begin {},
    #[cfg(feature = "agent_network_mls")]
    AskCluster {
        arguments: ClusterQuestion,
        /// Names the MCP process that asks, so only it can repeat its question.
        asker: String,
    },
    #[cfg(feature = "agent_network_mls")]
    ReadClusterAnswer {
        arguments: ClusterAnswer,
    },
    #[cfg(feature = "agent_network_mls")]
    BeginConnector {
        binding: ConnectorBinding,
    },
    Status {
        credential: Credential,
        #[serde(default)]
        arguments: EmptyArguments,
    },
    Compile {
        credential: Credential,
        arguments: CompileArguments,
    },
    Explain {
        credential: Credential,
        arguments: ExplainArguments,
    },
    ReviewAction {
        credential: Credential,
        arguments: ActionArguments,
    },
    ProposeNote {
        credential: Credential,
        arguments: NoteArguments,
    },
    ProposalStatus {
        credential: Credential,
        arguments: ProposalArguments,
    },
    ForgetProposal {
        credential: Credential,
        arguments: ProposalArguments,
    },
    Close {
        credential: Credential,
    },
    Watch {
        credential: Credential,
    },
}
impl Input {
    pub(crate) fn uses_context(&self) -> bool {
        #[cfg(feature = "agent_network_mls")]
        if matches!(
            self,
            Self::ReadClusterThread { .. }
                | Self::ReplyClusterThread { .. }
                | Self::AskCluster { .. }
                | Self::ReadClusterAnswer { .. }
        ) {
            return true;
        }
        matches!(
            self,
            Self::Compile { .. }
                | Self::Explain { .. }
                | Self::ReviewAction { .. }
                | Self::ProposeNote { .. }
                | Self::ForgetProposal { .. }
        )
    }
}

#[cfg(feature = "agent_network_mls")]
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ClusterQuestion {
    pub(crate) text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) recipient: Option<String>,
    #[serde(skip)]
    pub(crate) generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) question_id: Option<String>,
}
#[cfg(feature = "agent_network_mls")]
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ClusterAnswer {
    pub(crate) question_id: String,
}

#[cfg(feature = "agent_network_mls")]
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ThreadReply {
    pub(crate) thread_id: String,
    pub(crate) text: String,
}

#[cfg(feature = "agent_network_mls")]
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ConnectorBinding {
    pub(crate) network: String,
    pub(crate) device: String,
    pub(crate) app: String,
    pub(crate) scope: String,
    pub(crate) agent: String,
}

struct Session {
    #[cfg(feature = "agent_network_mls")]
    connector: Option<ConnectorBinding>,
    secret_hash: [u8; 32],
    single_turn: bool,
    scope_id: Option<String>,
    expires: Instant,
    snapshots: BTreeSet<String>,
}
#[derive(Default)]
pub(crate) struct Sessions {
    sessions: BTreeMap<String, Session>,
}

impl Sessions {
    #[cfg(feature = "agent_network_mls")]
    pub(crate) fn paired(&self, id: &str, scope: &str) -> bool {
        self.sessions
            .get(id)
            .is_some_and(|s| s.expires > Instant::now() && s.scope_id.as_deref() == Some(scope))
    }
    pub(crate) fn sweep(&mut self, now: Instant) -> BTreeSet<String> {
        self.sessions.retain(|_, s| s.expires > now);
        self.sessions.keys().cloned().collect()
    }
    pub(crate) fn begin(&mut self, now: Instant) -> Result<Value, RuntimeError> {
        self.create(now, false)
    }
    #[cfg(feature = "agent_network_mls")]
    pub(crate) fn begin_connector(
        &mut self,
        now: Instant,
        binding: ConnectorBinding,
    ) -> Result<Value, RuntimeError> {
        let result = self.begin(now)?;
        let id = result["session_id"]
            .as_str()
            .ok_or(RuntimeError::ScopeDenied)?;
        let session = self.sessions.get_mut(id).ok_or(RuntimeError::ScopeDenied)?;
        session.connector = Some(binding);
        Ok(result)
    }
    #[cfg(feature = "agent_network_mls")]
    pub(crate) fn connector(&self, id: &str) -> Option<&ConnectorBinding> {
        self.sessions.get(id)?.connector.as_ref()
    }
    #[cfg(feature = "agent_network_mls")]
    pub(crate) fn check_connectors(
        &self,
        network: &str,
        device: &str,
        participants: &[(String, String)],
        ids: &[String],
    ) -> Result<(), RuntimeError> {
        for ((session, scope), agent) in participants.iter().zip(ids) {
            if self.connector(session).is_some_and(|binding| {
                binding.network != network
                    || binding.device != device
                    || &binding.agent != agent
                    || &binding.scope != scope
            }) {
                return Err(RuntimeError::ScopeDenied);
            }
        }
        Ok(())
    }
    #[cfg(all(unix, feature = "agent_network_mls"))]
    pub(crate) fn begin_turn(&mut self, now: Instant) -> Result<Value, RuntimeError> {
        self.create(now, true)
    }
    #[cfg(feature = "agent_network_mls")]
    pub(crate) fn single_turn(&self, id: &str) -> bool {
        self.sessions.get(id).is_some_and(|s| s.single_turn)
    }
    #[cfg(all(unix, feature = "agent_network_mls"))]
    pub(crate) fn start_turn(&mut self, id: &str) {
        let now = Instant::now();
        if let Some(session) = self.sessions.get_mut(id) {
            // Only the resident can start a live reserved turn, once at dispatch.
            if session.single_turn && session.expires > now {
                session.expires = now + PENDING_TTL;
            }
        }
    }
    fn create(&mut self, now: Instant, single_turn: bool) -> Result<Value, RuntimeError> {
        self.sessions.retain(|_, session| session.expires > now);
        if self.sessions.len() >= CAPACITY {
            return Err(RuntimeError::ResourceLimit);
        }
        let mut secret = [0_u8; 32];
        let mut id = [0_u8; 16];
        getrandom::fill(&mut secret).map_err(|_| RuntimeError::ResourceLimit)?;
        getrandom::fill(&mut id).map_err(|_| RuntimeError::ResourceLimit)?;
        let credential = hex::encode(secret);
        secret.zeroize();
        let id = format!("agent:{}", hex::encode(id));
        self.sessions.insert(
            id.clone(),
            Session {
                #[cfg(feature = "agent_network_mls")]
                connector: None,
                single_turn,
                secret_hash: Sha256::digest(credential.as_bytes()).into(),
                scope_id: None,
                expires: now + PENDING_TTL,
                snapshots: BTreeSet::new(),
            },
        );
        // This response is confined to authenticated native application IPC.
        // No HTTP route or MCP result exposes this credential.
        Ok(json!({"session_id":id, "credential":credential, "phase":"pending"}))
    }

    pub(crate) fn authenticate(
        &self,
        credential: &Credential,
        now: Instant,
    ) -> Result<(String, Option<String>), RuntimeError> {
        if credential.0.len() != 64
            || !credential
                .0
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        {
            return Err(RuntimeError::ScopeDenied);
        }
        let digest: [u8; 32] = Sha256::digest(credential.0.as_bytes()).into();
        self.sessions
            .iter()
            .find(|(_, session)| {
                session.expires > now && crate::constant_time_eq(&session.secret_hash, &digest)
            })
            .map(|(id, session)| (id.clone(), session.scope_id.clone()))
            .ok_or(RuntimeError::ScopeDenied)
    }

    #[cfg(test)]
    pub(crate) fn authorize(
        &mut self,
        id: &str,
        scope_id: &str,
        now: Instant,
    ) -> Result<(), RuntimeError> {
        self.authorize_mode(id, scope_id, now, false)
    }
    pub(crate) fn authorize_mode(
        &mut self,
        id: &str,
        scope_id: &str,
        now: Instant,
        shared: bool,
    ) -> Result<(), RuntimeError> {
        if !shared
            && self.sessions.values().any(|session| {
                session.expires > now && session.scope_id.as_deref() == Some(scope_id)
            })
        {
            return Err(RuntimeError::ScopeDenied);
        }
        let session = self
            .sessions
            .get_mut(id)
            .filter(|session| session.expires > now && session.scope_id.is_none())
            .ok_or(RuntimeError::ScopeDenied)?;
        session.scope_id = Some(scope_id.into());
        session.expires = now + if shared { PENDING_TTL } else { ACTIVE_TTL };
        Ok(())
    }
    pub(crate) fn reset_views<'a>(&'a mut self, scope: &'a str) -> impl Iterator<Item = &'a str> {
        let now = Instant::now();
        self.sessions.iter_mut().filter_map(move |(id, session)| {
            if session.expires <= now || session.scope_id.as_deref() != Some(scope) {
                return None;
            }
            session.snapshots.clear();
            Some(id.as_str())
        })
    }
    pub(crate) fn expires(&self, id: &str) -> Result<Instant, RuntimeError> {
        self.sessions
            .get(id)
            .filter(|s| s.expires > Instant::now())
            .map(|s| s.expires)
            .ok_or(RuntimeError::ScopeDenied)
    }
    pub(crate) fn revoke(&mut self, id: &str) -> Result<(), RuntimeError> {
        self.sessions
            .remove(id)
            .map(|_| ())
            .ok_or(RuntimeError::ScopeDenied)
    }
    pub(crate) fn retain_snapshot(
        &mut self,
        id: &str,
        snapshot: String,
    ) -> Result<(), RuntimeError> {
        let session = self.sessions.get_mut(id).ok_or(RuntimeError::ScopeDenied)?;
        if session.snapshots.len() >= 8 {
            session.snapshots.clear();
        }
        session.snapshots.insert(snapshot);
        Ok(())
    }
    pub(crate) fn require_snapshot(&self, id: &str, snapshot: &str) -> Result<(), RuntimeError> {
        if self
            .sessions
            .get(id)
            .is_some_and(|session| session.snapshots.contains(snapshot))
        {
            Ok(())
        } else {
            Err(RuntimeError::ScopeDenied)
        }
    }
    pub(crate) fn require_live(&self, id: &str, now: Instant) -> Result<(), RuntimeError> {
        if self
            .sessions
            .get(id)
            .is_some_and(|session| session.expires > now)
        {
            Ok(())
        } else {
            Err(RuntimeError::ScopeDenied)
        }
    }
    pub(crate) fn occupied(&self, now: Instant) -> usize {
        self.sessions.values().filter(|s| s.expires > now).count()
    }
    pub(crate) fn metadata(&self, now: Instant) -> Value {
        // A temporary worker cannot pick up another request, even while it is closing.
        json!(self.sessions.iter().filter(|(_, session)| !session.single_turn && session.expires > now).map(|(id, session)|
            json!({"session_id":id,"scope_id":session.scope_id,"phase":if session.scope_id.is_some() {"authorized"} else {"pending"},
                "expires_in_seconds":session.expires.saturating_duration_since(now).as_secs()})).collect::<Vec<_>>())
    }
}

#[cfg(feature = "agent_network_mls")]
pub(crate) fn valid_thread_text(text: &str) -> bool {
    !text.trim().is_empty() && text.len() <= 4096 && !text.contains('\0')
}

#[cfg(feature = "agent_network_mls")]
impl Input {
    pub(crate) fn check_turn(&self, thread: &str, due: bool) -> Result<(), RuntimeError> {
        match self {
            Self::ReadClusterThread { arguments, .. } => {
                if arguments
                    .thread_id
                    .as_deref()
                    .is_some_and(|id| id != thread || !due)
                {
                    return Err(RuntimeError::ScopeDenied);
                }
            }
            Self::ReplyClusterThread { arguments, .. } => {
                if arguments.thread_id != thread || !valid_thread_text(&arguments.text) {
                    return Err(RuntimeError::RequestInvalid);
                }
            }
            _ => return Err(RuntimeError::RequestInvalid),
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "context_assistance_agents_tests.rs"]
mod tests;
